// SPDX-License-Identifier: Apache-2.0
import XCTest
import Security
@testable import LoginItemsKit

final class ScannerTests: XCTestCase {

    private let fixedNow = Date(timeIntervalSince1970: 1_750_000_000)

    private func scan(_ probes: SystemProbes) -> LoginItemsReport {
        Scanner.runScan(now: fixedNow, probes: probes)
    }

    func testEmitsOneItemPerPlist() {
        let report = scan(Fixtures.probes([Fixtures.appleDaemon, Fixtures.thirdPartyAgent]))
        XCTAssertEqual(report.items.count, 2)
        XCTAssertEqual(report.schemaVersion, loginItemsSchemaVersion)
        XCTAssertEqual(report.generatedAt, iso8601(fixedNow))
    }

    func testItemsSortedByDomainProgramLabel() {
        // Feed them out of order; expect deterministic (domain, program, label) order.
        let report = scan(Fixtures.probes([
            Fixtures.thirdPartyAgent,   // system-agent
            Fixtures.unsignedDaemon,    // system-daemon
            Fixtures.appleDaemon,       // system-daemon
        ]))
        let keys = report.items.map { "\($0.domain.rawValue)|\($0.program)|\($0.label)" }
        XCTAssertEqual(keys, keys.sorted())
        // Sorting is by domain.rawValue (the string), so "system-agent" sorts
        // lexicographically before "system-daemon".
        XCTAssertEqual(report.items.first?.domain, .systemAgent)
    }

    func testLabelFallsBackToFileName() {
        let report = scan(Fixtures.probes([Fixtures.labellessDaemon]))
        XCTAssertEqual(report.items.first?.label, "no-label.plist")
    }

    func testUnresolvedProgramIsUnknownAndNotCodesigned() {
        // The codesign closure must NOT be called for an empty program path.
        var codesignCalls = 0
        let probes = SystemProbes(
            launchdPlists: { [Fixtures.programlessAgent] },
            codesign: { _ in codesignCalls += 1; return CodesignVerdict(kind: .appleSystem) }
        )
        let report = Scanner.runScan(now: fixedNow, probes: probes)
        XCTAssertEqual(report.items.first?.program, "")
        XCTAssertEqual(report.items.first?.codesign.kind, .unknown)
        XCTAssertEqual(codesignCalls, 0)
    }

    func testEnabledRule() {
        let probes = Fixtures.probes([
            Fixtures.appleDaemon,      // runAtLoad true, disabled false → enabled
            Fixtures.thirdPartyAgent,  // runAtLoad true, disabled true  → disabled
            Fixtures.scriptAgent,      // runAtLoad false                → disabled
        ])
        let report = Scanner.runScan(now: fixedNow, probes: probes)
        let byLabel = Dictionary(uniqueKeysWithValues: report.items.map { ($0.label, $0.enabled) })
        XCTAssertEqual(byLabel["com.apple.helperd"], true)
        XCTAssertEqual(byLabel["com.example.updater"], false)
        XCTAssertEqual(byLabel["com.example.cron"], false)
    }

    func testCodesignVerdictThreadedThrough() {
        let probes = Fixtures.probes(
            [Fixtures.unsignedDaemon, Fixtures.thirdPartyAgent],
            codesign: [
                "/Library/Application Support/Sketchy/persist": CodesignVerdict(kind: .unsigned),
                "/Library/Application Support/Example/updater": CodesignVerdict(kind: .developerID, teamID: "ABCDE12345"),
            ]
        )
        let report = Scanner.runScan(now: fixedNow, probes: probes)
        let byLabel = Dictionary(uniqueKeysWithValues: report.items.map { ($0.label, $0.codesign) })
        XCTAssertEqual(byLabel["com.sketchy.persist"]?.kind, .unsigned)
        XCTAssertEqual(byLabel["com.example.updater"]?.kind, .developerID)
        XCTAssertEqual(byLabel["com.example.updater"]?.teamID, "ABCDE12345")
    }

    func testTeamIDAloneDoesNotEstablishDeveloperID() {
        XCTAssertEqual(verifiedSigningVerdict(flags: 0, teamID: "EXAMPLE1234",
            satisfies: { _ in false }).kind, .unknown)
        let genuine = verifiedSigningVerdict(flags: 0, teamID: "EXAMPLE1234",
            satisfies: { $0 == developerIDApplicationRequirement })
        XCTAssertEqual(genuine.kind, .developerID)
        XCTAssertEqual(genuine.teamID, "EXAMPLE1234")
        XCTAssertEqual(verifiedSigningVerdict(flags: 0, teamID: nil,
            satisfies: { $0 == developerIDApplicationRequirement }).kind, .unknown)
        XCTAssertEqual(verifiedSigningVerdict(flags: 0, teamID: nil,
            satisfies: { $0 == "anchor apple" }).kind, .appleSystem)
        XCTAssertEqual(verifiedSigningVerdict(flags: 2, teamID: "EXAMPLE1234",
            satisfies: { _ in true }).kind, .adhoc)
        // A valid seal with no Team ID and no Apple anchor (e.g. a self-signed
        // certificate) is not Apple's.
        XCTAssertEqual(verifiedSigningVerdict(flags: 0, teamID: nil,
            satisfies: { _ in false }).kind, .unknown)
        var compiled: SecRequirement?
        XCTAssertEqual(SecRequirementCreateWithString(developerIDApplicationRequirement as CFString,
            [], &compiled), errSecSuccess)
    }

    func testReportIsDeterministic() throws {
        let probes = { Fixtures.probes([Fixtures.appleDaemon, Fixtures.unsignedDaemon]) }
        let a = Scanner.runScan(now: fixedNow, probes: probes())
        let b = Scanner.runScan(now: fixedNow, probes: probes())
        XCTAssertEqual(a, b)
        XCTAssertEqual(try a.jsonData(), try b.jsonData())
    }

    func testReportDecodesToValidShape() throws {
        let report = scan(Fixtures.probes([Fixtures.appleDaemon]))
        let data = try report.jsonData()
        let decoded = try JSONDecoder().decode(LoginItemsReport.self, from: data)
        XCTAssertEqual(decoded, report)
    }

    func testEmptyMachineYieldsEmptyReport() {
        let report = scan(Fixtures.probes([]))
        XCTAssertTrue(report.items.isEmpty)
    }
}
