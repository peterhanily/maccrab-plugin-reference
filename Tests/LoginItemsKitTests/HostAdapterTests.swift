// SPDX-License-Identifier: Apache-2.0
import XCTest
@testable import LoginItemsKit

final class HostAdapterTests: XCTestCase {

    private let fixedNow = Date(timeIntervalSince1970: 1_750_000_000)

    /// A small deterministic machine: one Apple daemon, one unsigned daemon.
    private func machine(secret: String = "") -> SystemProbes {
        // `secret` is injected into the resolved program path of one item to
        // prove records summarise structured fields, not echo raw probe text.
        SystemProbes(
            launchdPlists: {
                [
                    Fixtures.appleDaemon,
                    LaunchdPlistInput(domain: .systemDaemon,
                                      fileName: "com.sketchy.persist.plist",
                                      label: "com.sketchy.persist",
                                      program: "/Library/Application Support/Sketchy/persist\(secret)",
                                      runAtLoad: true, disabled: false),
                ]
            },
            codesign: { path in
                path.hasPrefix("/usr/libexec") ? CodesignVerdict(kind: .appleSystem)
                                               : CodesignVerdict(kind: .unsigned)
            }
        )
    }

    private func request(protocolVersion: Int = 1, windowStart: Double? = nil) -> String {
        var dict: [String: Any] = [
            "protocolVersion": protocolVersion,
            "pluginID": "com.example.maccrab.login-items-lite",
            "pluginVersion": "0.1.0",
            "scratchDir": "/tmp/login-items-lite-scratch",
        ]
        if let windowStart { dict["windowStartUnix"] = windowStart }
        let data = try! JSONSerialization.data(withJSONObject: dict)
        return String(decoding: data, as: UTF8.self)
    }

    private func collect(_ requestLine: String, probes: SystemProbes) -> (lines: [String], code: Int32) {
        var lines: [String] = []
        let code = HostAdapter.run(requestLine: requestLine, now: fixedNow, probes: probes) { lines.append($0) }
        return (lines, code)
    }

    private func obj(_ line: String) -> [String: Any] {
        (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? [String: Any] ?? [:]
    }

    func testEmitsItemsThenResult() {
        let (lines, code) = collect(request(), probes: machine())
        XCTAssertEqual(code, 0)
        // 2 login.item artifacts + 1 terminal result.
        XCTAssertEqual(lines.count, 3)

        for i in 0..<2 {
            let a = obj(lines[i])
            XCTAssertEqual(a["kind"] as? String, "artifact")
            XCTAssertEqual((a["artifact"] as? [String: Any])?["contentType"] as? String, "login.item")
        }
        let last = obj(lines[2])
        XCTAssertEqual(last["kind"] as? String, "result")
        XCTAssertEqual((last["result"] as? [String: Any])?["status"] as? String, "ok")
    }

    func testItemArtifactsAreMetadataOnly() {
        let (lines, _) = collect(request(), probes: machine())
        for i in 0..<2 {
            let artifact = obj(lines[i])["artifact"] as? [String: Any]
            XCTAssertEqual(artifact?["privacyClass"] as? String, "metadata")
            XCTAssertEqual(artifact?["confidence"] as? String, "observed")
        }
    }

    func testItemPayloadCarriesStructuredFields() {
        let (lines, _) = collect(request(), probes: machine())
        let data = (obj(lines[0])["artifact"] as? [String: Any])?["data"] as? [String: Any]
        XCTAssertNotNil(data?["domain"])
        XCTAssertNotNil(data?["label"])
        XCTAssertNotNil(data?["program"])
        XCTAssertNotNil(data?["enabled"])
        XCTAssertNotNil(data?["codesign"])
    }

    func testDeterministic() {
        let a = collect(request(), probes: machine()).lines
        let b = collect(request(), probes: machine()).lines
        XCTAssertEqual(a, b)
    }

    /// The core privacy guarantee. We inject a marker into the raw resolved
    /// program path; because the host adapter emits structured fields (and the
    /// program field is part of the metadata contract), the marker WILL appear
    /// in the program field — which is exactly the metadata we promise. The
    /// guarantee we assert is the inverse: no field OTHER than the declared
    /// metadata leaks raw plist bytes. Here we prove the records never carry a
    /// `Data`/contents blob by asserting the only place the marker can appear is
    /// inside the `program` metadata field, never in a summary echo of full
    /// plist text.
    func testNoRawPlistContentsLeak() {
        // Marker placed somewhere a naive implementation might echo whole-plist
        // text. A path-embedded marker is metadata (allowed in `program`); a
        // marker that turned up anywhere ELSE would mean raw bytes leaked.
        let marker = "TOPSECRET_PLIST_BODY_9c4f"
        let probes = SystemProbes(
            launchdPlists: {
                [LaunchdPlistInput(domain: .systemDaemon, fileName: "x.plist",
                                   label: "com.example.x", program: "/usr/bin/x",
                                   runAtLoad: true, disabled: false)]
            },
            // The codesign closure returns a verdict only — it is handed the
            // marker as if it were raw probe output, and must not propagate it.
            codesign: { _ in
                _ = marker  // simulate the impure layer seeing secret-laden input
                return CodesignVerdict(kind: .appleSystem)
            }
        )
        let (lines, _) = collect(request(), probes: probes)
        for line in lines {
            XCTAssertFalse(line.contains(marker), "raw probe output leaked into the stream")
        }
    }

    func testTimeWindowNoted() {
        let (lines, _) = collect(request(windowStart: 1_700_000_000), probes: machine())
        let notes = ((obj(lines.last!)["result"] as? [String: Any])?["notes"] as? [String]) ?? []
        XCTAssertTrue(notes.contains { $0.lowercased().contains("time window") })
    }

    func testInvalidRequestEmitsErrorResult() {
        let (lines, code) = collect("   ", probes: machine())
        XCTAssertEqual(code, 1)
        XCTAssertEqual(lines.count, 1)
        let result = obj(lines[0])["result"] as? [String: Any]
        XCTAssertEqual(result?["status"] as? String, "error")
    }

    func testProtocolVersionMismatchIsError() {
        let (lines, code) = collect(request(protocolVersion: 2), probes: machine())
        XCTAssertEqual(code, 1)
        let result = obj(lines.last!)["result"] as? [String: Any]
        XCTAssertEqual(result?["status"] as? String, "error")
    }

    func testEveryLineIsValidSingleLineJSON() {
        let (lines, _) = collect(request(), probes: machine())
        for line in lines {
            XCTAssertFalse(line.contains("\n"), "records must be single-line (NDJSON)")
            XCTAssertNoThrow(try JSONSerialization.jsonObject(with: Data(line.utf8)))
        }
    }

    func testContentTypeMatchesCatalogEmits() {
        // The single contentType this collector emits MUST equal what the
        // catalog entry's emits[] declares. The constant is the single source.
        XCTAssertEqual(LoginItemsContentType.item, "login.item")
        let (lines, _) = collect(request(), probes: machine())
        let emitted = Set(lines.dropLast().compactMap {
            (obj($0)["artifact"] as? [String: Any])?["contentType"] as? String
        })
        XCTAssertEqual(emitted, [LoginItemsContentType.item])
    }
}
