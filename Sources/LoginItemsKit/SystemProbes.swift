// SPDX-License-Identifier: Apache-2.0
import Foundation

/// The seam between pure scan logic and the live system. `Scanner.runScan`
/// takes a `SystemProbes`; production uses `.live` (see LiveProbes.swift), tests
/// inject deterministic closures. This is the single abstraction in the kit and
/// it exists specifically to satisfy the reference's design criteria: the scan
/// logic must be deterministically unit-testable, and a no-leak test must be
/// able to feed synthetic raw probe output and assert it never reaches a record.
///
/// Two closures, deliberately small:
///   • `launchdPlists` — enumerate + parse every launchd plist into the reduced
///     `LaunchdPlistInput` facts (label, program, runAtLoad, disabled).
///   • `codesign` — given a program path, return its signing verdict.
///
/// Everything else (sorting, the enabled rule, record construction) is pure and
/// lives in `Scanner`.
public struct SystemProbes {
    public var launchdPlists: () -> [LaunchdPlistInput]
    public var codesign: (String) -> CodesignVerdict

    public init(launchdPlists: @escaping () -> [LaunchdPlistInput],
                codesign: @escaping (String) -> CodesignVerdict) {
        self.launchdPlists = launchdPlists
        self.codesign = codesign
    }
}
