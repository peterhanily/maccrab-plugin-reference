// SPDX-License-Identifier: Apache-2.0
import Foundation

/// The pure orchestration step: turn probe facts into a sorted, deterministic
/// `LoginItemsReport`. This is the one decoupled entry point the host adapter
/// wraps — `runScan` does no I/O itself; all impurity is in the injected
/// `SystemProbes`. Same probe state + same clock → byte-identical report.
public enum Scanner {
    /// - Parameters:
    ///   - now: clock injection. Defaults to `Date()`; tests pass a fixed value
    ///     so `generatedAt` is deterministic.
    ///   - probes: system seam. Defaults to `.live`; tests inject canned state.
    public static func runScan(now: Date = Date(), probes: SystemProbes = .live) -> LoginItemsReport {
        let plists = probes.launchdPlists()

        var items: [LoginItem] = plists.map { plist in
            let label = plist.label ?? plist.fileName
            let program = plist.program ?? ""
            // Code-sign only a resolved program path. An unresolved program is
            // not a code object, so it stays .unknown rather than being run
            // through codesign.
            let verdict = program.isEmpty
                ? CodesignVerdict(kind: .unknown)
                : probes.codesign(program)
            return LoginItem(domain: plist.domain,
                             label: label,
                             program: program,
                             enabled: enabledState(plist),
                             codesign: verdict)
        }

        // Stable, deterministic ordering: (domain, program, label).
        items.sort { lhs, rhs in
            (lhs.domain.rawValue, lhs.program, lhs.label) < (rhs.domain.rawValue, rhs.program, rhs.label)
        }

        return LoginItemsReport(schemaVersion: loginItemsSchemaVersion,
                                generatedAt: iso8601(now),
                                items: items)
    }

    /// A launchd job is considered "enabled" when it is set to run at load and
    /// not explicitly disabled. launchd's real activation logic is richer
    /// (overrides, `launchctl` state), but those need privileged service calls;
    /// the plist keys are the honest, read-only best effort and we label it as
    /// such in the capability disclosure. Absent `RunAtLoad` defaults to false.
    static func enabledState(_ plist: LaunchdPlistInput) -> Bool {
        let runs = plist.runAtLoad ?? false
        let disabled = plist.disabled ?? false
        return runs && !disabled
    }
}
