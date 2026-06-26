// SPDX-License-Identifier: Apache-2.0
import Foundation
@testable import LoginItemsKit

// Synthetic probe state for the deterministic unit tests. None of this touches
// the real filesystem — that is the whole point of the SystemProbes seam: the
// pure scan logic is exercised against canned facts.

enum Fixtures {
    /// A daemon, signed by Apple.
    static let appleDaemon = LaunchdPlistInput(
        domain: .systemDaemon,
        fileName: "com.apple.helperd.plist",
        label: "com.apple.helperd",
        program: "/usr/libexec/helperd",
        runAtLoad: true,
        disabled: false
    )

    /// A third-party agent, disabled, signed with a Developer ID team.
    static let thirdPartyAgent = LaunchdPlistInput(
        domain: .systemAgent,
        fileName: "com.example.updater.plist",
        label: "com.example.updater",
        program: "/Library/Application Support/Example/updater",
        runAtLoad: true,
        disabled: true
    )

    /// An UNSIGNED daemon — the security-relevant case.
    static let unsignedDaemon = LaunchdPlistInput(
        domain: .systemDaemon,
        fileName: "com.sketchy.persist.plist",
        label: "com.sketchy.persist",
        program: "/Library/Application Support/Sketchy/persist",
        runAtLoad: true,
        disabled: false
    )

    /// A plist that resolves to a shell script (non-Mach-O).
    static let scriptAgent = LaunchdPlistInput(
        domain: .systemAgent,
        fileName: "com.example.cron.plist",
        label: "com.example.cron",
        program: "/Library/Scripts/cron.sh",
        runAtLoad: false,
        disabled: false
    )

    /// A plist with no Label key — Scanner must fall back to the filename.
    static let labellessDaemon = LaunchdPlistInput(
        domain: .systemDaemon,
        fileName: "no-label.plist",
        label: nil,
        program: "/usr/local/bin/thing",
        runAtLoad: true,
        disabled: false
    )

    /// A plist whose program could not be resolved.
    static let programlessAgent = LaunchdPlistInput(
        domain: .systemAgent,
        fileName: "com.example.empty.plist",
        label: "com.example.empty",
        program: nil,
        runAtLoad: true,
        disabled: false
    )

    /// Build a SystemProbes returning a fixed plist list and a codesign map.
    /// Unmapped programs resolve to `.unknown`.
    static func probes(_ plists: [LaunchdPlistInput],
                       codesign map: [String: CodesignVerdict] = [:]) -> SystemProbes {
        SystemProbes(
            launchdPlists: { plists },
            codesign: { map[$0] ?? CodesignVerdict(kind: .unknown) }
        )
    }
}
