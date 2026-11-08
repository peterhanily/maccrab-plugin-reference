// SPDX-License-Identifier: Apache-2.0
import Foundation

// Inputs each pure scan step consumes, and the metadata-only records it emits.
// Keeping these as plain values (not live system handles) is what makes the
// scan logic unit-testable against captured fixtures and lets the report be
// exercised deterministically. Per plan §4.4 / the reference's design notes,
// every emitted field is METADATA: a label, a path, a boolean, a team id —
// never file contents.

/// Manifest schema version this collector's report DTOs target.
public let loginItemsSchemaVersion = 1

/// Plugin semantic version (kept in sync with manifest.json `version`).
public let loginItemsPluginVersion = "0.1.0"

/// Where a launchd job lives. The domain encodes both the directory it was
/// found in and the privilege it runs with.
public enum LoginItemDomain: String, Codable, Equatable, CaseIterable {
    case systemDaemon = "system-daemon"   // /Library/LaunchDaemons  (runs as root)
    case systemAgent = "system-agent"     // /Library/LaunchAgents   (per-user GUI session)
}

/// Code-signing verdict for a login item's program. Metadata only — we record
/// the verdict + (when present) the signing Team ID, never the signature blob.
public struct CodesignVerdict: Codable, Equatable {
    public enum Kind: String, Codable, Equatable {
        case appleSystem = "apple-system"   // signed by Apple itself (anchor apple)
        case developerID = "developer-id"   // Developer ID Application chain verified; teamID set
        case adhoc                          // ad-hoc signature (no identity)
        case unsigned                       // a Mach-O that is not signed at all
        case script                         // resolved program is not a Mach-O (script/other)
        case unknown                        // could not determine / unverifiable / missing, or a
                                            // valid signature that meets neither the Apple nor the
                                            // Developer ID requirement (Mac App Store, Apple
                                            // Development, TestFlight, enterprise, self-signed)
    }

    public let kind: Kind
    public let teamID: String?

    public init(kind: Kind, teamID: String? = nil) {
        self.kind = kind
        self.teamID = teamID
    }
}

/// The raw, pre-parse facts about ONE launchd plist on disk. `SystemProbes`
/// supplies these (live or synthetic); `Scanner` turns them into a `LoginItem`.
/// The plist's parsed key/values are reduced to the few keys we use — the raw
/// plist bytes never travel past this struct.
public struct LaunchdPlistInput: Equatable {
    public let domain: LoginItemDomain
    public let fileName: String          // e.g. "com.example.helper.plist"
    public let label: String?            // plist "Label"
    public let program: String?          // resolved Program / ProgramArguments[0]
    public let runAtLoad: Bool?          // plist "RunAtLoad"
    public let disabled: Bool?           // plist "Disabled"

    public init(domain: LoginItemDomain,
                fileName: String,
                label: String?,
                program: String?,
                runAtLoad: Bool?,
                disabled: Bool?) {
        self.domain = domain
        self.fileName = fileName
        self.label = label
        self.program = program
        self.runAtLoad = runAtLoad
        self.disabled = disabled
    }
}

/// ONE metadata record per login item / launchd job. This is the unit the
/// collector emits (one `login.item` artifact each). All-metadata by
/// construction: there is no field that could carry file contents.
public struct LoginItem: Codable, Equatable {
    public let domain: LoginItemDomain
    public let label: String           // plist Label, or the filename if absent
    public let program: String         // resolved program path; "" if unresolved
    public let enabled: Bool           // RunAtLoad && !Disabled (best-effort)
    public let codesign: CodesignVerdict

    public init(domain: LoginItemDomain,
                label: String,
                program: String,
                enabled: Bool,
                codesign: CodesignVerdict) {
        self.domain = domain
        self.label = label
        self.program = program
        self.enabled = enabled
        self.codesign = codesign
    }
}

/// The in-memory result of one scan. `Scanner.runScan` returns this; the host
/// adapter and `--dev-scan` both render it. Deterministic given the same probe
/// state + clock.
public struct LoginItemsReport: Codable, Equatable {
    public let schemaVersion: Int
    public let generatedAt: String     // ISO-8601, the only clock-derived field
    public let items: [LoginItem]      // sorted, deterministic order

    public init(schemaVersion: Int, generatedAt: String, items: [LoginItem]) {
        self.schemaVersion = schemaVersion
        self.generatedAt = generatedAt
        self.items = items
    }

    /// Deterministic pretty JSON for `--dev-scan` (sorted keys, unescaped slashes).
    public func jsonData() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(self)
    }
}

/// ISO-8601 with a fixed UTC formatter — no locale, so it is deterministic for
/// a given instant.
public func iso8601(_ date: Date) -> String {
    let formatter = ISO8601DateFormatter()
    formatter.timeZone = TimeZone(identifier: "UTC")
    formatter.formatOptions = [.withInternetDateTime]
    return formatter.string(from: date)
}
