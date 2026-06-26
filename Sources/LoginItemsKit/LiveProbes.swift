// SPDX-License-Identifier: Apache-2.0
import Foundation
#if canImport(Security)
import Security
#endif

// The impure layer: wires SystemProbes to the real filesystem + the Security
// framework. Isolated here so the rest of the kit stays pure and testable.
//
// CRITICAL — least-privilege, and why this collector NEVER spawns a process:
// the manifest declares `processExecPaths: []`, `allowProcessFork: false`. So
// the live code-sign check does NOT shell out to /usr/bin/codesign (that would
// need a process-exec capability we deliberately do not request). Instead it
// reads the Mach-O magic directly and validates the signature in-process via
// SecStaticCode (no fork). The only capability this file uses is reading the
// two declared launchd directories — matching the manifest exactly.

extension SystemProbes {
    public static var live: SystemProbes {
        SystemProbes(
            launchdPlists: { liveLaunchdPlists() },
            codesign: { liveCodesign($0) }
        )
    }
}

// MARK: - launchd plist enumeration (file reads only)

/// The two system launchd directories this collector reads. These are exactly
/// the `fileReadSubpaths` declared in manifest.json. Per-user agents
/// (`~/Library/LaunchAgents`) are intentionally OUT of scope for this reference
/// — keeping the read surface to two well-known system paths is the
/// least-privilege example we want authors to copy.
private let launchdSources: [(String, LoginItemDomain)] = [
    ("/Library/LaunchDaemons", .systemDaemon),
    ("/Library/LaunchAgents", .systemAgent),
]

private func liveLaunchdPlists() -> [LaunchdPlistInput] {
    let fm = FileManager.default
    var out: [LaunchdPlistInput] = []

    for (dir, domain) in launchdSources {
        guard let names = try? fm.contentsOfDirectory(atPath: dir) else { continue }
        for name in names.sorted() where name.hasSuffix(".plist") {
            let path = "\(dir)/\(name)"
            guard
                let data = fm.contents(atPath: path),
                let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
                let dict = plist as? [String: Any]
            else {
                // Unreadable / malformed plist → record the bare fact (filename
                // + domain) so it still surfaces; nothing is fabricated.
                out.append(LaunchdPlistInput(domain: domain, fileName: name,
                                             label: nil, program: nil,
                                             runAtLoad: nil, disabled: nil))
                continue
            }
            out.append(LaunchdPlistInput(
                domain: domain,
                fileName: name,
                label: dict["Label"] as? String,
                program: resolveProgram(dict),
                runAtLoad: dict["RunAtLoad"] as? Bool,
                disabled: dict["Disabled"] as? Bool
            ))
        }
    }
    return out
}

/// Resolve the program a launchd job runs: prefer `Program`, fall back to the
/// first element of `ProgramArguments`. Returns nil if neither is present.
private func resolveProgram(_ dict: [String: Any]) -> String? {
    if let program = dict["Program"] as? String, !program.isEmpty { return program }
    if let args = dict["ProgramArguments"] as? [String], let first = args.first, !first.isEmpty { return first }
    return nil
}

// MARK: - code-sign verdict (no subprocess; SecStaticCode + Mach-O magic)

/// Reads the file's 4-byte magic. Returns `true` if it is a Mach-O, `false` if
/// it was read and is NOT a Mach-O (script/other), and `nil` if the magic could
/// not be read (permission denied / too short) — so "unreadable" is never
/// misclassified as "a script".
private func machOMagic(_ path: String) -> Bool? {
    guard let handle = FileHandle(forReadingAtPath: path) else { return nil }
    defer { try? handle.close() }
    let data = handle.readData(ofLength: 4)
    guard data.count == 4 else { return nil }
    let magic = [UInt8](data)
    let machOMagics: [[UInt8]] = [
        [0xcf, 0xfa, 0xed, 0xfe], [0xce, 0xfa, 0xed, 0xfe],   // 64/32-bit LE
        [0xfe, 0xed, 0xfa, 0xcf], [0xfe, 0xed, 0xfa, 0xce],   // 64/32-bit BE
        [0xca, 0xfe, 0xba, 0xbe], [0xbe, 0xba, 0xfe, 0xca],   // fat
    ]
    return machOMagics.contains(magic)
}

private func liveCodesign(_ path: String) -> CodesignVerdict {
    guard FileManager.default.fileExists(atPath: path) else {
        return CodesignVerdict(kind: .unknown)
    }
    // A target we positively identify as non-Mach-O (shell/python script) is not
    // a code object — classify it as .script rather than mislabelling it
    // unsigned. An UNREADABLE magic (nil) falls through to SecStaticCode →
    // typically .unknown.
    if machOMagic(path) == false {
        return CodesignVerdict(kind: .script)
    }

    #if canImport(Security)
    var staticCode: SecStaticCode?
    let url = URL(fileURLWithPath: path) as CFURL
    guard SecStaticCodeCreateWithPath(url, [], &staticCode) == errSecSuccess,
          let code = staticCode
    else {
        return CodesignVerdict(kind: .unknown)
    }

    // Validate the seal (default flags == full static validity). Unsigned and
    // tampered binaries fail here with distinct OSStatus codes.
    let status = SecStaticCodeCheckValidity(code, [], nil)
    if status == errSecCSUnsigned {
        return CodesignVerdict(kind: .unsigned)
    }
    if status != errSecSuccess {
        // Present but invalid / unverifiable — surface for review, don't trust.
        return CodesignVerdict(kind: .unknown)
    }

    // Signed + valid: pull the signing information to classify it.
    var infoCF: CFDictionary?
    guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation),
                                        &infoCF) == errSecSuccess,
          let info = infoCF as? [String: Any]
    else {
        return CodesignVerdict(kind: .unknown)
    }

    // The Security module does not surface these code-signing flag bits as Swift
    // symbols here, so define the documented values (cs_blobs.h CS_* flags).
    let csAdhoc: UInt32 = 0x0000_0002          // CS_ADHOC
    let csPlatformBinary: UInt32 = 0x0400_0000 // CS_PLATFORM_BINARY

    // Ad-hoc signatures have the adhoc flag set in kSecCodeInfoFlags.
    if let flags = info[kSecCodeInfoFlags as String] as? UInt32,
       (flags & csAdhoc) != 0 {
        return CodesignVerdict(kind: .adhoc)
    }

    let teamID = info[kSecCodeInfoTeamIdentifier as String] as? String
    // Apple platform binaries carry the platform flag (no third-party Team ID).
    if let flags = info[kSecCodeInfoFlags as String] as? UInt32,
       (flags & csPlatformBinary) != 0 {
        return CodesignVerdict(kind: .appleSystem)
    }
    if let teamID, !teamID.isEmpty {
        return CodesignVerdict(kind: .developerID, teamID: teamID)
    }
    // Valid signature, no Team ID, not flagged platform: an Apple-authority
    // binary without a Team ID (e.g. some system tools). Treat as Apple-system.
    return CodesignVerdict(kind: .appleSystem)
    #else
    return CodesignVerdict(kind: .unknown)
    #endif
}
