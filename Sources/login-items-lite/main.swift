// SPDX-License-Identifier: Apache-2.0
import Foundation
#if canImport(Darwin)
import Darwin
#endif
import LoginItemsKit

// login-items-lite — enumerate per-user (system GUI) login items and system
// launchd jobs, emitting ONE metadata record per item (label, program path,
// enabled state, code-sign verdict + Team ID). Read-only, network-denied, no
// subprocess, no writes.
//
// Modes:
//   --run        host collect mode: read ONE TierBCollectRequest line from
//                stdin, emit newline-delimited TierBOutputLine JSON on stdout
//                (N login.item artifacts + one terminal result). This is how the
//                MacCrab host (TierBIPC, protocolVersion 1) invokes it. Also
//                auto-selected when invoked with no args and stdin is a pipe.
//   --dev-scan   development entrypoint: print the LoginItemsReport as pretty JSON.
//   --version
//
// The scan logic (runScan() -> LoginItemsReport) is identical across modes; only
// the I/O envelope differs.

func emitError(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(2)
}

let usage = """
login-items-lite — enumerate login items + launchd jobs (metadata only)

usage:
  login-items-lite --run          host collect mode: read one TierBCollectRequest
                                  from stdin, stream TierBOutputLine JSON
                                  (login.item artifacts + result)
  login-items-lite --dev-scan     print the LoginItemsReport as pretty JSON (dev)
  login-items-lite --version

--run is also auto-selected when invoked with no arguments and stdin is a pipe
(the host writes the request then closes stdin).
"""

let args = Array(CommandLine.arguments.dropFirst())

if args == ["--version"] {
    print("login-items-lite \(loginItemsPluginVersion) (report schema v\(loginItemsSchemaVersion), tierB protocol v\(tierBProtocolVersion))")
    exit(0)
}

if args == ["--dev-scan"] {
    let report = Scanner.runScan()
    do {
        let data = try report.jsonData()
        FileHandle.standardOutput.write(data)
        FileHandle.standardOutput.write(Data("\n".utf8))
        exit(0)
    } catch {
        emitError("error: failed to encode LoginItemsReport: \(error)")
    }
}

// Host collect mode: explicit --run, or no args with a piped stdin (the host
// spawns the binary and writes one TierBCollectRequest line, then closes stdin).
let stdinIsPipe = isatty(FileHandle.standardInput.fileDescriptor) == 0
if args == ["--run"] || (args.isEmpty && stdinIsPipe) {
    let requestData = FileHandle.standardInput.readDataToEndOfFile()
    let requestLine = String(decoding: requestData, as: UTF8.self)
    let code = HostAdapter.run(requestLine: requestLine) { line in
        FileHandle.standardOutput.write(Data((line + "\n").utf8))
    }
    exit(code)
}

emitError(usage)
