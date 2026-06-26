// SPDX-License-Identifier: Apache-2.0
import Foundation

// Tier-B host IPC adapter — the thin layer that maps the decoupled
// runScan() -> LoginItemsReport onto the host's FROZEN collector contract
// (the app's TierBIPC.swift, protocolVersion 1):
//
//   • Host writes ONE TierBCollectRequest JSON object to the plugin's stdin,
//     then closes stdin.
//   • Plugin streams newline-delimited JSON on stdout: N artifact lines
//     {"kind":"artifact","artifact":{…}} then exactly ONE terminal result line
//     {"kind":"result","result":{…}} (last result wins).
//
// The host stamps caseID / pluginID / pluginVersion / schemaVersion and
// recomputes size/sha on each record, so our DTOs carry CONTENT ONLY.

/// Wire protocol version the host speaks (mirrors TierBIPC.protocolVersion).
public let tierBProtocolVersion = 1

/// Content-type IDs this collector emits. MUST match the catalog entry's
/// `emits[]`. This collector emits exactly one type: one `login.item` artifact
/// per enumerated login item / launchd job.
public enum LoginItemsContentType {
    public static let item = "login.item"
}

/// The request the host writes to stdin (one line). Field names are the frozen
/// camelCase wire keys; pluginID/pluginVersion are informational (host-stamped
/// on output regardless). login-items-lite is a snapshot collector, so the
/// optional time window is accepted but not applied (noted in the result).
public struct TierBCollectRequest: Decodable {
    public let protocolVersion: Int
    public let pluginID: String?
    public let pluginVersion: String?
    public let scratchDir: String?
    public let windowStartUnix: Double?
    public let windowEndUnix: Double?
}

public enum HostAdapter {
    /// Run one host collect cycle. `requestLine` is the raw stdin payload (one
    /// TierBCollectRequest). Each output line is delivered via `emit` (no
    /// trailing newline). Returns the process exit code (0 ok, 1 bad request).
    @discardableResult
    public static func run(requestLine: String?,
                           now: Date = Date(),
                           probes: SystemProbes = .live,
                           emit: (String) -> Void) -> Int32 {
        let trimmed = (requestLine ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard
            !trimmed.isEmpty,
            let data = trimmed.data(using: .utf8),
            let request = try? JSONDecoder().decode(TierBCollectRequest.self, from: data)
        else {
            emitResult(status: "error", notes: ["no valid TierBCollectRequest on stdin"], emit: emit)
            return 1
        }
        guard request.protocolVersion == tierBProtocolVersion else {
            emitResult(status: "error",
                       notes: ["unsupported protocolVersion \(request.protocolVersion); this plugin speaks \(tierBProtocolVersion)"],
                       emit: emit)
            return 1
        }

        let report = Scanner.runScan(now: now, probes: probes)

        // N× login.item — one per enumerated login item / launchd job. The
        // report's items are already sorted, so the stream is deterministic.
        for item in report.items {
            let stateWord = item.enabled ? "enabled" : "disabled"
            emitArtifact(
                contentType: LoginItemsContentType.item,
                summary: "\(item.domain.rawValue): \(item.label) [\(stateWord), \(item.codesign.kind.rawValue)]",
                confidence: "observed",
                data: ItemPayload(domain: item.domain.rawValue,
                                  label: item.label,
                                  program: item.program,
                                  enabled: item.enabled,
                                  codesign: item.codesign.kind.rawValue,
                                  teamID: item.codesign.teamID),
                emit: emit
            )
        }

        // Terminal result. login-items-lite always completes (a missing/locked
        // directory just yields fewer items), so the status is "ok"; we note an
        // ignored time window if one was supplied.
        var notes: [String] = []
        if request.windowStartUnix != nil || request.windowEndUnix != nil {
            notes.append("snapshot collector — time window ignored (enumerates current state)")
        }
        emitResult(status: "ok", notes: notes.isEmpty ? nil : notes, emit: emit)
        return 0
    }

    // MARK: - emit helpers

    private static func emitArtifact<P: Encodable>(contentType: String,
                                                   summary: String,
                                                   confidence: String?,
                                                   data: P,
                                                   emit: (String) -> Void) {
        let line = ArtifactLine(artifact: ArtifactDTO(contentType: contentType,
                                                      summary: summary,
                                                      data: data,
                                                      privacyClass: "metadata",
                                                      confidence: confidence))
        if let encoded = encodeLine(line) { emit(encoded) }
    }

    private static func emitResult(status: String, notes: [String]?, emit: (String) -> Void) {
        if let encoded = encodeLine(ResultLine(result: ResultDTO(status: status, notes: notes))) {
            emit(encoded)
        }
    }

    /// Single-line, deterministic JSON (sorted keys, unescaped slashes, NOT pretty).
    private static func encodeLine<T: Encodable>(_ value: T) -> String? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        guard let data = try? encoder.encode(value) else { return nil }
        return String(decoding: data, as: UTF8.self)
    }
}

// MARK: - Wire DTOs (encode-only; mirror the host's TierBOutputLine shapes)

private struct ArtifactLine<Payload: Encodable>: Encodable {
    let kind = "artifact"
    let artifact: ArtifactDTO<Payload>
}

private struct ArtifactDTO<Payload: Encodable>: Encodable {
    let contentType: String
    let summary: String?
    let data: Payload
    let privacyClass: String
    let confidence: String?
}

private struct ResultLine: Encodable {
    let kind = "result"
    let result: ResultDTO
}

private struct ResultDTO: Encodable {
    let status: String
    let notes: [String]?
}

/// The per-item payload. Metadata only: a label, a path, a boolean, a verdict,
/// an optional Team ID. There is no field that could carry plist or file bytes.
private struct ItemPayload: Encodable {
    let domain: String
    let label: String
    let program: String
    let enabled: Bool
    let codesign: String
    let teamID: String?
}
