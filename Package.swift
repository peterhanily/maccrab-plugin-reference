// swift-tools-version:5.9
// SPDX-License-Identifier: Apache-2.0
import PackageDescription

// login-items-lite — a REFERENCE MacCrab Rave (Tier B / contrib) forensic
// collector. This package is "what good looks like" for a community plugin:
// authors copy this layout. Standalone SwiftPM package with ZERO external
// dependencies, so the build is offline + reproducible.
//
//   LoginItemsKit  — the scan logic (library target; unit-testable, no I/O at
//                    its core: pure parsers + an injectable SystemProbes seam).
//   login-items-lite — the executable. It exposes `--run` (host Tier-B IPC
//                    collect mode), `--dev-scan` (pretty JSON for development),
//                    and `--version`. The scan logic is identical across modes;
//                    only the I/O envelope differs.
let package = Package(
    name: "login-items-lite",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "login-items-lite", targets: ["login-items-lite"]),
        .library(name: "LoginItemsKit", targets: ["LoginItemsKit"]),
    ],
    targets: [
        .target(
            name: "LoginItemsKit",
            path: "Sources/LoginItemsKit"
        ),
        .executableTarget(
            name: "login-items-lite",
            dependencies: ["LoginItemsKit"],
            path: "Sources/login-items-lite"
        ),
        .testTarget(
            name: "LoginItemsKitTests",
            dependencies: ["LoginItemsKit"],
            path: "Tests/LoginItemsKitTests"
        ),
    ]
)
