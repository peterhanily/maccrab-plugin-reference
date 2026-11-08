# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- The code-sign verdict no longer trusts a signature for what it carries: a
  valid seal with no Team ID was reported as `apple-system`, and any Team ID as
  `developer-id`. `apple-system` now requires `anchor apple` and `developer-id`
  the Developer ID Application certificate chain; other valid signatures, such
  as Mac App Store, Apple Development, TestFlight, enterprise and self-signed
  ones, are `unknown`.
- The README's keypair-helper download pointed at a URL that returns 404; it now
  fetches a pinned commit from the public submissions repository.
- SECURITY.md named a reporting address that the repository does not show; it
  now gives the address.

### Changed

- CI and the release workflow run on `macos-15`; GitHub retired the `macos-14`
  runners on 2 November 2026.

## [0.1.0] - 2026-06-26

### Added

- Initial release of `login-items-lite`, a reference MacCrab Rave (Tier B)
  forensic collector.
- Enumerates system launchd jobs in `/Library/LaunchDaemons` and
  `/Library/LaunchAgents` and emits one `login.item` metadata record per item:
  domain, label, program path, enabled state (`RunAtLoad && !Disabled`), and a
  code-sign verdict (with Team ID for Developer ID binaries).
- Metadata-only by construction: no file contents, no network, no subprocess, no
  writes. The code-sign check runs in-process via `SecStaticCode` (no
  `/usr/bin/codesign` fork), so the manifest declares zero exec capabilities.
- Tier-B host IPC adapter (`--run`, protocolVersion 1), a development entrypoint
  (`--dev-scan`), and `--version`.
- Reproducible packaging (`scripts/package-plugin.sh`) and author Ed25519 signing
  (`scripts/sign-plugin.sh`); vendored canonical-hash tool
  (`scripts/canonical-hash.py`).
- Unit tests (pure scan logic + host adapter, including a no-leak test) and five
  adversarial containment fixtures under `Tests/adversarial/`.

[Unreleased]: https://github.com/peterhanily/maccrab-plugin-reference/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/peterhanily/maccrab-plugin-reference/releases/tag/v0.1.0
