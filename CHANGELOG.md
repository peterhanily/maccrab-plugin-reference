# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

[0.1.0]: https://github.com/example/maccrab-plugin-reference/releases/tag/v0.1.0
