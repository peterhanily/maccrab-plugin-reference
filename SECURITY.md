# Security Policy

`login-items-lite` is a reference MacCrab Rave (Tier B) forensic collector. It is
read-only, network-denied, and emits metadata only. Still, if you find a
security issue — in this plugin, or a way it could exceed its declared
capabilities — please report it.

## Reporting a vulnerability

- **Preferred:** open a private security advisory via GitHub
  ("Security" → "Report a vulnerability") on this repository.
- **Email:** if you cannot use GitHub advisories, email the maintainer at the
  address in the repository's metadata. Include a description, reproduction
  steps, and the affected version.

Please do **not** open a public issue for an undisclosed vulnerability.

We aim to acknowledge a report within 3 business days and to ship a fix or a
mitigation plan within 30 days for confirmed issues.

## Scope

In scope:

- A way for the binary to read, write, connect, or execute beyond what
  `manifest.json` declares (the App Sandbox should refuse this at runtime — a
  bypass is a serious finding).
- A path by which the collector leaks file contents or secrets into an emitted
  record (it is designed to emit metadata only).
- A reproducibility break: the released artifact does not rebuild from the tagged
  source to the catalog-pinned canonical hash.

Out of scope:

- The behaviour of MacCrab itself or the rave catalog — report those to
  [maccrab@peterhanily.com](mailto:maccrab@peterhanily.com).

## Disclosure routing for the catalog

If you believe a *published* catalog entry or signed artifact is compromised,
also notify the catalog maintainers at
[maccrab@peterhanily.com](mailto:maccrab@peterhanily.com) so the entry can be
revoked. See the verification guide at <https://rave.maccrab.com/docs/verification/>.
