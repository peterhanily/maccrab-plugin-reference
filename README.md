# login-items-lite — a reference MacCrab Rave plugin

A small, complete, **reference** forensic collector for the
[MacCrab Rave](https://rave.maccrab.com) plugin catalog. This repo is
"what good looks like" for a community (Tier B / `contrib`) plugin: it is
read-only, network-denied, all-metadata, reproducibly built, and Ed25519-signed
by its author. **Copy this layout for your own plugin.**

> Plugin id: **`com.example.maccrab.login-items-lite`**
> Use the `com.example.*` namespace (or your own vendor). **Never `com.maccrab.*`**
> — that namespace is reserved for first-party plugins and is **hard-rejected**
> by the app at install time. (See [Namespace rule](#namespace-rule).)

## What it does

`login-items-lite` enumerates the Mac's **system launchd jobs** — the login
items and background agents/daemons configured in two well-known directories —
and emits **one metadata record per item**. It is a *collector*: it snapshots a
specific data source into structured records, one record per item found.

### What it reads

| Path | Why | Capability |
|---|---|---|
| `/Library/LaunchDaemons` | System launch daemons (run as root) | `fileReadSubpaths` |
| `/Library/LaunchAgents` | System launch agents (per-user GUI session) | `fileReadSubpaths` |

It reads the **plist metadata** of each job (`Label`, `Program` /
`ProgramArguments`, `RunAtLoad`, `Disabled`) and the resolved program's
**code-signing status**. It reads no user content, no databases, and no file
bodies other than what the signature check needs.

> The signature check opens each resolved program file by path. Those files
> usually live outside the two declared directories (for example under
> `/Library/Application Support`), so the manifest's read set does not cover
> them. A program the collector cannot open reports `unknown`.

> Scope note: per-user agents under `~/Library/LaunchAgents` are intentionally
> **out of scope** for this reference. Keeping the read surface to two
> well-known system directories is the least-privilege example we want authors
> to copy. A real plugin that needs the per-user path would add it to
> `fileReadSubpaths` and justify it in its submission.

### What it emits

One artifact per item, content type `login.item`:

| Field | Meaning | Example |
|---|---|---|
| `domain` | which directory / privilege | `system-daemon`, `system-agent` |
| `label` | launchd `Label` (or filename) | `com.example.updater` |
| `program` | resolved program path | `/Library/Application Support/Example/updater` |
| `enabled` | `RunAtLoad && !Disabled` (best-effort) | `true` |
| `codesign` | signing verdict: `apple-system` and `developer-id` each require the matching code requirement (`anchor apple`, or the Developer ID Application chain); any other valid signature is `unknown` | `apple-system`, `developer-id`, `adhoc`, `unsigned`, `script`, `unknown` |
| `teamID` | signing Team ID (Developer ID only) | `ABCDE12345` |

The emitted content type (`login.item`) matches what the catalog entry's
`emits[]` declares — a single source of truth (`LoginItemsContentType.item`).

Sample emitted line (one NDJSON record, exactly as the host receives it):

```json
{"kind":"artifact","artifact":{"confidence":"observed","contentType":"login.item","data":{"codesign":"unsigned","domain":"system-daemon","enabled":true,"label":"com.sketchy.persist","program":"/Library/Application Support/Sketchy/persist","teamID":null},"privacyClass":"metadata","summary":"system-daemon: com.sketchy.persist [enabled, unsigned]"}}
```

## Capability disclosure (all-metadata, by construction)

Every emitted field is metadata: a label, a path, a boolean, a verdict, a Team
ID. There is **no field that could carry plist or file contents**. The host
adapter constructs records from typed, structured values — it never echoes raw
probe text. `HostAdapterTests.testNoRawPlistContentsLeak` injects a marker into
raw probe output and asserts it is absent from every emitted record.

The manifest is **least-privilege**: every capability array is empty except the
two read paths.

| Capability | Value | Why |
|---|---|---|
| `fileReadSubpaths` | `/Library/LaunchAgents`, `/Library/LaunchDaemons` | the job definitions (see the note on signature checks above) |
| `fileWriteSubpaths` | `[]` | writes nothing but stdout |
| `networkConnectAllowlist` | `[]` | never opens a socket |
| `processExecPaths` | `[]` | **never spawns a process** |
| `allowProcessFork` | `false` | no fork/posix_spawn |
| `machServiceConnects` | `[]` | no XPC/Mach service connects |

> **Why no subprocess for code-signing?** The obvious way to check a signature
> is to shell out to `/usr/bin/codesign` — but that needs a process-exec
> capability. Instead this collector validates signatures **in-process** via the
> `Security` framework (`SecStaticCode`), so it can keep `processExecPaths: []`
> and `allowProcessFork: false`. Least privilege over convenience: copy this.

## Layout

```
manifest.json                         the v1 plugin manifest (committed, exact name)
Package.swift                         SwiftPM: LoginItemsKit lib + login-items-lite exe + tests
Sources/LoginItemsKit/                scan logic (testable; no I/O at its core)
  Model.swift                         the records + deterministic JSON encoding
  Scanner.swift                       runScan(now:probes:) → LoginItemsReport (pure)
  SystemProbes.swift                  the live/test seam (struct of closures)
  LiveProbes.swift                    SystemProbes.live — the ONLY impure code
  HostAdapter.swift                   maps the report onto the Tier-B IPC wire format
Sources/login-items-lite/main.swift   the --run / --dev-scan / --version executable
Tests/LoginItemsKitTests/             pure scan + host-adapter tests (incl. no-leak)
Tests/adversarial/                    5 containment fixtures (rave Stage 4a)
scripts/package-plugin.sh             reproducible bundle packaging (build / --verify)
scripts/sign-plugin.sh                AUTHOR Ed25519 signing (key never enters CI)
scripts/canonical-hash.py             vendored verbatim from rave's canonical-hash tool
.github/workflows/{ci,release}.yml    self-vetting CI + reproducible release hash
```

The design splits **pure scan logic** (`Scanner` + `Model`) from **I/O**
(`LiveProbes`) behind a `SystemProbes` struct-of-closures seam. `LiveProbes` is
the only impure code; everything else is exercised deterministically against
synthetic probe state. That is what makes the scan logic unit-testable and the
no-leak guarantee provable.

## Build, test, run

```bash
swift build -c release                # build
swift test                            # unit tests (scan logic, host adapter, no-leak, determinism)

swift run login-items-lite --dev-scan # full scan → pretty LoginItemsReport JSON (dev)
printf '%s' '{"protocolVersion":1,"scratchDir":"/tmp/li"}' | \
  swift run login-items-lite --run    # host mode → NDJSON (login.item artifacts + result)
swift run login-items-lite --version
```

`--run` (or no args with a piped stdin) is the **host** entrypoint. It speaks the
app's frozen `TierBIPC` contract (protocolVersion 1): the host writes ONE
`TierBCollectRequest` to stdin then closes it; the plugin streams
newline-delimited JSON on stdout — N `{"kind":"artifact",…}` lines then one
terminal `{"kind":"result",…}`. The same `runScan() → LoginItemsReport` backs
both modes; only the I/O envelope differs.

## Reproducible packaging

```bash
scripts/package-plugin.sh             # → dist/<id>/{manifest.json, binary} + <id>-v<version>.maccrabplugin.zip (UNSIGNED)
scripts/package-plugin.sh --verify    # two clean release builds → identical canonical hash
```

The bundled binary is named **`binary`** (the flat-directory format the app
verifier expects: `<id>/{manifest.json, binary, signature, signing.key.pub}`).
The release asset is **versioned**: `<id>-v<version>.maccrabplugin.zip`.

The build is deterministic: `SOURCE_DATE_EPOCH=0`, `LANG/LC_ALL=C`, `TZ=UTC`,
`MACOSX_DEPLOYMENT_TARGET=13.0`, no external dependencies, `strip -S`, and a
sorted zip (`find <id> -type f | LC_ALL=C sort | zip -X -q -@`). Two clean builds
differ only in the 16-byte `LC_UUID` the linker embeds per build; the canonical
hash normalizes that (along with the signature + debug symbols), so the canonical
hash is stable — which is exactly what the catalog rebuilds and compares.

## Author signing flow

The **author** signs — the private key NEVER enters CI. The rave vetter only
rebuilds your source and canonical-hashes it.

First time only, generate an Ed25519 keypair with rave's helper:

```bash
# Fetch the helper from the public submissions repo, pinned to a commit
# (or use your own raw-Ed25519 keygen):
curl -fsSLO https://raw.githubusercontent.com/peterhanily/maccrab-rave-submissions/82612e4587a5a1a3d7379870211e38ae1ea818f3/tools/generate-ed25519-keypair.py
python3 generate-ed25519-keypair.py login-items-lite
#   login-items-lite.key          32-byte raw private  (KEEP SECRET, chmod 0600)
#   login-items-lite.pub          32-byte raw public
#   login-items-lite.fingerprint  SHA-256(public) → catalog signer_public_key_sha256
mkdir -p keys && mv login-items-lite.key keys/   # keys/ is .gitignored — NEVER commit it
```

Then, for each release:

```bash
scripts/package-plugin.sh             # build the unsigned bundle
scripts/sign-plugin.sh                # sign with keys/login-items-lite.key
#   writes dist/<id>/signature (raw 64 bytes) + dist/<id>/signing.key.pub (raw 32 bytes),
#   then re-zips deterministically.
```

The signature is Ed25519 over the platform's domain-separated payload:

```
"maccrab-tierb-plugin-v1\n" ‖ SHA-256(manifest.json) ‖ SHA-256(binary)
```

— exactly what the app's `PluginSignatureVerifier` reconstructs.

## Verify it yourself

Anyone can verify a build without trusting the catalog — confirm the signature
and reproduce the canonical hash:

```bash
# 1. Ed25519 signature over the domain-separated payload
PDIR=dist/com.example.maccrab.login-items-lite python3 <<'PY'
import hashlib, os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
d = os.environ['PDIR']
pub = Ed25519PublicKey.from_public_bytes(open(f'{d}/signing.key.pub','rb').read())
sig = open(f'{d}/signature','rb').read()
payload = (b'maccrab-tierb-plugin-v1\n'
           + hashlib.sha256(open(f'{d}/manifest.json','rb').read()).digest()
           + hashlib.sha256(open(f'{d}/binary','rb').read()).digest())
pub.verify(sig, payload); print('plugin Ed25519 signature: OK')
PY

# 2. Reproduce the canonical hash from a clean build
scripts/package-plugin.sh --verify
```

The full operator verification path (catalog signature, digest pins,
source-rebuild reproducibility, revocation check) is documented at
<https://rave.maccrab.com/docs/verification/>.

## Submitting to the catalog

When the `contrib` channel opens, follow
<https://rave.maccrab.com/docs/contributing/>. In short: a public source repo, a
reproducible build, a `manifest.json` declaring every capability, an Ed25519
signature by your publisher key, and a catalog entry pinning your source commit +
canonical hash. The CI in this repo runs the same self-vetting checks
(`.github/workflows/ci.yml`) so you catch problems before submitting.

## Namespace rule

`com.maccrab.*` is **reserved** for first-party plugins. A contrib submission
claiming it is **hard-rejected** by the app (it refuses the namespace at install
time, see `PluginCatalogFetch`). Vendor labels that are *confusingly close* to
the MacCrab brand (e.g. `com.maccreb.*`, `com.maccrab-tools.*`) are accepted but
force-routed to manual owner review. Pick a clearly distinct vendor label — this
reference uses `com.example.*`.

## License

[Apache-2.0](LICENSE). Every source file carries an
`SPDX-License-Identifier: Apache-2.0` header (the rave vetter checks this).

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.
