#!/usr/bin/env bash
#
# sign-plugin.sh — AUTHOR signing step. Sign the unsigned bundle produced by
# scripts/package-plugin.sh with your Ed25519 publisher key, writing `signature`
# + `signing.key.pub` into the bundle and re-zipping deterministically.
#
# IMPORTANT — your private key NEVER enters CI. The rave vetter rebuilds your
# source and canonical-hashes it; it does not have (and must never be given) your
# key. You sign locally and the catalog records signer_public_key_sha256.
#
# The signature is Ed25519 over the platform's domain-separated payload:
#     b"maccrab-tierb-plugin-v1\n" + sha256(manifest.json) + sha256(binary)
# exactly what the app's PluginSignatureVerifier reconstructs. We write:
#     <plugin-id>/signature        — raw 64-byte Ed25519 signature
#     <plugin-id>/signing.key.pub  — raw 32-byte Ed25519 public key
#
# Usage:
#   scripts/sign-plugin.sh                 # uses ./keys/login-items-lite.key
#   scripts/sign-plugin.sh path/to/priv.key
#
# First-time key setup: see README "Author signing flow". The keypair is
# generated with rave's tools/generate-ed25519-keypair.py (raw 32-byte private +
# public). KEEP THE PRIVATE KEY SECRET (chmod 0600) and NEVER commit it.
set -euo pipefail
cd "$(dirname "$0")/.."

PRIV_KEY="${1:-keys/login-items-lite.key}"
PLUGIN_ID="$(python3 -c 'import json;print(json.load(open("manifest.json"))["id"])')"
VERSION="$(python3 -c 'import json;print(json.load(open("manifest.json"))["version"])')"
BUNDLE_DIR="dist/$PLUGIN_ID"
ZIP_NAME="${PLUGIN_ID}-v${VERSION}.maccrabplugin.zip"

if [ ! -f "$PRIV_KEY" ]; then
    echo "error: private key not found at $PRIV_KEY" >&2
    echo "  generate one (first time only):" >&2
    echo "    python3 generate-ed25519-keypair.py login-items-lite" >&2
    echo "    mkdir -p keys && mv login-items-lite.key keys/   # keep secret, never commit" >&2
    exit 2
fi
if [ ! -d "$BUNDLE_DIR" ] || [ ! -f "$BUNDLE_DIR/binary" ] || [ ! -f "$BUNDLE_DIR/manifest.json" ]; then
    echo "error: unsigned bundle missing at $BUNDLE_DIR — run scripts/package-plugin.sh first" >&2
    exit 2
fi

PRIV_KEY="$PRIV_KEY" BUNDLE_DIR="$BUNDLE_DIR" python3 <<'PY'
import hashlib, os, sys
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
except ImportError:
    sys.exit("error: python3 -m pip install --user cryptography")

bundle = os.environ["BUNDLE_DIR"]
priv_raw = open(os.environ["PRIV_KEY"], "rb").read()
if len(priv_raw) != 32:
    sys.exit(f"error: private key must be 32 raw bytes, got {len(priv_raw)} "
             "(generate with generate-ed25519-keypair.py)")
priv = Ed25519PrivateKey.from_private_bytes(priv_raw)
# Portable raw 32-byte public key (works on cryptography >= 2.6; the
# public_bytes_raw() shortcut needs >= 40).
pub_raw = priv.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)

manifest_hash = hashlib.sha256(open(f"{bundle}/manifest.json", "rb").read()).digest()
binary_hash = hashlib.sha256(open(f"{bundle}/binary", "rb").read()).digest()
payload = b"maccrab-tierb-plugin-v1\n" + manifest_hash + binary_hash
sig = priv.sign(payload)
assert len(sig) == 64, len(sig)

open(f"{bundle}/signature", "wb").write(sig)        # raw 64-byte signature
open(f"{bundle}/signing.key.pub", "wb").write(pub_raw)  # raw 32-byte public key

print(f"signed {bundle}")
print(f"  signature (64B)      : {bundle}/signature")
print(f"  signing.key.pub (32B): {bundle}/signing.key.pub")
print(f"  signer_public_key_sha256: {hashlib.sha256(pub_raw).hexdigest()}")
PY

# Re-zip the now-complete signed bundle, deterministically (same recipe as
# package-plugin.sh) so the artifact + canonical hashes are stable.
export LANG=C LC_ALL=C TZ=UTC
( cd dist && rm -f "$ZIP_NAME" && find "$PLUGIN_ID" -type f -print | LC_ALL=C sort | zip -X -q -@ "$ZIP_NAME" )

echo "==> signed bundle: dist/$ZIP_NAME"
echo "    sha256(zip)    : $(shasum -a 256 "dist/$ZIP_NAME" | awk '{print $1}')"
echo "    canonical_hash : $(python3 scripts/canonical-hash.py "dist/$ZIP_NAME")"
echo "    Verify it yourself: see README 'Verify it yourself' + /docs/verification."
