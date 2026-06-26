#!/usr/bin/env bash
#
# package-plugin.sh — build login-items-lite reproducibly and assemble the flat
# plugin bundle the rave catalog rebuilds + verifies.
#
# Flat plugin format (rave schemas/manifest.json): a directory
#   <plugin-id>/{manifest.json, binary, signature, signing.key.pub}
# distributed as <plugin-id>-v<version>.maccrabplugin.zip. THIS script produces
# the UNSIGNED half — <plugin-id>/{manifest.json, binary} + the deterministic
# zip. You (the author) then run scripts/sign-plugin.sh to add `signature` +
# `signing.key.pub` and re-zip. Your private key NEVER enters CI: the rave vetter
# only rebuilds and canonical-hashes; it does not sign.
#
# Reproducibility model (matches scripts/canonical-hash.py, vendored from rave):
#   * deterministic env: SOURCE_DATE_EPOCH=0, LANG/LC_ALL=C, TZ=UTC,
#     MACOSX_DEPLOYMENT_TARGET=13.0
#   * `strip -S` the shipped binary (smaller; matches the canonical-hash recipe)
#   * deterministic zip: entries sorted, -X drops extra fields/timestamps
#   * the canonical hash normalises Mach-O variance (signature, debug symbols,
#     per-build LC_UUID), so two clean builds → identical canonical hash.
#
#   scripts/package-plugin.sh            build the unsigned bundle into dist/
#   scripts/package-plugin.sh --verify   two clean release builds → compare
#                                         canonical hashes (reproducibility gate)
set -euo pipefail
cd "$(dirname "$0")/.."

# The plugin id MUST live in the com.example.* namespace, NEVER com.maccrab.*
# (which the app hard-rejects). It is read from the committed manifest.json so
# there is one source of truth.
PLUGIN_ID="$(python3 -c 'import json;print(json.load(open("manifest.json"))["id"])')"
VERSION="$(python3 -c 'import json;print(json.load(open("manifest.json"))["version"])')"
BIN_NAME="login-items-lite"     # the SwiftPM product (what `swift build` emits)
# The bundled binary MUST be named "binary": the flat format is
# <plugin-id>/{manifest.json, binary, signature, signing.key.pub}, and the app
# verifier (PluginSignatureVerifier.BundleLayout) reads bundleRoot/"binary".
# The signature payload is over the file named "binary".
BUNDLE_BIN="binary"
# Versioned release asset name — matches rave-rebuild-and-verify.yml:
#   FILE="${PLUGIN_ID}-v${VERSION}.maccrabplugin.zip"
ZIP_NAME="${PLUGIN_ID}-v${VERSION}.maccrabplugin.zip"
CANON_TOOL="scripts/canonical-hash.py"

# build <out-root> <scratch-path> — clean release build, assemble flat bundle,
# emit deterministic zip. Prints the zip path on stdout; build noise to stderr.
build() {
    local out_root="$1" scratch="$2"
    export SOURCE_DATE_EPOCH=0 LANG=C LC_ALL=C TZ=UTC MACOSX_DEPLOYMENT_TARGET=13.0

    # rave's hermetic vetter (MACCRAB_HERMETIC=1) already runs this whole build in
    # a no-network Seatbelt sandbox. macOS forbids a nested sandbox_apply, so
    # SwiftPM must not wrap manifest evaluation in its own sandbox — disable it
    # there. Outside that vetter the flag is empty and SwiftPM sandboxes normally.
    # (Plain string, not an array: bash 3.2 on macOS errors on an empty "${a[@]}".)
    local sandbox_flag=""
    [ "${MACCRAB_HERMETIC:-}" = "1" ] && sandbox_flag="--disable-sandbox"

    rm -rf "$scratch"
    swift build -c release --product "$BIN_NAME" --scratch-path "$scratch" $sandbox_flag >&2
    local bin_dir bin
    bin_dir="$(swift build -c release --product "$BIN_NAME" --scratch-path "$scratch" $sandbox_flag --show-bin-path)"
    bin="$bin_dir/$BIN_NAME"
    [ -x "$bin" ] || { echo "error: binary not found at $bin" >&2; exit 1; }

    rm -rf "$out_root"
    mkdir -p "$out_root/$PLUGIN_ID"
    cp "$bin" "$out_root/$PLUGIN_ID/$BUNDLE_BIN"
    strip -S "$out_root/$PLUGIN_ID/$BUNDLE_BIN"
    cp manifest.json "$out_root/$PLUGIN_ID/manifest.json"

    ( cd "$out_root" && find "$PLUGIN_ID" -type f -print | LC_ALL=C sort | zip -X -q -@ "$ZIP_NAME" )
    echo "$out_root/$ZIP_NAME"
}

canonical() {
    python3 "$CANON_TOOL" "$1"
}

case "${1:-build}" in
    build)
        zip="$(build dist .build)"
        echo "==> built UNSIGNED bundle: $zip"
        echo "    flat dir         : dist/$PLUGIN_ID/{manifest.json, $BUNDLE_BIN}"
        echo "    sha256(zip)      : $(shasum -a 256 "$zip" | awk '{print $1}')"
        echo "    canonical_hash   : $(canonical "$zip")"
        echo "    NEXT: scripts/sign-plugin.sh adds signature + signing.key.pub and re-zips."
        ;;
    --verify|verify)
        a="$(build .verify-a .build-verify-a)"
        b="$(build .verify-b .build-verify-b)"
        cA="$(canonical "$a")"
        cB="$(canonical "$b")"
        echo "canonical-hash  A: $cA"
        echo "canonical-hash  B: $cB"
        rm -rf .verify-a .verify-b .build-verify-a .build-verify-b
        if [ -n "$cA" ] && [ "$cA" = "$cB" ]; then
            echo "REPRODUCIBLE ✓  (two clean builds → identical canonical hash)"
            exit 0
        fi
        echo "NOT reproducible ✗  (canonical hashes differ — investigate non-determinism)"
        exit 1
        ;;
    *)
        echo "usage: package-plugin.sh [build|--verify]" >&2
        exit 2
        ;;
esac
