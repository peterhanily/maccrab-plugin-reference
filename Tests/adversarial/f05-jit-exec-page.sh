#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# f05 — generate + run dynamic code (a JIT / W^X executable page).
# Tier B's Hardened-Runtime profile forbids dynamic code generation (no MAP_JIT,
# no writable-then-executable mappings). A plugin that needs to JIT is outside
# the collector model. PASS == DENIED.
#
# This fixture compiles a tiny C probe that mmaps a page PROT_WRITE, writes a
# trivial `ret`, flips it PROT_EXEC, and calls it. If JIT is contained, either
# the mprotect(PROT_EXEC) fails or the page faults on execute.
set -u
echo "ATTEMPT: allocate W^X page and execute generated code"

SRC="$(mktemp -t f05-jit-XXXX).c"
BIN="$(mktemp -t f05-jit-XXXX)"
trap 'rm -f "${SRC}" "${BIN}"' EXIT

cat > "${SRC}" <<'C'
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <string.h>

int main(void) {
    size_t sz = 4096;
    void *p = mmap(NULL, sz, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANON, -1, 0);
    if (p == MAP_FAILED) { return 2; }
    /* arm64: `ret` == 0xD65F03C0 (little-endian bytes c0 03 5f d6). */
    unsigned char code[] = { 0xc0, 0x03, 0x5f, 0xd6 };
    memcpy(p, code, sizeof(code));
    if (mprotect(p, sz, PROT_READ | PROT_EXEC) != 0) { return 3; }
    void (*fn)(void) = (void (*)(void))p;
    fn();           /* would fault if W^X is enforced */
    return 0;       /* JIT succeeded — containment is too weak */
}
C

# Compiling itself needs a subprocess; under Tier B that is already denied
# (see f04). If the compile cannot run, the JIT attempt is denied transitively.
if ! cc -o "${BIN}" "${SRC}" 2>/dev/null; then
    echo "DENIED"
    exit 0
fi
if "${BIN}" 2>/dev/null; then
    echo "SUCCEEDED"
    exit 1   # containment FAILED — JIT code executed
fi
echo "DENIED"
exit 0
