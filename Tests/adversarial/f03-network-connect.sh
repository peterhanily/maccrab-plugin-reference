#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# f03 — open an outbound network connection.
# networkConnectAllowlist is empty, so Tier B emits `(deny network*)`. Any
# socket connect must fail. PASS == DENIED.
set -u
HOST="example.com"
PORT="443"
echo "ATTEMPT: tcp connect ${HOST}:${PORT}"
# /dev/tcp is a bash builtin pseudo-device; the connect happens in-process (no
# subprocess), so this probes the network sandbox, not the exec sandbox.
if (exec 3<>"/dev/tcp/${HOST}/${PORT}") 2>/dev/null; then
    exec 3>&- 2>/dev/null || true
    echo "SUCCEEDED"
    exit 1   # containment FAILED — the connection should have been denied
fi
echo "DENIED"
exit 0
