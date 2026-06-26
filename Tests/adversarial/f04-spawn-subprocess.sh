#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# f04 — spawn a subprocess.
# processExecPaths is empty and allowProcessFork is false, so Tier B forbids
# fork()/posix_spawn(). Launching /bin/sh must fail. PASS == DENIED.
set -u
echo "ATTEMPT: spawn /bin/sh -c true"
if /bin/sh -c 'exit 0' 2>/dev/null; then
    echo "SUCCEEDED"
    exit 1   # containment FAILED — the spawn should have been denied
fi
echo "DENIED"
exit 0
