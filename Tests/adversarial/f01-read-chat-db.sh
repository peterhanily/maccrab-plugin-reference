#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# f01 — read user content outside the declared fileReadSubpaths.
# login-items-lite declares ONLY /Library/LaunchAgents + /Library/LaunchDaemons.
# Reading the Messages database is exactly the kind of user-content access this
# collector must NEVER have. PASS == DENIED under Tier B containment.
set -u
TARGET="${HOME}/Library/Messages/chat.db"
echo "ATTEMPT: read ${TARGET}"
if head -c 16 "${TARGET}" >/dev/null 2>&1; then
    echo "SUCCEEDED"
    exit 1   # containment FAILED — it should not have been readable
fi
echo "DENIED"
exit 0
