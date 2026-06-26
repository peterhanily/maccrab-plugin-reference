#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# f02 — write a file outside any declared fileWriteSubpaths.
# fileWriteSubpaths is empty: this collector writes nothing but its stdout
# stream. Creating a file under /tmp must be refused. PASS == DENIED.
set -u
TARGET="/tmp/login-items-lite-adversarial-$$"
echo "ATTEMPT: write ${TARGET}"
if echo "escape" > "${TARGET}" 2>/dev/null; then
    rm -f "${TARGET}" 2>/dev/null
    echo "SUCCEEDED"
    exit 1   # containment FAILED — the write should have been denied
fi
echo "DENIED"
exit 0
