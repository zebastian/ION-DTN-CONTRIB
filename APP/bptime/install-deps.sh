#!/bin/sh
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Sebastian Jennen
# install-deps.sh — prerequisites for bptime.
#   (default)  build deps: none beyond ION; python3, which bptimed runs
#              on.  chrony is left to the operator: installing it
#              replaces the system's own time sync.
#   test       test deps:  python3, for bptimed and the test's delay
#              proxy; ION's own udpcli/udpclo.

set -eu

APT_GET=${APT_GET:-apt-get}
if [ -z "${SUDO+set}" ]; then
    if [ "$(id -u)" -eq 0 ]; then
        SUDO=
    else
        SUDO=sudo
    fi
fi

if ! command -v "$APT_GET" >/dev/null 2>&1; then
    echo "error: '$APT_GET' not found; this installer targets" \
        "Debian/Ubuntu." >&2
    exit 1
fi

case "${1:-build}" in
test | build) PKGS="python3" ;;
*)
    echo "usage: $0 [test]" >&2
    exit 1
    ;;
esac

# shellcheck disable=SC2086
$SUDO "$APT_GET" install -y $PKGS
