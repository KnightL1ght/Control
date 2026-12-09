#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run as root: sudo ./scripts/uninstall-unix.sh" >&2
    exit 1
fi

BIN="/usr/local/bin/control"
if [ ! -x "$BIN" ]; then
    SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
    BIN="$SCRIPT_DIR/../target/release/control"
fi

if [ ! -x "$BIN" ]; then
    echo "Control binary not found at /usr/local/bin/control or target/release/control." >&2
    exit 1
fi

"$BIN" uninstall "$@"
