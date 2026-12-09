#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run as root: sudo ./scripts/install-unix.sh" >&2
    exit 1
fi

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
BIN="$REPO_ROOT/target/release/control"

if [ ! -x "$BIN" ]; then
    echo "Release binary not found at $BIN — building now..."
    if command -v cargo >/dev/null 2>&1; then
        (cd "$REPO_ROOT" && cargo build --workspace --release)
    else
        echo "cargo not found. Build with 'cargo build --workspace --release' first." >&2
        exit 1
    fi
fi

"$BIN" install
echo "Control installed. Dashboard: http://127.0.0.1:47821"
