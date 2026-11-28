#!/data/data/com.termux/files/usr/bin/bash
# Install static vroot binary and vroot-debian / debian-vr launcher into native Termux $PREFIX/bin.
set -euo pipefail

PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

if [ ! -x "$REPO_DIR/build/vroot" ]; then
    echo "install-termux: $REPO_DIR/build/vroot not found; run 'make' first." >&2
    exit 1
fi

install -m 0755 "$REPO_DIR/build/vroot" "$PREFIX/bin/vroot"
install -m 0700 "$REPO_DIR/scripts/vroot-debian" "$PREFIX/bin/vroot-debian"
ln -sf vroot-debian "$PREFIX/bin/debian-vr"

echo "Installed:"
echo "  $PREFIX/bin/vroot"
echo "  $PREFIX/bin/vroot-debian (alias: debian-vr)"
"$PREFIX/bin/vroot" --probe
