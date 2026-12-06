#!/usr/bin/env bash
# ==============================================================================
# NetPulse Linux Uninstaller Wrapper
# Defaults to --purge unless an explicit mode flag is passed.
# ==============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ ! -f "$SCRIPT_DIR/setup_linux.sh" ]; then
    echo "Error: setup_linux.sh not found in $SCRIPT_DIR"
    exit 1
fi

HAS_MODE=0
for arg in "$@"; do
    case "$arg" in
        --setup|--upgrade|-U|--scan|-s|--fresh|--reinstall|-r|--purge|--uninstall|-u|--help|-h)
            HAS_MODE=1
            ;;
    esac
done

chmod +x "$SCRIPT_DIR/setup_linux.sh" 2>/dev/null || true
if [ "$HAS_MODE" -eq 0 ]; then
    exec "$SCRIPT_DIR/setup_linux.sh" --purge "$@"
else
    exec "$SCRIPT_DIR/setup_linux.sh" "$@"
fi
