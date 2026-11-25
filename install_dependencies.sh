#!/usr/bin/env bash
# ==============================================================================
# NetPulse Dependency Installer (Alias for setup.sh)
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
chmod +x "$SCRIPT_DIR/setup.sh" 2>/dev/null || true
exec "$SCRIPT_DIR/setup.sh" "$@"
