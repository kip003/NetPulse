#!/usr/bin/env bash
# ==============================================================================
# NetPulse Universal Cross-Platform Setup & Native Go Installer
# Supports: Linux (all distributions) and macOS (Apple Silicon & Intel)
# Windows:  powershell -ExecutionPolicy Bypass -File .\setup_windows.ps1
#           (or powershell -ExecutionPolicy Bypass -File .\uninstall_windows.ps1)
# ==============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OS_TYPE="$(uname -s)"

TARGET_OS=""
FORWARD_ARGS=()

for arg in "$@"; do
    case "$arg" in
        --linux)
            TARGET_OS="Linux"
            ;;
        --macos|--darwin)
            TARGET_OS="Darwin"
            ;;
        --help|-h)
            echo "Usage: ./setup.sh [OPTIONS]  (or ./uninstall.sh)"
            echo ""
            echo "NetPulse Universal Cross-Platform Setup & Native Go Installer"
            echo ""
            echo "Options:"
            echo "  --setup             Check for existing versions, preserve configs, build & install Go application (Default)"
            echo "  --scan, -s          Scan system for installed NetPulse components (Python and Go) without modifying"
            echo "  --fresh, -r         Clean reinstall of the Go application"
            echo "  --purge, -u         Perform complete removal and purge of NetPulse"
            echo "  --linux             Force Linux execution flow"
            echo "  --macos             Force macOS execution flow"
            echo "  -y, --yes           Non-interactive mode (accept defaults; preserves data with Yes)"
            echo "  --help, -h          Show this help message"
            echo ""
            echo "Platform-Specific Scripts:"
            echo "  Linux:   ./setup_linux.sh   (or ./uninstall_linux.sh)"
            echo "  macOS:   ./setup_macos.sh   (or ./uninstall_macos.sh)"
            echo "  Windows: powershell -ExecutionPolicy Bypass -File .\\setup_windows.ps1"
            exit 0
            ;;
        *)
            FORWARD_ARGS+=("$arg")
            ;;
    esac
done

if [ -z "$TARGET_OS" ]; then
    TARGET_OS="$OS_TYPE"
fi

if [ "$TARGET_OS" = "Darwin" ]; then
    if [ -f "$SCRIPT_DIR/setup_macos.sh" ]; then
        chmod +x "$SCRIPT_DIR/setup_macos.sh" 2>/dev/null || true
        exec "$SCRIPT_DIR/setup_macos.sh" "${FORWARD_ARGS[@]}"
    elif [ -f "$SCRIPT_DIR/uninstall_macos.sh" ]; then
        chmod +x "$SCRIPT_DIR/uninstall_macos.sh" 2>/dev/null || true
        exec "$SCRIPT_DIR/uninstall_macos.sh" "${FORWARD_ARGS[@]}"
    else
        echo "Error: setup_macos.sh not found in $SCRIPT_DIR"
        exit 1
    fi
elif [ "$TARGET_OS" = "Linux" ]; then
    if [ -f "$SCRIPT_DIR/setup_linux.sh" ]; then
        chmod +x "$SCRIPT_DIR/setup_linux.sh" 2>/dev/null || true
        exec "$SCRIPT_DIR/setup_linux.sh" "${FORWARD_ARGS[@]}"
    elif [ -f "$SCRIPT_DIR/uninstall_linux.sh" ]; then
        chmod +x "$SCRIPT_DIR/uninstall_linux.sh" 2>/dev/null || true
        exec "$SCRIPT_DIR/uninstall_linux.sh" "${FORWARD_ARGS[@]}"
    else
        echo "Error: setup_linux.sh not found in $SCRIPT_DIR"
        exit 1
    fi
else
    echo "Unsupported operating system: $TARGET_OS"
    echo "For Windows, run: powershell -ExecutionPolicy Bypass -File .\\setup_windows.ps1"
    exit 1
fi
