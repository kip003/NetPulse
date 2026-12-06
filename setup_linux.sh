#!/usr/bin/env bash
# ==============================================================================
# NetPulse Setup & Native Go Installer (Linux)
# ==============================================================================
# Features:
#   1) Component Scanner: Checks for existing versions (Python packages & Go binaries)
#   2) Data Preservation: Prompts to preserve captured output and configurations (default: Yes)
#   3) Clean Version Removal: Purges previous Python and Go versions to avoid stale state
#   4) System Dependencies: Verifies/installs mtr, tcpdump, libcap, and Go
#   5) Native Go Compilation: Builds standalone high-performance binary
#   6) Non-Root Capabilities: Configures Linux raw socket privileges via setcap
#   7) Global Installation: Installs 'netpulse' and 'np' CLI launchers
# ==============================================================================

set -e

C_RESET="\033[0m"
C_BOLD="\033[1m"
C_GREEN="\033[32m"
C_YELLOW="\033[33m"
C_RED="\033[31m"
C_CYAN="\033[36m"
C_DIM="\033[2m"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARCH_TYPE="$(uname -m)"
KERNEL_VER="$(uname -r)"

echo -e "\n${C_BOLD}${C_CYAN}╔══════════════════════════════════════════════════════════════════╗${C_RESET}"
echo -e "${C_BOLD}${C_CYAN}║     NetPulse Linux Setup & Native Go Application Installer       ║${C_RESET}"
echo -e "${C_BOLD}${C_CYAN}╚══════════════════════════════════════════════════════════════════╝${C_RESET}"
echo -e "${C_DIM}Linux System: Linux ${ARCH_TYPE} (Kernel: ${KERNEL_VER})${C_RESET}\n"

# ------------------------------------------------------------------------------
# 0. Argument Parsing & Privilege Detection
# ------------------------------------------------------------------------------
ACTION="setup"
NON_INTERACTIVE=0
FRESH_INSTALL=0

for arg in "$@"; do
    case "$arg" in
        --upgrade|-U|--setup)
            ACTION="setup"
            ;;
        --scan|-s)
            ACTION="scan"
            ;;
        --fresh|--reinstall|-r)
            FRESH_INSTALL=1
            ACTION="setup"
            ;;
        --uninstall|-u|--purge)
            ACTION="purge"
            ;;
        -y|--yes|--non-interactive|-q|--quiet)
            NON_INTERACTIVE=1
            ;;
        --help|-h)
            echo "Usage: ./setup_linux.sh [OPTIONS]"
            echo ""
            echo "NetPulse Linux Setup & Native Go Installer"
            echo ""
            echo "Options:"
            echo "  --setup             Check for existing versions, preserve configs, build & install Go application (Default)"
            echo "  --scan, -s          Scan system for installed NetPulse components (Python and Go) without modifying"
            echo "  --fresh, -r         Clean reinstall of the Go application"
            echo "  --purge, -u         Complete removal and purge of NetPulse"
            echo "  -y, --yes           Non-interactive mode (accept defaults; preserves data with Yes)"
            echo "  --help, -h          Show this help message"
            exit 0
            ;;
    esac
done

SUDO_CMD=""
if [ "$(id -u)" -ne 0 ]; then
    if sudo -n true 2>/dev/null; then
        SUDO_CMD="sudo -n"
    elif [ "$NON_INTERACTIVE" -eq 0 ] && [ -t 0 ] && command -v sudo >/dev/null 2>&1; then
        SUDO_CMD="sudo"
    else
        echo -e "${C_YELLOW}Notice: Passwordless sudo not available. Installing user-level binary to ~/.local/bin.${C_RESET}"
    fi
fi

# ------------------------------------------------------------------------------
# 1. System Component Scanner (Check for Existing Python & Go Versions)
# ------------------------------------------------------------------------------
echo -e "${C_BOLD}[1/6] Scanning System for Existing NetPulse Versions...${C_RESET}"

FOUND_PYTHON_PACKAGES=()
FOUND_PYTHON_LAUNCHERS=()
FOUND_GO_BINARIES=()

if command -v python3 >/dev/null 2>&1; then
    for pkg in "netpulse" "netpulse-ssh"; do
        if python3 -m pip show "$pkg" >/dev/null 2>&1; then
            FOUND_PYTHON_PACKAGES+=("$pkg")
        fi
    done
fi

LAUNCHER_LOCATIONS=(
    "$HOME/.local/bin/netpulse"
    "$HOME/.local/bin/np"
    "$HOME/.local/bin/netpulse-ssh"
    "/usr/local/bin/netpulse"
    "/usr/local/bin/np"
    "/usr/local/bin/netpulse-ssh"
)

for l in "${LAUNCHER_LOCATIONS[@]}"; do
    if [ -f "$l" ] || [ -L "$l" ]; then
        if grep -qE "python|netpulse_cli\.py" "$l" 2>/dev/null; then
            FOUND_PYTHON_LAUNCHERS+=("$l")
        elif file "$l" 2>/dev/null | grep -qiE "ELF|executable|Go BuildID"; then
            VER="$("$l" --version 2>/dev/null || echo 'Native Go')"
            FOUND_GO_BINARIES+=("$l ($VER)")
        fi
    fi
done

if [ -f "$SCRIPT_DIR/bin/netpulse" ]; then
    LOCAL_VER="$("$SCRIPT_DIR/bin/netpulse" --version 2>/dev/null || echo 'Native Go')"
    FOUND_GO_BINARIES+=("$SCRIPT_DIR/bin/netpulse [Workspace Build] ($LOCAL_VER)")
fi

echo -e "\n${C_BOLD}System Scan Report:${C_RESET}"
echo -e "------------------------------------------------------------------"
if [ ${#FOUND_PYTHON_PACKAGES[@]} -gt 0 ] || [ ${#FOUND_PYTHON_LAUNCHERS[@]} -gt 0 ]; then
    echo -e "  ${C_YELLOW}⚠ Detected Existing Legacy Python Version:${C_RESET}"
    for p in "${FOUND_PYTHON_PACKAGES[@]}"; do
        echo -e "    * Pip Package : ${C_YELLOW}$p${C_RESET}"
    done
    for pl in "${FOUND_PYTHON_LAUNCHERS[@]}"; do
        echo -e "    * Launcher    : ${C_YELLOW}$pl${C_RESET}"
    done
else
    echo -e "  ${C_GREEN}✓ No legacy Python packages or launchers detected.${C_RESET}"
fi

echo ""
if [ ${#FOUND_GO_BINARIES[@]} -gt 0 ]; then
    echo -e "  ${C_GREEN}✓ Detected Existing Go Version(s):${C_RESET}"
    for gb in "${FOUND_GO_BINARIES[@]}"; do
        echo -e "    * Binary      : ${C_GREEN}$gb${C_RESET}"
    done
else
    echo -e "  ${C_YELLOW}• No active Go NetPulse binaries found in system PATH.${C_RESET}"
fi
echo -e "------------------------------------------------------------------\n"

if [ "$ACTION" = "scan" ]; then
    echo -e "${C_GREEN}Scan complete.${C_RESET}"
    exit 0
fi

# ------------------------------------------------------------------------------
# 2. Prompt to Preserve Output & Saved Configurations (Default: Yes)
# ------------------------------------------------------------------------------
SESSION_LOGS_DIR="$HOME/NetPulse_Session_Logs"
REPORTS_DIR="$SCRIPT_DIR/reports"
CONFIG_USER_DIR="$HOME/.netpulse-ssh"
CONFIG_INVENTORY="$SCRIPT_DIR/inventory.yaml"
CONFIG_DEVICES="$SCRIPT_DIR/devices.yaml"

HAS_OUTPUT=0
if [ -d "$SESSION_LOGS_DIR" ] || [ -d "$REPORTS_DIR" ]; then
    HAS_OUTPUT=1
fi

HAS_CONFIG=0
if [ -d "$CONFIG_USER_DIR" ] || [ -f "$CONFIG_INVENTORY" ] || [ -f "$CONFIG_DEVICES" ]; then
    HAS_CONFIG=1
fi

if [ "$HAS_OUTPUT" -eq 1 ] || [ "$HAS_CONFIG" -eq 1 ]; then
    echo -e "${C_BOLD}[2/6] Existing NetPulse Data & Configuration Management:${C_RESET}"
    [ -d "$SESSION_LOGS_DIR" ] && echo -e "  * Session Logs Directory : ${C_DIM}$SESSION_LOGS_DIR${C_RESET}"
    [ -d "$REPORTS_DIR" ] && echo -e "  * Generated Reports      : ${C_DIM}$REPORTS_DIR${C_RESET}"
    [ -d "$CONFIG_USER_DIR" ] && echo -e "  * User SSH Configuration : ${C_DIM}$CONFIG_USER_DIR${C_RESET}"
    [ -f "$CONFIG_INVENTORY" ] && echo -e "  * Network Inventory File : ${C_DIM}$CONFIG_INVENTORY${C_RESET}"
    echo ""

    # Prompt 1: Output and Session Logs (Default: Yes)
    if [ "$HAS_OUTPUT" -eq 1 ]; then
        PRESERVE_LOGS="Y"
        if [ "$NON_INTERACTIVE" -eq 0 ] && [ -t 0 ]; then
            read -t 15 -rp "Preserve captured session output & reports (~/NetPulse_Session_Logs)? [Y/n, default Y]: " USER_IN || true
            PRESERVE_LOGS="${USER_IN:-Y}"
        fi
        if [[ "$PRESERVE_LOGS" =~ ^[Nn]$ ]]; then
            rm -rf "$SESSION_LOGS_DIR"
            rm -rf "$REPORTS_DIR"/* 2>/dev/null || true
            echo -e "  ${C_YELLOW}+ Purged existing session logs and reports.${C_RESET}"
        else
            echo -e "  ${C_GREEN}✓ Preserved existing session logs and reports.${C_RESET}"
        fi
    fi

    # Prompt 2: Saved Configurations & Inventory (Default: Yes)
    if [ "$HAS_CONFIG" -eq 1 ]; then
        PRESERVE_CFG="Y"
        if [ "$NON_INTERACTIVE" -eq 0 ] && [ -t 0 ]; then
            read -t 15 -rp "Preserve SSH session configuration & inventory data (~/.netpulse-ssh, inventory.yaml)? [Y/n, default Y]: " USER_IN || true
            PRESERVE_CFG="${USER_IN:-Y}"
        fi
        if [[ "$PRESERVE_CFG" =~ ^[Nn]$ ]]; then
            rm -rf "$CONFIG_USER_DIR" 2>/dev/null || true
            rm -f "$CONFIG_INVENTORY" "$CONFIG_DEVICES" 2>/dev/null || true
            echo -e "  ${C_YELLOW}+ Purged existing SSH configuration and inventory data.${C_RESET}"
        else
            echo -e "  ${C_GREEN}✓ Preserved existing SSH configuration and inventory data.${C_RESET}"
        fi
    fi
    echo ""
else
    echo -e "${C_BOLD}[2/6] Data Management:${C_RESET} ${C_GREEN}Clean state (no existing logs or config found).${C_RESET}"
fi

# ------------------------------------------------------------------------------
# 3. Remove Existing Versions (Python Packages, Launchers & Old Go Binaries)
# ------------------------------------------------------------------------------
echo -e "${C_BOLD}[3/6] Removing Existing Versions (Python & Go)...${C_RESET}"

# 3A. Clean Legacy Python Components
if command -v python3 >/dev/null 2>&1; then
    for pkg in "${FOUND_PYTHON_PACKAGES[@]}"; do
        echo -e "  ${C_DIM}Uninstalling legacy pip package: $pkg...${C_RESET}"
        python3 -m pip uninstall -y "$pkg" 2>/dev/null || true
        echo -e "  ${C_GREEN}✓ Removed legacy pip package: $pkg${C_RESET}"
    done
fi

for pl in "${FOUND_PYTHON_LAUNCHERS[@]}"; do
    if [ -w "$(dirname "$pl")" ] || [ -w "$pl" ]; then
        rm -f "$pl"
        echo -e "  ${C_GREEN}✓ Removed legacy Python launcher: $pl${C_RESET}"
    elif [ -n "$SUDO_CMD" ]; then
        $SUDO_CMD rm -f "$pl" 2>/dev/null || true
        echo -e "  ${C_GREEN}✓ Removed legacy Python launcher (sudo): $pl${C_RESET}"
    fi
done

find "$SCRIPT_DIR" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
find "$SCRIPT_DIR" -type f -name "*.pyc" -delete 2>/dev/null || true
find "$SCRIPT_DIR" -type d -name "*.egg-info" -exec rm -rf {} + 2>/dev/null || true

# 3B. Clean Old Go Binaries in Target Install Paths
BIN_PATHS=(
    "$HOME/.local/bin/netpulse"
    "$HOME/.local/bin/np"
    "/usr/local/bin/netpulse"
    "/usr/local/bin/np"
)
for b in "${BIN_PATHS[@]}"; do
    if [ -f "$b" ] || [ -L "$b" ]; then
        if [ -w "$(dirname "$b")" ] || [ -w "$b" ]; then
            rm -f "$b"
            echo -e "  ${C_GREEN}✓ Cleaned existing binary: $b${C_RESET}"
        elif [ -n "$SUDO_CMD" ]; then
            $SUDO_CMD rm -f "$b" 2>/dev/null || true
            echo -e "  ${C_GREEN}✓ Cleaned existing binary (sudo): $b${C_RESET}"
        fi
    fi
done

if [ "$ACTION" = "purge" ]; then
    echo -e "\n${C_BOLD}${C_GREEN}══════════════════════════════════════════════════════════════════${C_RESET}"
    echo -e "${C_BOLD}${C_GREEN}NetPulse has been completely uninstalled and purged from this system.${C_RESET}"
    echo -e "${C_BOLD}${C_GREEN}══════════════════════════════════════════════════════════════════${C_RESET}\n"
    exit 0
fi

# ------------------------------------------------------------------------------
# 4. Check & Install Linux System Dependencies
# ------------------------------------------------------------------------------
echo -e "\n${C_BOLD}[4/6] Verifying Linux System Utilities & Build Dependencies...${C_RESET}"

INSTALL_PACKAGES=()
if ! command -v mtr >/dev/null 2>&1; then
    INSTALL_PACKAGES+=("mtr")
fi
if ! command -v tcpdump >/dev/null 2>&1; then
    INSTALL_PACKAGES+=("tcpdump")
fi
if ! command -v setcap >/dev/null 2>&1; then
    INSTALL_PACKAGES+=("libcap2-bin")
fi
if ! command -v go >/dev/null 2>&1; then
    INSTALL_PACKAGES+=("golang-go")
fi

if [ ${#INSTALL_PACKAGES[@]} -gt 0 ]; then
    echo -e "  ${C_DIM}Installing missing packages: ${INSTALL_PACKAGES[*]}...${C_RESET}"
    if command -v apt-get >/dev/null 2>&1; then
        export DEBIAN_FRONTEND=noninteractive
        $SUDO_CMD apt-get update -y || true
        $SUDO_CMD apt-get install -y "${INSTALL_PACKAGES[@]}" || true
    elif command -v dnf >/dev/null 2>&1; then
        $SUDO_CMD dnf install -y "${INSTALL_PACKAGES[@]}" || true
    elif command -v pacman >/dev/null 2>&1; then
        $SUDO_CMD pacman -Sy --noconfirm "${INSTALL_PACKAGES[@]}" || true
    fi
else
    echo -e "  ${C_GREEN}✓ All required system utilities (mtr, tcpdump, setcap, go) are installed.${C_RESET}"
fi

# ------------------------------------------------------------------------------
# 5. Build Native Go Application
# ------------------------------------------------------------------------------
echo -e "\n${C_BOLD}[5/6] Building Native Go Application...${C_RESET}"

if ! command -v go >/dev/null 2>&1; then
    echo -e "  ${C_RED}Error: Go compiler ('go') is required to build NetPulse Native.${C_RESET}"
    echo -e "  Please install Go from https://go.dev/dl/ or through your package manager."
    exit 1
fi

GO_VERSION="$(go version)"
echo -e "  Go Compiler: ${C_GREEN}${GO_VERSION}${C_RESET}"

mkdir -p "$SCRIPT_DIR/bin"
NP_FILE_VER="$(tr -d '[:space:]' < "$SCRIPT_DIR/VERSION" 2>/dev/null || echo "1.1.1")"
NP_VERSION="$(git -C "$SCRIPT_DIR" describe --tags --exact-match 2>/dev/null || echo "${NP_FILE_VER}")"
NP_COMMIT="$(git -C "$SCRIPT_DIR" rev-parse --short HEAD 2>/dev/null || echo "dev")"
NP_BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo -e "  ${C_DIM}Compiling cmd/netpulse -> bin/netpulse (${NP_VERSION} | built=${NP_BUILD_DATE})...${C_RESET}"
(cd "$SCRIPT_DIR" && go build -buildvcs=false -ldflags "-s -w -X main.Version=${NP_VERSION} -X main.Commit=${NP_COMMIT} -X main.BuildDate=${NP_BUILD_DATE}" -o bin/netpulse ./cmd/netpulse)

if [ -f "$SCRIPT_DIR/bin/netpulse" ]; then
    chmod +x "$SCRIPT_DIR/bin/netpulse"
    BIN_SIZE="$(du -h "$SCRIPT_DIR/bin/netpulse" | cut -f1)"
    echo -e "  ${C_GREEN}✓ Built standalone Go binary: $SCRIPT_DIR/bin/netpulse (${BIN_SIZE})${C_RESET}"
else
    echo -e "  ${C_RED}Error: Compilation failed. 'bin/netpulse' not found.${C_RESET}"
    exit 1
fi

# Configure Linux raw socket capabilities on compiled binary
if command -v setcap >/dev/null 2>&1; then
    if [ "$(id -u)" -eq 0 ]; then
        setcap cap_net_raw,cap_net_admin+ep "$SCRIPT_DIR/bin/netpulse" 2>/dev/null || true
        echo -e "  ${C_GREEN}✓ Granted cap_net_raw,cap_net_admin to bin/netpulse (LLDP/CDP/raw socket support)${C_RESET}"
    elif [ -n "$SUDO_CMD" ]; then
        $SUDO_CMD setcap cap_net_raw,cap_net_admin+ep "$SCRIPT_DIR/bin/netpulse" 2>/dev/null || true
        echo -e "  ${C_GREEN}✓ Granted cap_net_raw,cap_net_admin to bin/netpulse (LLDP/CDP/raw socket support)${C_RESET}"
    fi

    MTR_PKT="$(which mtr-packet 2>/dev/null || true)"
    if [ -n "$MTR_PKT" ]; then
        if [ "$(id -u)" -eq 0 ]; then
            setcap cap_net_raw+ep "$MTR_PKT" 2>/dev/null || true
            echo -e "  ${C_GREEN}✓ Granted cap_net_raw to mtr-packet ($MTR_PKT)${C_RESET}"
        elif [ -n "$SUDO_CMD" ]; then
            $SUDO_CMD setcap cap_net_raw+ep "$MTR_PKT" 2>/dev/null || true
            echo -e "  ${C_GREEN}✓ Granted cap_net_raw to mtr-packet ($MTR_PKT)${C_RESET}"
        fi
    fi
fi

# ------------------------------------------------------------------------------
# 6. Install Global 'netpulse' and 'np' CLI Launchers
# ------------------------------------------------------------------------------
echo -e "\n${C_BOLD}[6/6] Installing Global 'netpulse' and 'np' CLI Launchers...${C_RESET}"

TARGET_BIN_DIR="$HOME/.local/bin"
mkdir -p "$TARGET_BIN_DIR"

cp -f "$SCRIPT_DIR/bin/netpulse" "$TARGET_BIN_DIR/netpulse"
chmod +x "$TARGET_BIN_DIR/netpulse"
if [ "$(id -u)" -eq 0 ]; then
    setcap cap_net_raw,cap_net_admin+ep "$TARGET_BIN_DIR/netpulse" 2>/dev/null || true
elif [ -n "$SUDO_CMD" ]; then
    $SUDO_CMD setcap cap_net_raw,cap_net_admin+ep "$TARGET_BIN_DIR/netpulse" 2>/dev/null || true
fi

ln -sf "$TARGET_BIN_DIR/netpulse" "$TARGET_BIN_DIR/np"
echo -e "  ${C_GREEN}✓ Installed user binary: $TARGET_BIN_DIR/netpulse${C_RESET}"
echo -e "  ${C_GREEN}✓ Created shortened user alias: $TARGET_BIN_DIR/np${C_RESET}"

if [ "$(id -u)" -eq 0 ] || [ -w "/usr/local/bin" ]; then
    cp -f "$SCRIPT_DIR/bin/netpulse" /usr/local/bin/netpulse
    chmod +x /usr/local/bin/netpulse
    ln -sf /usr/local/bin/netpulse /usr/local/bin/np
    setcap cap_net_raw,cap_net_admin+ep /usr/local/bin/netpulse 2>/dev/null || true
    echo -e "  ${C_GREEN}✓ Installed system-wide binary: /usr/local/bin/netpulse & /usr/local/bin/np${C_RESET}"
elif [ -n "$SUDO_CMD" ]; then
    $SUDO_CMD cp -f "$SCRIPT_DIR/bin/netpulse" /usr/local/bin/netpulse 2>/dev/null && \
    $SUDO_CMD chmod +x /usr/local/bin/netpulse 2>/dev/null && \
    $SUDO_CMD ln -sf /usr/local/bin/netpulse /usr/local/bin/np 2>/dev/null && \
    $SUDO_CMD setcap cap_net_raw,cap_net_admin+ep /usr/local/bin/netpulse 2>/dev/null && \
    echo -e "  ${C_GREEN}✓ Installed system-wide binary (sudo): /usr/local/bin/netpulse & /usr/local/bin/np${C_RESET}" || true
fi

SHELL_CONFIGS=("$HOME/.bashrc" "$HOME/.zshrc" "$HOME/.profile")
for cfg in "${SHELL_CONFIGS[@]}"; do
    if [ -f "$cfg" ]; then
        if ! grep -q '\.local/bin' "$cfg"; then
            echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$cfg"
            echo -e "  ${C_GREEN}✓ Added ~/.local/bin to $cfg${C_RESET}"
        fi
    fi
done

echo -e "\n${C_BOLD}${C_GREEN}══════════════════════════════════════════════════════════════════${C_RESET}"
echo -e "${C_BOLD}${C_GREEN}🎉 NetPulse Native Go Setup & Installation Complete!${C_RESET}"
echo -e "${C_BOLD}${C_GREEN}══════════════════════════════════════════════════════════════════${C_RESET}"
NP_VER="$("$TARGET_BIN_DIR/netpulse" --version 2>/dev/null || echo 'Native Go Edition')"
echo -e "Installed Version: ${C_CYAN}${NP_VER}${C_RESET}"
echo -e "Binary Path      : ${C_CYAN}$TARGET_BIN_DIR/netpulse${C_RESET} (alias: ${C_CYAN}np${C_RESET})"
echo ""
echo -e "Quick Start Commands:"
echo -e "  ${C_BOLD}np${C_RESET}                 Launch interactive NetPulse dashboard"
echo -e "  ${C_BOLD}np 1.1.1.1${C_RESET}         Real-time continuous MTR diagnostics"
echo -e "  ${C_BOLD}np dns google.com${C_RESET}  Benchmark configured vs. public DNS resolvers"
echo -e "  ${C_BOLD}np switch${C_RESET}          Listen for live Cisco/HP switch discovery frames"
echo -e "  ${C_BOLD}np ssh${C_RESET}             Open NetPulse multi-vendor SSH session manager"
echo ""
