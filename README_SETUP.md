# NetPulse Cross-Platform Setup & Dependency Guide
===================================================
**Edition:** Native Go Standalone Edition  
**Reference Document:** `README_SETUP.md`  
**Updated:** 2026-10-30  

---

## 1. Overview & Architecture

NetPulse is built with a **Native Go High-Performance Architecture**. Its core engines—including the continuous MTR route analyzer, subnet scanners, switch discovery (LLDP/CDP), multi-resolver DNS benchmarks, and site audit scorecard—compile into a **single, zero-dependency standalone native executable** (`netpulse` / `netpulse.exe`).

To provide enterprise capabilities (raw ICMP probing, live promiscuous packet sniffing, and automated SSH fleet management), NetPulse provides native setup, uninstallation, and upgrade scripts tailored to **Windows**, **Linux**, and **macOS**.

### Cross-Platform Matrix

| Feature / Tool | Windows 10/11 | Linux (All Distros) | macOS (Intel & Apple Silicon) |
| :--- | :--- | :--- | :--- |
| **Setup Script** | [`setup_windows.ps1`](setup_windows.ps1) | [`setup_linux.sh`](setup_linux.sh) | [`setup_macos.sh`](setup_macos.sh) |
| **Universal Installer** | N/A (PowerShell native) | [`setup.sh`](setup.sh) | [`setup.sh`](setup.sh) |
| **Uninstaller & Upgrader** | [`uninstall_windows.ps1`](uninstall_windows.ps1) | [`uninstall_linux.sh`](uninstall_linux.sh) | [`uninstall_macos.sh`](uninstall_macos.sh) |
| **Universal Upgrader** | N/A | [`uninstall.sh --upgrade`](uninstall.sh) | [`uninstall.sh --upgrade`](uninstall.sh) |
| **Package Manager** | `winget` (App Installer) | `apt`, `dnf`, `yum`, `pacman`, `zypper`, `apk` | `brew` (Homebrew) or `port` (MacPorts) |
| **Application Toolchain** | Go 1.26+ Compiler | Go 1.26+ Compiler (`golang-go`) | Go 1.26+ Compiler (via Homebrew) |
| **MTR Engine** | Native Go sockets & probes | `mtr-tiny` or `mtr` | `mtr` (via Homebrew) |
| **Live Packet Capture** | Wireshark + Npcap + `PktMon.exe` | `tcpdump` + raw socket capabilities | `tcpdump` + `/dev/bpf*` + Wireshark |
| **Non-Root Elevation** | Standard user or Run as Admin | Linux capabilities (`setcap`) | SetUID root on `mtr-packet` (`4755`) |
| **Global CLI Launcher** | `netpulse.exe` & `np.exe` in User PATH | `~/.local/bin/netpulse` & `/usr/local/bin` | `~/.local/bin/netpulse` & `/usr/local/bin` |

---

## 2. Windows 10 / 11 Setup

### Automated Installation Script: `setup_windows.ps1`

The Windows setup script uses Microsoft's native package manager (`winget`) to prepare your machine in under 60 seconds with zero manual configuration.

#### How to Run
Open **PowerShell** (Standard user or Administrator) and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup_windows.ps1
```

*To skip Wireshark and Npcap installation if you only need PCAP analysis and simulations:*
```powershell
powershell -ExecutionPolicy Bypass -File .\setup_windows.ps1 -SkipWireshark
```

#### What `setup_windows.ps1` Does:
1. **Component Scanner & Python Cleanup:**
   - Scans system PATH and Python directories for legacy Python wrappers (`netpulse_cli.py`, `netpulse.cmd`) or old Go binaries.
   - Prompts to preserve existing captured logs and config files (default: Yes).
   - Purges old wrapper scripts to ensure clean state.
2. **Go Compiler Verification:**
   - Detects `go.exe`.
   - If missing, automatically downloads and installs Go via `winget install --id GoLang.Go --silent`.
3. **Native Go Compilation:**
   - Compiles `cmd\netpulse` into a standalone native binary `bin\netpulse.exe`.
4. **Packet Capture Drivers (Wireshark & Npcap):**
   - Installs Wireshark via `winget install --id WiresharkFoundation.Wireshark`.
   - Installs Npcap packet capture driver via `winget install --id Insecure.Npcap`.
   - Verifies `dumpcap.exe` and native Windows `PktMon.exe` (`C:\Windows\System32\PktMon.exe`).
5. **Global CLI Command Registration:**
   - Copies `netpulse.exe` and `np.exe` into `$env:USERPROFILE\.local\bin`.
   - Adds `$env:USERPROFILE\.local\bin` to your persistent **User PATH**.
   - Enables executing `netpulse` or `np` directly from any PowerShell or CMD window.

#### Native Windows PowerShell Launcher (`netpulse.ps1`)
You can also invoke the PowerShell launcher wrapper directly:
```powershell
.\netpulse.ps1                # Interactive console menu
.\netpulse.ps1 mtr 1.1.1.1    # Continuous MTR telemetry (4.0s default interval)
.\netpulse.ps1 audit          # Full 5-phase site audit scorecard
.\netpulse.ps1 switch 5       # LLDP/CDP switch discovery
```
*Note: Console UTF-8 output encoding is handled automatically (`[Console]::OutputEncoding = [System.Text.Encoding]::UTF8`) to guarantee flawless rendering of box-drawing characters and tables on Windows.*

---

## 3. Linux Setup (All Distributions)

### Automated Installation Script: `setup_linux.sh`

NetPulse automatically recognizes and supports all major Linux distribution package managers:
- **Debian, Ubuntu, Pop!_OS, Linux Mint, Kali, Raspberry Pi OS:** `apt-get`
- **Fedora, RHEL 8+, CentOS Stream, Rocky Linux, AlmaLinux:** `dnf`
- **RHEL 7, CentOS 7, Amazon Linux 2:** `yum`
- **Arch Linux, Manjaro, EndeavourOS:** `pacman`
- **openSUSE Leap & Tumbleweed, SLES:** `zypper`
- **Alpine Linux:** `apk`

#### How to Run
```bash
chmod +x setup_linux.sh && ./setup_linux.sh
```

*To skip Wireshark/tshark:*
```bash
./setup_linux.sh --skip-wireshark
```

#### What `setup_linux.sh` Does:
1. **Component Scanner & Cleanup:**
   - Detects legacy Python packages (`netpulse`, `netpulse-ssh`) and old binary launchers.
   - Prompts to preserve session logs and configs (`~/NetPulse_Session_Logs`).
   - Purges stale Python wrappers and libraries.
2. **System Dependencies & Go Toolchain:**
   - Verifies and installs `mtr-tiny` (or `mtr`), `tcpdump`, `libcap2-bin`, and Go compiler (`golang-go` or `go`).
   - Optionally installs `wireshark-common` and `tshark`.
3. **Native Go Compilation:**
   - Builds standalone executable from `cmd/netpulse` into `bin/netpulse`.
4. **Non-Root Raw Socket & Sniffing Capabilities (`setcap`):**
   - Grants raw packet capture and administration capabilities directly to the compiled Go binary:
     ```bash
     sudo setcap cap_net_raw,cap_net_admin+ep bin/netpulse
     ```
   - Grants raw ICMP probing to MTR (`mtr-packet`):
     ```bash
     sudo setcap cap_net_raw+ep $(which mtr-packet)
     ```
5. **Global CLI Launcher Registration:**
   - Installs `netpulse` and symlinks `np` in `~/.local/bin/` and `/usr/local/bin/`.
   - Ensures `~/.local/bin` is in `~/.bashrc`, `~/.zshrc`, and `~/.profile`.

---

## 4. macOS Setup (Intel & Apple Silicon)

### Automated Installation Script: `setup_macos.sh`

Supports macOS Catalina through Sequoia on both **Apple Silicon (M1, M2, M3, M4)** and **Intel (x86_64)** systems.

#### Prerequisites
Install Homebrew if not already installed:
```bash
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
```

#### How to Run
```bash
chmod +x setup_macos.sh && ./setup_macos.sh
```

*To skip Wireshark cask:*
```bash
./setup_macos.sh --skip-wireshark
```

#### What `setup_macos.sh` Does:
1. **Component Scanner & Cleanup:**
   - Detects legacy Python packages and old binary launchers.
   - Prompts to preserve session logs and configuration.
   - Cleans old files to ensure fresh, conflict-free state.
2. **Homebrew Package Management:**
   - Automatically detects Homebrew prefix (`/opt/homebrew` for Apple Silicon, `/usr/local` for Intel).
   - Installs `go`, `mtr`, and `tcpdump`.
   - Optionally installs Wireshark via `brew install --cask wireshark`.
3. **Native Go Compilation:**
   - Compiles `cmd/netpulse` into `bin/netpulse`.
4. **Raw Socket SUID & Berkeley Packet Filter Permissions:**
   - Configures SUID root (`chmod 4755`) on Homebrew's `mtr-packet` binary so MTR can send ICMP probes without running NetPulse under `sudo`:
     ```bash
     sudo chown root "$BREW_PREFIX/Cellar/mtr/.../mtr-packet"
     sudo chmod 4755 "$BREW_PREFIX/Cellar/mtr/.../mtr-packet"
     ```
   - Checks `/dev/bpf*` (Berkeley Packet Filter) permissions and configures read/write access for live packet captures.
   - Exports Homebrew's `sbin` and `bin` directories into your active environment.
5. **Global CLI Launcher Registration:**
   - Installs launcher into `~/.local/bin/netpulse` and symlinks `/usr/local/bin/netpulse` and `np`.
   - Updates `~/.zshrc` (default macOS shell) and `~/.bash_profile`.

---

## 5. Universal POSIX Setup Script (`setup.sh`)

For convenience, [`setup.sh`](setup.sh) provides a single cross-platform entry point that automatically detects whether it is running on Linux or macOS and delegates to the appropriate script:

```bash
chmod +x setup.sh && ./setup.sh
```

### Options
```text
Usage: ./setup.sh [OPTIONS]

Options:
  --linux             Force Linux setup flow
  --macos             Force macOS setup flow
  --skip-wireshark    Skip Wireshark/tshark package installation
  --help, -h          Show help message
```

---

## 6. Direct Host & Bare-Metal Execution (PCAP & Raw Socket Access)

NetPulse runs natively on the local operating system rather than inside a Docker container. Direct host execution ensures:
- **Full PCAP & Live Packet Access:** Direct access to physical network interfaces, promiscuous mode captures, and PCAP analysis without container network virtualization or NAT limitations.
- **Switch Discovery:** Unrestricted access to raw link-layer frames (LLDP/CDP) via Linux raw sockets (`cap_net_raw`) or macOS Berkeley Packet Filters (`/dev/bpf*`).
- **Path Diagnostics:** Native ICMP socket interaction with local `mtr-packet` without virtualization delay or packet drops.

---

## 7. Verification Commands

Once setup is complete on any OS, verify the installation by executing:

```bash
# 1. Interactive terminal console
netpulse

# 2. Run all-in-one 5-phase site audit scorecard
netpulse audit 1.1.1.1

# 3. Quick MTR route telemetry baseline
netpulse 1.1.1.1
```

---

## 8. Troubleshooting & FAQ

### Q1: In Windows PowerShell, I get an "ExecutionPolicy" error when running `setup_windows.ps1`.
**Solution:** Run the command with `-ExecutionPolicy Bypass`:
```powershell
powershell -ExecutionPolicy Bypass -File .\setup_windows.ps1
```
Or permanently adjust your user execution policy:
```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

### Q2: On Linux, `tcpdump: eth0: You don't have permission to capture on that device`.
**Solution:** Grant the capture capabilities using `setcap`:
```bash
sudo setcap cap_net_raw,cap_net_admin+ep $(which tcpdump)
```
Or re-run `./setup_linux.sh`, which configures this automatically.

### Q3: On macOS, `mtr: Failure to start mtr-packet: Operation not permitted`.
**Solution:** Run `setup_macos.sh` or configure SUID root manually:
```bash
MTR_PACKET=$(find $(brew --prefix)/Cellar/mtr -name "mtr-packet" | tail -n 1)
sudo chown root "$MTR_PACKET" && sudo chmod 4755 "$MTR_PACKET"
```

### Q4: Does NetPulse require internet access to install dependencies?
**Solution:** Only during initial setup if Python, `mtr`, or `tcpdump` are missing. Once installed, NetPulse operates **100% offline and local-first** (using bundled MAC OUI databases and standard Python libraries).
