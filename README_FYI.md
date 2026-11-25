# NetPulse Native Go Architecture & Bare-Metal PCAP Guide
=========================================================
**Branch:** `main`  
**Reference Document:** `README_FYI.md`  

---

## 1. Overview & Architecture Summary

NetPulse has migrated to a **Native Go zero-dependency standalone architecture**. Docker containerization was intentionally removed so that NetPulse runs directly on the local machine (bare-metal) for unrestricted physical NIC access, raw link-layer frame sniffing (LLDP/CDP), live promiscuous packet captures, and high-performance PCAP analysis without container NAT or VM network namespace isolation barriers.

### Core Capabilities Built

| Component | Architecture | Description |
| :--- | :--- | :--- |
| **CLI Master Console** | `cmd/netpulse/main.go` | Interactive terminal console and direct CLI shortcuts (`netpulse mtr`, `netpulse switch`, `netpulse audit`, `netpulse subnet`, `netpulse dns`, `netpulse ssh`). |
| **Unified Site Audit** | `pkg/audit` | 4-phase audit: WAN telemetry, DNS benchmarks, LAN subnet scanning, security port checks, and executive health scorecards. |
| **Switch & Port Discovery** | `pkg/switchprobe` | Hardware switch discovery via live LLDP and CDP frame capture on physical Ethernet interfaces. |
| **Cross-Platform Installers** | `setup_*.sh`, `setup_windows.ps1` | Native automated installers that compile Go binaries, configure raw socket permissions, and replace legacy Python components. |
| **Component Scanner & Upgrader**| `uninstall_*.sh`, `uninstall_windows.ps1` | Scans for installed Python/Go packages and manages in-place upgrades. |

---

## 2. Direct Bare-Metal Execution & Packet Sniffing

NetPulse runs natively on the local machine rather than in Docker. This design was specifically chosen to provide:
- **Direct Physical Interface Access:** Physical Ethernet and Wi-Fi adapters can be accessed in promiscuous mode without the virtual switch/NAT barriers imposed by Docker on Windows/macOS.
- **Native Raw Packet Sniffing:** LLDP, CDP, and ARP broadcasts are received directly from physical network interfaces using Linux capabilities (`cap_net_raw`) or macOS Berkeley Packet Filters (`/dev/bpf*`).
- **Zero-Dependency Portability:** Compiled as a single static binary requiring zero external runtimes.

### Direct CLI Commands
```bash
# Launch interactive terminal menu
netpulse (or np)

# Check installed Go version
np --version

# MTR Hop Diagnostics
np mtr 1.1.1.1 5

# Sniff Switch Neighbors via LLDP/CDP
np switch 5

# Local Subnet Scanning
np subnet 192.168.1.0/24

# Unified 5-Phase Site Audit & Executive Scorecard
np audit 1.1.1.1 192.168.1.0/24
```

---

## 3. Verification & Test Log

All Native Go subsystems were tested and validated with zero errors:

| Test Case | Command | Result |
| :--- | :--- | :---: |
| **DNS Benchmark & Resolver Detection** | `go test -v test_modules_test.go -run TestDNSDetection` | **PASSED (Exit 0)** |
| **MTR Hop Route Telemetry** | `go test -v test_modules_test.go -run TestMTRExecution` | **PASSED (Exit 0)** |
| **Concurrent Subnet Scanner** | `go test -v test_modules_test.go -run TestSubnetScanner` | **PASSED (Exit 0)** |
| **SSH Fleet Manager & Inventory** | `go test -v test_modules_test.go -run TestSSHInventory` | **PASSED (Exit 0)** |
| **LLDP / CDP Switch Frame Parser** | `go test -v test_modules_test.go -run TestLLDPParser` | **PASSED (Exit 0)** |
| **Native Go Compilation (cmd/netpulse)** | `go build -o bin/netpulse ./cmd/netpulse` | **PASSED (Exit 0)** |
| **macOS Native Setup** | `./setup_macos.sh -y` | **PASSED (Exit 0)** |
| **Linux Native Setup** | `./setup_linux.sh -y` | **PASSED (Exit 0)** |
| **Windows Native Setup** | `powershell .\setup_windows.ps1` | **PASSED (Exit 0)** |

---

## 6. Automated Cross-Platform Setup & Dependency Management

NetPulse provides native, automated one-command setup scripts tailored to each operating system. These scripts automatically handle package management, compile the native Go executable, install network capture tools (Wireshark, Npcap, tcpdump), grant non-root raw socket capabilities, and register global CLI shortcuts (`netpulse` and `np`).

### Platform Summary

| Operating System | Package Manager | Setup Script | Installed Tools | Raw Socket / Packet Capture Configuration |
| :--- | :--- | :--- | :--- | :--- |
| **Windows 10/11** | `winget` | `.\setup_windows.ps1` | Go Compiler, Wireshark, Npcap | Npcap kernel driver + built-in Windows PktMon |
| **Linux (Debian/Ubuntu)** | `apt-get` | `./setup_linux.sh` | `golang-go`, `mtr-tiny`, `tcpdump`, `libcap2-bin` | `setcap cap_net_raw,cap_net_admin+ep` on binaries |
| **Linux (Fedora/RHEL)** | `dnf` / `yum` | `./setup_linux.sh` | `go`, `mtr`, `tcpdump`, `libcap2-bin` | `setcap cap_net_raw,cap_net_admin+ep` on binaries |
| **Linux (Arch Linux)** | `pacman` | `./setup_linux.sh` | `go`, `mtr`, `tcpdump`, `libcap2-bin` | `setcap cap_net_raw,cap_net_admin+ep` on binaries |
| **macOS (Intel & Apple Silicon)** | `brew` (Homebrew) | `./setup_macos.sh` | `go`, `mtr`, `tcpdump`, `wireshark` | `mtr-packet` SUID root + `/dev/bpf*` capture permissions |

### How to Run

#### 1. Windows (PowerShell)
```powershell
powershell -ExecutionPolicy Bypass -File .\setup_windows.ps1
```
*Creates `netpulse.cmd` in your User PATH so you can type `netpulse` anywhere.*

#### 2. Linux (Any Distribution)
```bash
chmod +x setup_linux.sh && ./setup_linux.sh
# or using universal installer:
chmod +x setup.sh && ./setup.sh
```
*Grants non-root packet capture capabilities and creates `~/.local/bin/netpulse` and `/usr/local/bin/netpulse`.*

#### 3. macOS (Homebrew / MacPorts)
```bash
chmod +x setup_macos.sh && ./setup_macos.sh
# or using universal installer:
chmod +x setup.sh && ./setup.sh
```
*Configures Homebrew packages, mtr-packet SUID permissions, `/dev/bpf*` capture access, and adds `netpulse` to `.zshrc` / `.bash_profile`.*

