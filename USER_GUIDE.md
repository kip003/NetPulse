# NetPulse-Go — User Guide & Field Operations Manual

Welcome to **NetPulse-Go** (`netpulse` / `np`), the cross-platform, standalone Go network engineering, route telemetry, and switch discovery toolkit for **Windows 10/11**, **Linux**, and **macOS**.

> [!TIP]
> For deep architectural details, protocol dissectors, mathematical formulas, and package internals, see [TECHNICAL_DOCUMENTATION.md](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/TECHNICAL_DOCUMENTATION.md).

---

## Table of Contents
1. [Quick Start & CLI Cheat Sheet](#1-quick-start--cli-cheat-sheet)
2. [Installation, Setup & Upgrading](#2-installation-setup--upgrading)
3. [Interactive Console Navigation (TUI Menu)](#3-interactive-console-navigation-tui-menu)
4. [Module-by-Module Operations Guide](#4-module-by-module-operations-guide)
   - [4.1 MTR Route Telemetry & Live Event Monitor (`netpulse mtr`)](#41-mtr-route-telemetry--live-event-monitor-netpulse-mtr)
   - [4.2 DNS Resolver Auto-Detection & Speed Benchmark (`netpulse dns`)](#42-dns-resolver-auto-detection--speed-benchmark-netpulse-dns)
   - [4.3 High-Speed Subnet Scanner & MAC OUI Profiler (`netpulse scan`)](#43-high-speed-subnet-scanner--mac-oui-profiler-netpulse-scan)
   - [4.4 Switch Discovery: Passive LLDP & CDP Probe (`netpulse probe`)](#44-switch-discovery-passive-lldp--cdp-probe-netpulse-probe)
   - [4.5 Multi-Vendor SSH Fleet Manager (`netpulse ssh`)](#45-multi-vendor-ssh-fleet-manager-netpulse-ssh)
   - [4.6 7-Phase Full Site Audit & HTML Topology Map (`netpulse audit`)](#46-7-phase-full-site-audit--html-topology-map-netpulse-audit)
5. [Field Technician Troubleshooting Workflows](#5-field-technician-troubleshooting-workflows)
6. [Report Exports & File Artifacts](#6-report-exports--file-artifacts)
7. [Troubleshooting & FAQ](#7-troubleshooting--faq)

---

## 1. Quick Start & CLI Cheat Sheet

You can run `NetPulse-Go` using either the `netpulse` command or its shorthand alias `np`.

```powershell
# Launch the interactive TUI console menu
netpulse
# or
np

# 1. MTR Route Diagnostics (Continuous Live Dashboard by default)
np mtr 1.1.1.1                        # Live continuous MTR dashboard to 1.1.1.1
np 1.1.1.1                            # Shorthand: live continuous MTR to 1.1.1.1
np mtr 8.8.8.8 -i 1.0 -b              # 1.0s probe interval with audio alert bell enabled
np mtr 1.1.1.1 -c 20 -o report.md     # Run 20 cycles and auto-export Markdown report
np mtr 1.1.1.1 --snapshot -c 5        # Quick 5-cycle static snapshot table
np mtr --demo                         # Simulated 18-cycle live demo (route flaps & spikes)

# 2. DNS Resolver Speed Benchmark
np dns                                # Auto-detect system DNS & benchmark against 8 public resolvers
np dns cloudflare.com AAAA 5          # Benchmark AAAA records with 5 probes per resolver

# 3. High-Speed /24 Subnet Scanner & MAC OUI Resolution
np scan                               # Auto-detect local /24 subnet and scan
np scan 192.168.80.0/24               # Scan specific CIDR subnet

# 4. Passive LLDP & CDP Switch Port Discovery
np probe                              # Auto-select active Ethernet NIC and listen 60s for LLDP/CDP
np probe --iface "Ethernet" -d 45     # Listen 45s on specific interface
np probe --pcap capture.pcap          # Decode LLDP/CDP frames from an offline PCAP file
np probe --demo                       # Display synthetic Cisco IOS-XE & Arista EOS switch neighbors

# 5. Multi-Vendor SSH Fleet Manager
np ssh                                # Open interactive SSH inventory & fleet operations console
np ssh --host 192.168.1.1 --user admin --vendor cisco_ios

# 6. 7-Phase Automated Site Audit & Interactive HTML Topology Map
np audit                              # Auto-detect local subnet, trace to 1.1.1.1, export MD & HTML
np audit 192.168.80.0/24 8.8.8.8      # Audit specific subnet & WAN target
```

---

## 2. Installation, Setup & Upgrading

### Windows 10 / 11 (PowerShell)
Run the automated setup script in PowerShell:
```powershell
powershell -ExecutionPolicy Bypass -File .\setup_windows.ps1
```
- Compiles the standalone `netpulse.exe` binary (`bin\netpulse.exe`).
- Copies `netpulse.exe` and `np.exe` to `$env:USERPROFILE\.local\bin` and registers it in your User `PATH`.
- Optionally installs Wireshark and Npcap (skip with `-SkipWireshark`) for live Layer-2 LLDP/CDP packet capture.
- **No external `mtr` installation is required on Windows**: `NetPulse-Go` uses Windows' built-in `tracert.exe` and `ping.exe` utilities automatically.

### Linux (Debian/Ubuntu, Fedora/RHEL, Arch, openSUSE, Alpine)
```bash
chmod +x setup_linux.sh && ./setup_linux.sh
```
- Installs `golang`, `mtr-tiny` (or `mtr`), `tcpdump`, and `libcap2-bin`.
- Grants non-root raw socket capabilities (`cap_net_raw,cap_net_admin+ep`) to `netpulse`, `mtr-packet`, and `tcpdump`.
- Installs `netpulse` and `np` to `~/.local/bin` and `/usr/local/bin`.

### macOS (Intel & Apple Silicon)
```bash
chmod +x setup_macos.sh && ./setup_macos.sh
```
- Installs `go` and `mtr` via Homebrew, configures SUID permissions on `mtr-packet` and `/dev/bpf*` capture access, and installs `netpulse` / `np`.

---

## 3. Interactive Console Navigation (TUI Menu)

Running `netpulse` (or `np`) with no arguments opens the interactive console:

```text
╔══════════════════════════════════════════════════════════════════╗
║    NetPulse: Cross-Platform Network Engineering Toolkit (Go)     ║
║         Standalone High-Speed Diagnostics & Discovery            ║
╚══════════════════════════════════════════════════════════════════╝

Main Menu:
  1) MTR Route Telemetry & Live Event Monitor (Continuous / Snapshot)
  2) DNS Benchmark & Global Resolver Speed Ranking
  3) High-Speed Subnet Scanner & MAC OUI Resolution
  4) Switch Discovery (Passive LLDP/CDP Network Probe)
  5) SSH Multi-Vendor Switch & Router CLI Runner
  6) Full Automated Site Audit (WAN, DNS, LAN, Rogue DHCP, VoIP & HTML Map) [★ Recommended]
  7) Exit
```

---

## 4. Module-by-Module Operations Guide

### 4.1 MTR Route Telemetry & Live Event Monitor (`netpulse mtr`)

`NetPulse-Go` provides three MTR operating modes (accessible via Option `1` in the TUI or `netpulse mtr` on the CLI):
1. **Continuous Live Telemetry Dashboard (Default)**:
   - Streams hop-by-hop packet loss, sent/received counts, current/average/min/max RTT, RFC 3550 jitter, and 7-sample Unicode latency trend sparklines (`▂▃▄▅▆▇█`).
   - **Dual-Rate First-Mile Polling**: Automatically identifies local NAT gateways (`[GW]`, RFC 1918 / RFC 6598) and the first public ISP handoff router (`[ISP]`), polling them every **1.0s** while polling deep WAN hops every **4.0s** (default).
   - **Windows Native Hybrid Engine**: On Windows, Phase 1 streams `tracert.exe -d -h 30 -w 900` so hops populate live as each TTL replies; Phase 2 dispatches concurrent `ping.exe` workers (automatically falling back to TTL-limited `ping.exe -i <TTL>` probes for carrier hops that block direct echo requests) and re-verifies route topology every 5 cycles.
2. **Quick Snapshot Report (`--snapshot`)**:
   - Executes a fixed number of probe cycles (default `3`), prints a color-coded hop table, and runs the Automated Expert Diagnostics Engine.
3. **Simulation Demo (`--demo` / `--simulate`)**:
   - Runs an 18-cycle synthetic session demonstrating a local Wi-Fi spike (Cycle 4), a BGP route flap on Hop 4 (Cycle 6), a packet drop (Cycle 8), and a WAN transit spike (Cycle 10).

#### Live Dashboard Hotkeys
While the Continuous MTR Dashboard is running, press any of these single keys (no `Enter` required):
- **`p`**: **Pin / Minimize to Background**: Detaches the live dashboard to the background and returns to the menu. Telemetry, packet loss, jitter sparklines, and route flaps continue updating in real-time in the background!
- **`Ctrl+C`**: Displays options: `[p] Pin to background | [q] Stop & exit | [c] Continue running` (default `p`).
- **`q`**: Stop monitoring and print the **Executive Audit Summary & Automated Root-Cause Advisories**.
- **`b`** (or `m`): Toggle the audible terminal alert bell (`\a`) on/off for latency spikes and packet drops.
- **`s`**: Save an immediate timestamped Markdown snapshot report (`netpulse_mtr_events_<target>_<timestamp>.md`) without stopping the monitor.
- **`c`**: Clear the live anomaly and route-flap event feed.

#### CLI Flags for `netpulse mtr`
| Flag | Description | Default |
| :--- | :--- | :--- |
| `<target>` | Target IP address or hostname | `1.1.1.1` |
| `-c`, `--cycles <N>` | Number of probe cycles (`0` = run until `'q'` pressed) | `0` (continuous) / `3` (snapshot) |
| `-i`, `--interval <sec>` | Seconds between WAN probe cycles | `4.0` |
| `-b`, `--bell` | Enable audible terminal bell on anomalies | `false` |
| `--snapshot`, `--report` | Run static snapshot trace instead of live TUI | `false` |
| `--demo`, `--simulate` | Run 18-cycle synthetic anomaly simulation | `false` |
| `-o`, `--output <file.md>` | Export final telemetry and diagnostics to Markdown | None |
| `--json <file.json>` | Export structured telemetry and events to JSON | None |

---

### 4.2 DNS Resolver Auto-Detection & Speed Benchmark (`netpulse dns`)

Automatically interrogates the host operating system network stack to detect active DNS resolvers, distinguishes DHCP lease assignments from static overrides, and benchmarks them alongside 8 major public anycast resolvers (`Cloudflare`, `Google`, `Quad9`, `Cisco OpenDNS`).

```powershell
netpulse dns
netpulse dns example.com
```

- **Host DNS Configuration Inspection**: Displays Assignment Mode (`DHCP Leased` vs `Statically Assigned`), active network interface, DHCP server IP, default gateway, and search domains.
- **Local & Public Resolver Parity**: Benchmarks local DHCP/router resolvers directly alongside global Anycast resolvers without duplicate rows if the host is already configured with an Anycast resolver ("unless one and the same").
- **Clear Role / Source Badges**: Badges each resolver in the ranking table with `★ Host Active (DHCP)`, `★ Host Active (Static)`, `★ Host Active & Cloudflare Primary`, or `Public Benchmark`.
- **Executive Benchmark Summary & DNS Tuning Advisory**: Quantifies whether local host DNS cache is outperforming public Anycast (and by what percentage) or how much latency would be saved by migrating to the fastest public Anycast resolver.
- **Markdown Export to PWD**: Optionally exports `netpulse_dns_benchmark_<domain>_<timestamp>.md` to the current working directory, printing the full absolute path upon generation.

---

### 4.3 High-Speed Subnet Scanner & MAC OUI Profiler (`netpulse scan`)

Performs a concurrent sweep (60 worker goroutines) across a `/24` subnet, harvesting MAC addresses from the OS ARP table and fingerprinting open TCP ports (`21`, `22`, `23`, `53`, `80`, `139`, `443`, `445`, `554`, `3389`, `6379`, `8080`).

```powershell
netpulse scan
netpulse scan 192.168.80.0/24
```
- Classifies each host's **Role** (`Gateway / Firewall`, `Windows Workstation (RDP)`, `NAS / File Server`, `IP Camera / NVR`, `Database Server`, `Linux / Network Appliance`) and **Risk Rating** (`HIGH`, `MEDIUM`, `LOW`).
- Automatically detects randomized private mobile MAC addresses (`Randomized Private MAC (iOS/Android/Win)`).

---

### 4.4 Switch Discovery: Passive LLDP & CDP Probe (`netpulse probe`)

Passively listens on your physical Ethernet interface for **IEEE 802.1AB LLDP** (`EtherType 0x88cc`) and **Cisco CDP** (`01:00:0c:cc:cc:cc`) announcements sent by enterprise switches every 30–60 seconds.

```powershell
netpulse probe                        # Auto-detect Ethernet NIC and listen 60s
netpulse probe --list                 # List all local network interfaces
netpulse probe -i "Ethernet" -d 60    # Listen 60s on "Ethernet"
netpulse probe --pcap capture.pcap    # Decode switch neighbors from a saved PCAP
netpulse probe --demo                 # Run built-in Cisco IOS-XE & Arista EOS demo
```
**Extracted Switch Details**:
- Switch Hostname (`System Name`) & Management IP
- Exact Physical Port (`GigabitEthernet1/0/24`, `Ethernet1/1`) & Port Description
- Native / Access VLAN ID (`PVID`)
- Switch Hardware Model, OS Version, Capabilities, and Link Speed/Duplex

---

### 4.5 Multi-Vendor SSH Fleet Manager (`netpulse ssh`)

Provides both an interactive SSH fleet management console and direct CLI execution across network appliances.

```powershell
# Launch interactive SSH Fleet Manager console
netpulse ssh

# Direct CLI execution against a single switch/router
netpulse ssh --host 192.168.1.1 --user admin --pass secret --vendor cisco_ios
```
- **Interactive SSH Console Options**:
  - `1) Quick Connect (Ad-Hoc SSH Session)`
  - `2) Connect to Saved Inventory Host`
  - `3) List Saved Hosts & Groups`
  - `4) Quick-Add Host to Inventory` (`~/.netpulse-ssh/hosts.yaml`)
  - `5) Execute Batch Command Across Group / Fleet`
  - `6) Import Hosts from CSV File`
  - `7) Manage Encrypted Password Vault (AES-256-GCM)` (`~/.netpulse-ssh/vault.enc`)
  - `8) Run Vendor Simulation Demo` (`cisco_ios`, `juniper_junos`, `arista_eos`, `fortinet`, `linux`)
- **Pinning & Detaching SSH Sessions**:
  - Press **`Ctrl+P`** (or **`Ctrl+]`**) anytime inside an interactive SSH shell to pin the session to the background.
  - The connection remains alive and authenticated.
  - Switch between multiple SSH sessions or check MTR status without disconnecting.
  - Resume the session anytime via option `[0]` or by pressing `'p'` in any menu.

---

### 4.6 7-Phase Full Site Audit & HTML Topology Map (`netpulse audit`)

Executes a complete end-to-end site assessment in a single command:
```powershell
netpulse audit
netpulse audit 192.168.80.0/24 1.1.1.1
```
**The 7 Automated Phases**:
1. **Phase 1 — LAN Subnet Discovery**: High-speed host sweep, MAC OUI lookup, and exposed port risk profiling.
2. **Phase 2 — DHCP & Rogue Server Detection**: Verifies authorized gateway DHCP vs. unauthorized rogue DHCP responders.
3. **Phase 3 — Multicast & Broadcast Discovery**: Probes `mDNS` (`5353`), `SSDP/UPnP` (`1900`), and `NetBIOS` (`137`).
4. **Phase 4 — WAN MTR Path Analysis**: Traces the outbound route to `1.1.1.1` (using `RunWindowsTracert` on Windows or `mtr` on Unix).
5. **Phase 5 — DNS Resolver Speed Benchmark**: Compares active system DNS against top public resolvers.
6. **Phase 6 — VoIP SIP & RTP Call Quality Simulation**: Tests SIP (`UDP/5060`) and simulates G.711u RTP audio to estimate jitter and MOS ($1.0\text{–}4.5$).
7. **Phase 7 — Scorecard & Interactive HTML Topology Map**: Computes an overall site health score (`0–100`, Grade `A`–`F`) and writes both `netpulse_site_audit_<timestamp>.md` and an interactive browser-viewable `netpulse_topology_map_<timestamp>.html`.

---

## 5. Field Technician Troubleshooting Workflows

### Workflow 1: Distinguishing Real WAN Packet Loss from Router ICMP Rate-Limiting
1. Run `netpulse mtr 1.1.1.1 -c 10` (or press `'q'` after 10+ cycles in continuous mode).
2. Inspect the **Hop-by-Hop Final Telemetry Table** from the **bottom hop up**:
   - **Case A (Benign Control-Plane Rate Limiting)**: Hop 5 shows `40%` loss, but Hop 6 through the destination (Hop 10) show `0.0%` loss. `NetPulse-Go` will badge this `[INFO] Control-Plane ICMP Rate-Limiting` — **no customer traffic is being dropped**.
   - **Case B (True Cascading Data-Plane Loss)**: Loss begins at Hop 4 (`15%`) and persists on every subsequent hop down to the destination (`12%`). `NetPulse-Go` will badge this `[CRITICAL] Cascading Data-Plane Packet Loss Starting at Hop 4`.
   - **Case C (Local Wi-Fi / Cable Fault)**: Hop 1 (`[GW]`) shows spikes (`[LOCAL_SPIKE]`) or packet loss that cascades to all downstream hops. Check local Wi-Fi signal or Ethernet cabling before contacting the ISP.

### Workflow 2: Tracing an Unlabeled Wall Jack to a Switch Port & VLAN
1. Plug your laptop's Ethernet port into the wall jack.
2. Run `netpulse probe` (or select Option `4` from the main menu).
3. Wait up to 30–60 seconds for the switch to transmit its periodic LLDP or CDP multicast frame.
4. Read the discovered `Switch Hostname`, `Port ID` (e.g., `GigabitEthernet1/0/14`), `VLAN`, and `Management IP`.

---

## 6. Report Exports & File Artifacts

> [!NOTE]
> **PWD Destination Rule**: All reports and session logs are automatically saved to the **Current Working Directory (PWD)** from which `netpulse` was executed. The tool explicitly advises technicians with the full absolute path whenever an artifact or session log is saved.

| Module | Generated File Pattern | Format |
| :--- | :--- | :--- |
| **DNS Benchmark** | `netpulse_dns_benchmark_<domain>_<timestamp>.md` | Host Config + Speed Ranking + Tuning Advisory |
| **MTR Snapshot** | `netpulse_mtr_report_<target>_<timestamp>.md` | Markdown Table + Root-Cause Advisories |
| **MTR Continuous (`'s'` hotkey / export prompt)** | `netpulse_mtr_events_<target>_<timestamp>.md` | Markdown Table + Event Log + Advisories |
| **Switch Discovery Report** | `netpulse_switch_report_<timestamp>.md` | Discovered LLDP/CDP Neighbors & Port Mapping |
| **Subnet Scanner Report** | `subnet_scan_report.md` | Active Devices + Open Ports + Risk Ratings |
| **Site Audit Scorecard** | `site_audit_report.md` | Executive Health Scorecard + Findings |
| **SSH Session Logs** | `./NetPulse_Session_Logs/<host>_<timestamp>.txt` | Clean Printable Plain-Text Transcript |

---

## 7. Troubleshooting & FAQ

- **Q: Does `netpulse mtr` on Windows require installing a third-party `mtr` package?**  
  **A:** No. On Windows, `NetPulse-Go` automatically uses Windows' built-in `C:\Windows\System32\tracert.exe` and `ping.exe` (plus Win32 `iphlpapi.dll` for TTL-expired RTT measurement) with zero external dependencies and no Administrator privileges required.
- **Q: Why does Hop 2 (e.g., `172.29.x.x` or `10.x.x.x`) work in `NetPulse-Go` when direct `ping` in CMD times out?**  
  **A:** Many ISP CMTS / carrier internal routers block direct unicast ICMP Echo Requests (`ping <hopIP>`) but reply to TTL-expired transit packets. `NetPulse-Go` automatically detects this and probes those hops using `ping.exe -n 1 -w 1000 -i <HopTTL> <TargetIP>`.
- **Q: Why does `netpulse probe` on Windows say no packet capture driver found?**  
  **A:** Live Layer-2 Ethernet frame sniffing on Windows requires the **Npcap** driver (`winget install Insecure.Npcap` or run `.\setup_windows.ps1`). Offline PCAP analysis (`netpulse probe --pcap <file.pcap>`) and `--demo` mode work without Npcap.
