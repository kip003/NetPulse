# NetPulse User Guide & Comprehensive Operations Manual

Welcome to **NetPulse**, the unified cross-platform network engineering and diagnostics toolkit designed for network engineers, sysadmins, field network technicians, and MSP netops.

---

## Table of Contents
1. [Overview & Quick Start](#1-overview--quick-start)
2. [Automated System Setup](#2-automated-system-setup)
3. [Interactive Console Navigation](#3-interactive-console-navigation)
4. [Module Operations & Demonstration Guide](#4-module-operations--demonstration-guide)
   - [Core 1: NetPulse SSH Fleet Manager](#core-1-netpulse-ssh-fleet-manager)
   - [Core 2: MTR Telemetry, ASN Diagnostics & Root-Cause Advisories](#core-2-mtr-telemetry-asn-diagnostics--root-cause-advisories)
   - [Core 3: Switch Discovery & Topology Mapping (LLDP/CDP)](#core-3-switch-discovery--topology-mapping-lldpcdp)
   - [Core 4: DNS Benchmark & Public Anycast Speed Ranking](#core-4-dns-benchmark--public-anycast-speed-ranking)
   - [Core 5: Subnet Scanner, Dynamic CIDR Detection & Security Audit](#core-5-subnet-scanner-dynamic-cidr-detection--security-audit)
   - [Core 6: Unified Site Audit & Executive Scorecard](#core-6-unified-site-audit--executive-scorecard)
5. [Demo Features: Current Capabilities vs. Future Roadmap](#5-demo-features-current-capabilities-vs-future-roadmap)
6. [Field Testing Workflows](#6-field-testing-workflows)
7. [Reporting & Telemetry Formats](#7-reporting--telemetry-formats)

---

## 1. Overview & Quick Start

NetPulse unifies all aspects of local, wide-area, telephony, and infrastructure diagnostics into a zero-dependency architecture.

Launch the full interactive console anytime by running:
```bash
netpulse
# or using the shortened alias:
np
```

Or trigger direct subcommands (works with either `netpulse` or `np`):
```bash
np <target>           # Directly run MTR snapshot on target IP/FQDN
np mtr                # MTR hop telemetry & continuous monitoring
np switch             # LLDP/CDP passive probe & SSH discovery
np dns                # Benchmark DNS latency across public resolvers
np ad                 # Discover local DHCP and Active Directory DCs
np lan                # Scan local infrastructure (NTP, DNS, WINS, SNMP)
np security           # Audit subnet security exposures
np scan               # High-speed subnet sweep & MAC vendor resolution
np map                # Render full ASCII & Mermaid topology map
np audit              # 5-phase executive health scorecard
np ssh                # SSH fleet manager, ad-hoc terminal, & batch executor
```

---

## 2. Automated System Setup

NetPulse includes automated setup scripts across all supported operating systems. These scripts scan for legacy versions, install system networking packages, configure non-root packet capture permissions (`cap_net_raw`, `cap_net_admin`, or `/dev/bpf*`), compile the standalone native Go binary, and create global `netpulse` and `np` launchers.

### Windows (PowerShell with winget)
```powershell
powershell -ExecutionPolicy Bypass -File .\setup_windows.ps1
```
*Verifies Go compiler, installs Wireshark, Npcap, compiles `bin\netpulse.exe`, and registers `netpulse` and `np` in your persistent User PATH (`$env:USERPROFILE\.local\bin`).*

### Linux (Debian, Ubuntu, Fedora, RHEL, Arch, Alpine, openSUSE)
```bash
chmod +x setup_linux.sh && ./setup_linux.sh
```
*Configures `mtr-packet`, `tcpdump`, `libcap2-bin`, compiles native Go binary with `cap_net_raw,cap_net_admin` capabilities, and registers `~/.local/bin/netpulse` and `/usr/local/bin/netpulse`.*

### macOS (Intel & Apple Silicon via Homebrew)
```bash
chmod +x setup_macos.sh && ./setup_macos.sh
```
*Configures SUID on `mtr-packet`, ensures read/write permissions on `/dev/bpf*`, compiles Go binary, and installs `~/.local/bin/netpulse` and `/usr/local/bin/netpulse`.*

### Clean Uninstaller & Fresh Reinstall Utility
To inspect, purge, or perform a 100% clean reinstall from scratch:
- **Universal Entry Point (Linux/macOS):**
  ```bash
  ./uninstall.sh
  ```
  *Scans for existing versions and prompts whether you want to **(1) Completely Remove / Purge** or **(2) Clean Reinstall** (preserving logs and configurations by default).*
- **Windows (PowerShell):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\uninstall_windows.ps1
  ```
- **Direct Reinstall Flags:**
  - `./setup_linux.sh --fresh` (or `./uninstall.sh -r`)
  - `powershell -ExecutionPolicy Bypass -File .\setup_windows.ps1 -FreshInstall`

---

## 3. Interactive Console Navigation

Upon launching `netpulse` (or `np`), you are greeted with the streamlined master navigation menu:
```text
  ╔════════════════════════════════════════════════════════════════╗
  ║    NetPulse: Cross-Platform Network Engineering Toolkit        ║
  ╚════════════════════════════════════════════════════════════════╝
    
Main Menu:
  1) NetPulse SSH: Fleet Session Manager & Multi-Device Deployment
  2) Run Continuous MTR Hop Diagnostics & Real-Time Telemetry
  3) Run Switch Discovery & Topology Mapping (LLDP/CDP, Network Map)
  4) Run DNS Benchmark & Propagation Check
  5) Local Subnet Scanner, LAN Services & Security Audit
  6) Run Unified Site Audit & Executive Health Scorecard (All-In-One)
  7) Exit
```

---

## 4. Module Operations & Demonstration Guide

### Core 1: NetPulse SSH Fleet Manager
- **What it does:** Cross-platform multi-device SSH orchestration console tailored for network hardware fleets (FortiGates, Cisco switches, Linux servers).
- **Features:**
  - **Masked Password Entry:** Automatically suppresses terminal local echo and masks keystrokes with asterisks (`*`) across macOS, Linux, and Windows, preventing plaintext password shoulder-surfing.
  - **Quick Connect:** Jump into an unsaved host directly on the fly.
  - **Quick Add:** Save new devices with custom groups, categories, and tags.
  - **Batch Command Execution:** Run commands or configuration scripts across an entire group in parallel worker threads.
  - **Strict Printable Logging:** Automatically saves every session to `~/NetPulse_Session_Logs/HOSTNAME_TIME_DATE.txt`, stripping ANSI escape sequences and non-printable bytes.
  - **Legacy Protocol Negotiation:** Configures Diffie-Hellman SHA1, CBC ciphers, and `ssh-rsa` host keys for older hardware.
  - **CSV Equipment Ingestion:** Import devices via CSV with automatic column mapping (see [README_CSV_IMPORT.md](README_CSV_IMPORT.md)).

---

### Core 2: MTR Telemetry, ASN Diagnostics & Root-Cause Advisories
- **What it does:** Measures hop-by-hop round-trip latency, jitter, and packet loss using ICMP/UDP probes. Automatically resolves Autonomous System Numbers (ASN) and BGP organization names for every internet hop via DNS queries (no third-party API keys required).
- **Features:**
  - **4.0s Default Probe Interval:** Defaults to 4.0 seconds between probe cycles to prevent transit router control-plane ICMP rate-limiting from triggering false packet loss indicators.
  - **Trailing Duplicate Target Pruning:** Automatically eliminates spurious duplicate target hop lines caused by last-mile routing returns.
  - **Continuous Real-Time Monitor:** Live ANSI dashboard with rolling sparklines, RFC 3550 jitter calculations, and audible bell alerting (`\a`) on route flaps or latency spikes.
  - **Automated Expert Diagnostics:** Built-in heuristics detect Double-NAT / CGNAT topologies, bufferbloat, cascading loss, and ICMP rate limiting, providing plain-English technician advisories.
- **Demo Mode:** `netpulse mtr --demo` demonstrates synthetic route change events, congestion spikes, and export capabilities.

---

### Core 3: Switch Discovery & Topology Mapping (LLDP/CDP)
- **What it does:** Identifies the physical switch, chassis model, remote port, VLAN, and management IP connecting your device to the local area network.
- **Features:**
  - **Passive Multicast Frame Sniffer:** Puts the selected Ethernet NIC into raw capture state to sniff incoming IEEE 802.1AB LLDP (EtherType `0x88CC`) and Cisco CDP multicast frames without interrupting existing sessions.
  - **Hardware Support:** Verified identification for **Cisco SG300 switches**, showing the exact connected port (e.g. `Port 1 (gi1 - GigabitEthernet)`), switch hostname, and VLAN tag.
  - **Topology Mapping:** Generates ready-to-render **Mermaid.js** diagrams and ASCII hierarchy trees illustrating gateways, switches, access points, and endpoints.
  - **Early Exit:** Immediately exits capture mode and displays results upon receiving beacon frames.

---

### Core 4: DNS Benchmark & Public Anycast Speed Ranking
- **What it does:** Tests DNS query resolution latency across major public resolvers and your local gateway DNS.
- **Features:**
  - Parallel multi-probe benchmarking against Cloudflare (`1.1.1.1`, `1.0.0.1`), Google (`8.8.8.8`, `8.8.4.4`), Quad9 (`9.9.9.9`, `149.112.112.112`), and Cisco OpenDNS (`208.67.222.222`, `208.67.220.220`).
  - Speed ranking table comparing local gateway resolver latency against global Anycast parity.
  - Highlights caching performance and flags resolution discrepancies.

---

### Core 5: Subnet Scanner, Dynamic CIDR Detection & Security Audit
- **What it does:** High-speed concurrent local network sweep and security exposure audit.
- **Features:**
  - **Dynamic Subnet CIDR Auto-Detection:** Automatically discovers the host's active LAN interface and exact subnet mask (e.g. `192.168.80.0/23`), eliminating the need to guess or hardcode `/24` subnets.
  - **Fast Concurrent Sweep:** Multi-threaded ping and port sweep with sub-second turnaround.
  - **Offline MAC Vendor Cache:** Resolves hardware MAC addresses against the local offline IEEE database (35,000+ vendors in `mac.cache`) and flags randomized private MACs (LAA bit).
  - **Security Exposure Assessment:** Probes for open administrative ports (RDP 3389, unencrypted HTTP 80, SMB 445, Telnet 23, VNC 5900) and outputs risk-scored remediation punch lists.

---

### Core 6: Unified Site Audit & Executive Scorecard
- **What it does:** One-click comprehensive audit executing all diagnostic engines sequentially:
  - Phase 1: Gateway & WAN telemetry.
  - Phase 2: DNS Anycast benchmarks.
  - Phase 3: Subnet security exposure scan.
  - Phase 4: Topology & switch neighbor mapping.
- **Features:** Generates an executive letter-grade scorecard (A through F, total score out of 100) with an actionable engineering punch list and markdown export.

---

## 5. Demo Features: Current Capabilities vs. Future Roadmap

NetPulse modules include dedicated demonstration modes (`--demo` or `--simulate`). The table below outlines what each demo currently shows and the planned roadmap for when full active hardware probing or mobile support is implemented:

| Module / Feature | What the Command Demonstrates Today | Future Implementation Roadmap |
| :--- | :--- | :--- |
| **MTR Simulation** (`netpulse mtr --demo`) | Demonstrates live terminal telemetry refresh, 4.0s probe pacing, route flap detection, latency spike deviation calculation, audio bell alerting, and Markdown report generation using synthetic hop data. | Will integrate background persistent daemon monitoring, mobile push notifications, and automated traceroute comparisons across cellular vs. Wi-Fi links on iOS/Android. |
| **Switch Discovery** (`netpulse switch 5`) | Sniffs live LLDP/CDP frames on physical interfaces, parses switch chassis, hostnames (e.g. Cisco SG300), and connected port numbers (`Port 1 (gi1)`). | Future releases will introduce active SNMP v2c/v3 crawling (RFC 802.1AB LLDP-MIB), RESTCONF / eAPI automated session querying, and auto-mapping of switch stacks. |
| **DNS Benchmark** (`netpulse dns google.com`) | Benchmarks resolution against Anycast resolvers (1.1.1.1, 8.8.8.8, 9.9.9.9, OpenDNS) and compares against the active local gateway resolver. | Will include active DNSSEC validation testing, DoH / DoT encrypted DNS support, and split-horizon internal vs. external DNS mismatch detection. |
| **Subnet Scanner & Security** (`netpulse subnet`) | Auto-detects local subnet CIDR (e.g. `/23`), executes high-speed IP sweep, checks high-risk exposed ports (RDP, SMB, HTTP), and resolves vendors via `mac.cache`. | Will add mDNS/Bonjour service resolution, SSDP/UPnP discovery, and passive OS fingerprinting via TCP window size and TTL analysis. |
| **Unified Site Audit** (`netpulse audit`) | Executes WAN MTR, Anycast DNS, LAN asset scan, and risk deduction matrix into an executive letter-grade scorecard. | Will render interactive HTML5/SVG canvas topology maps with drag-and-drop node organization and real-time link utilization heatmaps. |
| **SSH Fleet Manager** (`netpulse ssh`) | Connects to remote fleets with `*` masked credentials, legacy cipher negotiation, and clean session logging to disk. | Will add automated public key deployment, jump-host / bastion tunneling, and interactive multi-pane terminal multiplexing. |

---

## 6. Field Testing Workflows

### Scenario A: Identifying Switch Port & VLAN at a Wall Jack
1. Connect technician laptop via Ethernet patch cable.
2. Run `netpulse`.
3. Select `2) Run Switch Discovery (LLDP/CDP)`.
4. Choose `1) Network Probe Mode (Passive LLDP/CDP Sniffer)`.
5. Select your Ethernet adapter and confirm capture mode.
6. Within 30–60 seconds, NetPulse decodes the switch broadcast:
   - Switch Name: `SW-ACCESS-FL3`
   - Switch Port: `GigabitEthernet1/0/18`
   - Native VLAN: `100 (Voice / Corporate)`
   - Switch Mgmt IP: `10.10.10.254`
7. Export report to Markdown as proof of port provisioning.

### Scenario B: Performing an Executive Site Health Audit
1. Run `netpulse audit <client-gateway-ip>` (e.g., `netpulse audit 192.168.1.1`).
2. NetPulse sequentially probes WAN hops, DNS resolvers, open security ports, switch neighbors, and local gateway infrastructure.
3. Review the terminal scorecard and deliver the generated `netpulse_site_audit_<ip>_<timestamp>.md` to the client.

> [!NOTE]
> **Troubleshooting Reference — VoIP & SIP Telephony Forensics:**
> NetPulse focuses specifically on transport-layer network diagnostics (MTR route tracing, packet loss, DNS performance, and switch port discovery). If an audit reveals network health is normal but voice calls experience protocol errors, registration drops, or audio bleed, use the dedicated companion suite **VoIPTool-GO** (`vt`) for deep packet inspection of SIP signaling (RFC 3261), RTP jitter/loss (RFC 3550), and PBX port collisions.

### Scenario C: Deploying Batch Configuration Across Remote Firewalls
1. Run `netpulse ssh`.
2. Select `1) Quick Connect` for an immediate terminal, or `7) Import Equipment / Sessions from CSV` to load your fleet.
3. Select `5) Deploy Configuration Script / Command Across Fleet`.
4. Choose target category (e.g. `fortigates`), enter commands (e.g. `config system ntp; set server "pool.ntp.org"; end`), and enter credentials once.
5. All individual outputs are stored in `~/NetPulse_Session_Logs/HOSTNAME_TIME_DATE.txt`.

---

## 7. Reporting & Telemetry Formats

All reports generated by NetPulse follow strict standardized conventions:
- **Session Logs:** Saved to `~/NetPulse_Session_Logs/HOSTNAME_TIME_DATE.txt` (or Windows `C:\Users\<user>\NetPulse_Session_Logs`). All ANSI escape sequences and non-printable characters are stripped clean.
- **Markdown Reports:** Output formatted with GitHub-flavored markdown tables, callout alerts (`[!NOTE]`, `[!WARNING]`), and Mermaid diagrams.
- **JSON Telemetry:** Clean, structured JSON schemas for automated ingestion into monitoring dashboards or ticketing systems.
