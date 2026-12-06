# NetPulse: Cross-Platform Network Engineering Toolkit

An open-source, native Go network diagnostics, continuous MTR telemetry, switch discovery, security audit, and SSH fleet management toolkit for Linux, macOS, and Windows.

---

## ⚡ Automated Cross-Platform Setup

NetPulse includes automated setup and uninstaller scripts that configure required network tools (`mtr`, `tcpdump`, `Wireshark`/`Npcap`), configure capture permissions, compile the standalone native Go binary (`netpulse`), and register the `netpulse` CLI and `np` alias in your PATH:

```powershell
# Windows (PowerShell with winget):
powershell -ExecutionPolicy Bypass -File .\setup_windows.ps1
# Uninstall / Purge on Windows:
powershell -ExecutionPolicy Bypass -File .\uninstall_windows.ps1
```

```bash
# Linux (Debian, Ubuntu, Fedora, RHEL, Arch, Alpine, openSUSE):
chmod +x setup_linux.sh && ./setup_linux.sh

# macOS (Intel & Apple Silicon via Homebrew / MacPorts):
chmod +x setup_macos.sh && ./setup_macos.sh

# Universal POSIX installer (Auto-detects Linux vs macOS):
chmod +x setup.sh && ./setup.sh

# Uninstall / Purge on Linux or macOS:
chmod +x uninstall.sh && ./uninstall.sh
```

---

## 🚀 Quick Start

> [!TIP]
> For in-depth workflows, troubleshooting scenarios, and maintenance runbooks, see the [NetPulse User's Guide](USER_GUIDE.md) and [NetPulse Operations Manual](OPERATIONS_MANUAL.md).
> Official Repository: <https://github.com/kip003/NetPulse>

You can launch the interactive console anywhere from your terminal:

```bash
netpulse
```

Or execute individual diagnostic engines directly from the CLI:

```bash
# 1. NetPulse SSH Fleet Manager (Option 1)
netpulse ssh                                   # Interactive fleet console, CSV import/export, AES-256-GCM vault, multi-host script runner
                                               # Enforces Trust-On-First-Use (TOFU) host key verification (~/.netpulse-ssh/known_hosts)

# 2. MTR Diagnostics & Continuous Telemetry (Option 2)
netpulse mtr 1.1.1.1                           # Real-time continuous dashboard (default 4.0s WAN interval, 1.0s gateway probe)
netpulse mtr 1.1.1.1 -i 4.0 -b -o report.md    # Custom interval, audio bell, and Markdown report export
netpulse mtr 1.1.1.1 --snapshot -c 3           # Quick static snapshot trace
netpulse mtr --demo                            # Simulated route flap & latency spike demonstration
netpulse 1.1.1.1                               # Shorthand for continuous MTR to destination
# Hotkeys while running continuous MTR:
#   'p'       : Pin / minimize to background (telemetry keeps tracking in background)
#   Ctrl+C    : Prompts [p] Pin to background | [q] Stop & exit | [c] Continue
#   'q'       : Stop and render executive summary audit report
#   'b'       : Mute / unmute audio alert bell
#   's'       : Export snapshot Markdown report immediately
#   'c'       : Clear anomaly event log feed

# 3. Switch Discovery (LLDP/CDP) & Topology Mapping (Option 3)
netpulse switch 35                             # Live LLDP/CDP frame capture (Linux AF_PACKET/tcpdump, macOS tcpdump/BPF, Windows Npcap)
netpulse switch --pcap samples/switch_discovery_demo.pcap -o switch.md
netpulse switch --demo [vendor]                # Multi-vendor demo (all, cisco, fortinet, meraki, netgear)
netpulse netmap [cidr] -o topology.md          # Generate Local Network Topology & Security Map (.md or --json)

# 4. DNS Benchmark & Resolver Ranking (Option 4)
netpulse dns google.com                        # Benchmark host (DHCP/Static) & global Anycast resolvers
netpulse dns example.com -t MX -p 5 -o dns.md  # Custom record type (A, AAAA, MX, TXT, CNAME), probe count & Markdown export

# 5. Subnet Scanner, LAN Services, DHCP/AD & Client Security Audit (Option 5)
netpulse subnet                                # Auto-detects active local interface CIDR (capped safely at /20 / 4096 hosts)
netpulse subnet 192.168.1.0/24 -o scan.md      # Explicit subnet sweep with Markdown or JSON (--json / .json) export
netpulse lanservices [target_ip] [--ntp]       # Probe NTP (RFC 5905), DNS, NetBIOS/WINS, AD, SMB, SSH & Web services
netpulse dhcp [--ad corp.example.com] [--demo] # Inspect local DHCP leases & query Active Directory DNS SRV records
netpulse security [ip|cidr] [--demo]           # Client Security Port & Service Banner Audit (Telnet, RDP, VNC, Redis, DBs, SMB)

# 6. Unified Full-Stack Site Audit & Executive Scorecard (Option 6)
netpulse audit                                 # Concurrent WAN + DNS + LAN audit with executive scorecard (site_audit_report.md)
netpulse audit 1.1.1.1 192.168.1.0/24 -o audit.md
netpulse audit --demo                          # Simulated executive site audit
```

---

### 📌 Pinned Background Tasks & CLI Session Switcher

NetPulse includes a built-in CLI session manager and task switcher so you can minimize long-running jobs to the background and jump between them without exiting:

- **Pin Continuous MTR**: Press `'p'` or `Ctrl+C` (select `p`) during an active MTR trace. The monitor keeps tracking packet loss, jitter sparklines, and route flaps in the background.
- **Pin Interactive SSH**: Press `Ctrl+]` in an active SSH shell (`Ctrl+P` stays free for remote shell history navigation). Remote output is routed strictly to the session buffer while detached so it never corrupts menus.
- **Live Status Bar Ticker**: Pinned tasks render a live ANSI status ticker at the top of NetPulse menus showing real-time latency, packet loss %, route flap count, and uptime.
- **Session Switcher**: Press `'p'` or select option `[0]` in menus to open the Pinned Session Manager to resume or terminate background tasks.

---

## 📦 Project Structure

```
NetPulse/
├── cmd/
│   └── netpulse/              # Interactive CLI console & subcommand entry point (main.go)
├── internal/
│   ├── netutil/               # Target validation, filename sanitization, IP range & gateway helpers
│   └── termui/                # ANSI stripping, rune-safe truncation/padding & cross-platform console I/O
├── pkg/
│   ├── asn/                   # Pure DNS-based ASN & BGP organization resolver (with timeouts & negative caching)
│   ├── audit/                 # Concurrent Site Audit scorecard & Client Security Port/Banner auditor
│   ├── dhcp/                  # Cross-platform DHCP lease parser & native DNS SRV Active Directory DC discovery
│   ├── dns/                   # Multi-resolver DNS latency & Anycast speed benchmark
│   ├── lanservices/           # LAN infrastructure services auditor (NTP, DNS, WINS/NetBIOS, AD, SMB, Web)
│   ├── models/                # Core device & saved-session data models
│   ├── mtr/                   # Continuous MTR telemetry, sparklines, first-mile monitor & root-cause diagnostics
│   ├── netmap/                # Local Network Topology & Security Map exporter (Markdown & JSON)
│   ├── scanner/               # Concurrent subnet scanner, multi-protocol hostname resolver & offline IEEE OUI engine
│   ├── session/               # Background pinned task manager & live status bar
│   ├── ssh/                   # Interactive SSH fleet manager, TOFU host-key policy, AES-256-GCM vault & redacting logger
│   └── switchprobe/           # Raw Ethernet/VLAN/SLL LLDP & CDP dissector (Linux, macOS, Windows & PCAP/PCAPNG)
├── samples/                   # Multi-vendor sample PCAP capture for offline switch discovery testing
├── Makefile                   # Common build, cross-compile, vet, test & coverage targets
├── setup.sh / uninstall.sh    # Universal POSIX installer & uninstaller wrapper
├── setup_linux.sh / uninstall_linux.sh
├── setup_macos.sh / uninstall_macos.sh
├── setup_windows.ps1 / uninstall_windows.ps1
├── ARCHITECTURE.md            # Technical architecture blueprint & system design
├── README_USER_GUIDE.md       # Comprehensive User Guide & Operations Manual
├── README_SETUP.md            # Cross-platform installation, privilege & dependency guide
├── README_FYI.md              # Bare-metal packet capture & native architecture documentation
├── README_CSV_IMPORT.md       # Host CSV formatting & bulk ingestion guide
└── test_modules_test.go       # Integration & Windows PowerShell script encoding test suite
```

---

## 🏷️ Offline-First MAC OUI Resolution

NetPulse resolves hardware manufacturers entirely offline with zero third-party web API dependencies:
1. **Curated Built-In Enterprise OUI Table**: Sub-millisecond matching for major networking, virtualization, server, VoIP, printer, camera, and IoT vendors.
2. **Host System IEEE OUI Database**: Automatically loads installed OS OUI tables (`/usr/share/nmap/nmap-mac-prefixes`, `/usr/share/arp-scan/ieee-oui.txt`, `/usr/share/ieee-data/oui.txt`) when available.
3. **IEEE 802 LAA Bit Detection**: Immediately identifies randomized privacy MACs (iOS, Android, Windows) and virtual bridge MACs.

---

## 📊 Report Export Capabilities

Diagnostic modules support exporting clean, ANSI-free Markdown and/or structured JSON reports via `-o` / `--output`:
- **MTR Telemetry & Snapshots**: `netpulse mtr <target> --snapshot -o report.md` (and interactive `s` snapshot export)
- **Switch Discovery**: `netpulse switch --pcap <file> -o switch.md`
- **Network Topology Map**: `netpulse netmap [cidr] -o topology.md` or `--json -o topology.json`
- **DNS Benchmark**: `netpulse dns <domain> -o dns_report.md`
- **Subnet Scanner**: `netpulse subnet [cidr] -o scan.md` (with `-a`/`--append` or `--json`)
- **Unified Site Audit**: `netpulse audit [target] [cidr] -o site_audit_report.md`

---

## 🛠️ Development & Verification

```bash
make vet         # Run go vet across all packages
make test-short  # Run fast offline unit & race tests (no external network required)
make test        # Run full test suite with -race (including live DNS/MTR checks)
make cover       # Show per-package test coverage summary
make build-all   # Cross-compile binaries for macOS, Linux, and Windows
```
