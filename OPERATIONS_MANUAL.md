# NetPulse Operations Manual

**Edition:** Native Go Edition (`v1.1.1`)  
**Platforms:** Linux · macOS (Intel & Apple Silicon) · Windows (PowerShell 5.1 & Core 7+)  
**Repository:** `NetPulse` (<https://github.com/kip003/NetPulse>)

---

## Table of Contents

1. [System Overview & Architecture](#1-system-overview--architecture)
2. [Installation, Privileges, Upgrades & Versioning](#2-installation-privileges-upgrades--versioning)
3. [Interactive Console, Navigation & Background Session Pinning](#3-interactive-console-navigation--background-session-pinning)
4. [SSH Fleet Manager & Multi-Device Operations](#4-ssh-fleet-manager--multi-device-operations)
5. [Continuous MTR Telemetry & Diagnostics](#5-continuous-mtr-telemetry--diagnostics)
6. [Switch Discovery, DNS, LAN/Security & Unified Site Audits](#6-switch-discovery-dns-lansecurity--unified-site-audits)
7. [CLI Command & Flag Reference Matrix](#7-cli-command--flag-reference-matrix)
8. [Automation, JSON Output & Report Management](#8-automation-json-output--report-management)
9. [Troubleshooting, Security Hygiene & Maintenance Runbook](#9-troubleshooting-security-hygiene--maintenance-runbook)

---

## 1. System Overview & Architecture

**NetPulse** is a standalone, cross-platform CLI and interactive terminal toolkit for network diagnostics, continuous MTR telemetry, Layer-2 switch discovery, DNS benchmarking, LAN security auditing, and SSH fleet management.

### Key Architectural Characteristics

| Capability | Operational Benefit |
| :--- | :--- |
| **Native Go Binary** | Compiles to a single self-contained binary with zero Python or Docker runtime dependencies. |
| **Direct Host Access** | Runs directly on the host OS for low-level ICMP probing, raw socket/PCAP capture (`LLDP`/`CDP`), and interactive SSH PTY sessions. |
| **Cross-Platform Parity** | Supports Linux, macOS (Intel & Apple Silicon), and Windows with OS-native console I/O and privilege handling. |
| **Dual Operating Modes** | Full menu-driven interactive TUI (`netpulse`) plus scriptable non-interactive subcommands with `--json` and `-o/--output` flags. |
| **Built-In Task Multiplexer** | Pin active MTR monitors or SSH shells to the background and switch between them live without leaving NetPulse. |

### Component Layout

| Path | Role |
| :--- | :--- |
| `cmd/netpulse/` | Main CLI entry point, interactive menus, flag parsing, and build-time version metadata |
| `internal/netutil/` | Target validation, filename sanitization, IP range & gateway helpers |
| `internal/termui/` | Cross-platform ANSI/color handling (`--no-color`, `NO_COLOR`), rune-safe formatting, console I/O |
| `pkg/ssh/` | SSH fleet inventory, interactive PTY terminal, multi-device script runner, AES-256-GCM vault, TOFU `known_hosts` |
| `pkg/mtr/` | Continuous MTR telemetry engine, 1.0s first-mile gateway probe, sparklines, root-cause advisories |
| `pkg/switchprobe/` | Live LLDP/CDP sniffer (Linux `AF_PACKET`, macOS BPF/`tcpdump`, Windows Npcap) and PCAP/PCAPNG analyzer |
| `pkg/dns/` | Host-configured (DHCP/static) + global Anycast DNS latency benchmark and spoof/hijack detector |
| `pkg/scanner/` | Concurrent subnet sweep (auto-capped at `/20`), offline IEEE OUI vendor fingerprinting, hostname/role detection |
| `pkg/lanservices/` | LAN infrastructure auditor (NTP RFC 5905, DNS, NetBIOS/WINS, AD, SMB, SSH, Web) |
| `pkg/dhcp/` | Cross-platform DHCP lease parser & Active Directory DNS SRV Domain Controller discovery |
| `pkg/audit/` | Concurrent Unified Site Audit scorecard and Client Security Port/Banner auditor |
| `pkg/netmap/` | Local Network Topology & Security Map exporter (Markdown & JSON) |
| `pkg/session/` | Background session registry, live status bar ticker, and task switcher |
| `pkg/asn/` | Pure DNS-based ASN & BGP organization lookup (Team Cymru) with caching |

### System Requirements

| Platform | Requirements |
| :--- | :--- |
| **Linux** | Go `1.26+` (to build from source), `mtr` / `tcpdump` (optional), `cap_net_raw,cap_net_admin+ep` for non-root raw sockets |
| **macOS** | Go `1.26+` (to build from source), Homebrew or MacPorts (`mtr`, `tcpdump`), SUID `mtr-packet`, ad-hoc `codesign` |
| **Windows** | Go `1.26+` (to build from source), PowerShell 5.1+ / Core 7+, `winget`, **Npcap** (for live LLDP/CDP sniffing) |

---

## 2. Installation, Privileges, Upgrades & Versioning

### Automated Installation

Each platform includes an automated installer that scans for legacy Python or older Go installations, preserves user configs (`~/.netpulse-ssh/`), installs OS dependencies, compiles the Go binary with embedded version metadata, and registers `netpulse` (and the `np` alias) in `PATH`:

| Platform | Install Command | Uninstall Command |
| :--- | :--- | :--- |
| **macOS (Intel & Apple Silicon)** | `chmod +x setup_macos.sh && ./setup_macos.sh` | `chmod +x uninstall_macos.sh && ./uninstall_macos.sh` |
| **Linux (Debian/Ubuntu/RHEL/Arch/Alpine/SUSE)** | `chmod +x setup_linux.sh && ./setup_linux.sh` | `chmod +x uninstall_linux.sh && ./uninstall_linux.sh` |
| **Universal POSIX (Auto-detect Linux/macOS)** | `chmod +x setup.sh && ./setup.sh` | `chmod +x uninstall.sh && ./uninstall.sh` |
| **Windows (PowerShell)** | `powershell -ExecutionPolicy Bypass -File .\setup_windows.ps1` | `powershell -ExecutionPolicy Bypass -File .\uninstall_windows.ps1` |

### Platform Privileges

| Platform | Privilege Mechanism | Purpose |
| :--- | :--- | :--- |
| **Linux** | `sudo setcap cap_net_raw,cap_net_admin+ep $(which netpulse)` | Enables non-root ICMP probes and `AF_PACKET` LLDP/CDP sniffing |
| **macOS** | SUID on `mtr-packet` + `codesign -s - -f` on binary | Enables ICMP probing and satisfies macOS AMFI signature checks |
| **Windows** | Administrator PowerShell + Npcap driver | Required for raw packet capture (`netpulse switch` live sniffing) |

### Upgrades

To upgrade to a newer release, re-run the platform setup script directly (no manual uninstall required). The installer automatically detects existing versions, preserves `~/.netpulse-ssh/` (`inventory.yaml`, `vault.enc`, `known_hosts`), removes stale binaries, rebuilds with the new version/timestamp, and reinstalls.

### Versioning & Build Metadata

NetPulse maintains a single source of truth for semantic versioning:

- Root [`VERSION`](VERSION) file (currently `1.1.1`) synchronized with `Version` in `cmd/netpulse/main.go` (enforced by `TestVersionMatchesRootVersionFile`).
- `Makefile` and all three setup scripts read `VERSION` (only overriding if checked out on an exact Git tag) and inject `main.Version`, `main.Commit`, and `main.BuildDate` at compile time via `-ldflags`.
- Verify the active build anytime with:

```bash
netpulse --version
# Example output:
# NetPulse 1.1.1 (Native Go Edition | commit=ca6584b | built=2026-11-25T18:12:08Z)
```

> [!IMPORTANT]
> Both `netpulse --version` and the interactive console banner display the version and UTC `built=` timestamp, allowing immediate verification that an upgrade or rebuild is active.

---

## 3. Interactive Console, Navigation & Background Session Pinning

### Launching the Console

Run `netpulse` (or the `np` alias) with no arguments to open the Main Menu:

```text
NetPulse Network Diagnostic Suite
Version: 1.1.1 (Native Go Edition | commit=ca6584b | built=2026-11-25T18:12:08Z)

Main Menu
1) NetPulse SSH: Fleet Session Manager & Multi-Device Deployment
2) Run Continuous MTR Hop Diagnostics & Real-Time Telemetry
3) Run Switch Discovery & Topology Mapping (LLDP/CDP, Network Map)
4) Run DNS Benchmark & Propagation Check
5) Local Subnet Scanner, LAN Services & Security Audit
6) Run Unified Site Audit & Executive Health Scorecard (All-In-One)
7) Exit
```

### Global Flags

- `--no-color`: Disables all ANSI color escape sequences (also automatically honored when the `NO_COLOR` environment variable is set or when stdout is redirected to a non-TTY pipe/file).

### Background Session Pinning & Task Switcher

NetPulse lets you minimize long-running MTR monitors or active SSH shells into the background and switch between them without losing state:

| Context | Action / Hotkey | Behavior |
| :--- | :--- | :--- |
| **Continuous MTR** | `p` | Instantly pins the MTR monitor to the background; telemetry keeps tracking loss, jitter, and route flaps. |
| **Continuous MTR** | `Ctrl+C` | Opens the interrupt menu: `[p] Pin to background \| [q] Stop & exit \| [c] Continue`. |
| **Interactive SSH** | `Ctrl+]` | Pins the SSH session to the background (`Ctrl+P` remains free for remote shell history navigation). Remote output buffers cleanly while detached so it never corrupts menus. |
| **Any Menu** | `0` or `p` | Opens the **Pinned Background Sessions & Task Switcher** to resume or terminate background tasks. |

> [!TIP]
> When one or more sessions are pinned, a live **Status Bar Ticker** renders automatically at the top of every menu showing real-time target latency, packet loss %, route flap count, and uptime.

---

## 4. SSH Fleet Manager & Multi-Device Operations

Launch via Main Menu Option `1` or `netpulse ssh`.

### Interactive SSH Menu (10 Options)

| Option | Function | Operational Details |
| :--- | :--- | :--- |
| **1) List Known Equipment & Connect** | Select a device by `#`, ID, Name, or IP to open an interactive PTY shell. | Automatically pulls credentials from the unlocked vault or prompts with masked input (`*`). |
| **2) Quick Add Single Host / Device** | Add a new router, switch, firewall, or server to `~/.netpulse-ssh/inventory.yaml`. | Stores host, port, username, device type, tags/groups, and legacy compatibility flags. |
| **3) Edit or Delete Saved Device** | Modify device metadata or remove decommissioned equipment from inventory. | Keeps inventory clean without hand-editing YAML. |
| **4) Import / Export CSV** | Bulk-import or export saved equipment lists in CSV format. | Prompts `[K]eep` or `[O]verwrite` on IP conflicts during import. |
| **5) SSH Protocol Diagnostics** | Probes target SSH algorithms and tunes legacy compatibility settings. | Useful for older network gear requiring legacy KEX/cipher suites. |
| **6) View Captured Session Logs** | Browse transcripts stored in `./NetPulse_Session_Logs/` (current working directory). | Every interactive session automatically logs to `<host>_<timestamp>.txt`. |
| **7) Manage Encrypted Password Vault** | Initialize, unlock, lock, add/update credentials, or erase `~/.netpulse-ssh/vault.enc`. | Encrypted with **AES-256-GCM** and **PBKDF2-HMAC-SHA256**. Passwords are **never** written to `inventory.yaml`. |
| **8) Run Script (.txt / Paste) Across Sessions** | Execute multi-line command scripts across multiple selected devices concurrently. | Accepts a `.txt` script path or pasted commands. Supports device selection expressions: numbers/ranges (`1-3,5`), device types, and tag filters using `and` / `or` logic. |
| **9) Manage Trusted SSH Host Keys** | View or remove trusted host fingerprints in `~/.netpulse-ssh/known_hosts`. | Enforces **Trust-On-First-Use (TOFU)** host key verification to guard against MITM attacks. |
| **10) Back to Main Menu** | Cleanly returns to the Main Menu. | Also accepts `q` or `back`. |

### Non-Interactive SSH Subcommands

```bash
netpulse ssh list [--json]                                         # Dump saved device inventory
netpulse ssh connect <host|name>                                   # Jump straight into an interactive shell
netpulse ssh exec <target|all> [-t <sec>] [--json] <cmd...>        # Run a command across one or all devices
netpulse ssh known-hosts [list | remove <host>] [--json]           # Inspect or rotate TOFU host keys
```

### Interactive Session Controls

- **Background / Pin:** Press `Ctrl+]` to detach and keep the SSH session alive in the background.
- **Clean Exit:** Type `exit` (or `logout`) in the remote shell. NetPulse automatically restores terminal mode, saves the session log to `./NetPulse_Session_Logs/`, and returns cleanly to the SSH menu.

---

## 5. Continuous MTR Telemetry & Diagnostics

Launch via Main Menu Option `2`, `netpulse mtr [target]`, or shorthand `netpulse <target>`.

### MTR Submenu Options

1. **Continuous MTR Telemetry Monitor (Real-Time Live Dashboard)** — Default 4.0s WAN hop cycle paired with a **1.0s fast-polling probe** on the local gateway and first-mile ISP handoff (`--gw-interval`).
2. **Quick MTR Snapshot Trace (Single Scan)** — Fast fixed-cycle trace (`--snapshot -c 3`).
3. **Simulated Continuous Telemetry Demo** — Showcases route flaps, latency spikes, and advisories offline (`--demo`).
4. **Exit to Main Menu**.

### Live Dashboard Hotkeys

| Hotkey | Action |
| :--- | :--- |
| `p` | Instantly pin the MTR monitor to the background |
| `Ctrl+C` | Open interrupt prompt: `[p] Pin \| [q] Stop & exit \| [c] Continue` |
| `q` | Stop monitoring and print the Executive Audit Summary |
| `b` | Mute / unmute audio alert bell on anomalies |
| `s` | Immediately export a Markdown telemetry snapshot to PWD |
| `c` | Clear the live anomaly & route flap event feed |

### Automated Expert Advisories & ASN Enrichment

When anomalies occur or upon exiting, NetPulse evaluates hop-by-hop telemetry and emits actionable advisories (including Junior Engineer Guidance):

- **Double-NAT / RFC 6598 CGNAT:** Flags chained private/carrier NAT hops before public transit.
- **ICMP Rate-Limiting vs. Cascading Loss:** Distinguishes benign intermediate router ICMP throttling from genuine downstream packet loss.
- **Bufferbloat & Latency Spikes:** Identifies sudden RTT/jitter surges under load.
- **LAN Degradation & First-Mile Faults:** Isolates local gateway/Wi-Fi/ISP-handoff drops via the 1.0s fast probe.
- **BGP / Route Flapping & Destination Unreachable:** Tracks per-hop IP path changes and resolves ASN/Organization names via pure DNS (Team Cymru) with caching.

---

## 6. Switch Discovery, DNS, LAN/Security & Unified Site Audits

### 6.1 Layer-2 Switch Discovery & Topology Mapping (`netpulse switch`, `netpulse netmap`)

| Mode | Command / Usage | Notes |
| :--- | :--- | :--- |
| **Live LLDP/CDP Capture** | `netpulse switch 35` | Listens for 35s on physical Ethernet (`AF_PACKET`/`tcpdump` on Linux, BPF/`tcpdump` on macOS, Npcap on Windows). |
| **PCAP / PCAPNG Analysis** | `netpulse switch --pcap capture.pcapng -o switch.md` | Offline ingestion of switch discovery captures. |
| **Multi-Vendor Demo** | `netpulse switch --demo [all\|cisco\|fortinet\|meraki\|netgear]` | Demonstrates multi-vendor LLDP/CDP parsing. |
| **Topology & Security Map** | `netpulse netmap [cidr] -o topology.md` | Combines discovery and LAN scan into a Markdown or `--json` map. |

### 6.2 DNS Benchmark & Hijack Audit (`netpulse dns`)

```bash
netpulse dns google.com
netpulse dns example.com -t MX -p 5 -o dns_report.md
```

- Automatically detects the host's active **DHCP or statically assigned DNS resolvers** and benchmarks them alongside global Anycast resolvers (Cloudflare, Google, Quad9, etc.).
- Explicitly flags the host's configured DNS servers in the comparison table and detects DNS hijacking or response discrepancies.

### 6.3 Subnet Scanner, LAN Services, DHCP/AD & Client Security (`netpulse subnet`, `lanservices`, `dhcp`, `security`)

- **Subnet Scanner (`netpulse subnet [cidr]`):** Auto-detects the active local interface CIDR (safely capped at `/20` / 4,096 hosts), runs a concurrent sweep with offline IEEE OUI vendor fingerprinting, hostname resolution, and device role classification. Supports `-o/--output`, `-a/--append`, and `--json`.
- **LAN Infrastructure Services (`netpulse lanservices [ip] [--ntp]`):** Audits NTP (RFC 5905), DNS, NetBIOS/WINS, Active Directory, SMB, SSH, and Web services.
- **DHCP & Active Directory (`netpulse dhcp [--ad <domain>] [--demo]`):** Parses local DHCP leases and queries Active Directory DNS SRV records for Domain Controllers.
- **Client Security Audit (`netpulse security [ip|cidr] [--demo]`):** Scans and grabs banners for high-risk exposed services (Telnet, RDP, VNC, Redis, Databases, SMB).

### 6.4 Unified Site Audit & Executive Health Scorecard (`netpulse audit`)

```bash
netpulse audit
netpulse audit 1.1.1.1 192.168.1.0/24 -o site_audit.md
netpulse audit --demo
```

Runs concurrent **WAN (MTR) + DNS + LAN** diagnostics and compiles an **Executive Health Scorecard** (Letter Grade & Score out of 100 with itemized deductions), automatically saved to `site_audit_report.md` in the current working directory (unless `-o` or `--json` is specified).

---

## 7. CLI Command & Flag Reference Matrix

| Command | Purpose | Supported Flags |
| :--- | :--- | :--- |
| `netpulse` | Launch interactive Main Menu | `--no-color` |
| `netpulse --version` / `-v` | Show version, commit, and UTC build date | — |
| `netpulse --help` / `-h` | Show CLI usage reference | — |
| `netpulse ssh` | Open interactive SSH Fleet Manager | — |
| `netpulse ssh list` | List saved SSH inventory | `--json` |
| `netpulse ssh connect <host\|name>` | Open interactive SSH shell to device | — |
| `netpulse ssh exec <target\|all> <cmd...>` | Run non-interactive command across target(s) | `-t <sec>`, `--json` |
| `netpulse ssh known-hosts [list \| remove <host>]` | List or remove TOFU SSH host keys | `--json` |
| `netpulse mtr [target]` / `netpulse <target>` | Continuous MTR telemetry or snapshot trace | `--snapshot`, `-c <cycles>`, `-i <sec>`, `--gw-interval <sec>`, `-b`, `-o <file>`, `--json`, `--demo` |
| `netpulse switch [timeout_sec]` | Live LLDP/CDP capture or PCAP analysis | `--pcap <file>`, `--demo [vendor]`, `-o <file>`, `--json` |
| `netpulse dns [domain]` | Benchmark host + public DNS resolvers | `-t/--type <A\|AAAA\|MX\|TXT>`, `-p/--probes <N>`, `-o <file>`, `--json` |
| `netpulse subnet [cidr]` | Concurrent subnet discovery & OUI scan | `-o/--output <file>`, `-a/--append`, `--json` |
| `netpulse lanservices [ip]` | Audit LAN infrastructure services | `--ntp`, `--json` |
| `netpulse dhcp` | Inspect DHCP leases & AD Domain Controllers | `--ad <domain>`, `--demo`, `--json` |
| `netpulse security [ip\|cidr]` | Client Security Port & Banner Audit | `--demo`, `--json` |
| `netpulse netmap [cidr]` | Generate Network Topology & Security Map | `-o/--output <file>`, `--json` |
| `netpulse audit [target] [cidr]` | Unified Site Audit & Executive Scorecard | `-o/--output <file>`, `--demo`, `--json` |

---

## 8. Automation, JSON Output & Report Management

### Report & Configuration File Paths

| Artifact | Location | Notes |
| :--- | :--- | :--- |
| **Exported Reports (`.md` / `.json`)** | Current Working Directory (`PWD`) | Relative `-o` paths resolve from `PWD`; NetPulse prints the exact saved path on export. |
| **SSH Session Transcripts** | `./NetPulse_Session_Logs/` (in `PWD`) | Auto-named `<host>_<timestamp>.txt`. |
| **SSH Device Inventory** | `~/.netpulse-ssh/inventory.yaml` | Plaintext YAML metadata; **never** stores passwords. |
| **Encrypted Password Vault** | `~/.netpulse-ssh/vault.enc` | AES-256-GCM + PBKDF2-HMAC-SHA256 encrypted credentials. |
| **Trusted SSH Host Keys** | `~/.netpulse-ssh/known_hosts` | Trust-On-First-Use (TOFU) host key database. |

### Scripting & JSON Pipeline Examples

```bash
#!/usr/bin/env bash
set -euo pipefail

# Disable ANSI colors for clean log/CI output
export NO_COLOR=1

# 1. Automated DNS benchmark to JSON
netpulse dns example.com -t A -p 3 --json > dns_bench.json

# 2. Fleet-wide uptime check across all saved SSH devices
netpulse ssh exec all -t 10 --json "uptime" > fleet_uptime.json

# 3. Subnet sweep + Network Topology Map in PWD
netpulse subnet 192.168.1.0/24 -o subnet_scan.md
netpulse netmap 192.168.1.0/24 --json > topology.json

# 4. Full Unified Site Audit (JSON to stdout, no default markdown overwrite)
netpulse audit 1.1.1.1 192.168.1.0/24 --json > site_audit.json

# Inspect JSON output with jq
jq '.scorecard | {grade, total_score}' site_audit.json
```

---

## 9. Troubleshooting, Security Hygiene & Maintenance Runbook

### Common Issues & Resolutions

| Symptom / Error | Root Cause | Resolution |
| :--- | :--- | :--- |
| **macOS exit code `137` (`SIGKILL`)** immediately after rebuilding/copying `netpulse` | macOS AMFI rejects modified unsigned Mach-O binaries | Run `codesign -s - -f ~/.local/bin/netpulse` (automated in `setup_macos.sh`). |
| **Linux `permission denied`** during ICMP MTR or live LLDP/CDP sniffing | Missing raw socket Linux capabilities | Re-run `./setup_linux.sh` or apply `sudo setcap cap_net_raw,cap_net_admin+ep $(which netpulse)`. |
| **Windows live switch sniffing fails** | Npcap driver not installed or non-Admin shell | Install **Npcap** (via `setup_windows.ps1` / `winget`) and run PowerShell as Administrator. |
| **Windows PowerShell script parse error** | `.ps1` file edited without UTF-8 BOM or with non-ASCII/LF bytes | Ensure all `.ps1` files use UTF-8 with BOM (`EF BB BF`), pure CRLF (`\r\n`), and 7-bit ASCII (verified by `TestWindowsScriptsEncoding`). |
| **SSH `host key mismatch` warning** | Remote device was rebuilt or re-keyed | Verify the new fingerprint out-of-band, then run `netpulse ssh known-hosts remove <host>`. |
| **Forgotten Vault Master Password** | AES-256-GCM vault cannot be recovered without the master password | Open `netpulse ssh` → Option `7` → **Erase Vault** (deletes `vault.enc` only; preserves `inventory.yaml`). |

### Security Hygiene

- **Protect `~/.netpulse-ssh/`:** Keep directory permissions restricted (`chmod 700 ~/.netpulse-ssh`) and back up `inventory.yaml` and `vault.enc` securely.
- **Strong Master Password:** Use a unique passphrase (8+ characters with letters, numbers, and symbols; dictionary/repeating patterns are rejected by `ValidateMasterPassword`).
- **Lock Vault on Exit:** NetPulse automatically locks the in-memory vault on normal exit (`Option 7` in Main Menu).
- **Review `known_hosts`:** Never blindly remove a host key on mismatch without confirming a legitimate device replacement or OS reinstall.

### Developer Release & Verification Runbook

Before shipping any update to `NetPulse`:

1. **Bump Version (Two Synced Locations):** Update the root [`VERSION`](VERSION) file and `Version` in `cmd/netpulse/main.go`.
2. **Validate Code, Scripts & Version Sync:**
   ```bash
   make vet
   make test-short
   ```
   Confirms `go vet`, race-enabled unit tests, `TestVersionMatchesRootVersionFile`, and `TestWindowsScriptsEncoding` all pass.
3. **Cross-Compile All Release Binaries:**
   ```bash
   make build
   make build-all
   ```
4. **Verify Embedded Version & Timestamp:**
   ```bash
   ./bin/netpulse --version
   ```
