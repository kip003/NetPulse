# NetPulse User's Guide

**Version:** `v1.1.1` (Native Go Edition)  
**Platforms:** Linux · macOS (Intel & Apple Silicon) · Windows (PowerShell 5.1 & Core 7+)

Welcome to the **NetPulse User's Guide**. This guide walks through every feature in NetPulse, explains **what it is used for** in day-to-day network troubleshooting and administration, and shows **how to use it** from both the interactive menu and direct CLI commands.

> [!TIP]
> Looking for installation scripts, privilege setup (`setcap`, SUID, Npcap), JSON/CI pipelines, or maintenance runbooks? See [`OPERATIONS_MANUAL.md`](OPERATIONS_MANUAL.md).

---

## Table of Contents

1. [Interactive Console & Background Session Pinning](#1-interactive-console--background-session-pinning)
2. [SSH Fleet Manager, Vault, TOFU Known Hosts & Multi-Device Script Runner](#2-ssh-fleet-manager-vault-tofu-known-hosts--multi-device-script-runner)
3. [Continuous MTR Telemetry & Snapshot Diagnostics](#3-continuous-mtr-telemetry--snapshot-diagnostics)
4. [Layer-2 Switch Discovery (LLDP/CDP & PCAP) & Network Topology Map](#4-layer-2-switch-discovery-lldpcdp--pcap--network-topology-map)
5. [DNS Benchmark & Hijack / Propagation Check](#5-dns-benchmark--hijack--propagation-check)
6. [Local Subnet Scanner & IEEE OUI Hardware Fingerprinting](#6-local-subnet-scanner--ieee-oui-hardware-fingerprinting)
7. [LAN Services, DHCP/Active Directory & Client Security Audits](#7-lan-services-dhcpactive-directory--client-security-audits)
8. [Unified Site Audit & Executive Health Scorecard](#8-unified-site-audit--executive-health-scorecard)
9. [Quick Scenario Playbook ("Which Feature Should I Use?")](#9-quick-scenario-playbook-which-feature-should-i-use)

---

## 1. Interactive Console & Background Session Pinning

### What It Is Used For
The interactive console gives you a single, unified terminal workspace for every diagnostic tool in NetPulse. With **Background Session Pinning**, you can minimize a long-running MTR monitor or an active SSH session into the background, run another diagnostic (or open a second SSH session), and switch back whenever you want—without opening multiple terminal windows or losing telemetry.

### How to Use It

#### Launching the Console
```bash
netpulse                 # Launch the interactive Main Menu (or use the 'np' alias)
netpulse --no-color      # Disable ANSI colors (also honors NO_COLOR=1)
netpulse --version       # Check installed version, commit, and UTC build timestamp
```

#### Pinning & Switching Background Sessions
1. **Pin a Continuous MTR monitor:** While MTR is running, press `p` to pin immediately—or press `Ctrl+C` and select `p` from `[p] Pin to background | [q] Stop & exit | [c] Continue`. Telemetry keeps tracking packet loss, jitter, and route flaps in the background.
2. **Pin an interactive SSH shell:** Inside an active SSH session, press `Ctrl+]`. (`Ctrl+P` stays free for remote shell command-history navigation.) Remote output is buffered safely while detached so it never scrambles your menus.
3. **Monitor at a glance:** Whenever a session is pinned, a live **Status Bar Ticker** appears at the top of every menu displaying target latency, packet loss %, route flap count, and uptime.
4. **Resume or stop a pinned session:** Press `p` or choose option `0` from any menu to open the **Pinned Background Sessions & Task Switcher**.

---

## 2. SSH Fleet Manager, Vault, TOFU Known Hosts & Multi-Device Script Runner

### What It Is Used For
Manage your entire fleet of routers, switches, firewalls, and servers from one place:
- Keep a searchable inventory of equipment without storing plaintext passwords.
- Store credentials in a locally encrypted **AES-256-GCM + PBKDF2-HMAC-SHA256 Password Vault**.
- Protect against man-in-the-middle (MITM) spoofing with **Trust-On-First-Use (TOFU)** host key verification (`~/.netpulse-ssh/known_hosts`).
- Automatically log every interactive SSH session to `./NetPulse_Session_Logs/` in your current working directory for change-control and troubleshooting records.
- Push read-only health checks or configuration scripts across multiple devices at once using the **Multi-Device Script Runner**.

### How to Use It

#### Interactive Menu (`netpulse` → Option `1`, or `netpulse ssh`)
1. **List Known Equipment & Connect:** Pick a device by `#`, ID, Name, or IP to open an interactive shell. Credentials pull automatically from the unlocked vault (or prompt with `*` masking). Type `exit` to close cleanly, or press `Ctrl+]` to pin to the background.
2. **Quick Add Single Host / Device:** Save a new host, port, username, device type, tags/groups, and legacy compatibility settings to `~/.netpulse-ssh/inventory.yaml`.
3. **Edit or Delete Saved Inventory Device:** Update device details or remove retired equipment.
4. **Import / Export Equipment & Saved Sessions (CSV):** Bulk-load or back up device lists. On duplicate IPs during import, NetPulse prompts `[K]eep` or `[O]verwrite`.
5. **SSH Protocol Diagnostics & Legacy Compatibility Tuning:** Probe older network hardware to detect required legacy key-exchange/cipher suites.
6. **View Captured Session Logs:** Inspect transcripts automatically saved in `./NetPulse_Session_Logs/<host>_<timestamp>.txt`.
7. **Manage Encrypted Password Vault:** Initialize, unlock, lock, update credentials, or erase `~/.netpulse-ssh/vault.enc` (erasing deletes only the vault, preserving `inventory.yaml`).
8. **Run Script (.txt / Paste) Across Selected SSH Sessions:** Provide a `.txt` command file path or paste commands directly, then target devices using numbers/ranges (e.g., `1-3,5`), device types, or tag expressions (`and` / `or`).
9. **Manage Trusted SSH Host Keys (`known_hosts`):** List saved host fingerprints or remove a stale key after a legitimate device rebuild.
10. **Back to Main Menu:** Return to the Main Menu (`10`, `q`, or `back`).

#### Direct CLI Commands
```bash
netpulse ssh                                              # Open interactive SSH Fleet Manager
netpulse ssh list [--json]                                # Print saved device inventory
netpulse ssh connect <host|name>                          # Connect directly to a saved device
netpulse ssh exec <target|all> [-t 15] [--json] "uptime"  # Run a command across one or all devices
netpulse ssh known-hosts list [--json]                    # List trusted TOFU host keys
netpulse ssh known-hosts remove <host>                    # Remove a rotated/rebuilt host key
```

---

## 3. Continuous MTR Telemetry & Snapshot Diagnostics

### What It Is Used For
Diagnose intermittent packet loss, high jitter, Wi-Fi/gateway drops, ISP handoff congestion, Double-NAT/CGNAT, and BGP route flapping in real time. Unlike a basic `ping` or single `traceroute`, Continuous MTR combines a 4.0-second full-path hop sweep with a **1.0-second fast probe** on your local gateway and first-mile ISP handoff, enriches every hop with Team Cymru ASN/Organization info, and automatically diagnoses root causes with plain-English **Expert Advisories**.

### How to Use It

#### Interactive Menu (`netpulse` → Option `2`)
1. Choose **1) Continuous MTR Telemetry Monitor** for the live dashboard, **2) Quick MTR Snapshot Trace** for a fast fixed-cycle scan, or **3) Simulated Continuous Telemetry Demo** to preview route flaps and advisories offline.
2. Enter your target IP or hostname (default `1.1.1.1`) and optional polling interval.
3. When you exit (`q`), review the **Executive Audit Report** and **Automated Expert Advisories** (Double-NAT/CGNAT, ICMP rate-limiting vs. true cascading loss, bufferbloat/spikes, LAN degradation, route flaps), and optionally export a Markdown report to your current working directory.

#### Live Dashboard Hotkeys
| Key | Action |
| :--- | :--- |
| `p` | Instantly pin the MTR monitor to the background |
| `Ctrl+C` | Open prompt: `[p] Pin \| [q] Stop & exit \| [c] Continue` |
| `q` | Stop monitoring and display the Executive Audit Summary |
| `b` | Toggle audio alert bell on anomalies |
| `s` | Save a Markdown snapshot report immediately to PWD |
| `c` | Clear the live anomaly event feed |

#### Direct CLI Commands
```bash
netpulse 1.1.1.1                                    # Shorthand: continuous MTR to 1.1.1.1
netpulse mtr 8.8.8.8 -i 4.0 --gw-interval 1.0 -b   # Custom intervals + audio alert bell
netpulse mtr 1.1.1.1 --snapshot -c 3 -o mtr.md      # 3-cycle snapshot exported to Markdown
netpulse mtr 1.1.1.1 --snapshot --json              # Machine-readable JSON snapshot
netpulse mtr --demo                                 # Offline route-flap & spike simulation
```

---

## 4. Layer-2 Switch Discovery (LLDP/CDP & PCAP) & Network Topology Map

### What It Is Used For
Identify **which physical switch, port, VLAN, and management IP** a wall jack or patch cable is connected to—without needing switch login credentials—by passively listening for **LLDP** and **CDP** frames (Cisco, Fortinet, Meraki, Netgear, and standards-compliant switches). You can also analyze saved `.pcap` / `.pcapng` captures offline or generate a complete **Local Network Topology & Security Map**.

### How to Use It

#### Interactive Menu (`netpulse` → Option `3`)
1. **Sniff Live LLDP & CDP Frames:** Plug into the wired Ethernet drop and let NetPulse listen for switch advertisements (requires `setcap`/root on Linux, `tcpdump`/BPF on macOS, or Npcap + Admin PowerShell on Windows).
2. **Multi-Vendor Switch Discovery Demo:** Preview Cisco, Fortinet, Meraki, and Netgear LLDP/CDP parsing offline.
3. **Ingest & Analyze PCAP / PCAPNG File:** Point NetPulse at an existing Wireshark/tcpdump capture file to extract switch and port details.
4. **Generate Local Network Topology & Security Map:** Build a Markdown or JSON map of the local subnet and discovered infrastructure.

#### Direct CLI Commands
```bash
netpulse switch 35                                      # Sniff live LLDP/CDP frames for 35 seconds
netpulse switch --pcap capture.pcapng -o switch.md      # Parse a PCAP/PCAPNG capture & export Markdown
netpulse switch --demo cisco                            # Demo mode (all, cisco, fortinet, meraki, netgear)
netpulse netmap 192.168.1.0/24 -o topology.md           # Generate Network Topology & Security Map
```

---

## 5. DNS Benchmark & Hijack / Propagation Check

### What It Is Used For
Determine whether slow web browsing or intermittent resolution failures are caused by your ISP or local DHCP-assigned DNS servers, verify DNS record propagation (`A`, `AAAA`, `MX`, `TXT`), and detect **DNS hijacking or spoofing**. NetPulse automatically reads your host's active DHCP/static DNS resolvers and benchmarks them side-by-side against major global Anycast resolvers (Cloudflare, Google, Quad9, etc.).

### How to Use It

#### Interactive Menu (`netpulse` → Option `4`)
1. Select **Main Menu Option 4**.
2. Enter the domain to test (e.g., `google.com` or your company domain), record type, and probe count when prompted.
3. Review the ranked latency table—your host's active DHCP/static DNS servers are explicitly flagged so you can compare them directly against public resolvers—and optionally export a Markdown report to PWD.

#### Direct CLI Commands
```bash
netpulse dns google.com                                 # Benchmark host + public DNS resolvers (A record)
netpulse dns example.com -t MX -p 5 -o dns_bench.md     # 5 probes for MX records, saved to Markdown
netpulse dns example.com -t AAAA --json                 # JSON output for scripting
```

---

## 6. Local Subnet Scanner & IEEE OUI Hardware Fingerprinting

### What It Is Used For
Discover every active device on a local network segment during onboarding, inventory audits, or troubleshooting IP conflicts. NetPulse auto-detects your active interface CIDR (safely capped at `/20` / 4,096 hosts to prevent accidental oversized scans) and concurrently resolves each host's **IP address, MAC address, offline IEEE OUI hardware vendor, hostname, and inferred device role**.

### How to Use It

#### Interactive Menu (`netpulse` → Option `5` → Option `1`)
1. Select **Main Menu Option 5**, then **Option 1 (Run Concurrent Subnet Scan)**.
2. Press Enter to accept the auto-detected local CIDR, or type a custom subnet (e.g., `192.168.1.0/24`).
3. Review the discovered device table and optionally export to Markdown in PWD.

#### Direct CLI Commands
```bash
netpulse subnet                                         # Auto-detect & scan active local subnet
netpulse subnet 192.168.1.0/24 -o subnet_scan.md        # Scan explicit CIDR and export Markdown
netpulse subnet 192.168.1.0/24 -a -o master_scan.md     # Append results to an existing report
netpulse subnet 192.168.1.0/24 --json                   # Machine-readable JSON output
```

---

## 7. LAN Services, DHCP/Active Directory & Client Security Audits

### What It Is Used For
Inspect core internal network services and spot misconfigurations or risky exposed ports on the LAN:
- **LAN Infrastructure Services (`lanservices`):** Verify NTP time sync (RFC 5905), internal DNS, NetBIOS/WINS, Active Directory, SMB, SSH, and Web services.
- **DHCP & Active Directory Discovery (`dhcp`):** Inspect local DHCP leases (helpful for spotting rogue DHCP servers) and query AD DNS SRV records to locate Domain Controllers.
- **Client Security Port & Banner Audit (`security`):** Scan a host or subnet and grab banners for high-risk exposed services (**Telnet, RDP, VNC, Redis, Databases, SMB**).

### How to Use It

#### Interactive Menu (`netpulse` → Option `5` → Options `2`, `3`, `4`)
- **Option 2:** LAN Infrastructure Services Audit — enter a target IP or scan local infrastructure.
- **Option 3:** DHCP Lease & Active Directory Domain Controller Discovery — inspect leases and optionally enter an AD domain name.
- **Option 4:** Client Security Port & Banner Audit — enter a target IP or CIDR to check for exposed high-risk ports.

#### Direct CLI Commands
```bash
netpulse lanservices 192.168.1.1 --ntp --json           # Audit LAN services + RFC 5905 NTP check
netpulse dhcp --ad corp.example.com                     # Inspect DHCP leases & query AD SRV records
netpulse dhcp --demo                                    # Preview DHCP/AD audit offline
netpulse security 192.168.1.0/24 --json                 # Security port & banner audit across subnet
```

---

## 8. Unified Site Audit & Executive Health Scorecard

### What It Is Used For
Produce a single, client-ready or management-ready **Executive Health Scorecard** during site onboarding, quarterly health checks, or major incident handoffs. NetPulse runs **WAN (MTR) + DNS + LAN** diagnostics concurrently and calculates an overall **Letter Grade and Score out of 100** with itemized deductions explaining exactly what needs attention.

### How to Use It

#### Interactive Menu (`netpulse` → Option `6`)
1. Select **Main Menu Option 6 (Run Unified Site Audit & Executive Health Scorecard)**.
2. Confirm the WAN test target (default `1.1.1.1`) and local subnet CIDR (auto-detected).
3. Review the Executive Scorecard on screen. The full Markdown report is saved to `site_audit_report.md` in your current working directory (NetPulse displays the exact saved path).

#### Direct CLI Commands
```bash
netpulse audit                                          # Auto-detected full audit -> ./site_audit_report.md
netpulse audit 1.1.1.1 192.168.1.0/24 -o client_audit.md
netpulse audit --demo                                   # Simulated executive audit (does not overwrite default report)
netpulse audit 1.1.1.1 192.168.1.0/24 --json            # JSON output to stdout
```

---

## 9. Quick Scenario Playbook ("Which Feature Should I Use?")

| Field Symptom / Goal | Best Feature to Use | Quick Command |
| :--- | :--- | :--- |
| **"Zoom/VoIP keeps cutting out or lagging"** | Continuous MTR Telemetry (with 1.0s gateway probe & advisories) | `netpulse mtr 1.1.1.1 -b` |
| **"Which switch and port is this wall jack plugged into?"** | Layer-2 Switch Discovery (LLDP/CDP) | `netpulse switch 35` |
| **"Web pages take seconds to start loading — is it our DNS?"** | DNS Benchmark (Host DHCP/Static vs. Public Anycast) | `netpulse dns google.com` |
| **"What devices are currently on this subnet?"** | Local Subnet Scanner & OUI Fingerprinting | `netpulse subnet` |
| **"I need to run the same `show` commands on 10 switches"** | SSH Fleet Manager → Script Runner (Option `8`) or `ssh exec` | `netpulse ssh` (Option `8`) or `netpulse ssh exec all "uptime"` |
| **"I want to watch MTR while I SSH into the router to fix it"** | Background Session Pinning (`p` in MTR, `Ctrl+]` in SSH, `0` to switch) | `netpulse` → MTR (`p`) → SSH (`Ctrl+]`) |
| **"Are there exposed RDP, Telnet, or SMB ports on this LAN?"** | Client Security Port & Banner Audit | `netpulse security 192.168.1.0/24` |
| **"I need a full baseline health report for a client handoff"** | Unified Site Audit & Executive Health Scorecard | `netpulse audit` |
