# NetPulse-Go — Technical Architecture & Engineering Documentation

> [!NOTE]
> **Document Scope**: Comprehensive technical reference for **`NetPulse-Go`** (`netpulse` / `np`), covering package architecture, protocol dissectors, the cross-platform MTR engine (including the native Windows `tracert.exe` + `ping.exe` + `iphlpapi.dll` hybrid engine), cryptographic specifications, and diagnostic algorithms.
> - **Companion Document**: See [USER_GUIDE.md](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/USER_GUIDE.md) (and [README_USER_GUIDE.md](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/README_USER_GUIDE.md)) for CLI usage, interactive console navigation, and field technician workflows.

---

## Table of Contents
1. [Architectural Overview & Design Principles](#1-architectural-overview--design-principles)
2. [Repository & Package Topology](#2-repository--package-topology)
3. [Cross-Platform MTR Telemetry Engine (`pkg/mtr`)](#3-cross-platform-mtr-telemetry-engine-pkgmtr)
   - [3.1 Platform Probing Architecture (Unix `mtr` vs. Windows Native Engine)](#31-platform-probing-architecture-unix-mtr-vs-windows-native-engine)
   - [3.2 Windows Hybrid MTR Engine (`tracert.exe` + `ping.exe` + `iphlpapi.dll`)](#32-windows-hybrid-mtr-engine-tracertext--pingexe--iphlpapidll)
   - [3.3 Dual-Rate First-Mile Gateway Polling & Spike Correlation](#33-dual-rate-first-mile-gateway-polling--spike-correlation)
   - [3.4 Statistical Telemetry & RFC 3550 Jitter Mathematics](#34-statistical-telemetry--rfc-3550-jitter-mathematics)
   - [3.5 Automated Expert Diagnostic Rules Engine](#35-automated-expert-diagnostic-rules-engine)
   - [3.6 Windows Console Raw Input & ANSI Virtual Terminal Processing](#36-windows-console-raw-input--ansi-virtual-terminal-processing)
4. [BGP ASN & ISP Organization Resolver (`pkg/asn`)](#4-bgp-asn--isp-organization-resolver-pkgasn)
5. [DNS Resolver Auto-Detection & Benchmarking (`pkg/dns`)](#5-dns-resolver-auto-detection--benchmarking-pkgdns)
6. [Passive Layer-2 Switch Discovery (`pkg/switchprobe`)](#6-passive-layer-2-switch-discovery-pkgswitchprobe)
7. [Concurrent Subnet Scanner & MAC OUI Engine (`pkg/scanner`)](#7-concurrent-subnet-scanner--mac-oui-engine-pkgscanner)
8. [7-Phase Unified Site Audit & Interactive HTML Topology Map (`pkg/audit`)](#8-7-phase-unified-site-audit--interactive-html-topology-map-pkgaudit)
9. [SSH Fleet Manager & Cryptographic Vault (`pkg/ssh`)](#9-ssh-fleet-manager--cryptographic-vault-pkgssh)
10. [VoIP SIP/SDP/RTP Dissector (`pkg/voip`) & LAN Audits (`pkg/dhcp`, `pkg/lanservices`)](#10-voip-sipsdprtp-dissector-pkgvoip--lan-audits-pkgdhcp-pkglanservices)
11. [Build System, Automated Verification & Encoding Invariants](#11-build-system-automated-verification--encoding-invariants)

---

## 1. Architectural Overview & Design Principles

`NetPulse-Go` is a compiled, standalone network diagnostics and infrastructure discovery suite written in **Go 1.26+**. Unlike containerized tools that suffer from virtualized NAT layers and bridged vEthernet interfaces, `NetPulse-Go` executes directly on bare-metal Windows, Linux, and macOS hosts.

### Core Engineering Tenets
1. **Single-Binary Cross-Platform Execution**: Compiles to a single native binary (`netpulse` / `netpulse.exe`, aliased as `np` / `np.exe`) with zero runtime interpreter dependencies.
2. **Unprivileged Windows MTR Operation**: Recreates full continuous and snapshot MTR capabilities on Windows without requiring third-party Unix binaries or Administrator privileges by orchestrating Windows' built-in `tracert.exe` and `ping.exe` utilities alongside Win32 `iphlpapi.dll` (`IcmpSendEcho`) and `msvcrt.dll` console polling.
3. **Dual-Rate First-Mile Telemetry**: Separates local Wi-Fi / LAN contention from upstream ISP congestion by polling pre-public RFC 1918 / RFC 6598 NAT gateways and the first public ISP handoff hop at a dedicated `1.0s` cadence while probing deep WAN transit hops at the user-configured interval (`4.0s` default).
4. **Local-First Resolution**: Uses in-memory caches and local databases (`mac.cache`, DNS TXT queries to `origin.asn.cymru.com`, rDNS domain inference) requiring zero external API keys.

```mermaid
flowchart TB
    CLI["CLI & Interactive TUI Console (cmd/netpulse/main.go)"]

    subgraph CoreEngines["Core Diagnostic & Discovery Packages"]
        MTR["MTR Path & Jitter Engine (pkg/mtr)"]
        ASN["BGP ASN & ISP Resolver (pkg/asn)"]
        DNS["DNS Auto-Detector & Benchmark (pkg/dns)"]
        SCAN["Concurrent Subnet Scanner (pkg/scanner)"]
        SW["LLDP / CDP Switch Probe (pkg/switchprobe)"]
        SSH["Multi-Vendor SSH & Vault (pkg/ssh)"]
        AUDIT["7-Phase Site Audit & HTML Map (pkg/audit)"]
        VOIP["SIP / RTP VoIP Analyzer (pkg/voip)"]
    end

    subgraph OSDrivers["Operating System & Network Stack Drivers"]
        WIN["Windows: tracert.exe, ping.exe, iphlpapi.dll, msvcrt.dll, Npcap"]
        LIN["Linux: mtr -l, AF_PACKET Raw Sockets, /proc/net/*"]
        MAC["macOS: mtr -l, /dev/bpf* Berkeley Packet Filter, scutil"]
    end

    CLI --> MTR
    CLI --> DNS
    CLI --> SCAN
    CLI --> SW
    CLI --> SSH
    CLI --> AUDIT
    AUDIT --> MTR
    AUDIT --> DNS
    AUDIT --> SCAN
    MTR --> ASN

    MTR --> WIN
    MTR --> LIN
    MTR --> MAC
    SW --> WIN
    SW --> LIN
    SW --> MAC
```

---

## 2. Repository & Package Topology

```text
netpulse-go/
├── cmd/
│   └── netpulse/
│       └── main.go                 # CLI subcommand router & 7-option interactive TUI menu
├── pkg/
│   ├── asn/
│   │   └── asn.go                  # Cymru DNS TXT resolver, Cloudflare/Google DoH fallback, LRU cache
│   ├── audit/
│   │   ├── site.go                 # 7-phase automated site audit & Vis.js HTML topology map generator
│   │   └── security.go             # High/Medium/Low TCP port exposure & service banner auditor
│   ├── dhcp/
│   │   └── dhcp.go                 # System DHCP lease parser & Active Directory DNS SRV prober
│   ├── dns/
│   │   └── dns.go                  # OS DNS auto-detection, RFC 1035 wire-format UDP benchmark & advisory
│   ├── lanservices/
│   │   └── lanservices.go          # NTP v3 stratum decoder, local DNS, and NetBIOS UDP/137 node scanner
│   ├── models/
│   │   └── device.go               # Shared Device & Service structs
│   ├── mtr/
│   │   ├── mtr.go                  # Snapshot MTR runner, table formatter, overshoot pruner & MD exporter
│   │   ├── continuous.go           # Live continuous TUI dashboard, sparklines, event feed & NAT workers
│   │   ├── tracert.go              # Native Windows tracert.exe + ping.exe snapshot & continuous engine
│   │   ├── ping.go                 # Cross-platform PingHost & Windows TTL-limited PingHopWindows fallback
│   │   ├── gateway.go              # RFC 1918/6598 classifier, default gateway detector & first-mile finder
│   │   ├── diagnostics.go          # 8-rule automated root-cause heuristic engine & technician advisories
│   │   ├── input_windows.go        # Windows msvcrt.dll non-blocking key polling, UTF-8/ANSI & IcmpSendEcho
│   │   ├── input_unix.go           # POSIX unix.Poll non-blocking stdin reader
│   │   ├── diagnostics_test.go     # Unit tests for all 8 diagnostic heuristics & overshoot pruning
│   │   └── gateway_test.go         # Unit tests for RFC classification, ping parsing & Windows tracert parsing
│   ├── netmap/
│   │   └── netmap.go               # Subnet topology & risk matrix Markdown/JSON exporter
│   ├── scanner/
│   │   └── scanner.go              # Concurrent /24 ping/TCP sweeper, ARP parser & 3-tier MAC OUI resolver
│   ├── ssh/
│   │   ├── cli.go                  # Multi-vendor SSH CLI & interactive management menu
│   │   ├── crypto.go               # PBKDF2-HMAC-SHA256 (600k iter) + AES-256-GCM password vault
│   │   ├── detector.go             # SSH banner & OS/vendor fingerprinter
│   │   ├── executor.go             # Concurrent fleet command & script execution engine
│   │   ├── hostname_detector.go    # Live prompt & SNMP/DNS hostname discovery
│   │   ├── importer.go             # CSV equipment & session bulk importer
│   │   ├── inventory.go            # YAML host inventory manager (~/.netpulse-ssh/hosts.yaml)
│   │   ├── logger.go               # ANSI-stripping printable session logger
│   │   └── terminal.go             # Interactive raw-mode SSH PTY session handler
│   ├── switchprobe/
│   │   ├── switchprobe.go          # IEEE 802.1AB LLDP & Cisco CDP binary frame dissectors
│   │   ├── raw_linux.go            # Linux AF_PACKET (ETH_P_ALL) promiscuous socket listener
│   │   ├── raw_windows.go          # Windows gopacket/pcap (Npcap) live interface capture driver
│   │   ├── raw_other.go            # macOS / BSD gopacket/pcap live interface capture driver
│   │   ├── pcap.go                 # Offline .pcap / .pcapng file reader & neighbor extractor
│   │   ├── demo.go                 # Synthetic Cisco IOS-XE & Arista EOS neighbor generator
│   │   └── switchprobe_test.go     # Unit tests for LLDP/CDP binary packet decoding
│   └── voip/
│       └── voip.go                 # RFC 3261 SIP & RFC 3550 RTP packet dissector
├── test_modules_test.go            # Integration test suite & Windows PowerShell script encoding validator
├── setup_windows.ps1               # Windows automated installer (Go, Npcap, PATH registration)
├── uninstall_windows.ps1           # Windows uninstaller & clean reinstaller
├── netpulse.ps1                    # Windows PowerShell launcher
├── setup_linux.sh                  # Multi-distro Linux installer & setcap configurator
├── setup_macos.sh                  # macOS Homebrew installer & BPF/SUID configurator
└── go.mod                          # Go module definition
```

---

## 3. Cross-Platform MTR Telemetry Engine (`pkg/mtr`)

### 3.1 Platform Probing Architecture (Unix `mtr` vs. Windows Native Engine)

| Capability | Linux / macOS / BSD | Windows 10 / 11 |
| :--- | :--- | :--- |
| **Snapshot Route Trace** | `mtr -j -c <count> -i <interval> <target>` (JSON) with `-r` text fallback ([`RunMTRCycle`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/mtr.go#L50-L162)) | `tracert.exe -d -h 30 -w 900 <target>` + parallel `ping.exe` cycles ([`RunWindowsTracert`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/tracert.go#L220-L415)) |
| **Continuous Telemetry** | `mtr -l -c <cycles> -i <interval> <target>` raw line protocol (`x`, `h`, `d`, `p` tags) ([`ContinuousMTRMonitor.Run`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/continuous.go#L1394-L1717)) | Streaming `tracert.exe` discovery + concurrent `ping.exe` worker pool + background 5-cycle `tracert.exe` route refresh ([`runWindowsContinuous`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/tracert.go#L419-L515)) |
| **Echo-Blocked Hops** | Handled natively by `mtr-packet` TTL expiration | Automatic fallback to `ping.exe -n 1 -w <ms> -i <TTL> <target>` + `iphlpapi.dll` `IcmpSendEcho` ([`PingHopWindows`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/ping.go#L110-L152)) |
| **Non-Blocking Hotkeys** | `unix.Poll` on `os.Stdin` ([`input_unix.go`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/input_unix.go)) | `msvcrt.dll` `_kbhit` / `_getch` ([`input_windows.go`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/input_windows.go)) |

---

### 3.2 Windows Hybrid MTR Engine (`tracert.exe` + `ping.exe` + `iphlpapi.dll`)

Because Windows does not ship with a native `mtr` binary and blocks unprivileged raw ICMP sockets (`SOCK_RAW`), `NetPulse-Go` implements a two-phase hybrid engine in [`pkg/mtr/tracert.go`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/tracert.go) and [`pkg/mtr/ping.go`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/ping.go):

```mermaid
sequenceDiagram
    participant TUI as ContinuousMTRMonitor (200ms Render Loop)
    participant Tracert as tracert.exe -d -h 30 -w 900
    participant PingPool as Concurrent PingHopWindows Workers
    participant IcmpAPI as iphlpapi.dll (IcmpSendEcho)
    participant Enrich as Async rDNS & ASN Goroutines

    Note over TUI,Tracert: Phase 1: Live Streaming Route Discovery (Cycle #1)
    TUI->>Tracert: Spawn subprocess & attach stdout scanner
    loop As each TTL hop line is emitted
        Tracert-->>TUI: "  1   <1 ms   <1 ms   <1 ms  192.168.80.1"
        TUI->>TUI: ParseWindowsTracertLine() -> Update HopTelemetry
        TUI->>Enrich: lookupHopEnrichment(hopIdx, ip)
        Enrich-->>TUI: UpdateDNS() & UpdateASN()
    end
    Note over TUI,Tracert: Early termination on target IP match or 4 consecutive timeouts

    Note over TUI,PingPool: Phase 2: Concurrent Hop Probing (Cycles #2..N)
    loop Every Interval seconds (plus 1.0s First-Mile NAT Workers)
        TUI->>PingPool: Dispatch parallel goroutines (semaphore max 16)
        alt Hop responds to direct unicast ICMP Echo
            PingPool->>PingPool: ping.exe -n 1 -w 1000 <hopIP>
            PingPool-->>TUI: ParsePingRTT() -> RecordProbeReply(rtt)
        else Hop blocks direct Echo (e.g. ISP CMTS 172.29.x.x)
            PingPool->>PingPool: ping.exe -n 1 -w 1000 -i <hopNum> <targetIP>
            PingPool->>IcmpAPI: MeasureWindowsTTLRTT(targetIP, hopNum)
            IcmpAPI-->>PingPool: Exact kernel RTT (IP_TTL_EXPIRED_TRANSIT = 11013)
            PingPool-->>TUI: Cache hop in ttlOnlyHops & RecordProbeReply(rtt, responderIP)
        end
    end

    Note over TUI,Tracert: Background Route Flap Monitor (Every 5 Cycles)
    TUI->>Tracert: refreshWindowsRoute(ctx) in background goroutine
    Tracert-->>TUI: Emit ROUTE_CHANGE event if any Hop IP shifted
```

#### Key Implementation Details
1. **Line-by-Line `tracert` Parser ([`ParseWindowsTracertLine`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/tracert.go#L43-L119))**:
   - Sub-millisecond token `<1 ms` is normalized to `0.5 ms`.
   - Timeout tokens `*` increment `totalProbes` without adding to `rtts`, allowing accurate per-hop packet loss calculation (`(totalProbes - len(rtts)) / totalProbes * 100`).
   - Supports both numeric (`-d`) output and `hostname [ip]` formats.
2. **Early Termination & Destination Verification ([`RunWindowsTracert`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/tracert.go#L290-L336))**:
   - Immediately kills `tracert.exe` as soon as the resolved target IP is reached or after **4 consecutive `* * * Request timed out.` hops** following at least one responsive hop (preventing the 30-second stall common when firewalls drop high-TTL probes).
   - If `tracert.exe` terminated early due to silent intermediate hops, `NetPulse-Go` executes a direct `PingHost(primaryTargetIP)` probe; if the destination replies, excess trailing `???` hops are pruned to at most one silent hop and the destination is appended.
3. **TTL-Limited Fallback for Echo-Blocking Routers ([`PingHopWindows`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/ping.go#L110-L152))**:
   - Carrier internal routers (such as Charter/Spectrum CMTS `172.29.x.x` hops) frequently reply with ICMP Time Exceeded (`Type 11, Code 0`) when a transit packet's TTL reaches 0, but silently drop direct unicast ICMP Echo Requests (`Type 8`) addressed to the router itself.
   - When `PingHost(hopIP)` times out on Windows, `PingHopWindows` executes `ping.exe -n 1 -w <ms> -i <hopNum> <targetIP>`.
   - If `ping.exe` outputs `Reply from <ip>: TTL expired in transit.`, the hop is confirmed online (`0%` loss), its IP is cached in `ttlOnlyHops` (`sync.Map`) so subsequent cycles skip the direct ping timeout, and [`MeasureWindowsTTLRTT`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/input_windows.go#L61-L112) calls `IcmpSendEcho` in `iphlpapi.dll` with `IP_OPTION_INFORMATION{Ttl: uint8(hopNum)}` to retrieve the kernel `RoundTripTime` in milliseconds.

---

### 3.3 Dual-Rate First-Mile Gateway Polling & Spike Correlation

Defined in [`pkg/mtr/gateway.go`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/gateway.go):
- [`IsRFCPrePublicNetwork`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/gateway.go#L41-L78) classifies:
  - **RFC 1918 Private LAN**: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
  - **RFC 6598 Carrier-Grade NAT (CGNAT)**: `100.64.0.0/10`
  - **RFC 3927 Link-Local**: `169.254.0.0/16`
  - **RFC 1122 Loopback**: `127.0.0.0/8`
- [`FindFirstMileHopIndices`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/gateway.go#L112-L162) walks the discovered hop table from Hop 1 outward:
  - Every contiguous pre-public hop before the first routable public IP is tagged `HopTypeLocalNAT` (`[GW]`).
  - The **first public routable IP** immediately following the local NAT boundary (provided it is not the final destination) is tagged `HopTypeISPHandoff` (`[ISP]`).
- When the WAN probe interval is `> 1.2s` (default `4.0s`), [`syncNatWorkers`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/continuous.go#L441-L491) spawns dedicated `1.0s` ticker goroutines ([`runNatProbeWorker`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/continuous.go#L508-L586)) for these first-mile hops.
- When an upstream WAN hop experiences a latency spike within `2500ms` of a first-mile spike (`m.LastNatSpikeTime`), the event is automatically correlated and badged as:
  - `[LOCAL_SPIKE]` (`LOCAL CORRELATED: NAT Gateway Hop X spike — Local Wi-Fi / LAN contention`)
  - `[ISP_SPIKE]` (`ISP HANDOFF CORRELATED: Hop X spike`)
  - `[WAN_SPIKE]` (`WAN ISOLATED: Local NAT Gateways clean — Upstream Carrier Peering Issue`)

---

### 3.4 Statistical Telemetry & RFC 3550 Jitter Mathematics

Each hop is tracked by [`HopTelemetry`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/continuous.go#L131-L159):

1. **RFC 3550 / RFC 1889 Smoothed Interarrival Jitter**:
   $$J_i = J_{i-1} + \frac{|R_i - R_{i-1}| - J_{i-1}}{16}$$
2. **Exponentially Weighted Moving Average (EWMA) Baseline**:
   - During the warmup window (`ProbesRcvd <= WarmupProbes`, default `3`), `BaselineMs` equals the cumulative arithmetic mean.
   - After warmup, `BaselineMs` adapts smoothly via:
     $$\text{Baseline}_i = 0.05 \cdot R_i + 0.95 \cdot \text{Baseline}_{i-1}$$
3. **Latency Spike Detection**:
   - Triggered when a reply satisfies both:
     $$R_i \ge 1.5 \times \text{Baseline}_i \quad \text{and} \quad (R_i - \text{Baseline}_i) \ge 25.0\text{ ms}$$
4. **Sample Standard Deviation (`StDev`)**:
   - Computed in [`BuildHubFromSamples`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/tracert.go#L121-L170) using Bessel-corrected sample variance ($N - 1$).

---

### 3.5 Automated Expert Diagnostic Rules Engine

Implemented in [`AnalyzeTelemetryHeuristics`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/diagnostics.go#L117-L443), evaluating 8 deterministic rules against normalized hop telemetry:

| Rule ID | Severity | Condition Trigger | Technical Root Cause Identified |
| :--- | :---: | :--- | :--- |
| `DIAG-01-DEST-UNREACHABLE` | `CRITICAL` | Final hop `LossPct >= 99.9%` (or trailing `???`) while Hop 1 is reachable | Upstream routing blackhole, perimeter firewall ICMP drop, or target host down |
| `DIAG-02-FIRST-MILE-LAN` | `CRITICAL` / `WARNING` | Hop 1–2 (`RFC1918`) exhibits `LossPct >= 3%`, `JitterMs >= 8ms`, or `AvgMs >= 25ms` | Local Wi-Fi RF contention, faulty patch cable, or local router CPU saturation |
| `DIAG-03-DOUBLE-NAT` | `INFO` | $\ge 2$ pre-public (`RFC1918` / `RFC6598`) hops before public transit | Chained NAT (ISP gateway not in bridge mode) or Carrier-Grade NAT (`100.64.0.0/10`) |
| `DIAG-04-ICMP-RATE-LIMIT` | `INFO` | Intermediate hop `LossPct >= 10%` while subsequent hop and final destination have $< 2\%$ loss | Control-plane ICMP Time Exceeded deprioritization (not real data-plane packet loss) |
| `DIAG-05-CASCADING-LOSS` | `CRITICAL` / `WARNING` | Loss begins at Hop $K$ ($\ge 5\%$) and persists through the final destination ($\ge 3\%$) | True data-plane congestion, saturated peering link, or failing optics at Hop $K$ |
| `DIAG-06-STEP-LATENCY` | `WARNING` | Single inter-hop RTT jump $\Delta \text{Avg} \ge 45\text{ ms}$ | Long-haul geographic/subsea fiber leg or suboptimal BGP peering handoff |
| `DIAG-07-BUFFERBLOAT` | `WARNING` | Hop `MaxMs - AvgMs >= 40ms` and `MaxMs >= 2.2 * AvgMs` | Egress queue saturation / tail-drop bufferbloat lacking FQ-CoDel / CAKE SQM |
| `DIAG-08-ROUTE-FLAP` | `WARNING` | `RouteFlaps > 0` recorded during continuous monitoring | ECMP load-balancing path oscillation or BGP route reconvergence |

---

### 3.6 Windows Console Raw Input & ANSI Virtual Terminal Processing

Implemented in [`pkg/mtr/input_windows.go`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/input_windows.go):
- [`EnableWindowsANSIAndUTF8`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/input_windows.go#L38-L58): Invokes `SetConsoleOutputCP(65001)` and `SetConsoleCP(65001)` in `kernel32.dll` and enables `windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING` on `os.Stdout` and `os.Stderr` so Unicode box-drawing borders (`╔═╗`) and block sparklines (`▂▃▄▅▆▇█`) render cleanly in Windows Terminal, PowerShell, and `cmd.exe`.
- [`PollStdinKey`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/input_windows.go#L115-L130): Calls `_kbhit()` and `_getch()` in `msvcrt.dll` to provide zero-blocking single-keystroke polling when `golang.org/x/term.MakeRaw` is active, consuming two-byte extended scan codes (`0x00` / `0xE0` prefixes) safely.

---

## 4. BGP ASN & ISP Organization Resolver (`pkg/asn`)

Implemented in [`pkg/asn/asn.go`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/asn/asn.go):
1. **Private/Special Range Filtering**: Immediately filters Loopback, RFC 1918 Private, RFC 3927 Link-Local, RFC 6598 CGNAT, and Multicast addresses before issuing external queries.
2. **Cymru DNS Reverse-Octet Mapping ([`ipToASN`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/asn/asn.go#L116-L248))**:
   - IPv4 `A.B.C.D` is reversed to `D.C.B.A.origin.asn.cymru.com` (`TXT`).
   - IPv6 is expanded to 32 hexadecimal nibbles in reverse order under `.origin6.asn.cymru.com`.
   - Primary ASN organization name is resolved via `AS<number>.asn.cymru.com` (`TXT`).
3. **3-Tier Transport Fallback ([`queryTxtRecord`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/asn/asn.go#L33-L115))**:
   - **Tier 1**: Native Go `net.LookupTXT(domain)` (zero subprocess overhead).
   - **Tier 2**: `dig +short <domain> TXT` (if installed).
   - **Tier 3**: RFC 8484 DNS-over-HTTPS (Cloudflare `https://cloudflare-dns.com/dns-query` and Google `https://dns.google/resolve`).
4. **Domain-Based ISP Inference ([`InferISPFromDomain`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/continuous.go#L1944-L1992))**: Maps reverse-DNS PTR suffixes (`*.spectrum.com`, `*.charter.com`, `*.comcast.net`, `*.att.net`, `*.1e100.net`, etc.) to human-readable carrier names when regional transit subnets omit BGP origin TXT records.

---

## 5. DNS Resolver Auto-Detection & Benchmarking (`pkg/dns`)

Implemented in [`pkg/dns/dns.go`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/dns/dns.go):
- **OS Resolver Discovery ([`DetectSystemDNS`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/dns/dns.go#L51-L163))**:
  - **Windows**: Runs `powershell -NoProfile -Command "Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object -ExpandProperty ServerAddresses"`, falling back to regex parsing of `ipconfig /all`.
  - **macOS**: Parses `scutil --dns`.
  - **Linux**: Parses `/etc/resolv.conf` and `resolvectl status`, plus active gateway detection if `127.0.0.53` stub resolver is used.
- **Wire-Format RFC 1035 Probing ([`buildDNSQuery`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/dns/dns.go#L180-L220) & [`queryDNSServer`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/dns/dns.go#L254-L315))**:
  - Constructs raw RFC 1035 DNS packets with randomized 16-bit Transaction IDs and `RD=1` (Recursion Desired) directly over UDP/53 (with TCP/53 fallback on truncation) to avoid OS caching bias.
  - Benchmarks active system resolvers against 8 major global anycast resolvers (Cloudflare `1.1.1.1`/`1.0.0.1`, Google `8.8.8.8`/`8.8.4.4`, Quad9 `9.9.9.9`/`149.112.112.112`, OpenDNS `208.67.222.222`/`208.67.220.220`) and calculates exact millisecond and percentage performance gains.

---

## 6. Passive Layer-2 Switch Discovery (`pkg/switchprobe`)

Implemented in [`pkg/switchprobe/switchprobe.go`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/switchprobe/switchprobe.go):
- **IEEE 802.1AB LLDP Dissector ([`ParseLLDPFrame`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/switchprobe/switchprobe.go#L162-L300))**:
  - Matches EtherType `0x88cc` and walks TLV headers (`type = byte0 >> 1`, `length = ((byte0 & 0x01) << 8) | byte1`):
    - TLV `1`: Chassis ID
    - TLV `2`: Port ID (normalizing `Gi1/0/24` $\rightarrow$ `GigabitEthernet1/0/24`)
    - TLV `4`: Port Description
    - TLV `5`: System Name
    - TLV `6`: System Description (extracting vendor, model, and OS version)
    - TLV `8`: Management IPv4/IPv6 Address
    - TLV `127`: IEEE 802.1 Organizationally Specific TLVs (`00:80:c2` Subtype `1` Port VLAN ID, `00:12:0f` Subtype `1` MAC/PHY Auto-Negotiation speed/duplex).
- **Cisco Discovery Protocol Dissector ([`ParseCDPFrame`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/switchprobe/switchprobe.go#L303-L426))**:
  - Matches multicast destination MAC `01:00:0c:cc:cc:cc` with LLC SNAP OUI `00:00:0c` and PID `0x2000`:
    - Type `0x0001` (Device ID), `0x0002` (Addresses), `0x0003` (Port ID), `0x0005` (Software Version), `0x0006` (Platform), `0x000a` (Native VLAN), `0x000b` (Duplex).

---

## 7. Concurrent Subnet Scanner & MAC OUI Engine (`pkg/scanner`)

Implemented in [`pkg/scanner/scanner.go`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/scanner/scanner.go):
1. **Discovery Pipeline ([`ScanSubnet`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/scanner/scanner.go#L417-L530))**:
   - Spawns a bounded worker pool (default 60 goroutines) across all usable host IPs in the target CIDR.
   - Probes each host via TCP connect handshakes on common ports (`80`, `443`, `22`, `445`, `139`, `3389`, `8080`, `53`, `554`, `6379`, `23`, `21`) and ICMP ping fallback to populate the kernel ARP cache.
   - Harvests the OS ARP cache (`arp -a` on Windows/macOS, `/proc/net/arp` on Linux) and merges discovered MAC addresses.
2. **4-Stage MAC OUI Resolution ([`LookupOUI`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/scanner/scanner.go#L276-L343))**:
   - **Stage 1 (LAA Bit Check)**: Inspects bit 1 of the first MAC octet (`(firstByte & 0x02) != 0`) to immediately flag `Randomized Private MAC (iOS/Android/Win)` without external lookups.
   - **Stage 2 (`mac.cache`)**: Thread-safe persistent JSON cache on disk.
   - **Stage 3 (Built-in IEEE OUI Table)**: Offline lookup across common enterprise/consumer hardware prefixes.
   - **Stage 4 (`api.macvendors.com` Fallback)**: Rate-limited HTTPS lookup that persists newly discovered prefixes back into `mac.cache`.

---

## 8. 7-Phase Unified Site Audit & Interactive HTML Topology Map (`pkg/audit`)

Implemented in [`pkg/audit/site.go`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/audit/site.go):
- [`RunSiteAudit`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/audit/site.go#L352-L545) orchestrates 7 sequential diagnostic phases:
  1. **Phase 1**: High-Speed LAN Subnet Discovery & OUI Profiling (`pkg/scanner`).
  2. **Phase 2**: DHCP Infrastructure & Rogue DHCP Server Detection (UDP port `67` probe across discovered hosts).
  3. **Phase 3**: Multicast / Broadcast Discovery (`mDNS` `224.0.0.251:5353`, `SSDP/UPnP` `239.255.255.250:1900`, `NetBIOS` UDP/137).
  4. **Phase 4**: WAN Path Telemetry (`mtr.RunMTRCycle(mtrTarget, 2)` — automatically uses `RunWindowsTracert` on Windows).
  5. **Phase 5**: DNS Resolver Speed Benchmark (`dns.RunDNSBenchmark("google.com", "A", 1)`).
  6. **Phase 6**: VoIP SIP (`UDP/5060`) & RTP (`G.711u`) Call Quality Simulation (computing jitter and ITU-T E-Model MOS).
  7. **Phase 7**: Interactive HTML5/Vis.js Network Topology Map & Executive Scorecard generation ([`ExportSiteAuditHTML`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/audit/site.go#L618-L744) & [`ExportSiteAuditMarkdown`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/audit/site.go#L547-L616)).
- **Health Scoring Model**: Starts at `100` points and deducts points for high-risk exposed ports (`-8` each, capped at `-30`), rogue DHCP servers (`-25`), WAN packet loss $> 5\%$ (`-20`), WAN latency $> 100\text{ ms}$ (`-10`), slow DNS $> 80\text{ ms}$ (`-10`), and degraded VoIP MOS $< 3.5$ (`-15`), mapping the final score to letter grades `A` ($\ge 90$) through `F` ($< 60$).

---

## 9. SSH Fleet Manager & Cryptographic Vault (`pkg/ssh`)

Implemented in [`pkg/ssh`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/cli.go):
- **Cryptographic Credential Vault ([`pkg/ssh/crypto.go`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/crypto.go))**:
  - File location: `~/.netpulse-ssh/vault.enc` (permissions `0600`).
  - Key derivation: **PBKDF2-HMAC-SHA256** with **600,000 iterations** and a cryptographically random 16-byte salt (`crypto/rand`).
  - Cipher: **AES-256-GCM** (Authenticated Encryption with Associated Data) with a random 12-byte nonce prepended to the ciphertext.
- **Multi-Vendor Profiles ([`pkg/ssh/cli.go`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/cli.go))**:
  - Pre-configured command sets for `cisco_ios`, `juniper_junos`, `arista_eos`, `fortinet`, and `linux`.
  - Session transcripts are sanitized (stripping ANSI escape codes and control bytes) and written to `~/NetPulse_Session_Logs/` via [`pkg/ssh/logger.go`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/logger.go).

---

## 10. VoIP SIP/SDP/RTP Dissector (`pkg/voip`) & LAN Audits (`pkg/dhcp`, `pkg/lanservices`)

- **`pkg/voip` ([voip.go](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/voip/voip.go))**: Uses `gopacket` to dissect UDP payloads for RFC 3261 SIP methods (`INVITE`, `REGISTER`, `ACK`, `BYE`, `OPTIONS`, `SIP/2.0` status responses) and 12-byte RFC 3550 RTP headers (`version == 2`), tracking dialogs, registrations, sequence numbers, and timestamps.
- **`pkg/dhcp` ([dhcp.go](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/dhcp/dhcp.go))**: Parses active DHCP leases and queries Active Directory DNS SRV records (`_ldap._tcp.dc._msdcs.<domain>`, `_kerberos._tcp.dc._msdcs.<domain>`), probing TCP reachability and handshake latency across ports `88` (Kerberos), `389` (LDAP), `445` (SMB/Netlogon), `636` (LDAPS), `3268` (Global Catalog), and `53` (DNS).
- **`pkg/lanservices` ([lanservices.go](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/lanservices/lanservices.go))**: Sends native 48-byte NTP v3 client packets (`UDP/123`) to decode server Stratum, Reference ID, and Root Delay; probes local DNS (`UDP/53`, `TCP/53`) and NetBIOS Node Status (`UDP/137`).

---

## 11. Build System, Automated Verification & Encoding Invariants

### Building from Source
```powershell
# Windows (PowerShell)
go build -o bin\netpulse.exe .\cmd\netpulse

# Linux / macOS
go build -o bin/netpulse ./cmd/netpulse
```

### Running the Automated Test Suite
```powershell
# Run all unit and integration tests across the workspace
go test -v ./...

# Run MTR diagnostics, gateway classification, and Windows tracert parser tests only
go test -v ./pkg/mtr/...

# Run LLDP and CDP binary frame parser tests only
go test -v ./pkg/switchprobe/...
```

### Windows PowerShell Script Encoding Invariant
> [!IMPORTANT]
> [`TestWindowsScriptsEncoding`](file:///G:/My%20Drive/DEV/Network%20and%20Tech%20Tools/netpulse-go/test_modules_test.go#L186-L246) in `test_modules_test.go` enforces three strict invariants on `setup_windows.ps1`, `uninstall_windows.ps1`, and `netpulse.ps1` to prevent Windows PowerShell 5.1 (`Windows-1252` default codepage) parser corruption:
> 1. Must begin with a **UTF-8 BOM** (`0xEF 0xBB 0xBF`).
> 2. Must use **CRLF** (`\r\n`) line endings exclusively.
> 3. Script body (after the 3-byte BOM) must contain **pure 7-bit ASCII** bytes (`< 128`).
