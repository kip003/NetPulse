# Cross-Platform Network Engineering Toolkit: Technical Architecture Blueprint

> [!NOTE]
> **Working Project Title**: **NetPulse** (*Open-Source Cross-Platform Network Diagnostics & Switch Discovery Suite*)  
> **Core Engine Implementation**: **Native Go** (`cmd/netpulse`, `pkg/*`) — Standalone zero-dependency binary running bare-metal on Linux, macOS, and Windows with raw socket capabilities (`cap_net_raw`, `/dev/bpf*`, Npcap).  
> **Future Client GUI Roadmap**: Flutter (Dart) cross-platform presentation layer for mobile (Android/iOS) and desktop.  
> **Target Platforms**: Linux, macOS, Windows (Desktop CLI/Engine) + Android, iOS (Future Flutter GUI)  
> **License Model**: Open Source (Apache 2.0 / GPLv3 compatible)

---

## 1. Executive Vision & Core Philosophy

Network engineers and systems administrators frequently need to diagnose connectivity, packet loss, routing anomalies, and switch port assignments in heterogeneous environments. Existing tools are often fragmented:
- Command-line `mtr` and `traceroute` are desktop/server specific and lack intuitive visual timeline graphs.
- Mobile network utilities are often ad-ridden, proprietary, or crippled by mobile operating system sandboxing.
- Switch discovery (LLDP/CDP) traditionally requires either physically plugging a hardware tester into a patch panel or having full console access.

**NetPulse** solves this by unifying professional-grade continuous path diagnostics (MTR), active service testing, and direct switch management discovery into a single, clean, reactive application that works identically on mobile and desktop.

```mermaid
graph TD
    UI[Flutter Cross-Platform UI Layer] --> State[State Management & Session Controller]
    State --> ProbeEngine[Active Probe Engine]
    State --> SwitchEngine[Switch & Topology Discovery Subsystem]
    State --> ExportEngine[Report & Telemetry Export Engine]

    ProbeEngine --> MTR[Continuous MTR / Latency / Jitter Engine]
    ProbeEngine --> DNS[DNS Resolver & WHOIS / ASN Query]
    ProbeEngine --> PortScan[TCP / Service Reachability Scanner]
    ProbeEngine --> Subnet[Subnet & ARP / Neighbor Scanner]
    ProbeEngine --> Throughput[iperf3 Bandwidth Client]

    SwitchEngine --> SSH[SSH Terminal / Shell Driver]
    SwitchEngine --> SNMP[SNMP Poller - RFC 802.1AB LLDP-MIB]
    SwitchEngine --> REST[RESTCONF / eAPI Driver]
    
    SSH --> Cisco[Cisco IOS / XE / NX-OS]
    SSH --> Fortinet[FortiOS]
    SSH --> Arista[Arista EOS]
    SSH --> Juniper[Juniper Junos]
    SSH --> MikroTik[MikroTik RouterOS]
    SSH --> Ubiquiti[Ubiquiti EdgeOS / UniFi]
```

---

## 2. Cross-Platform Architectural Layers

To satisfy the strict sandboxing of iOS and Android while taking full advantage of Linux and Windows desktop capabilities, the application is divided into five modular layers:

```mermaid
graph TB
    subgraph Presentation Layer
        A1[Desktop Responsive Layout - Multi-Pane]
        A2[Mobile Responsive Layout - Bottom Sheet / Tabs]
        A3[Interactive Latency & Jitter Sparklines]
        A4[Live Hop-by-Hop Topology Graph]
    end

    subgraph Application & Business Logic
        B1[Diagnostic Session Controller]
        B2[Ephemeral Credential & Session Vault]
        B3[Device Inventory & Target History Store]
    end

    subgraph Network Engine Abstraction
        C1[Probe Orchestrator]
        C2[Switch Connector Interface]
        C3[ASN & BGP Route Cache]
    end

    subgraph Driver & Protocol Layer
        D1[Dart Socket Engine - ICMP / UDP / TCP]
        D2[dartssh2 - Native Dart SSH Client]
        D3[dart_snmp - SNMP v2c / v3 Poller]
        D4[iperf3 Native / C Foreign Function Interface]
    end

    subgraph Operating System & Kernel
        E1[Android Network Stack]
        E2[iOS CFSocket & Network.framework]
        E3[Linux Raw Sockets & IP Stack]
        E4[Windows Winsock2 & WinPcap/Npcap]
    end

    Presentation Layer --> Application & Business Logic
    Application & Business Logic --> Network Engine Abstraction
    Network Engine Abstraction --> Driver & Protocol Layer
    Driver & Protocol Layer --> Operating System & Kernel
```

### Layer Responsibilities:
1. **Presentation Layer**: Built with Flutter Material 3 with adaptive layouts (wide multi-column for desktop monitors, collapsible drawer/tabs for phones and tablets).
2. **Session & Security Layer**: Manages active diagnostic sessions. Stores persistent target hosts (IP addresses, domain names, switch IP lists) in local SQLite database, but **enforces ephemeral switch credentials** (passwords/keys held only in volatile memory during the active session).
3. **Abstraction Layer**: Decouples the UI from individual protocols. The UI requests a "Trace to 1.1.1.1" or "Poll Switch Port 10.0.0.1"; the abstraction layer determines the optimal probing method and vendor parser.
4. **Driver Layer**: Implemented purely in Dart wherever possible to maintain single-codebase simplicity, supplemented with native platform channels only where low-level sockets require OS-specific calls.

---

## 3. Subsystem Breakdown & Data Schemas

### 3.1 Continuous MTR Engine
Combines ICMP/UDP probing with progressive TTL (Time to Live) incrementation to discover every routing hop and track real-time packet statistics.

```mermaid
sequenceDiagram
    participant App as NetPulse Engine
    participant Hop1 as Hop 1 (Gateway)
    participant Hop2 as Hop 2 (ISP Edge)
    participant Dest as Destination Target

    loop Every Probe Interval (default: 4000ms / 4.0s)
        App->>Hop1: Probe (TTL=1)
        Hop1-->>App: ICMP Time Exceeded (Hop 1 Identified)
        App->>Hop2: Probe (TTL=2)
        Hop2-->>App: ICMP Time Exceeded (Hop 2 Identified)
        App->>Dest: Probe (TTL=N)
        Dest-->>App: Echo Reply (Destination Reached)
        Note over App: Update Jitter, Min/Avg/Max, Loss %
    end
```

#### Hop Telemetry Data Model
```dart
class MtrHop {
  final int hopNumber;            // Hop index (1, 2, 3...)
  final String ipAddress;         // Detected IP
  final String? hostname;         // Reverse DNS (PTR)
  final int? asn;                 // Autonomous System Number (e.g. AS13335)
  final String? asOrg;            // AS Organization (e.g. Cloudflare, Inc.)
  
  int sentPackets = 0;
  int receivedPackets = 0;
  double lossPercentage = 0.0;
  
  double? lastLatencyMs;
  double? minLatencyMs;
  double? maxLatencyMs;
  double? avgLatencyMs;
  double? jitterMs;               // RFC 3550 statistical jitter
  
  final List<double?> latencyHistory = []; // Rolling buffer for sparkline graph
}
```

---

### 3.2 Switch Management & LLDP/CDP Discovery Subsystem
Because mobile sandboxes prevent capturing raw 802.1AB Ethernet multicast frames directly from the wire, the application uses **management-driven discovery**:

1. **Protocol 1: Generic SNMP (Vendor-Agnostic Baseline)**
   - Queries standard RFC IEEE 802.1AB MIB (`lldpLocalSystemData`, `lldpRemTable` OIDs).
   - Works across any enterprise switch supporting SNMP v2c or v3 regardless of manufacturer.
2. **Protocol 2: SSH CLI Terminal & API Parsers**
   - Connects via native SSH (`dartssh2`) or HTTPS REST/eAPI.
   - Executes vendor-specific discovery commands:
     - **Cisco IOS/IOS-XE**: `show lldp neighbors detail`, `show cdp neighbors detail`
     - **Cisco NX-OS**: `show lldp neighbors detail | json`
     - **Fortinet FortiOS**: `diagnose netlink lldp list`
     - **Arista EOS**: `show lldp neighbors | json`
     - **Juniper Junos**: `show lldp neighbors detail | display json`
     - **MikroTik RouterOS**: `/ip neighbor print detail without-paging`
     - **Ubiquiti EdgeSwitch/UniFi**: `show lldp info remote-device detail`

#### Switch Neighbor Data Model
```dart
class LldpNeighbor {
  final String localPort;         // e.g. "GigabitEthernet1/0/24"
  final String chassisId;         // Remote MAC or UUID
  final String remoteSystemName;  // e.g. "SW-CORE-01"
  final String remotePortId;      // e.g. "TenGigabitEthernet0/1"
  final String? remotePortDesc;   // e.g. "Uplink to Access SW"
  final String? remoteSystemDesc; // e.g. "Cisco IOS-XE 17.06.03"
  final String? managementIp;     // e.g. "192.168.10.2"
  final List<String> capabilities;// ["Bridge", "Router", "WLAN AP"]
  final int? vlanId;              // e.g. 100
  final DateTime discoveredAt;
}
```

---

### 3.3 Diagnostic Suite Modules

| Module | Core Function | Mobile Strategy | Desktop Strategy |
| :--- | :--- | :--- | :--- |
| **DNS Resolver** | Queries A, AAAA, CNAME, MX, TXT, PTR, NS with latency per name server. | Standard UDP 53 + DNS-over-HTTPS (DoH) via RFC 8484. | Standard UDP 53 + DNS-over-HTTPS (DoH) via RFC 8484. |
| **Port Reachability** | Tests specific TCP ports (HTTP 80, HTTPS 443, SSH 22, BGP 179) for TCP handshakes. | Standard non-blocking asynchronous TCP sockets. | Standard non-blocking asynchronous TCP sockets. |
| **Subnet ARP Scanner** | Discovers active hosts on local `/24` or `/23` subnet. | Fast TCP/UDP connect sweeps across common ports with MAC vendor OUI lookup. | Direct ARP table inspection (`/proc/net/arp` / `GetIpNetTable2`) + ICMP sweep. |
| **iperf3 Client** | Generates TCP/UDP throughput benchmarks to iperf3 servers. | Embedded C-iperf library compiled for Android NDK / iOS Framework. | Direct iperf3 library binding via Dart FFI. |

---

## 4. UI/UX Layout & Navigation Architecture

The interface utilizes a modern dark/light Material 3 theme optimized for high data density, readable typography, and visual clarity during high-pressure troubleshooting.

### Desktop Layout (Multi-Column Workspace)
```
┌─────────────────┬────────────────────────────────────────────────────────┐
│ NetPulse        │ Target: 8.8.8.8 [DNS: dns.google]  [▶ Start] [⏹ Stop]  │
├─────────────────┼────────────────────────────────────────────────────────┤
│ ❖ Diagnostics   │ MTR Route Analysis (Hop-by-Hop)                        │
│   • MTR Stream  │ Hop  Host/IP             Loss%  Sent  Recv  Avg   Jitter │
│   • DNS Lookup  │ 1    192.168.1.1 (gw)    0.0%   60    60    1.2ms 0.2ms  │
│   • Port Reach  │ 2    10.50.0.1 (isp)     0.0%   60    60    8.4ms 1.1ms  │
│   • Subnet Scan │ 3    72.14.215.8 (AS151) 0.0%   60    60   14.2ms 0.8ms  │
│   • iperf3 Test │ 4    dns.google (AS15169)0.0%   60    60   14.1ms 0.6ms  │
│                 ├────────────────────────────────────────────────────────┤
│ ❖ Switch Hub    │ Real-Time Latency Timeline (Last 60 Seconds)           │
│   • Switch List │  ms │                                                  │
│   • LLDP Map    │  20 │       .-------.                                  │
│   • Port Status │  10 │  .---'         '---.                             │
│                 │   0 └────────────────────────────────────► Time        │
│ ❖ Export Data   ├────────────────────────────────────────────────────────┤
│   [PDF] [CSV]   │ Hop 4 Inspection: AS15169 (Google LLC) - Latency Jitter│
└─────────────────┴────────────────────────────────────────────────────────┘
```

### Mobile Layout (Single-Column Adaptive Navigation)
- **Top Bar**: Search/Target input bar with quick-select targets and primary Run/Pause button.
- **Main View**: Scrollable metric cards with expandable hop details and horizontal sparkline charts.
- **Bottom Navigation**: 
  1. `Path (MTR)`
  2. `Discovery (LLDP/LAN)`
  3. `Tools (DNS/Ports/Speed)`
  4. `Reports (Export)`

---

## 5. Security & Ephemeral Credential Model

> [!CAUTION]
> Network switches often control critical infrastructure (VLANs, trunk links, core routing). Storing credentials permanently in an application file creates serious security risks.

1. **Target Separation**: Device IP addresses, hostnames, and custom labels are persisted in local SQLite storage.
2. **Ephemeral In-Memory Secrets**:
   - SSH passwords, SSH private key passphrases, and SNMP community strings are held strictly in memory during an active troubleshooting session.
   - When the user closes the switch discovery drawer or exits the application, sensitive secrets are wiped with zero-fill buffers.
3. **Optional Biometric Session Cache**:
   - For users who require convenience on mobile, credentials can be saved into the OS Secure Enclave / KeyStore (protected by Fingerprint / Face ID) with an automatic session expiration timeout (e.g., 15 minutes).

---

## 6. Multi-Format Export Engine

To streamline integration with trouble-ticketing systems and post-incident reviews, every diagnostic test generates three export representations:

```mermaid
graph LR
    Engine[Test Result Telemetry] --> ExportCore[Export Generator]
    ExportCore --> PDF[PDF Report Engine: Formatted tables, graphs, company logo]
    ExportCore --> Raw[Raw Data: JSON schema & CSV tabular dump]
    ExportCore --> Markdown[Ticket Summary: Markdown & Plain Text for Jira/Slack/Email]
```

#### Example Markdown Ticket Output:
```markdown
**NetPulse Diagnostic Summary**
- **Target**: `api.example.com` (`93.184.216.34`)
- **Duration**: 60s (60 probes)
- **Overall Packet Loss**: 0.0%
- **Bottleneck Identified**: Hop 3 (`isp-core-01.net`) showed +32ms latency spike and 4.2ms jitter.
- **Local Switch Port**: `SW-BLDG2-FL1` -> `Gi1/0/12` (VLAN 20) via LLDP
```

---

## 7. Phased Implementation Roadmap

```mermaid
gantt
    title NetPulse Implementation Milestones
    dateFormat  YYYY-MM-DD
    section Phase 1: Core Engine
    Pure Dart MTR & Latency Engine       :active, p1_1, 2026-09-08, 14d
    DNS & TCP Port Probing Modules       :p1_2, after p1_1, 7d
    section Phase 2: Switch Discovery
    Generic SNMP RFC 802.1AB Driver      :p2_1, after p1_2, 10d
    Cisco & Fortinet SSH Parsers         :p2_2, after p2_1, 10d
    Arista, Juniper, MikroTik Parsers    :p2_3, after p2_2, 7d
    section Phase 3: Desktop UI
    Flutter Responsive Scaffold (Linux/Win):p3_1, after p2_3, 14d
    Real-time Latency & Jitter Graphs   :p3_2, after p3_1, 7d
    PDF & CSV Export Engine              :p3_3, after p3_2, 7d
    section Phase 4: Mobile Adaptation
    Android & iOS Packaging & Testing   :p4_1, after p3_3, 14d
    Biometric Secure Enclave Integration :p4_2, after p4_1, 7d
```

### Next Immediate Step
With this architectural blueprint established, our next step will be to **scaffold the project repository structure** and implement the **Core MTR & Latency probing engine in Dart**.
