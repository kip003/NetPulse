# NetPulse-Go: Dedicated Project Brief & Conversation Starter

> **Workspace Directory:** `/home/kip/DEV/Network and Tech Tools/netpulse-go`  
> **Primary CLI Command / Shorthand Alias:** `np` (or `netpulse`)  
> **Target OS:** Linux (Ubuntu, Debian, RHEL, CentOS), macOS, Windows 10/11  
> **Repository Decoupling Status:** 100% Standalone (completely decoupled from VoIPTool)

---

## 🚀 Kickoff Prompt for New NetPulse-Go Conversation

*Copy and paste the prompt below into a new conversation in Antigravity to immediately bootstrap the agent with complete, unpolluted context:*

```markdown
Hello! We are working exclusively on **NetPulse-Go**, located at:
`/home/kip/DEV/Network and Tech Tools/netpulse-go`

Please load and review `NETPULSE_CONVERSATION_STARTER.md`, `README.md`, and `README_USER_GUIDE.md` in that directory.

Key Architecture & Context:
1. **Standalone Status:** NetPulse-Go is a pure network diagnostic, route quality, and fleet management suite. All VoIP-specific capture code has been cleanly split into VoIPTool-GO.
2. **CLI Launchers:** Primary shorthand alias is `np` (e.g., `np`, `np 1.1.1.1`, `np dns google.com`, `np switch`, `np ssh`, `np subnet <cidr>`, `np audit <ip>`). Direct binary is `bin/netpulse`.
3. **Core Modules:**
   - Real-time continuous MTR route analysis & live sparklines (`pkg/mtr`)
   - DNS benchmark & resolver ranking (`pkg/dns`)
   - LLDP / CDP physical switch discovery frames (`pkg/switchprobe`)
   - Multi-vendor SSH fleet manager (`pkg/ssh`)
   - Subnet ping/ARP sweep scanner (`pkg/scanner`)
   - 5-Phase Full Site Audit report generator (`pkg/audit`)
4. **Current Status:** All unit tests pass cleanly (`go test -v ./...`).

Please confirm you have loaded the NetPulse-Go workspace and are ready to assist.
```

---

## 🛠️ Current Project State & Architecture

### 1. Dedicated Command Structure (`np`)
- **Interactive Dashboard:** Run `np` with no arguments.
- **Continuous MTR Diagnostics:** `np <target_ip>` (e.g., `np 1.1.1.1` or `np 8.8.8.8`)
- **DNS Resolver Benchmark:** `np dns [domain]` (benchmarks configured vs. public Anycast resolvers: Cloudflare, Google, Quad9, OpenDNS)
- **Switch Port Discovery:** `np switch` (listens for native raw CDP & LLDP frames to detect switch name, model, port ID, VLAN, and management IP)
- **Multi-Vendor SSH Fleet Manager:** `np ssh` (interactive terminal session manager with vendor dialect handling)
- **Subnet Ping / ARP Scan:** `np subnet [CIDR]` (discovers active network neighbors)
- **5-Phase Site Audit:** `np audit <target>` (comprehensive telemetry scorecard)

### 2. Verified Clean State
- All VoIP files (`sample_hotel_voip.pcap`, `sample_hotel_voip.wpz`, `VoipStats`) have been cleanly removed.
- Documentation references have been scrubbed to ensure NetPulse remains purely focused on IP network performance and enterprise switch infrastructure.

### 3. Build & Test Verification
```bash
cd "/home/kip/DEV/Network and Tech Tools/netpulse-go"
go test -v ./...
```
- All test packages (`netpulse`, `pkg/mtr`, `pkg/scanner`, `pkg/dns`, `pkg/switchprobe`, `pkg/ssh`, `pkg/audit`) PASS 100%.
