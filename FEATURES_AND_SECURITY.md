# NetPulse-Go: Comprehensive Feature Suite & Security Architecture

`NetPulse-Go` is a zero-dependency, cross-platform network diagnostics, Layer-2/Layer-3 discovery, security auditing, and SSH fleet management suite built in Go.

---

## Part 1: Feature Matrix & Operational Use Cases

### 1. Continuous MTR Telemetry, Route Flap Logger & First-Mile Pinger
* **Source**: [`pkg/mtr/continuous.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/continuous.go), [`pkg/mtr/firstmile.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/firstmile.go), [`pkg/mtr/diagnostics.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/diagnostics.go), [`pkg/asn/asn.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/asn/asn.go)
* **What it is designed to help with**:
  * **Isolating True Packet Loss vs. Control-Plane ICMP Rate-Limiting (`DIAG-002`)**: Enterprise routers, firewalls, and cable headends (CMTS) frequently deprioritize or drop ICMP TTL-expired packets directed at their control plane while forwarding downstream traffic normally. [`DetectRateLimitingHops()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/firstmile.go#L125-L195) automatically compares each local/ISP gateway hop's loss against downstream hops. When a hop exhibits $\ge 20\%$ loss while a downstream hop has $\ge 15\%$ lower loss (and $< 10\%$ absolute loss), NetPulse flags the hop as `[ICMP Rate-Limited: 5s poll]` and throttles [`StartFirstMilePinger()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/mtr/firstmile.go#L200-L280) to **1 ping every 5 seconds** instead of once per second.
  * **Separating LAN/Wi-Fi Contention from ISP Faults (`DIAG-001` & `DIAG-003`)**: Simultaneously monitors Hop 1 (Local LAN Gateway) and Hop 2 (ISP First-Mile Gateway/Node) alongside the full path so technicians immediately know whether latency spikes originate inside the building (Wi-Fi interference, failing switch port) or on the ISP circuit.
  * **BGP / ECMP Route Flap Tracking**: Detects mid-session upstream IP path changes at any hop, timestamps the transition (`OldIP -> NewIP`), and logs whether latency or loss shifted during the failover.
  * **Autonomous System (ASN) & Peering Attribution (`DIAG-004`)**: Queries Team Cymru DNS whois via [`LookupASN()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/asn/asn.go#L41-L108) to identify the carrier/ISP owning each hop and pinpoint congestion at ISP-to-ISP peering boundaries.
  * **Executive & Technician Training Reports**: Exports comprehensive Markdown diagnostic reports with Unicode latency sparklines, ASCII distribution charts, and actionable field remediation steps.

### 2. Multi-Protocol Subnet Auto-Scanner & IEEE OUI Hardware Fingerprinting
* **Source**: [`pkg/scanner/scanner.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/scanner/scanner.go), [`pkg/scanner/oui.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/scanner/oui.go), [`pkg/scanner/detect.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/scanner/detect.go)
* **What it is designed to help with**:
  * **Rapid Subnet Inventory Across Multiple Networks**: Automatically detects local interface CIDRs via [`DetectSubnets()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/scanner/detect.go#L15-L53) or accepts custom CIDR blocks, sweeping up to 100 hosts concurrently using native ICMP + TCP connect probes across 18 common management and infrastructure ports.
  * **Multi-Network File Differentiation & Collision Safety**: Appends the sanitized network CIDR to scan report filenames (e.g., `subnet_scan_172.29.152.0_24_20261106_173000.md` via [`DefaultScanFilename()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/scanner/scanner.go#L525-L542)) and prompts for `[O]verwrite (default)` or `[A]ppend` when a target file already exists ([`WriteScanFile()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/scanner/scanner.go#L544-L579)).
  * **5-Stage Hostname Discovery Cascade**: Resolves device identities even when internal DNS is missing or incomplete via [`resolveHostnameCascade()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/scanner/scanner.go#L194-L246):
    1. Local OS Hostname (for local interface IPs)
    2. Reverse DNS (`PTR`) with bounded timeout
    3. Windows/Samba NetBIOS Node Status (`NBSTAT` UDP 137)
    4. Apple/Linux/IoT Unicast Multicast DNS (`mDNS` UDP 5353)
    5. TLS Certificate CommonName (`CN`) / Subject Alternative Name (`SAN`), HTTP `<title>` / `Server` headers, and SSH protocol banners
  * **IEEE OUI Hardware Fallback for Unlabeled Hosts**: When all 5 hostname discovery protocols fail, [`FallbackDeviceIdentity()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/scanner/oui.go#L417-L466) combines the MAC vendor and open port profile to synthesize an informative identifier (e.g., `[MikroTik Router/Switch (08:55:31)]`, `[Ubiquiti Network Device (74:83:C2)]`, `[Virtual Machine (VMware) (00:50:56)]`, or `[Randomized/Private MAC (DA:A1:19)]`). Includes extensive OUI coverage for **MikroTik, Cisco/Meraki, Juniper, Arista, Fortinet, Palo Alto, SonicWall, WatchGuard, Sophos, Check Point, Netgate/pfSense, Ubiquiti, Ruckus, Aruba/HPE, Extreme, Brocade, TP-Link, Netgear, D-Link, DrayTek, ZyXEL, Peplink, Teltonika, Ciena, Adtran, Calix, Nokia/Alcatel-Lucent, Ericsson, Cambium, Synology, QNAP, Supermicro/Dell iDRAC**, and more.

### 3. SSH Fleet Session Manager, Legacy Device Proxy & CSV Import/Export
* **Source**: [`pkg/ssh/cli.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/cli.go), [`pkg/ssh/crypto.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/crypto.go), [`pkg/ssh/inventory.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/inventory.go), [`pkg/ssh/importer.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/importer.go), [`pkg/ssh/terminal.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/terminal.go), [`pkg/ssh/detector.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/detector.go), [`pkg/ssh/logger.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/logger.go)
* **What it is designed to help with**:
  * **Centralized Network Equipment Inventory**: Stores switches, routers, firewalls, and Linux servers in `~/.netpulse-ssh/inventory.yaml` with fuzzy search, site/vendor grouping, and automated multi-vendor OS/model detection (`Cisco IOS/NX-OS`, `FortiOS`, `JunOS`, `MikroTik RouterOS`, `Arista EOS`, `Palo Alto PAN-OS`, `Linux`).
  * **Seamless Legacy Switch & Router Compatibility**: Modern OpenSSH clients reject older switches/firewalls that only support `diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`, `ssh-rsa`, or `aes128-cbc`. [`BuildSSHCommand()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/terminal.go#L35-L120) automatically injects legacy algorithm flags when `LegacyMode` is enabled for a device.
  * **Automatic Session Audit Logging**: [`SessionLogger`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/logger.go#L17-L79) captures timestamped terminal transcripts in `./NetPulse_Session_Logs` for change-management documentation and troubleshooting history.
  * **Bulk CSV Import & Export with Duplicate-IP Protection**:
    * **Import**: Ingests spreadsheets/exports with flexible column mapping (`ip`/`host`, `name`/`hostname`, `vendor`, `username`, `port`, `site`, `legacy`). When an imported host shares an IP with an existing saved session, prompts `[K]eep original (default)` vs `[O]verwrite` (with `KA` / `OA` batch options).
    * **Export**: Exports saved sessions to CSV via [`ExportCSVDevices()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/importer.go#L278-L361) while **never** exporting passwords and prompting whether to keep or strip login usernames (`[y/N, default No]`).

### 4. Background Session Pinning & Multiplexer
* **Source**: [`pkg/session/manager.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/session/manager.go)
* **What it is designed to help with**:
  * **Concurrent Multi-Tool Workflows**: Network engineers can press `p` inside an active MTR telemetry display (or background an SSH session) to keep long-running packet loss/route-flap monitoring alive in the background while running DNS benchmarks, subnet scans, or SSH sessions, then resume via option `[0] Resume Pinned Background Sessions`.

### 5. DNS Benchmark & Spoofing / Hijack Auditor
* **Source**: [`pkg/dns/dns.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/dns/dns.go)
* **What it is designed to help with**:
  * **OS-Aware Local Resolver Benchmarking**: [`DetectLocalDNS()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/dns/dns.go#L156-L241) discovers the true upstream DNS servers on Linux (supporting `resolvectl status`, `nmcli dev show`, `/run/systemd/resolve/resolv.conf`, and `/etc/resolv.conf` even behind `127.0.0.53` stub listeners), macOS (`scutil --dns`), and Windows (`ipconfig /all`), benchmarking them head-to-head against Cloudflare (`1.1.1.1`), Google (`8.8.8.8`), Quad9 (`9.9.9.9`), and OpenDNS (`208.67.222.222`).
  * **DNS Hijacking & NXDOMAIN Redirection Detection**: Verifies whether local or ISP resolvers hijack non-existent domains (`NXDOMAIN`), tamper with canonical records, or fail `DNSSEC` validation.

### 6. Passive Layer-2 Switch Port Discovery (`LLDP` / `CDP`)
* **Source**: [`pkg/switchprobe/switchprobe.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/switchprobe/switchprobe.go)
* **What it is designed to help with**:
  * **Tracing Unlabeled Wall Jacks & Patch Panels**: Passively listens for IEEE `802.1AB LLDP` (`01:80:c2:00:00:0e`) and Cisco `CDP` (`01:00:0c:cc:cc:cc`) Layer-2 multicast frames to reveal the exact upstream switch name, physical port ID, native VLAN, management IP, and PoE capability—while filtering out local hypervisor virtual NICs via [`IsVirtualMAC()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/switchprobe/switchprobe.go#L48-L62).

### 7. Rogue DHCP Detector, LAN Infrastructure Prober & Automated Site Audit
* **Source**: [`pkg/dhcp/dhcp.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/dhcp/dhcp.go), [`pkg/lanservices/lanservices.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/lanservices/lanservices.go), [`pkg/audit/security.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/audit/security.go), [`pkg/audit/site.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/audit/site.go), [`pkg/netmap/netmap.go`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/netmap/netmap.go)
* **What it is designed to help with**:
  * **Hunting Unauthorized / Competing DHCP Servers**: Broadcasts `DHCPDISCOVER` packets with a randomized client MAC and collects all `DHCPOFFER` responses over a 4-second window, flagging multiple competing DHCP servers that cause IP conflicts or man-in-the-middle gateway spoofing.
  * **Verifying Core LAN Services**: Audits NTP time synchronization (stratum & clock offset), Active Directory / LDAP domain controllers, SMB/CIFS shares, SNMP agents, and NetBIOS naming services.
  * **Identifying Exposed High-Risk Services**: Scans discovered assets for unencrypted or high-risk ports (`Telnet 23`, `FTP 21`, `SNMPv1/v2c 161`, `SMB 445`, `RDP 3389`, unencrypted HTTP management consoles) and computes a per-host risk score.
  * **One-Click Full Site Turn-Up / Compliance Audit**: Orchestrates subnet discovery, LAN service checks, DNS benchmarks, rogue DHCP detection, MTR gateway telemetry, and ASCII/Mermaid network topology mapping into a single comprehensive Markdown/JSON report.

---

## Part 2: Security Architecture & SSH Master Password Vault Implementation

### 1. Cryptographic Design of the SSH Master Password Vault (`pkg/ssh/crypto.go`)

```
User Master Password (min 8 chars, letter + number + symbol, anti-dictionary/leet)
        │
        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ PBKDF2-HMAC-SHA256 (600,000 Iterations + 128-bit CSPRNG Salt)           │
│ Output: 64-byte Derived Key Block (dk[0:64])                            │
└───────────────────┬───────────────────────────────────┬─────────────────┘
                    │                                   │
     First 256 bits │ dk[0:32]          Second 256 bits │ dk[32:64]
                    ▼                                   ▼
      ┌───────────────────────────┐       ┌───────────────────────────┐
      │ 256-bit Encryption Key    │       │ SHA-256(dk[32:64])        │
      │ (Zeroed from RAM on exit) │       │ -> KeyHash (Verification) │
      └─────────────┬─────────────┘       └─────────────┬─────────────┘
                    │                                   │
                    ▼                                   ▼
      ┌───────────────────────────┐       ┌───────────────────────────┐
      │ AES-256-GCM AEAD Cipher   │       │ crypto/subtle             │
      │ + 96-bit CSPRNG Nonce     │       │ ConstantTimeCompare()     │
      └─────────────┬─────────────┘       └───────────────────────────┘
                    │
                    ▼
      ~/.netpulse-ssh/vault.enc (chmod 0600 inside 0700 dir, atomic rename)
```

1. **Zero-Knowledge Master Password & Split-Key Derivation ([`deriveKeys()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/crypto.go#L233-L250))**:
   * The master password is never stored in any form.
   * When unlocking or sealing the vault, [`deriveKeys()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/crypto.go#L233-L250) runs `PBKDF2-HMAC-SHA256` with **600,000 iterations** (`defaultIterations = 600000`, aligned with OWASP Password Storage Cheat Sheet recommendations for `PBKDF2-HMAC-SHA256`) and a unique **128-bit (16-byte) CSPRNG salt** (`crypto/rand`) to produce 64 bytes (512 bits) of key material.
   * **Key Splitting**:
     * **Bytes `0..31` (256 bits)** form `encKey`, used strictly as the `AES-256-GCM` symmetric encryption key.
     * **Bytes `32..63` (256 bits)** are hashed once more with `SHA-256` to form `KeyHash`.
   * **Why Split-Key Verification Matters**: Storing a hash of the second half (`dk[32:64]`) provides an explicit, cryptographically independent password verification check without exposing any information about the `AES-256` encryption key (`dk[0:32]`), and verifying it with `subtle.ConstantTimeCompare(keyHash, vf.KeyHash)` in [`Unlock()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/crypto.go#L252-L296) eliminates timing side-channel leaks.

2. **Authenticated Encryption with Associated Data (`AES-256-GCM`) ([`save()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/crypto.go#L350-L395))**:
   * Device passwords (keyed by immutable device UUID) are marshaled to JSON in memory and encrypted with `AES-256-GCM` using a fresh **96-bit (12-byte) cryptographically random nonce** generated via `io.ReadFull(rand.Reader, nonce)` on every single write.
   * `GCM` (Galois/Counter Mode) enforces **authenticated encryption**: its 128-bit authentication tag guarantees both confidentiality and integrity. Any bit-flip or tampering with `vault.enc` causes `gcm.Open()` to reject the ciphertext immediately.
   * On master password rotation ([`ChangeMasterPassword()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/crypto.go#L329-L348)), both the 128-bit `PBKDF2` salt and the 96-bit `AES-GCM` nonce are regenerated from `crypto/rand`.

3. **Explicit Memory Zeroization ([`zeroBytes()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/crypto.go#L397-L401) & [`Lock()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/crypto.go#L298-L307))**:
   * The intermediate 64-byte PBKDF2 buffer (`dk`), the 32-byte encryption key (`encKey`), and temporary plaintext JSON buffers (`plain`) are explicitly overwritten with zeros (`for i := range b { b[i] = 0 }`) via `defer zeroBytes(...)` immediately after encryption or decryption completes, minimizing the window in which key material resides in process memory.

4. **Strict Master Password Policy & Anti-Dictionary / Leet-Speak Filtering ([`ValidateMasterPassword()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/crypto.go#L68-L141))**:
   * Enforces a minimum of **8 characters** (while grading 12+ and 16+ characters as `Strong` / `Very Strong` via [`PasswordStrengthLabel()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/crypto.go#L143-L163)).
   * Requires at least **one letter**, **one digit (`0-9`)**, and **one special/symbol character**, plus at least **4 distinct characters** to block repetitive strings.
   * **Anti-Dictionary & Leet-Speak Normalization**: Strips leading/trailing digits and symbols and de-obfuscates common leet-speak substitutions (`@`/`4` $\rightarrow$ `a`, `0` $\rightarrow$ `o`, `1`/`!` $\rightarrow$ `i`, `3` $\rightarrow$ `e`, `$`/`5` $\rightarrow$ `s`, `7` $\rightarrow$ `t`) before checking against a blocklist of common dictionary, IT, and networking roots (`password`, `admin`, `netpulse`, `cisco`, `mikrotik`, `fortinet`, `ubiquiti`, `juniper`, `security`, `qwerty`, etc.). Passwords like `P@ssw0rd1!` or `Fortinet2026!` are automatically rejected.

5. **Irreversible Erase-on-Lost-Master-Password Policy ([`EraseVault()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/crypto.go#L222-L231))**:
   * Because the vault is genuinely zero-knowledge with no recovery backdoor, losing the master password renders `vault.enc` permanently undecryptable.
   * After 3 failed unlock attempts (or by typing `ERASE` at the unlock prompt in [`PromptUnlockOrEraseVault()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/cli.go#L220-L271)), the user must explicitly confirm `ERASE` to permanently delete `~/.netpulse-ssh/vault.enc` before initializing a fresh vault. Non-sensitive host metadata (`inventory.yaml`) remains intact so device IPs and hostnames are not lost.

---

### 2. Defense-in-Depth Measures Across the Suite

* **Strict Serialization Exclusion (`json:"-" yaml:"-"`)**:
  * In [`models.Device`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/models/device.go#L65-L85), the runtime `Password` field is tagged `json:"-" yaml:"-"` and excluded from [`ToDict()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/models/device.go#L107-L128), making it impossible for `inventory.yaml` or JSON exports to accidentally serialize a password in cleartext.
* **Copy-on-Connect Session Isolation**:
  * When launching an SSH session in [`RunInteractiveMenu()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/cli.go#L350-L395), NetPulse creates a shallow copy (`sessionDev := *target`) before populating the decrypted or one-time password, ensuring the shared in-memory inventory slice never retains transient credentials.
* **Raw Terminal Password Masking**:
  * [`ReadPasswordMasked()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/cli.go#L66-L143) switches the TTY into raw mode via `golang.org/x/term`, intercepts individual keystrokes, renders `*` feedback on `stderr`, and handles Backspace, `Ctrl+U`, and `Ctrl+C` cleanly so passwords never echo to the terminal or leak into shell history.
* **CSV Credential Sanitization (Import & Export)**:
  * **Export**: [`ExportCSVDevices()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/importer.go#L278-L361) never writes password columns and defaults to stripping login usernames (`Keep login usernames (Username column) in exported CSV? [y/N, default No]`).
  * **Import**: [`ParseCSV()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/importer.go#L72-L85) explicitly filters out `password`, `passwd`, `pass`, and `secret` columns so sensitive columns in third-party CSVs are never swept into plaintext device `Tags`.
* **Filesystem Hardening & Atomic Writes**:
  * `~/.netpulse-ssh/` is created with `0700` permissions, and `vault.enc`, `inventory.yaml`, and exported CSV files are written with `0600` (owner read/write only) permissions using PID-scoped temporary files (`*.tmp.<pid>`) followed by atomic `os.Rename()`.
* **SSH Execution Safety**:
  * [`RunCommand()`](file:///home/kip/DEV/Network%20and%20Tech%20Tools/netpulse-go/pkg/ssh/terminal.go#L252-L295) passes `-o BatchMode=yes` when no password is provided so automated background discovery probes never hang waiting on interactive password prompts, and uses `sshpass -e` (passing the secret via an ephemeral process environment variable rather than CLI arguments) so passwords are never visible in `ps aux` or `/proc/<pid>/cmdline`.
