# Ouranos-Go Execution Workflow: NetPulse-Go Protocol Parity & Python Archival

**Target Repository:** `DEV/Network and Tech Tools/netpulse-go`  
**Orchestrator:** `Ouranos-Go`  
**Objective:** Port remaining Layer-2/Layer-3 discovery capabilities (LLDP-MED Voice VLAN & PoE, IEEE 802.3 LACP/MTU, MikroTik MNDP, and STP/PVST+ BPDU fallback) from `NetPulse/python_switch.py` into `netpulse-go/pkg/switchprobe`, enforce cross-platform build/encoding invariants, and safely archive the legacy Python codebase.

---

## 1. Agent Role Assignments (`Ouranos-Go` Pipeline)

Map this workflow across three specialized agent roles inside your `Ouranos-Go` execution graph:

1. **`ProtoParse-Agent` (Implementation & Test Synthesis)**
   * **Scope:** `pkg/switchprobe/switchprobe.go`, `pkg/switchprobe/pcap.go`, `pkg/switchprobe/switchprobe_test.go`
   * **Responsibilities:** Implement binary TLV/frame decoders for LLDP-MED, 802.3, MikroTik MNDP, and STP/PVST+ BPDUs, plus table-driven unit tests with synthetic byte fixtures.
2. **`NetPulse-SysGuard` (OS Capture Drivers & Encoding Compliance)**
   * **Scope:** `pkg/switchprobe/raw_linux.go`, `pkg/switchprobe/raw_windows.go`, `pkg/switchprobe/raw_darwin.go`, `scripts/*.ps1`, `test_modules_test.go`
   * **Responsibilities:** Update BPF capture filters (`tcpdump` / `dumpcap` / Npcap) so MNDP (`udp port 5678`) and STP/PVST+ (`01:80:c2:00:00:00`, `01:00:0c:cc:cc:cd`) pass through unprivileged capture fallbacks; verify cross-platform compilation (`linux/amd64`, `windows/amd64`, `darwin/arm64`) and Windows PowerShell UTF-8 BOM + CRLF + ASCII invariants.
3. **`Repo-Archivist` (Cleanup & Integration Verification)**
   * **Scope:** `DEV/Network and Tech Tools/`
   * **Responsibilities:** Archive `NetPulse/` into `_archive/netpulse-python/` while preserving `Fantastirack/` as an active sibling tool, and verify end-to-end demo/PCAP execution.

---

## 2. Step-by-Step Execution DAG

### Stage 1: Data Model & Binary Protocol Decoders (`ProtoParse-Agent`)

* **Task 1.1 — Extend `SwitchNeighbor` Struct (`pkg/switchprobe/switchprobe.go`)**
  * Add JSON-tagged fields to `SwitchNeighbor`:
    * `VlanName string` (`json:"vlan_name"`)
    * `VoiceVlan string` (`json:"voice_vlan"`)
    * `PoEStatus string` (`json:"poe_status"`)
    * `LACPStatus string` (`json:"lacp_status"`)
    * `MaxFrameSize string` (`json:"max_frame_size"`)
    * `SerialNum string` (`json:"serial_num"`)
    * `Manufacturer string` (`json:"manufacturer"`)
    * `IsFallback bool` (`json:"is_fallback,omitempty"`)
  * Update `MergeNeighbor(dst, src *SwitchNeighbor)` so non-empty values for all new fields merge cleanly without overwriting existing values.

* **Task 1.2 — Expand IEEE 802.1, 802.3 & TIA LLDP-MED TLVs (`ParseLLDPFrame`)**
  * Inside `case 127:` (Organizationally Specific TLVs):
    * **OUI `00:80:c2` (IEEE 802.1):** Keep Subtype `1` (PVID) and add Subtype `3` (VLAN Name).
    * **OUI `00:12:0f` (IEEE 802.3):** Keep Subtype `1` (MAC/PHY Duplex) and add:
      * Subtype `2`: Power via MDI (`802.3af` / `802.3at` PSE/PD role, enabled state, power class).
      * Subtype `3`: Link Aggregation (LACP active trunk status & Port-Channel ID).
      * Subtype `4`: Maximum Frame Size (MTU & Jumbo Frame detection when `> 1522` bytes).
    * **OUI `00:12:bb` (TIA TR-41 LLDP-MED):** Set `neighbor.Protocol = "LLDP-MED"` and decode:
      * Subtype `2`: Network Policy (App Type `1` Voice / `2` Voice Signaling, VLAN ID, Tagged/Untagged bit).
      * Subtype `4`: Extended Power-via-MDI (`0.1W` wattage resolution and PSE/PD source).
      * Subtype `8`: Serial Number.
      * Subtype `9`: Manufacturer Name.
      * Subtype `10`: Model Name.

* **Task 1.3 — Implement MikroTik MNDP & STP/PVST+ BPDU Parsers**
  * Add `ParseMNDPPayload(udpPayload []byte, srcIP, srcMac string) (*SwitchNeighbor, error)` decoding MNDP TLVs:
    * `1` (MAC Address), `5` (Identity), `6` (RouterOS Version), `7` (Platform), `12` (Board/Model), `16` (Interface Name), `17` (IPv4 Management Address).
  * Add `ParseSTPBPDU(rawEthernet []byte) (*SwitchNeighbor, error)` supporting:
    * Standard IEEE 802.1D / RSTP 802.1w LLC (`0x42 0x42 0x03`) to `01:80:c2:00:00:00`.
    * Cisco PVST+ SNAP (`0xaa 0xaa 0x03 0x00 0x00 0x0c 0x01 0x0b`) to `01:00:0c:cc:cc:cd`, including 802.1Q outer tags, Bridge Priority Extended System ID VLAN extraction, and Cisco Originating VLAN TLV (`0x0000`).
    * Mark returned neighbor with `IsFallback: true`.
  * Wire both decoders into `decodeSwitchFrame` (UDP port `5678` for MNDP; STP multicast MACs for BPDU fallback) and add `FilterAuthoritativeNeighbors(neighbors []*SwitchNeighbor) []*SwitchNeighbor` so authoritative LLDP/CDP/MNDP frames suppress STP fallback entries when both are captured.

* **Task 1.4 — Update CLI & Markdown Reporting**
  * Update `DisplaySwitchReport` and `ExportMarkdownReport` in `pkg/switchprobe/switchprobe.go` to render `VlanName`, `VoiceVlan`, `PoEStatus`, `LACPStatus`, `MaxFrameSize`, and `SerialNum` when populated, plus a clear banner notice when `IsFallback == true`.

---

### Stage 2: OS Capture Filters & Cross-Platform Verification (`NetPulse-SysGuard`)

* **Task 2.1 — Update BPF Filter Expressions**
  * Locate the BPF filter constants in `pkg/switchprobe/raw_linux.go` and `pkg/switchprobe/raw_windows.go`.
  * Expand the filter from LLDP/CDP-only to:
    ```text
    ether proto 0x88cc or ether dst 01:00:0c:cc:cc:cc or ether dst 01:80:c2:00:00:00 or ether dst 01:00:0c:cc:cc:cd or udp port 5678
    ```
  * Ensure `CaptureSwitchNeighbors` applies `FilterAuthoritativeNeighbors` before returning final results.

* **Task 2.2 — Synthesize Unit Tests (`pkg/switchprobe/switchprobe_test.go`)**
  * Create deterministic byte-slice unit tests covering:
    1. `TestParseLLDPMED_VoiceVlanAndPoE`: Validates Voice VLAN extraction (`VLAN 100 (Tagged)`), `0.1W` PoE wattage (`15.4W`), Serial Number, and LACP Port-Channel ID.
    2. `TestParseMNDPPayload`: Validates MikroTik Identity, Board (`CRS326-24G-2S+`), RouterOS version, Management IP, and egress interface (`ether1`).
    3. `TestParseSTPBPDU_CiscoPVST`: Validates Cisco PVST+ Root Bridge detection, STP Port ID decoding, and Originating VLAN TLV parsing.
    4. `TestFilterAuthoritativeNeighbors`: Verifies that an STP fallback record is dropped when an LLDP or CDP beacon from the same link is present, but retained when STP is the sole protocol seen.

* **Task 2.3 — Run Automated Quality Gates**
  * Execute all unit and encoding invariant tests:
    ```bash
    cd "DEV/Network and Tech Tools/netpulse-go"
    go test -v ./pkg/... ./...
    ```
  * Verify cross-platform compilation:
    ```bash
    GOOS=linux GOARCH=amd64 go build -o /tmp/netpulse-linux ./cmd/netpulse
    GOOS=windows GOARCH=amd64 go build -o /tmp/netpulse-win.exe ./cmd/netpulse
    GOOS=darwin GOARCH=arm64 go build -o /tmp/netpulse-mac ./cmd/netpulse
    ```
  * Confirm `TestWindowsScriptsEncoding` passes with zero warnings.

---

### Stage 3: Legacy Python Archival (`Repo-Archivist`)

* **Task 3.1 — Verify `Fantastirack/` Independence**
  * Confirm `DEV/Network and Tech Tools/Fantastirack/` has zero imports referencing `../NetPulse/` (only `~/.netpulse-ssh/inventory.yaml` shared config).
* **Task 3.2 — Archive `NetPulse/`**
  * Move `DEV/Network and Tech Tools/NetPulse` to `DEV/Network and Tech Tools/_archive/netpulse-python`.
  * Add a brief `ARCHIVED.md` note inside `_archive/netpulse-python/` pointing to `netpulse-go` as the active production binary and `Fantastirack/` for SNMPv3/ephemeral-SSH sweeps.

---

## 3. Ouranos-Go Task Configuration (JSON Schema)

You can feed this task manifest directly into `Ouranos-Go` to orchestrate the workflow:

```json
{
  "workflow_name": "netpulse-go-l2-parity-and-archive",
  "workspace": "DEV/Network and Tech Tools",
  "invariants": [
    "Preserve single-binary zero-CGO portability across Linux, Windows, and macOS",
    "All .ps1 scripts in netpulse-go must retain UTF-8 BOM, CRLF line endings, and 7-bit ASCII body",
    "Do not modify or archive the sibling Fantastirack directory"
  ],
  "stages": [
    {
      "id": "stage_1_protocol_parsers",
      "agent": "ProtoParse-Agent",
      "target_files": [
        "netpulse-go/pkg/switchprobe/switchprobe.go",
        "netpulse-go/pkg/switchprobe/switchprobe_test.go"
      ],
      "tasks": [
        "Extend SwitchNeighbor with VoiceVlan, PoEStatus, LACPStatus, MaxFrameSize, SerialNum, Manufacturer, VlanName, and IsFallback",
        "Implement IEEE 802.1 VLAN Name, IEEE 802.3 PoE/LACP/MTU, and TIA LLDP-MED (OUI 00:12:bb) TLV parsing in ParseLLDPFrame",
        "Implement ParseMNDPPayload (UDP 5678) and ParseSTPBPDU (802.1D/RSTP/Cisco PVST+) in switchprobe.go",
        "Wire MNDP and STP decoders into decodeSwitchFrame and add FilterAuthoritativeNeighbors",
        "Add unit tests for LLDP-MED, MNDP, STP/PVST+, and fallback filtering"
      ]
    },
    {
      "id": "stage_2_capture_and_gates",
      "agent": "NetPulse-SysGuard",
      "depends_on": ["stage_1_protocol_parsers"],
      "target_files": [
        "netpulse-go/pkg/switchprobe/raw_linux.go",
        "netpulse-go/pkg/switchprobe/raw_windows.go"
      ],
      "tasks": [
        "Update BPF filters to include STP multicast MACs (01:80:c2:00:00:00, 01:00:0c:cc:cc:cd) and UDP port 5678",
        "Apply FilterAuthoritativeNeighbors in CaptureSwitchNeighbors",
        "Run go test ./... and cross-compile for linux/amd64, windows/amd64, and darwin/arm64"
      ]
    },
    {
      "id": "stage_3_archive_python",
      "agent": "Repo-Archivist",
      "depends_on": ["stage_2_capture_and_gates"],
      "tasks": [
        "Verify Fantastirack has no runtime dependency on NetPulse/",
        "Move NetPulse/ to _archive/netpulse-python/ with ARCHIVED.md pointer"
      ]
    }
  ]
}
```