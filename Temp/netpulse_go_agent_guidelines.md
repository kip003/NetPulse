# NetPulse-Go — Agent & Orchestrator Specification (`Ouranos-Go`)

This document defines the architectural boundaries, platform invariants, and verification gates for autonomous coding agents (`Ouranos-Go`) operating on `netpulse-go`.

---

## 1. Repository Architecture & Package Boundaries

`netpulse-go` is a single-binary, zero-CGO cross-platform network diagnostics and site-auditing suite targeting **Linux**, **Windows**, and **macOS**.

* **`cmd/netpulse/`**: CLI entrypoint, interactive TUI menu loop, flag parsing, and `--demo` / `--pcap` routing. Keep business logic out of `cmd/`.
* **`pkg/mtr/`**: Continuous dual-rate MTR engine (`1.0s` first-mile RFC 1918/6598 & ISP handoff workers vs. `4.0s` WAN workers), Win32 `iphlpapi.dll` ICMP echo bindings, raw non-blocking terminal input (`input_windows.go` / `input_unix.go`), and 8-rule path diagnostics (`diagnostics.go`).
* **`pkg/switchprobe/`**: Passive Layer-2/Layer-3 discovery engine (`LLDP`, `LLDP-MED`, `CDP`, `MNDP`, `STP/RSTP/PVST+`), offline `.pcap`/`.pcapng` frame replay (`pcap.go`), and OS-specific capture drivers (`raw_linux.go`, `raw_windows.go`, `raw_darwin.go`).
* **`pkg/audit/`**: 7-phase concurrent site audit orchestrator (`site.go`), executive health scoring, and interactive HTML5/Vis.js topology map generator.
* **`pkg/scanner/`**: Multi-threaded subnet host discovery (ICMP, TCP SYN/connect, ARP table inspection, OUI vendor lookup).
* **`pkg/dns/`**: Multi-resolver DNS propagation, latency benchmarking, and record auditing.
* **`pkg/ssh/`**: Multi-vendor fleet command runner and encrypted credential vault (`PBKDF2-HMAC-SHA256` 600k iterations + `AES-256-GCM`).
* **`scripts/`**: Cross-platform installer, uninstaller, and wrapper scripts (`.sh` for Linux/macOS, `.ps1` for Windows).

---

## 2. Hard Invariants (Must Never Be Violated)

1. **Zero-CGO Static Portability:**
   * Never introduce C library dependencies (`CGO_ENABLED=1`) such as `libpcap` headers.
   * Raw packet capture on Linux must use pure Go `syscall` (`AF_PACKET`) with `tcpdump` fallback; Windows must use Npcap/WinPcap DLL dynamic loading (`syscall.NewLazyDLL`) or `dumpcap`/`pktmon` fallback; macOS must use `/dev/bpf*` or `tcpdump`.
2. **Windows PowerShell Encoding Strictness:**
   * Every `.ps1` file under `scripts/` (and any newly created PowerShell script) **MUST** be encoded as:
     * **UTF-8 with BOM** (`0xEF 0xBB 0xBF`)
     * **CRLF** (`\r\n`) line endings
     * **7-bit ASCII body** (no smart quotes, em-dashes, or Unicode box-drawing characters inside `.ps1` files; use standard ASCII equivalents like `-`, `--`, `[OK]`).
   * This is enforced automatically by `TestWindowsScriptsEncoding`.
3. **OS Build Tag Isolation:**
   * Platform-specific syscalls (`windows.NewLazyDLL`, `syscall.AF_PACKET`, `syscall.TIOCGWINSZ`) must remain strictly isolated in `*_windows.go`, `*_linux.go`, `*_darwin.go`, or `*_unix.go` files with matching `//go:build` constraints.
4. **Offline & Demo Mode Parity:**
   * Any new diagnostic metric or protocol field added to `pkg/mtr`, `pkg/switchprobe`, or `pkg/audit` must also work cleanly with offline fixtures (`--demo` and `--pcap`) without requiring live network hardware.
5. **Sibling Project Separation:**
   * Do **not** merge `Fantastirack/` (located in the parent `Network and Tech Tools/` directory) into `netpulse-go`. `Fantastirack` remains a standalone Python tool for SNMPv3 active sweeps and ephemeral-account switch topology mapping.

---

## 3. Agent Personas & Responsibilities

When `Ouranos-Go` dispatches tasks in this repository, assign them to the appropriate role:

* **`ProtoParse-Agent`**
  * **Focus:** Binary frame/TLV dissectors (`pkg/switchprobe`), vendor CLI output parsers (`pkg/ssh`), and table-driven unit tests (`*_test.go`).
  * **Rule:** Every parser change requires deterministic byte-slice or fixture tests covering both valid payloads and truncated/malformed frames.
* **`NetPulse-SysGuard`**
  * **Focus:** OS-specific syscalls (`raw_*.go`, `input_*.go`), BPF filter parity across platforms, `Makefile` / `.github` CI workflows, and PowerShell script encoding compliance.
  * **Rule:** Must verify cross-compilation for `linux/amd64`, `windows/amd64`, and `darwin/arm64` before marking any task complete.
* **`Telemetry-Auditor`**
  * **Focus:** `pkg/mtr/diagnostics.go` heuristic rules and `pkg/audit/site.go` health scoring thresholds.
  * **Rule:** Back any threshold or heuristic rule adjustment with regression test cases in `diagnostics_test.go` to prevent false-positive `[LOCAL_SPIKE]` or `[WAN_SPIKE]` alerts.

---

## 4. Mandatory Verification Gates

Before finalizing any pull request or agent commit, run the following checks from the `netpulse-go/` root:

```bash
# 1. Run all unit tests and Windows PowerShell encoding checks
go test -v ./pkg/... ./...

# 2. Verify zero-CGO cross-platform builds
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -o /tmp/netpulse-linux ./cmd/netpulse
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o /tmp/netpulse-win.exe ./cmd/netpulse
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -o /tmp/netpulse-mac ./cmd/netpulse

# 3. Smoke-test offline demo modes
go run ./cmd/netpulse switch --demo
go run ./cmd/netpulse audit --demo
```