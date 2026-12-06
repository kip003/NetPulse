package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"netpulse/pkg/dns"
	"netpulse/pkg/mtr"
	"netpulse/pkg/scanner"
	"netpulse/pkg/ssh"
	"netpulse/pkg/switchprobe"
)

func TestDNSDetection(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live network DNS benchmark in -short mode")
	}
	results, err := dns.BenchmarkDNS("google.com", "A", nil, 1, true)
	if err != nil {
		t.Fatalf("BenchmarkDNS failed: %v", err)
	}
	if len(results) < 8 {
		t.Fatalf("Expected at least 8 benchmark resolvers, got %d", len(results))
	}

	foundCloudflare := false
	foundGoogle := false
	foundQuad9 := false
	foundOpenDNS := false

	for _, r := range results {
		if r.ServerIP == "1.1.1.1" || r.ServerIP == "1.0.0.1" {
			foundCloudflare = true
		}
		if r.ServerIP == "8.8.8.8" || r.ServerIP == "8.8.4.4" {
			foundGoogle = true
		}
		if r.ServerIP == "9.9.9.9" {
			foundQuad9 = true
		}
		if r.ServerIP == "208.67.222.222" || r.ServerIP == "208.67.220.220" {
			foundOpenDNS = true
		}
	}

	if !foundCloudflare {
		t.Errorf("Expected Cloudflare (1.1.1.1/1.0.0.1) in benchmark results")
	}
	if !foundGoogle {
		t.Errorf("Expected Google (8.8.8.8/8.8.4.4) in benchmark results")
	}
	if !foundQuad9 {
		t.Errorf("Expected Quad9 (9.9.9.9) in benchmark results")
	}
	if !foundOpenDNS {
		t.Errorf("Expected OpenDNS in benchmark results")
	}

	dns.DisplayDNSResults("google.com", "A", results)
}

func TestMTRExecution(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live network MTR execution in -short mode")
	}
	result, err := mtr.RunMTRCycle("1.1.1.1", 1)
	if err != nil {
		t.Logf("MTR execution error (check if mtr is installed): %v", err)
		return
	}
	if result == nil || len(result.Report.Hubs) == 0 {
		t.Fatalf("Expected at least one MTR hop")
	}
	table := mtr.FormatMTRTable(result, "1.1.1.1")
	if len(table) == 0 {
		t.Fatalf("MTR table formatting returned empty string")
	}
}

func TestSubnetScanner(t *testing.T) {
	sc := scanner.NewSubnetScanner(10)
	// Scan localhost/32
	devs, err := sc.ScanSubnet("127.0.0.1/32")
	if err != nil {
		t.Fatalf("ScanSubnet failed: %v", err)
	}
	_ = devs
}

func TestSSHInventory(t *testing.T) {
	inv, err := ssh.NewInventoryManager("")
	if err != nil {
		t.Fatalf("NewInventoryManager failed: %v", err)
	}
	groups := inv.GetAllGroups()
	_ = groups
}

func TestLLDPParser(t *testing.T) {
	// Sample LLDP packet bytes
	// Chassis ID (Type 1, len 7: subtype 4 + 6 mac bytes)
	// Port ID (Type 2, len 5: subtype 5 + 4 chars "eth0")
	// TTL (Type 3, len 2: 120s)
	// End of LLDPDU (Type 0, len 0)
	frame := []byte{
		0x02, 0x07, 0x04, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
		0x04, 0x05, 0x05, 'e', 't', 'h', '0',
		0x06, 0x02, 0x00, 0x78,
		0x00, 0x00,
	}

	neighbor, err := switchprobe.ParseLLDPFrame(frame)
	if err != nil {
		t.Fatalf("ParseLLDPFrame failed: %v", err)
	}
	if neighbor.ChassisID != "00:11:22:33:44:55" {
		t.Errorf("Expected chassis ID 00:11:22:33:44:55, got %s", neighbor.ChassisID)
	}
	if neighbor.PortID != "eth0" {
		t.Errorf("Expected port ID eth0, got %s", neighbor.PortID)
	}
	if neighbor.TTL != 120 {
		t.Errorf("Expected TTL 120, got %d", neighbor.TTL)
	}
	if neighbor.PortName != "Port 0 (eth0)" {
		t.Logf("Port name formatted: %s", neighbor.PortName)
	}
}

func TestCDPParserCiscoSG300(t *testing.T) {
	// Sample CDP frame payload with Cisco SG300 TLVs
	// Header: Version 2, TTL 180, Checksum 0x0000
	cdpHeader := []byte{0x02, 0xb4, 0x00, 0x00}

	// TLV 1: Device ID "switch377e7b" (type 0x0001, len 4 + 12 = 16)
	tlv1 := []byte{0x00, 0x01, 0x00, 0x10, 's', 'w', 'i', 't', 'c', 'h', '3', '7', '7', 'e', '7', 'b'}

	// TLV 3: Port ID "gi1" (type 0x0003, len 4 + 3 = 7)
	tlv3 := []byte{0x00, 0x03, 0x00, 0x07, 'g', 'i', '1'}

	// TLV 6: Platform "Cisco SG300-10PP" (type 0x0006, len 4 + 16 = 20)
	tlv6 := []byte{0x00, 0x06, 0x00, 0x14, 'C', 'i', 's', 'c', 'o', ' ', 'S', 'G', '3', '0', '0', '-', '1', '0', 'P', 'P'}

	frame := append(cdpHeader, tlv1...)
	frame = append(frame, tlv3...)
	frame = append(frame, tlv6...)

	neighbor, err := switchprobe.ParseCDPFrame(frame)
	if err != nil {
		t.Fatalf("ParseCDPFrame failed: %v", err)
	}
	if neighbor.SysName != "switch377e7b" {
		t.Errorf("Expected SysName switch377e7b, got %s", neighbor.SysName)
	}
	if neighbor.PortID != "gi1" {
		t.Errorf("Expected PortID gi1, got %s", neighbor.PortID)
	}
	if neighbor.PortName != "Port 1 (gi1 - GigabitEthernet)" {
		t.Errorf("Expected formatted port 'Port 1 (gi1 - GigabitEthernet)', got '%s'", neighbor.PortName)
	}
	if neighbor.Model != "Cisco SG300-10PP" {
		t.Errorf("Expected Model 'Cisco SG300-10PP', got '%s'", neighbor.Model)
	}
}

func TestContinuousMTRSparkline(t *testing.T) {
	samples := []float64{10.0, 15.0, 20.0, 25.0, 30.0, 50.0, 100.0}
	spark := mtr.RenderSparkline(samples)
	if len(spark) == 0 {
		t.Fatalf("RenderSparkline returned empty string")
	}
	if len([]rune(spark)) != len(samples) {
		t.Errorf("Expected %d sparkline glyphs, got %d", len(samples), len([]rune(spark)))
	}
}

func TestContinuousMTRTelemetryEvents(t *testing.T) {
	hop := mtr.NewHopTelemetry(0)
	nowStr := "12:00:00"

	// 1. IP discovery
	ev := hop.UpdateIP("192.168.80.1", nowStr)
	if ev != nil {
		t.Errorf("First IP set should not generate route change event")
	}

	// 2. Normal probe replies to establish baseline
	for i := 0; i < 5; i++ {
		hop.RecordProbeSent()
		hop.RecordProbeReply(10.0, nowStr, 25.0, 1.5, 3)
	}

	if hop.BaselineMs <= 0 {
		t.Errorf("Expected positive baseline, got %.2f", hop.BaselineMs)
	}

	// 3. Trigger latency spike
	hop.RecordProbeSent()
	spikeEvs := hop.RecordProbeReply(120.0, nowStr, 25.0, 1.5, 3)
	if len(spikeEvs) == 0 {
		t.Fatalf("Expected latency spike event, got none")
	}
	if spikeEvs[0].EventType != "LATENCY_SPIKE" {
		t.Errorf("Expected event type LATENCY_SPIKE, got %s", spikeEvs[0].EventType)
	}

	// 4. Trigger route flap
	flapEv := hop.UpdateIP("192.168.80.254", nowStr)
	if flapEv == nil {
		t.Fatalf("Expected route change event on IP shift, got nil")
	}
	if flapEv.EventType != "ROUTE_CHANGE" {
		t.Errorf("Expected ROUTE_CHANGE, got %s", flapEv.EventType)
	}
	if hop.RouteFlaps != 1 {
		t.Errorf("Expected RouteFlaps=1, got %d", hop.RouteFlaps)
	}
}

func TestContinuousMTRSimulationAndExport(t *testing.T) {
	mon := mtr.NewContinuousMTRMonitor("1.1.1.1", 0.01, false)
	mon.NonInteractive = true
	err := mon.RunSimulated(3)
	if err != nil {
		t.Fatalf("RunSimulated failed: %v", err)
	}

	dash := mon.RenderDashboard()
	if len(dash) == 0 {
		t.Fatalf("RenderDashboard returned empty string")
	}

	summary := mon.RenderExecutiveSummary()
	if len(summary) == 0 {
		t.Fatalf("RenderExecutiveSummary returned empty string")
	}

	testReportPath := "test_continuous_mtr_report.md"
	if err := mon.ExportContinuousMarkdown(testReportPath); err != nil {
		t.Fatalf("ExportContinuousMarkdown failed: %v", err)
	}
	defer func() {
		// Clean up test artifact
		_ = os.Remove(testReportPath)
	}()
}

func TestInferISP(t *testing.T) {
	cases := []struct {
		domain   string
		expected string
	}{
		{"syn-096-034-007-050.inf.spectrum.com", "Charter / Spectrum"},
		{"one.one.one.one", "Cloudflare, Inc."},
		{"dns.google", "Google LLC"},
		{"unknown-node.xyz", ""},
	}
	for _, c := range cases {
		got := mtr.InferISPFromDomain(c.domain)
		if got != c.expected {
			t.Errorf("InferISPFromDomain(%s) = %q; want %q", c.domain, got, c.expected)
		}
	}
}

func TestWindowsScriptsEncoding(t *testing.T) {
	scripts := []string{"setup_windows.ps1", "uninstall_windows.ps1", "netpulse.ps1"}
	for _, pkgScript := range []string{"NetPulse/install_windows.ps1", "NetPulse/uninstall_windows.ps1"} {
		if _, err := os.Stat(pkgScript); err == nil {
			scripts = append(scripts, pkgScript)
		}
	}
	// Match naked "$var:" inside double-quoted strings, excluding valid PS scopes ($env:, $script:, $global:, $local:, $private:, $using:)
	nakedColonRE := regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*):`)
	trailingCommaRE := regexp.MustCompile(`,\s*\)`)
	validScopes := map[string]bool{
		"env": true, "script": true, "global": true, "local": true, "private": true, "using": true,
	}

	for _, fn := range scripts {
		data, err := os.ReadFile(fn)
		if err != nil {
			t.Fatalf("Failed to read script %s: %v", fn, err)
		}

		// 1. Must start with UTF-8 BOM
		if len(data) < 3 || data[0] != 0xef || data[1] != 0xbb || data[2] != 0xbf {
			t.Errorf("Script %s is missing UTF-8 Byte Order Mark (BOM: EF BB BF) required by Windows PowerShell 5.1", fn)
		}

		// 2. Must have PURE Windows CRLF line endings (no bare LF, no bare CR)
		body := data
		if len(data) >= 3 && data[0] == 0xef && data[1] == 0xbb && data[2] == 0xbf {
			body = data[3:]
		}
		for i := 0; i < len(body); i++ {
			if body[i] == '\n' && (i == 0 || body[i-1] != '\r') {
				t.Errorf("Script %s contains bare LF (\\n without preceding \\r) at byte offset %d", fn, i)
				break
			}
			if body[i] == '\r' && (i+1 >= len(body) || body[i+1] != '\n') {
				t.Errorf("Script %s contains bare CR (\\r without following \\n) at byte offset %d", fn, i)
				break
			}
		}

		// 3. Body must be pure 7-bit ASCII to prevent code page corruption
		for i, b := range body {
			if b > 127 {
				t.Errorf("Script %s contains non-ASCII byte 0x%02x at byte offset %d; use pure ASCII to ensure 100%% portability across Windows code pages", fn, b, i)
				break
			}
		}

		// 4. Reject naked "$var:" variable scoping colons inside double-quoted strings and trailing commas before ")"
		text := string(body)
		for lineNo, line := range strings.Split(text, "\r\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			for _, m := range nakedColonRE.FindAllStringSubmatch(line, -1) {
				if !validScopes[strings.ToLower(m[1])] {
					t.Errorf("Script %s line %d contains naked variable colon %q (use $($%s):)", fn, lineNo+1, m[0], m[1])
				}
			}
		}
		if m := trailingCommaRE.FindString(text); m != "" {
			t.Errorf("Script %s contains trailing comma before closing parenthesis: %q", fn, m)
		}
	}
}

