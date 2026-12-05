package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"netpulse/internal/termui"
)

func TestResolveOutputPath(t *testing.T) {
	absInput := filepath.Join(os.TempDir(), "netpulse_test_report.md")
	if got := resolveOutputPath(absInput); got != absInput {
		t.Errorf("resolveOutputPath(%q) = %q, want unchanged absolute path", absInput, got)
	}

	pwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd failed: %v", err)
	}
	relInput := "report.md"
	want := filepath.Join(pwd, relInput)
	if got := resolveOutputPath(relInput); got != want {
		t.Errorf("resolveOutputPath(%q) = %q, want %q", relInput, got, want)
	}

	if got := resolveOutputPath(""); got != "" {
		t.Errorf("resolveOutputPath empty = %q, want empty", got)
	}
}

func TestExtractGlobalFlagsAndNoColor(t *testing.T) {
	filtered, noColor := extractGlobalFlags([]string{"--no-color", "dns", "example.com", "--json"})
	if !noColor {
		t.Fatalf("expected noColor=true")
	}
	if len(filtered) != 3 || filtered[0] != "dns" || filtered[1] != "example.com" || filtered[2] != "--json" {
		t.Fatalf("unexpected filtered args: %v", filtered)
	}

	applyColorSettings(true)
	if !termui.NoColor() {
		t.Errorf("expected termui.NoColor()=true after applyColorSettings(true)")
	}
	if C_RED != "" || C_RESET != "" {
		t.Errorf("expected ANSI vars cleared when noColor=true, got C_RED=%q", C_RED)
	}
	termui.SetNoColor(false)
}

func TestParseMTRFlags(t *testing.T) {
	opts := parseMTRFlags([]string{"8.8.8.8", "--snapshot", "-c", "5", "-i", "1.5", "--gw-interval", "0.5", "--json", "-o", "out/mtr.md"})
	if opts.target != "8.8.8.8" || !opts.snapshot || !opts.jsonMode {
		t.Fatalf("unexpected core MTR opts: %+v", opts)
	}
	if opts.cycles != 5 || opts.interval != 1.5 || opts.gwInterval != 0.5 || opts.outputFile != "out/mtr.md" {
		t.Fatalf("unexpected numeric/output MTR opts: %+v", opts)
	}
}

func TestParseSwitchFlags(t *testing.T) {
	opts := parseSwitchFlags([]string{"--demo", "cisco", "--json", "-o", "reports/sw.md"})
	if !opts.demoMode || opts.vendorFilter != "cisco" || !opts.jsonMode || opts.outputFile != "reports/sw.md" {
		t.Fatalf("unexpected switch opts: %+v", opts)
	}

	optsPcap := parseSwitchFlags([]string{"capture.pcapng", "--json"})
	if optsPcap.pcapFile != "capture.pcapng" || !optsPcap.jsonMode {
		t.Fatalf("unexpected switch pcap opts: %+v", optsPcap)
	}
}

func TestParseDNSFlags(t *testing.T) {
	opts := parseDNSFlags([]string{"cloudflare.com", "-t", "aaaa", "-p", "4", "--json", "--output=dns/out.md"})
	if opts.domain != "cloudflare.com" || opts.recordType != "AAAA" || opts.probes != 4 || !opts.jsonMode || opts.outputFile != "dns/out.md" {
		t.Fatalf("unexpected DNS opts: %+v", opts)
	}
}

func TestParseSubnetFlags(t *testing.T) {
	opts := parseSubnetFlags([]string{"10.0.0.0/24", "--json", "-a", "-o", "sub/scan.json"}, "192.168.1.0/24")
	if opts.subnet != "10.0.0.0/24" || !opts.jsonMode || !opts.appendMode || opts.outputFile != "sub/scan.json" {
		t.Fatalf("unexpected subnet opts: %+v", opts)
	}
}

func TestParseAuditFlagsDemoDoesNotClobberDefaultReport(t *testing.T) {
	// Live non-JSON audit defaults to site_audit_report.md
	liveOpts := parseAuditFlags([]string{"8.8.8.8", "10.1.0.0/24"}, "192.168.1.0/24")
	if liveOpts.outputFile != "site_audit_report.md" || liveOpts.target != "8.8.8.8" || liveOpts.subnet != "10.1.0.0/24" {
		t.Fatalf("unexpected live audit opts: %+v", liveOpts)
	}

	// Demo mode must NOT default to overwriting site_audit_report.md
	demoOpts := parseAuditFlags([]string{"--demo"}, "192.168.1.0/24")
	if !demoOpts.demo || demoOpts.outputFile != "" {
		t.Fatalf("demo audit must not set default outputFile, got: %+v", demoOpts)
	}

	// JSON mode must NOT auto-write markdown unless -o is explicitly given
	jsonOpts := parseAuditFlags([]string{"--json"}, "192.168.1.0/24")
	if !jsonOpts.jsonMode || jsonOpts.outputFile != "" {
		t.Fatalf("json audit must not set default outputFile, got: %+v", jsonOpts)
	}

	// Explicit -o always wins even in demo mode
	explicitOpts := parseAuditFlags([]string{"--demo", "-o", "custom/demo.md"}, "192.168.1.0/24")
	if explicitOpts.outputFile != "custom/demo.md" {
		t.Fatalf("expected explicit outputFile, got: %+v", explicitOpts)
	}
}

func TestVersionMatchesRootVersionFile(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "VERSION"))
	if err != nil {
		t.Fatalf("failed to read root VERSION file: %v", err)
	}
	fileVer := strings.TrimSpace(string(data))
	if fileVer == "" {
		t.Fatal("root VERSION file is empty")
	}
	if Version != fileVer {
		t.Errorf("main.Version = %q does not match root VERSION file %q; keep both in sync on release updates", Version, fileVer)
	}
}

func TestFormatVersionDetails(t *testing.T) {
	origVer, origCommit, origDate := Version, Commit, BuildDate
	defer func() { Version, Commit, BuildDate = origVer, origCommit, origDate }()

	Version, Commit, BuildDate = "1.2.3", "dev", "unknown"
	if got := formatVersionDetails(); got != "1.2.3 (Native Go Edition)" {
		t.Errorf("bare format = %q", got)
	}

	Version, Commit, BuildDate = "1.2.3", "dev", "2026-11-22T01:35:00Z"
	if got := formatVersionDetails(); got != "1.2.3 (Native Go Edition | built=2026-11-22T01:35:00Z)" {
		t.Errorf("date-only format = %q", got)
	}

	Version, Commit, BuildDate = "1.2.3", "abc1234", "2026-11-22T01:35:00Z"
	if got := formatVersionDetails(); got != "1.2.3 (Native Go Edition | commit=abc1234 | built=2026-11-22T01:35:00Z)" {
		t.Errorf("full format = %q", got)
	}
}
