package audit

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCalculateScorecardFailuresDeductFullPoints(t *testing.T) {
	// Regression test: when WAN, DNS, and LAN probes all fail, scorecard must NOT return 100/100!
	sc := CalculateScorecard(WANStats{OK: false}, DNSStats{OK: false}, LANStats{OK: false}, SecStats{})
	if sc.WANScore != 0 || sc.DNSScore != 0 || sc.LANScore != 0 {
		t.Errorf("failed categories must score 0, got WAN=%.1f DNS=%.1f LAN=%.1f", sc.WANScore, sc.DNSScore, sc.LANScore)
	}
	if sc.TotalScore != 25.0 || sc.Grade != "F" {
		t.Errorf("expected TotalScore=25.0 Grade=F when only security has no findings, got %.1f %s", sc.TotalScore, sc.Grade)
	}
	if len(sc.Deductions) != 3 {
		t.Errorf("expected 3 failure deductions, got %v", sc.Deductions)
	}
}

func TestCalculateScorecardSecurityAndLatencyDeductions(t *testing.T) {
	wan := WANStats{OK: true, LossPct: 2.0, AvgRTTMs: 95.0}   // -6 -5 = 19.0
	dns := DNSStats{OK: true, FastestRTTMs: 65.0}              // -(25*0.4)=-10 = 15.0
	lan := LANStats{OK: true, GatewayRTTMs: 22.0}              // -5 = 15.0
	sec := SecStats{TelnetCount: 1, ExposedRDP: 1, ExposedSMB: 4, HTTPGW: true} // -8 -6 -6(cap) -4 = -24 => 1.0

	sc := CalculateScorecard(wan, dns, lan, sec)
	if sc.WANScore != 19.0 {
		t.Errorf("WANScore = %.1f, want 19.0", sc.WANScore)
	}
	if sc.DNSScore != 15.0 {
		t.Errorf("DNSScore = %.1f, want 15.0", sc.DNSScore)
	}
	if sc.LANScore != 15.0 {
		t.Errorf("LANScore = %.1f, want 15.0", sc.LANScore)
	}
	if sc.SecScore != 1.0 {
		t.Errorf("SecScore = %.1f, want 1.0", sc.SecScore)
	}
	if sc.TotalScore != 50.0 || sc.Grade != "D" {
		t.Errorf("TotalScore = %.1f Grade = %s, want 50.0 D", sc.TotalScore, sc.Grade)
	}
}

func TestAuditSubnetCIDRSafetyCap(t *testing.T) {
	badCIDRs := []string{
		"0.0.0.0/0",
		"10.0.0.0/8",
		"192.168.0.0/16",
		"2001:db8::/64",
		"not-a-cidr",
	}
	for _, cidr := range badCIDRs {
		if _, err := AuditSubnet(cidr, 4); err == nil {
			t.Errorf("AuditSubnet(%q) should have been rejected by CIDR safety cap", cidr)
		}
	}
}

func TestRunSiteAuditDemoAndExport(t *testing.T) {
	res, err := RunSiteAudit("1.1.1.1", "192.168.1.0/24", true)
	if err != nil {
		t.Fatalf("RunSiteAudit demo failed: %v", err)
	}
	if res.Scorecard.TotalScore != 100.0 || res.Scorecard.Grade != "A+" {
		t.Errorf("demo audit expected 100.0 A+, got %.1f %s", res.Scorecard.TotalScore, res.Scorecard.Grade)
	}

	outPath := filepath.Join(t.TempDir(), "site_audit_demo.md")
	if err := ExportSiteAuditMarkdown(res, outPath); err != nil {
		t.Fatalf("ExportSiteAuditMarkdown failed: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil || !strings.Contains(string(raw), "Executive Health Grade") {
		t.Errorf("exported markdown invalid: err=%v", err)
	}
}

func TestReadServiceBannerReusedConn(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_9.6p1 NetPulseTest\r\n"))
	}()

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer conn.Close()

	banner := readServiceBanner(conn, "127.0.0.1", 22, time.Second)
	if banner != "SSH-2.0-OpenSSH_9.6p1 NetPulseTest" {
		t.Errorf("readServiceBanner = %q, want %q", banner, "SSH-2.0-OpenSSH_9.6p1 NetPulseTest")
	}
}
