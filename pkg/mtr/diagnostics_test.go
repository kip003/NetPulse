package mtr

import (
	"os"
	"strings"
	"testing"
)

func TestDiagnosticsRules(t *testing.T) {
	// 1. Test Healthy Baseline
	t.Run("HealthyBaseline", func(t *testing.T) {
		hops := []NormalizedHop{
			{HopNum: 1, IP: "192.168.1.1", Hostname: "gateway.local", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 1.2, MinMs: 0.8, MaxMs: 2.1, JitterMs: 0.3},
			{HopNum: 2, IP: "96.34.1.1", Hostname: "isp-gw.charter.com", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 5.5, MinMs: 4.8, MaxMs: 7.2, JitterMs: 0.5},
			{HopNum: 3, IP: "1.1.1.1", Hostname: "one.one.one.one", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 14.2, MinMs: 13.5, MaxMs: 15.1, JitterMs: 0.4},
		}
		findings := AnalyzeTelemetryHeuristics(hops, "1.1.1.1", "1.1.1.1", 0)
		if len(findings) != 1 {
			t.Fatalf("Expected 1 finding for healthy baseline, got %d", len(findings))
		}
		if findings[0].RuleID != "HEALTHY_BASELINE" {
			t.Errorf("Expected HEALTHY_BASELINE, got %s", findings[0].RuleID)
		}
		if findings[0].Severity != SeverityHealthy {
			t.Errorf("Expected SeverityHealthy, got %s", findings[0].Severity)
		}
	})

	// 1b. Test Double-NAT / CGNAT Detection
	t.Run("DoubleNAT", func(t *testing.T) {
		hops := []NormalizedHop{
			{HopNum: 1, IP: "192.168.1.1", Hostname: "router.local", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 1.0},
			{HopNum: 2, IP: "10.0.0.1", Hostname: "modem.local", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 3.0},
			{HopNum: 3, IP: "1.1.1.1", Hostname: "one.one.one.one", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 12.0},
		}
		findings := AnalyzeTelemetryHeuristics(hops, "1.1.1.1", "1.1.1.1", 0)
		hasDoubleNAT := false
		for _, f := range findings {
			if f.RuleID == "DOUBLE_NAT_CGNAT" {
				hasDoubleNAT = true
			}
		}
		if !hasDoubleNAT {
			t.Errorf("Expected DOUBLE_NAT_CGNAT finding for chained RFC1918 hops")
		}
	})

	// 2. Test ICMP Rate Limiting vs Cascading Loss
	t.Run("ICMPRateLimiting", func(t *testing.T) {
		hops := []NormalizedHop{
			{HopNum: 1, IP: "192.168.1.1", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 1.0},
			{HopNum: 2, IP: "64.104.1.1", Hostname: "cisco-core-01", Org: "Cisco Systems", LossPct: 60.0, ProbesSent: 10, ProbesRcvd: 4, AvgMs: 12.0},
			{HopNum: 3, IP: "64.104.1.2", Hostname: "transit-gw", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 15.0},
			{HopNum: 4, IP: "1.1.1.1", Hostname: "one.one.one.one", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 18.0},
		}
		findings := AnalyzeTelemetryHeuristics(hops, "1.1.1.1", "1.1.1.1", 0)
		hasICMPRateLimit := false
		for _, f := range findings {
			if f.RuleID == "ICMP_RATE_LIMIT" {
				hasICMPRateLimit = true
				if !strings.Contains(f.TechnicianTraining, "Golden Rule of MTR") {
					t.Errorf("Technician training missing Golden Rule advice")
				}
			}
		}
		if !hasICMPRateLimit {
			t.Errorf("Expected ICMP_RATE_LIMIT finding, but none was generated")
		}
	})

	// 3. Test Cascading Packet Loss
	t.Run("CascadingLoss", func(t *testing.T) {
		hops := []NormalizedHop{
			{HopNum: 1, IP: "192.168.1.1", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 1.0},
			{HopNum: 2, IP: "172.16.0.1", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 5.0},
			{HopNum: 3, IP: "198.51.100.1", Hostname: "peering-link", LossPct: 25.0, ProbesSent: 10, ProbesRcvd: 7, AvgMs: 20.0},
			{HopNum: 4, IP: "198.51.100.5", Hostname: "core-router", LossPct: 24.0, ProbesSent: 10, ProbesRcvd: 7, AvgMs: 25.0},
			{HopNum: 5, IP: "1.1.1.1", Hostname: "one.one.one.one", LossPct: 25.0, ProbesSent: 10, ProbesRcvd: 7, AvgMs: 28.0},
		}
		findings := AnalyzeTelemetryHeuristics(hops, "1.1.1.1", "1.1.1.1", 0)
		hasCascade := false
		for _, f := range findings {
			if f.RuleID == "CASCADING_LOSS" {
				hasCascade = true
				if f.Severity != SeverityCritical {
					t.Errorf("Expected SeverityCritical for 25%% loss, got %s", f.Severity)
				}
				if len(f.ImpactedHops) == 0 || f.ImpactedHops[0] != 3 {
					t.Errorf("Expected cascade origin at Hop 3, got %+v", f.ImpactedHops)
				}
			}
		}
		if !hasCascade {
			t.Errorf("Expected CASCADING_LOSS finding, but none was generated")
		}
	})

	// 4. Test Latency Step - Bufferbloat vs Fiber Distance
	t.Run("Bufferbloat", func(t *testing.T) {
		hops := []NormalizedHop{
			{HopNum: 1, IP: "192.168.1.1", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 1.0, MinMs: 0.8, MaxMs: 2.0},
			{HopNum: 2, IP: "96.34.1.1", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 65.0, MinMs: 10.0, MaxMs: 180.0, JitterMs: 35.0},
			{HopNum: 3, IP: "1.1.1.1", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 70.0, MinMs: 12.0, MaxMs: 190.0, JitterMs: 32.0},
		}
		findings := AnalyzeTelemetryHeuristics(hops, "1.1.1.1", "1.1.1.1", 0)
		hasBufferbloat := false
		for _, f := range findings {
			if f.RuleID == "LATENCY_STEP" && strings.Contains(f.Title, "Bufferbloat") {
				hasBufferbloat = true
			}
		}
		if !hasBufferbloat {
			t.Errorf("Expected Bufferbloat LATENCY_STEP finding, but none found")
		}
	})

	// 5. Test LAN Degradation
	t.Run("LANDegradation", func(t *testing.T) {
		hops := []NormalizedHop{
			{HopNum: 1, IP: "192.168.1.1", LossPct: 5.0, ProbesSent: 10, ProbesRcvd: 9, AvgMs: 15.0, MinMs: 1.0, MaxMs: 160.0, JitterMs: 20.0},
			{HopNum: 2, IP: "10.0.0.1", LossPct: 5.0, ProbesSent: 10, ProbesRcvd: 9, AvgMs: 22.0, MinMs: 5.0, MaxMs: 170.0},
			{HopNum: 3, IP: "1.1.1.1", LossPct: 5.0, ProbesSent: 10, ProbesRcvd: 9, AvgMs: 30.0, MinMs: 12.0, MaxMs: 185.0},
		}
		findings := AnalyzeTelemetryHeuristics(hops, "1.1.1.1", "1.1.1.1", 0)
		hasLAN := false
		for _, f := range findings {
			if f.RuleID == "LAN_DEGRADATION" {
				hasLAN = true
			}
		}
		if !hasLAN {
			t.Errorf("Expected LAN_DEGRADATION finding, but none found")
		}
	})

	// 6. Test Destination Unreachable / Blackhole
	t.Run("DestinationUnreachable", func(t *testing.T) {
		hops := []NormalizedHop{
			{HopNum: 1, IP: "192.168.1.1", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 1.0},
			{HopNum: 2, IP: "96.34.1.1", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 12.0},
			{HopNum: 3, IP: "???", LossPct: 100.0, ProbesSent: 10, ProbesRcvd: 0},
			{HopNum: 4, IP: "192.0.2.1", LossPct: 100.0, ProbesSent: 10, ProbesRcvd: 0},
		}
		findings := AnalyzeTelemetryHeuristics(hops, "192.0.2.1", "192.0.2.1", 0)
		hasUnreachable := false
		for _, f := range findings {
			if f.RuleID == "DESTINATION_UNREACHABLE" {
				hasUnreachable = true
			}
		}
		if !hasUnreachable {
			t.Errorf("Expected DESTINATION_UNREACHABLE finding, but none found")
		}
	})

	// 7. Test Route Flapping
	t.Run("RouteFlapping", func(t *testing.T) {
		hops := []NormalizedHop{
			{HopNum: 1, IP: "192.168.1.1", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 1.0},
			{HopNum: 2, IP: "96.34.1.1", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 12.0, RouteFlaps: 2},
			{HopNum: 3, IP: "1.1.1.1", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 15.0},
		}
		findings := AnalyzeTelemetryHeuristics(hops, "1.1.1.1", "1.1.1.1", 2)
		hasFlap := false
		for _, f := range findings {
			if f.RuleID == "ROUTE_FLAP" {
				hasFlap = true
			}
		}
		if !hasFlap {
			t.Errorf("Expected ROUTE_FLAP finding, but none found")
		}
	})

	// 8. Test Snapshot Markdown Export with Findings
	t.Run("SnapshotMarkdownExport", func(t *testing.T) {
		res := &MTRResult{}
		res.Report.MTR.Src = "localhost"
		res.Report.MTR.Dst = "1.1.1.1"
		res.Report.MTR.Tests = 10
		res.Report.Hubs = []Hub{
			{Count: 1, Host: "192.168.1.1", LossPct: 0, Sent: 10, Last: 1.0, Avg: 1.1, Best: 0.9, Wrst: 1.5, StDev: 0.2},
			{Count: 2, Host: "96.34.1.1", LossPct: 50.0, Sent: 10, Last: 12.0, Avg: 12.5, Best: 11.0, Wrst: 14.0, StDev: 1.0},
			{Count: 3, Host: "1.1.1.1", LossPct: 0, Sent: 10, Last: 15.0, Avg: 15.2, Best: 14.8, Wrst: 16.0, StDev: 0.4},
		}
		tmpFile := "test_snapshot_report.md"
		defer os.Remove(tmpFile)

		err := ExportMarkdownReport(res, "1.1.1.1", tmpFile)
		if err != nil {
			t.Fatalf("ExportMarkdownReport failed: %v", err)
		}

		content, err := os.ReadFile(tmpFile)
		if err != nil {
			t.Fatalf("Failed to read report: %v", err)
		}
		contentStr := string(content)

		if !strings.Contains(contentStr, "Automated Diagnostic Analysis & Technician Training Insights") {
			t.Errorf("Expected Diagnostic Analysis section in markdown export")
		}
		if !strings.Contains(contentStr, "ICMP_RATE_LIMIT") {
			t.Errorf("Expected ICMP_RATE_LIMIT in markdown export")
		}
		if !strings.Contains(contentStr, "> [!NOTE]") && !strings.Contains(contentStr, "> [!WARNING]") {
			t.Errorf("Expected callout block in technician training section")
		}
	})

	// 9. Test Trailing Duplicate Target / Initial-Sweep Overshoot Pruning
	t.Run("TrailingDuplicateTargetPruning", func(t *testing.T) {
		hops := []NormalizedHop{
			{HopNum: 1, IP: "192.168.1.1", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 1.0},
			{HopNum: 2, IP: "96.34.1.1", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 10.0},
			{HopNum: 3, IP: "1.1.1.1", Hostname: "one.one.one.one", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 25.0},
			{HopNum: 4, IP: "1.1.1.1", Hostname: "one.one.one.one", LossPct: 0, ProbesSent: 1, ProbesRcvd: 1, AvgMs: 24.5},
		}
		findings := AnalyzeTelemetryHeuristics(hops, "1.1.1.1", "1.1.1.1", 0)
		for _, f := range findings {
			if f.RuleID == "PATH_EXPANSION" {
				t.Errorf("Unexpected PATH_EXPANSION triggered on initial-sweep overshoot duplicate hop")
			}
		}
		if len(findings) != 1 || findings[0].RuleID != "HEALTHY_BASELINE" {
			t.Errorf("Expected HEALTHY_BASELINE after pruning duplicate destination hop, got: %+v", findings)
		}
	})

	// 10. Test PruneTrailingTargetHubs
	t.Run("PruneTrailingTargetHubs", func(t *testing.T) {
		hubs := []Hub{
			{Count: 1, Host: "192.168.1.1"},
			{Count: 2, Host: "96.34.1.1"},
			{Count: 3, Host: "1.1.1.1"},
			{Count: 4, Host: "1.1.1.1"},
		}
		pruned := PruneTrailingTargetHubs(hubs, "1.1.1.1")
		if len(pruned) != 3 {
			t.Fatalf("Expected 3 hubs after pruning trailing duplicate, got %d", len(pruned))
		}
		if pruned[len(pruned)-1].Count != 3 {
			t.Errorf("Expected last hop Count 3, got %d", pruned[len(pruned)-1].Count)
		}
	})

	// 11. Test ContinuousMTRMonitor Overshoot Pruning
	t.Run("ContinuousMonitorOvershootPruning", func(t *testing.T) {
		mon := NewContinuousMTRMonitor("1.1.1.1", 1.0, false)
		mon.ResolveTargetIP()

		mon.Hops[0] = &HopTelemetry{HopIdx: 0, HopNum: 1, CurrentIP: "192.168.1.1"}
		mon.Hops[1] = &HopTelemetry{HopIdx: 1, HopNum: 2, CurrentIP: "96.34.1.1"}
		mon.Hops[2] = &HopTelemetry{HopIdx: 2, HopNum: 3, CurrentIP: "1.1.1.1"}
		mon.Hops[3] = &HopTelemetry{HopIdx: 3, HopNum: 4, CurrentIP: "1.1.1.1", Hostname: "one.one.one.one"}

		mon.mu.Lock()
		mon.pruneOvershootTargetHops()
		mon.mu.Unlock()

		if len(mon.Hops) != 3 {
			t.Fatalf("Expected 3 hops after monitor pruning, got %d", len(mon.Hops))
		}
		if _, exists := mon.Hops[3]; exists {
			t.Errorf("Expected overshoot hop idx 3 to be pruned")
		}
		if mon.Hops[2].Hostname != "one.one.one.one" {
			t.Errorf("Expected hostname to be transferred to primary target hop, got '%s'", mon.Hops[2].Hostname)
		}
	})

	// 12. Test Non-Transport Noise Suppression in Advisories & Event Log
	t.Run("NoiseSuppressionAndHealthyBaseline", func(t *testing.T) {
		// Hop 2 CGNAT/rate-limited with steady destination should NOT trigger Bufferbloat or LAN_DEGRADATION,
		// and should still include HEALTHY_BASELINE alongside SeverityInfo notes.
		hops := []NormalizedHop{
			{HopNum: 1, IP: "192.168.1.1", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 1.0, MinMs: 0.8, MaxMs: 1.5, JitterMs: 0.2},
			{HopNum: 2, IP: "100.64.10.1", LossPct: 80.0, ProbesSent: 10, ProbesRcvd: 2, AvgMs: 55.0, MinMs: 10.0, MaxMs: 120.0, JitterMs: 3.0},
			{HopNum: 3, IP: "1.1.1.1", LossPct: 0, ProbesSent: 10, ProbesRcvd: 10, AvgMs: 15.0, MinMs: 14.0, MaxMs: 17.0, JitterMs: 1.0},
		}
		findings := AnalyzeTelemetryHeuristics(hops, "1.1.1.1", "1.1.1.1", 0)
		hasHealthy := false
		for _, f := range findings {
			if f.RuleID == "LAN_DEGRADATION" {
				t.Errorf("Unexpected LAN_DEGRADATION on CGNAT Hop 2 with clean destination")
			}
			if f.RuleID == "LATENCY_STEP" && strings.Contains(f.Title, "Bufferbloat") {
				t.Errorf("Unexpected Bufferbloat when destination jitter/spread is steady")
			}
			if f.RuleID == "ICMP_RATE_LIMIT" && f.Severity != SeverityInfo {
				t.Errorf("Expected ICMP_RATE_LIMIT to remain SeverityInfo, got %s", f.Severity)
			}
			if f.RuleID == "HEALTHY_BASELINE" {
				hasHealthy = true
			}
		}
		if !hasHealthy {
			t.Errorf("Expected HEALTHY_BASELINE when only SeverityInfo findings are present")
		}
	})

	t.Run("ECMPAlternationAndSingleSpikeSuppression", func(t *testing.T) {
		h := NewHopTelemetry(2)
		if ev := h.UpdateIP("10.1.1.1", "12:00:00"); ev != nil {
			t.Errorf("Initial IP should not emit ROUTE_CHANGE")
		}
		if ev := h.UpdateIP("10.1.1.2", "12:00:01"); ev == nil || ev.EventType != "ROUTE_CHANGE" {
			t.Errorf("First new IP should emit ROUTE_CHANGE")
		}
		// Alternation back to already-seen 10.1.1.1 (ECMP) should be suppressed
		if ev := h.UpdateIP("10.1.1.1", "12:00:02"); ev != nil {
			t.Errorf("Expected ECMP alternation back to seen IP to be suppressed, got %v", ev.EventType)
		}
		if h.RouteFlaps != 1 {
			t.Errorf("Expected RouteFlaps=1 after ECMP alternation, got %d", h.RouteFlaps)
		}

		// Warmup (5 probes) + 1 single spike should NOT emit LATENCY_SPIKE; 2nd consecutive spike SHOULD
		for i := 0; i < 5; i++ {
			if evs := h.RecordProbeReply(10.0, "12:00:03", 40.0, 2.0, 5); len(evs) != 0 {
				t.Fatalf("Unexpected event during warmup: %+v", evs)
			}
		}
		if evs := h.RecordProbeReply(60.0, "12:00:04", 40.0, 2.0, 5); len(evs) != 0 {
			t.Fatalf("Single transient spike should be suppressed, got %+v", evs)
		}
		if evs := h.RecordProbeReply(65.0, "12:00:05", 40.0, 2.0, 5); len(evs) != 1 || evs[0].EventType != "LATENCY_SPIKE" {
			t.Fatalf("Expected 2nd consecutive spike to emit LATENCY_SPIKE, got %+v", evs)
		}

		// Drops < 3 should be suppressed
		if ev := h.RecordProbeDrop("12:00:06"); ev != nil {
			t.Errorf("1st drop should not emit PACKET_LOSS")
		}
		if ev := h.RecordProbeDrop("12:00:07"); ev != nil {
			t.Errorf("2nd drop should not emit PACKET_LOSS")
		}
		if ev := h.RecordProbeDrop("12:00:08"); ev == nil || ev.EventType != "PACKET_LOSS" {
			t.Errorf("3rd consecutive drop should emit PACKET_LOSS")
		}
	})
}
