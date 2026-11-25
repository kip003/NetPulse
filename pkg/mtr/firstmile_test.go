package mtr

import (
	"netpulse/pkg/asn"
	"testing"
	"time"
)

func TestGetFirstMileHops(t *testing.T) {
	mon := NewContinuousMTRMonitor("1.1.1.1", 4.0, false)

	// Setup hops:
	// Hop 0: 192.168.80.1 (RFC 1918 Private LAN Gateway)
	// Hop 1: 100.115.92.25 (RFC 6598 CGNAT Gateway)
	// Hop 2: 96.34.7.134 (First Public IP Handoff)
	// Hop 3: 96.34.27.126 (Downstream Carrier Core)
	// Hop 4: 1.1.1.1 (Target)
	h0 := NewHopTelemetry(0)
	h0.UpdateIP("192.168.80.1", "15:04:05")
	h0.HopNum = 1
	mon.Hops[0] = h0

	h1 := NewHopTelemetry(1)
	h1.UpdateIP("100.115.92.25", "15:04:05")
	h1.HopNum = 2
	mon.Hops[1] = h1

	h2 := NewHopTelemetry(2)
	h2.UpdateIP("96.34.7.134", "15:04:05")
	h2.HopNum = 3
	mon.Hops[2] = h2

	h3 := NewHopTelemetry(3)
	h3.UpdateIP("96.34.27.126", "15:04:05")
	h3.HopNum = 4
	mon.Hops[3] = h3

	h4 := NewHopTelemetry(4)
	h4.UpdateIP("1.1.1.1", "15:04:05")
	h4.HopNum = 5
	mon.Hops[4] = h4

	firstMile := mon.GetFirstMileHops()

	if len(firstMile) != 3 {
		t.Fatalf("expected 3 first-mile hops (2 private + 1 first public handoff), got %d", len(firstMile))
	}

	if firstMile[0].CurrentIP != "192.168.80.1" {
		t.Errorf("expected first-mile hop 0 to be 192.168.80.1, got %s", firstMile[0].CurrentIP)
	}
	if firstMile[1].CurrentIP != "100.115.92.25" {
		t.Errorf("expected first-mile hop 1 to be 100.115.92.25 (CGNAT), got %s", firstMile[1].CurrentIP)
	}
	if firstMile[2].CurrentIP != "96.34.7.134" {
		t.Errorf("expected first-mile hop 2 to be 96.34.7.134 (First Public Handoff), got %s", firstMile[2].CurrentIP)
	}
}

func TestPingIPLocal(t *testing.T) {
	rtt, err := PingIP("127.0.0.1", 1*time.Second)
	if err != nil {
		t.Fatalf("PingIP(127.0.0.1) failed: %v", err)
	}
	if rtt <= 0 {
		t.Errorf("expected positive RTT for localhost ping, got %.2f ms", rtt)
	}
}

func TestDetectRateLimitingHops(t *testing.T) {
	mon := NewContinuousMTRMonitor("1.1.1.1", 4.0, false)

	// Setup Hop 1: Local LAN (192.168.80.1) - Healthy, 0% loss
	h0 := NewHopTelemetry(0)
	h0.UpdateIP("192.168.80.1", "15:04:05")
	h0.HopNum = 1
	h0.ProbesSent = 58
	h0.ProbesRcvd = 58
	h0.ProbesLost = 0
	h0.SumMs = 58.0
	h0.LastMs = 1.0
	h0.JitterMs = 0.2
	mon.Hops[0] = h0

	// Setup Hop 2: Local subnet upstream gateway (172.29.152.1) - 81.0% loss, stable 0.9ms jitter
	h1 := NewHopTelemetry(1)
	h1.UpdateIP("172.29.152.1", "15:04:05")
	h1.HopNum = 2
	h1.ProbesSent = 58
	h1.ProbesRcvd = 11
	h1.ProbesLost = 47
	h1.SumMs = 112.2 // avg ~10.2ms
	h1.LastMs = 11.0
	h1.MinMs = 8.0
	h1.MaxMs = 14.0
	h1.JitterMs = 0.9
	mon.Hops[1] = h1

	// Setup Hop 3: First public handoff (96.34.7.134) - 0% loss
	h2 := NewHopTelemetry(2)
	h2.UpdateIP("96.34.7.134", "15:04:05")
	h2.HopNum = 3
	h2.ProbesSent = 58
	h2.ProbesRcvd = 58
	h2.ProbesLost = 0
	h2.SumMs = 841.0
	h2.LastMs = 14.5
	mon.Hops[2] = h2

	// Setup Hop 4: Target (1.1.1.1) - 0% loss
	h3 := NewHopTelemetry(3)
	h3.UpdateIP("1.1.1.1", "15:04:05")
	h3.HopNum = 4
	h3.ProbesSent = 58
	h3.ProbesRcvd = 58
	h3.ProbesLost = 0
	mon.Hops[3] = h3

	// Before detection
	if h1.IsRateLimited() {
		t.Errorf("hop 2 should not be rate-limited initially")
	}

	// Trigger detection
	events := mon.DetectRateLimitingHops()

	if !h1.IsRateLimited() {
		t.Fatalf("expected Hop 2 (172.29.152.1) to be marked rate-limited, but was false")
	}
	if h0.IsRateLimited() {
		t.Errorf("Hop 1 should NOT be rate-limited")
	}
	if h2.IsRateLimited() {
		t.Errorf("Hop 3 should NOT be rate-limited")
	}

	if len(events) != 1 {
		t.Fatalf("expected 1 ICMP_RATE_LIMIT event, got %d", len(events))
	}
	if events[0].EventType != "ICMP_RATE_LIMIT" {
		t.Errorf("expected event type ICMP_RATE_LIMIT, got %s", events[0].EventType)
	}
	if events[0].HopNum != 2 {
		t.Errorf("expected event for Hop 2, got Hop %d", events[0].HopNum)
	}
}

func TestRateLimitedThrottlingInterval(t *testing.T) {
	h := NewHopTelemetry(1)
	h.UpdateIP("172.29.152.1", "15:04:05")
	h.HopNum = 2
	h.SetRateLimiting(true)

	if !h.IsRateLimited() {
		t.Fatalf("expected hop to be rate-limited")
	}

	now := time.Now()
	h.SetLastFastProbe(now)

	// Simulating check 2 seconds later (within 5-second window)
	probeTime2s := now.Add(2 * time.Second)
	if probeTime2s.Sub(h.GetLastFastProbe()) < 5*time.Second {
		// Should be skipped
	} else {
		t.Errorf("expected 2s check to be within 5s window and skipped")
	}

	// Simulating check 5.1 seconds later (past 5-second window)
	probeTime5s := now.Add(5100 * time.Millisecond)
	if probeTime5s.Sub(h.GetLastFastProbe()) >= 5*time.Second {
		// Allowed to probe
		h.SetLastFastProbe(probeTime5s)
	} else {
		t.Errorf("expected 5.1s check to be allowed to probe")
	}

	if h.GetLastFastProbe() != probeTime5s {
		t.Errorf("expected last probe to be updated to probeTime5s")
	}
}

func TestLocalSubnetDiagnosticsRateLimiting(t *testing.T) {
	hops := []NormalizedHop{
		{HopNum: 1, IP: "192.168.80.1", LossPct: 0.0, ProbesSent: 58, ProbesRcvd: 58, AvgMs: 1.0},
		{HopNum: 2, IP: "172.29.152.1", LossPct: 81.0, ProbesSent: 58, ProbesRcvd: 11, AvgMs: 10.2, JitterMs: 0.9, MinMs: 8.0, MaxMs: 14.0},
		{HopNum: 3, IP: "96.34.7.134", LossPct: 0.0, ProbesSent: 58, ProbesRcvd: 58, AvgMs: 14.5},
		{HopNum: 4, IP: "1.1.1.1", LossPct: 0.0, ProbesSent: 58, ProbesRcvd: 58, AvgMs: 18.0},
	}

	findings := AnalyzeTelemetryHeuristics(hops, "1.1.1.1", "1.1.1.1", 0)

	hasRateLimitFinding := false
	hasFalseLANFinding := false

	for _, f := range findings {
		if f.RuleID == "ICMP_RATE_LIMIT" {
			for _, hNum := range f.ImpactedHops {
				if hNum == 2 {
					hasRateLimitFinding = true
				}
			}
		}
		if f.RuleID == "LAN_DEGRADATION" {
			for _, hNum := range f.ImpactedHops {
				if hNum == 2 {
					hasFalseLANFinding = true
				}
			}
		}
	}

	if !hasRateLimitFinding {
		t.Errorf("expected ICMP_RATE_LIMIT finding for Hop 2 (172.29.152.1), but none was found")
	}
	if hasFalseLANFinding {
		t.Errorf("Hop 2 should NOT be classified as LAN_DEGRADATION when downstream is 0%% loss")
	}
}

func TestCGNATISPDistributionAndRateLimiting(t *testing.T) {
	mon := NewContinuousMTRMonitor("1.1.1.1", 4.0, false)

	// Route based on telemetry:
	// Hop 1: 10.160.0.1 (Customer LAN router)
	// Hop 2: 100.112.20.1 (CG-NAT distribution gateway)
	// Hop 3: 10.128.240.81 (ISP distribution router)
	// Hop 4: 10.128.240.142 (ISP distribution router)
	// Hop 5: 10.128.240.181 (ISP distribution router)
	// Hop 6: 209.236.85.176 (First public hop - Highline AS32798)
	// Hop 7: 100.66.1.5 (CG-NAT / ISP internal transit)
	// Hop 11: 1.1.1.1 (Target)
	ips := []string{
		"10.160.0.1",
		"100.112.20.1",
		"10.128.240.81",
		"10.128.240.142",
		"10.128.240.181",
		"209.236.85.176",
		"100.66.1.5",
	}

	for i, ip := range ips {
		h := NewHopTelemetry(i)
		h.UpdateIP(ip, "15:04:05")
		h.HopNum = i + 1
		mon.Hops[i] = h
	}
	// Add destination target at hop index 10 (Hop 11)
	hTarget := NewHopTelemetry(10)
	hTarget.UpdateIP("1.1.1.1", "15:04:05")
	hTarget.HopNum = 11
	hTarget.ProbesSent = 546
	hTarget.ProbesRcvd = 546
	hTarget.ProbesLost = 0
	mon.Hops[10] = hTarget

	// 1. Verify First-Mile Chain captures customer LAN, CG-NAT, intermediate distribution hops, and the first public hop
	firstMile := mon.GetFirstMileHops()
	if len(firstMile) != 6 {
		t.Fatalf("expected 6 first-mile hops (LAN + CG-NAT + 3 ISP distribution + 1 first public hop), got %d", len(firstMile))
	}
	if firstMile[0].CurrentIP != "10.160.0.1" {
		t.Errorf("expected Hop 1 to be 10.160.0.1, got %s", firstMile[0].CurrentIP)
	}
	if firstMile[1].CurrentIP != "100.112.20.1" {
		t.Errorf("expected Hop 2 to be 100.112.20.1 (CG-NAT), got %s", firstMile[1].CurrentIP)
	}
	if firstMile[5].CurrentIP != "209.236.85.176" {
		t.Errorf("expected Hop 6 to be first public hop 209.236.85.176, got %s", firstMile[5].CurrentIP)
	}

	// 2. Setup telemetry simulating intermediate ICMP rate-limiting on Hops 3, 4, 5
	// Hops 1, 2, 6: 0% loss (fast-probed at 1s without rate limiting)
	mon.Hops[0].ProbesSent = 2739
	mon.Hops[0].ProbesRcvd = 2739
	mon.Hops[0].JitterMs = 0.1

	mon.Hops[1].ProbesSent = 2739
	mon.Hops[1].ProbesRcvd = 2739
	mon.Hops[1].JitterMs = 1.2

	for idx := 2; idx <= 4; idx++ {
		mon.Hops[idx].ProbesSent = 945
		mon.Hops[idx].ProbesRcvd = 547
		mon.Hops[idx].ProbesLost = 398 // 42.1% loss due to fast 1s ICMP control-plane policing
		mon.Hops[idx].JitterMs = 1.1
		mon.Hops[idx].SumMs = 547.0 * 12.6
		mon.Hops[idx].LastMs = 12.8
	}

	mon.Hops[5].ProbesSent = 2736
	mon.Hops[5].ProbesRcvd = 2736
	mon.Hops[5].ProbesLost = 0
	mon.Hops[5].JitterMs = 1.4

	// Trigger rate-limiting detection
	events := mon.DetectRateLimitingHops()
	if len(events) != 3 {
		t.Fatalf("expected 3 ICMP_RATE_LIMIT events for Hops 3, 4, 5, got %d", len(events))
	}

	// Verify Hops 3, 4, 5 are marked rate-limited and artificial loss is re-aligned
	for idx := 2; idx <= 4; idx++ {
		h := mon.Hops[idx]
		if !h.IsRateLimited() {
			t.Errorf("expected Hop %d to be marked rate-limited", h.HopNum)
		}
		if h.ProbesLost != 0 {
			t.Errorf("expected Hop %d ProbesLost to be reset after rate-limiting detection, got %d", h.HopNum, h.ProbesLost)
		}
		if h.GetLossPct() != 0.0 {
			t.Errorf("expected Hop %d LossPct to be 0.0%% after rate-limiting adjustment, got %.1f%%", h.HopNum, h.GetLossPct())
		}
	}

	// Verify First Public Hop (Hop 6) is NOT marked rate-limited and retains 1s polling eligibility
	if mon.Hops[5].IsRateLimited() {
		t.Errorf("First public hop (Hop 6) should NOT be rate-limited when probe delivery is 100%%")
	}

	// Verify session stats exclude rate-limited drops from global Packet Drops counter
	stats := mon.GetSessionStats()
	if stats["total_lost"].(int) != 0 {
		t.Errorf("expected global total_lost to be 0 (excluding rate-limited drops), got %d", stats["total_lost"])
	}

	// 3. Test scenario where First Public Hop (Hop 6) ITSELF experiences ICMP rate limiting
	h6 := mon.Hops[5]
	h6.SetRateLimiting(false)
	h6.ProbesSent = 100
	h6.ProbesRcvd = 70
	h6.ProbesLost = 30 // 30% loss
	h6.JitterMs = 1.4  // stable latency
	// Target at Hop 11 has 0% loss

	eventsHop6 := mon.DetectRateLimitingHops()
	if !h6.IsRateLimited() {
		t.Errorf("expected First Public Hop (Hop 6) to be marked rate-limited when it exhibits isolated ICMP policing")
	}
	hasHop6Event := false
	for _, ev := range eventsHop6 {
		if ev.HopNum == 6 {
			hasHop6Event = true
		}
	}
	if !hasHop6Event {
		t.Errorf("expected ICMP_RATE_LIMIT event for Hop 6")
	}

	// 4. Verify ASN and Organization lookup identifies CG-NAT (RFC 6598) and Private (RFC 1918)
	recCGNAT, err := asn.LookupIP("100.112.20.1")
	if err != nil {
		t.Fatalf("unexpected error looking up CG-NAT IP: %v", err)
	}
	if recCGNAT.ASN != "RFC6598" {
		t.Errorf("expected ASN RFC6598 for CG-NAT IP 100.112.20.1, got %s", recCGNAT.ASN)
	}
	if recCGNAT.Org == "" {
		t.Errorf("expected non-empty Org for CG-NAT IP 100.112.20.1")
	}

	recPrivate, err := asn.LookupIP("10.160.0.1")
	if err != nil {
		t.Fatalf("unexpected error looking up RFC1918 IP: %v", err)
	}
	if recPrivate.ASN != "RFC1918" {
		t.Errorf("expected ASN RFC1918 for LAN router 10.160.0.1, got %s", recPrivate.ASN)
	}
}
