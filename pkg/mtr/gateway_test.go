package mtr

import (
	"testing"
)

func TestIsRFCPrePublicNetwork(t *testing.T) {
	cases := []struct {
		ip       string
		expected bool
	}{
		// RFC 1918 Class A
		{"10.0.0.1", true},
		{"10.254.1.1", true},
		// RFC 1918 Class B
		{"172.16.0.1", true},
		{"172.31.255.254", true},
		{"172.32.0.1", false}, // Public
		// RFC 1918 Class C
		{"192.168.1.1", true},
		{"192.168.80.1", true},
		// RFC 6598 Carrier-Grade NAT (CGNAT)
		{"100.64.0.1", true},
		{"100.115.92.193", true}, // ChromeOS container gateway
		{"100.127.255.254", true},
		{"100.128.0.1", false}, // Public
		// RFC 3927 Link-Local
		{"169.254.1.1", true},
		// RFC 1122 Loopback
		{"127.0.0.1", true},
		// Public IPs
		{"1.1.1.1", false},
		{"8.8.8.8", false},
		{"73.15.20.1", false},
		{"142.250.180.1", false},
		{"", false},
		{"???", false},
		{"*", false},
		{"router.local", true},
		{"gateway.lan", true},
	}

	for _, tc := range cases {
		actual := IsRFCPrePublicNetwork(tc.ip)
		if actual != tc.expected {
			t.Errorf("IsRFCPrePublicNetwork(%q) = %v, expected %v", tc.ip, actual, tc.expected)
		}
	}
}

func TestRFCNetworkCategory(t *testing.T) {
	if cat := RFCNetworkCategory("192.168.1.1"); cat != "RFC1918 (Private LAN)" {
		t.Errorf("Expected RFC1918 (Private LAN), got %s", cat)
	}
	if cat := RFCNetworkCategory("100.64.0.1"); cat != "RFC6598 (Carrier-Grade NAT)" {
		t.Errorf("Expected RFC6598 (Carrier-Grade NAT), got %s", cat)
	}
	if cat := RFCNetworkCategory("1.1.1.1"); cat != "Public Transit" {
		t.Errorf("Expected Public Transit, got %s", cat)
	}
}

func TestFindPrePublicNATHopIndices(t *testing.T) {
	// Scenario: Double-NAT + CGNAT topology
	// Hop 0 (Hop 1): 192.168.1.1 (Router) -> Pre-Public Local NAT (1.0s fast)
	// Hop 1 (Hop 2): 192.168.0.1 (ISP Modem) -> Pre-Public Local NAT (1.0s fast)
	// Hop 2 (Hop 3): 100.64.0.1 (ISP CGNAT) -> Pre-Public Local NAT (1.0s fast)
	// Hop 3 (Hop 4): 73.15.20.1 (Comcast Node/CMTS) -> First Public ISP Handoff (1.0s fast)
	// Hop 4 (Hop 5): 10.0.0.1 (Carrier Internal Backhaul - deep transit)
	// Hop 5 (Hop 6): 1.1.1.1 (Target - deep transit)

	hops := make(map[int]*HopTelemetry)
	hops[0] = &HopTelemetry{HopIdx: 0, CurrentIP: "192.168.1.1"}
	hops[1] = &HopTelemetry{HopIdx: 1, CurrentIP: "192.168.0.1"}
	hops[2] = &HopTelemetry{HopIdx: 2, CurrentIP: "100.64.0.1"}
	hops[3] = &HopTelemetry{HopIdx: 3, CurrentIP: "73.15.20.1"}
	hops[4] = &HopTelemetry{HopIdx: 4, CurrentIP: "10.0.0.1"}
	hops[5] = &HopTelemetry{HopIdx: 5, CurrentIP: "1.1.1.1"}

	fastHops, hopTypes := FindFirstMileHopIndices(hops, "1.1.1.1")

	if !fastHops[0] || hopTypes[0] != HopTypeLocalNAT {
		t.Errorf("Hop 0 should be marked HopTypeLocalNAT")
	}
	if !fastHops[1] || hopTypes[1] != HopTypeLocalNAT {
		t.Errorf("Hop 1 should be marked HopTypeLocalNAT")
	}
	if !fastHops[2] || hopTypes[2] != HopTypeLocalNAT {
		t.Errorf("Hop 2 should be marked HopTypeLocalNAT")
	}
	if !fastHops[3] || hopTypes[3] != HopTypeISPHandoff {
		t.Errorf("Hop 3 (73.15.20.1) should be marked HopTypeISPHandoff")
	}
	if fastHops[4] {
		t.Errorf("Hop 4 is downstream carrier backhaul and should NOT be in fast first-mile tier")
	}
	if fastHops[5] {
		t.Errorf("Hop 5 is destination target and should NOT be in fast first-mile tier")
	}
}

func TestParsePingRTT(t *testing.T) {
	// Linux standard format
	linuxOutput := `PING 100.115.92.193 (100.115.92.193) 56(84) bytes of data.
64 bytes from 100.115.92.193: icmp_seq=1 ttl=64 time=0.088 ms

--- 100.115.92.193 ping statistics ---
1 packets transmitted, 1 received, 0% packet loss, time 0ms
rtt min/avg/max/mdev = 0.088/0.088/0.088/0.000 ms`

	rtt, err := ParsePingRTT(linuxOutput)
	if err != nil {
		t.Fatalf("Failed to parse Linux ping RTT: %v", err)
	}
	if rtt != 0.088 {
		t.Errorf("Expected RTT 0.088, got %.3f", rtt)
	}

	// Windows standard format
	winOutput := `Pinging 192.168.1.1 with 32 bytes of data:
Reply from 192.168.1.1: bytes=32 time=4ms TTL=64`

	rttWin, err := ParsePingRTT(winOutput)
	if err != nil {
		t.Fatalf("Failed to parse Windows ping RTT: %v", err)
	}
	if rttWin != 4.0 {
		t.Errorf("Expected Windows RTT 4.0, got %.1f", rttWin)
	}

	// Windows <1ms format
	winSub1ms := `Pinging 192.168.1.1 with 32 bytes of data:
Reply from 192.168.1.1: bytes=32 time<1ms TTL=64`

	rttSub, err := ParsePingRTT(winSub1ms)
	if err != nil {
		t.Fatalf("Failed to parse Windows <1ms RTT: %v", err)
	}
	if rttSub != 0.5 {
		t.Errorf("Expected sub-1ms RTT 0.5, got %.2f", rttSub)
	}
}

func TestParseWindowsTracertLine(t *testing.T) {
	// 1. Sub-1ms local gateway
	hopNum, ip, rtts, total, ok := ParseWindowsTracertLine("  1    <1 ms    <1 ms    <1 ms  192.168.80.1")
	if !ok || hopNum != 1 || ip != "192.168.80.1" || len(rtts) != 3 || total != 3 {
		t.Fatalf("Unexpected parse for hop 1: ok=%v hop=%d ip=%s rtts=%v total=%d", ok, hopNum, ip, rtts, total)
	}
	if rtts[0] != 0.5 {
		t.Errorf("Expected <1 ms to parse as 0.5, got %v", rtts[0])
	}

	// 2. Partial timeout with hostname [ip]
	hopNum2, ip2, rtts2, total2, ok2 := ParseWindowsTracertLine("  3    12 ms     *       15 ms  router.isp.net [96.34.7.50]")
	if !ok2 || hopNum2 != 3 || ip2 != "96.34.7.50" || len(rtts2) != 2 || total2 != 3 {
		t.Fatalf("Unexpected parse for hop 3: ok=%v hop=%d ip=%s rtts=%v total=%d", ok2, hopNum2, ip2, rtts2, total2)
	}

	// 3. Complete timeout hop
	hopNum4, ip4, rtts4, total4, ok4 := ParseWindowsTracertLine("  4     *        *        *     Request timed out.")
	if !ok4 || hopNum4 != 4 || ip4 != "???" || len(rtts4) != 0 || total4 != 3 {
		t.Fatalf("Unexpected parse for timeout hop 4: ok=%v hop=%d ip=%s rtts=%v total=%d", ok4, hopNum4, ip4, rtts4, total4)
	}
}

func TestParseWindowsTracertOutput(t *testing.T) {
	sample := `
Tracing route to one.one.one.one [1.1.1.1]
over a maximum of 30 hops:

  1    <1 ms    <1 ms    <1 ms  192.168.80.1
  2     8 ms     7 ms     9 ms  172.29.152.1
  3     *        *        *     Request timed out.
  4    14 ms    15 ms    14 ms  1.1.1.1

Trace complete.
`
	res, err := ParseWindowsTracertOutput(sample, "1.1.1.1")
	if err != nil {
		t.Fatalf("ParseWindowsTracertOutput failed: %v", err)
	}
	if len(res.Report.Hubs) != 4 {
		t.Fatalf("Expected 4 hubs, got %d", len(res.Report.Hubs))
	}
	if res.Report.Hubs[0].Host != "192.168.80.1" || res.Report.Hubs[0].LossPct != 0.0 {
		t.Errorf("Unexpected hub 0: %+v", res.Report.Hubs[0])
	}
	if res.Report.Hubs[2].Host != "???" || res.Report.Hubs[2].LossPct != 100.0 {
		t.Errorf("Unexpected hub 2: %+v", res.Report.Hubs[2])
	}
	if res.Report.Hubs[3].Host != "1.1.1.1" || res.Report.Hubs[3].Sent != 3 {
		t.Errorf("Unexpected hub 3: %+v", res.Report.Hubs[3])
	}
}

func TestDetectDefaultGateway(t *testing.T) {
	gw := DetectDefaultGateway()
	if gw == "" {
		t.Logf("Notice: No default gateway detected on this environment (could be isolated container)")
	} else {
		t.Logf("Successfully detected default gateway: %s", gw)
		if !IsRFCPrePublicNetwork(gw) {
			t.Logf("Detected gateway %s is public routable", gw)
		}
	}
}
