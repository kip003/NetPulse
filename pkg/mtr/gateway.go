package mtr

import (
	"net"
	"sort"
	"strings"

	"netpulse/internal/netutil"
)

var (
	_, testBenchCIDR, _ = net.ParseCIDR("198.18.0.0/15")
	_, linkLocalCIDR, _ = net.ParseCIDR("169.254.0.0/16")
)

// IsRFCPrePublicNetwork determines if an IP belongs to an RFC-defined private,
// shared Carrier-Grade NAT (CGNAT), link-local, or benchmarking address block.
func IsRFCPrePublicNetwork(ipStr string) bool {
	return netutil.IsRFCPrePublic(ipStr)
}

// RFCNetworkCategory returns a descriptive technician badge for pre-public NAT hops.
func RFCNetworkCategory(ipStr string) string {
	clean := strings.TrimSpace(ipStr)
	ip := net.ParseIP(clean)
	if ip == nil {
		if strings.HasSuffix(clean, ".local") || strings.HasSuffix(clean, ".lan") {
			return "RFC1918 (Local LAN)"
		}
		return "Unknown"
	}

	if netutil.IsRFC1918(clean) {
		return "RFC1918 (Private LAN)"
	}
	if netutil.IsCGNAT(clean) {
		return "RFC6598 (Carrier-Grade NAT)"
	}
	if linkLocalCIDR != nil && linkLocalCIDR.Contains(ip) {
		return "RFC3927 (Link-Local)"
	}
	if testBenchCIDR != nil && testBenchCIDR.Contains(ip) {
		return "RFC2544 (Benchmark/Lab)"
	}
	if ip.IsLoopback() {
		return "RFC1122 (Loopback)"
	}
	return "Public Transit"
}

// FirstMileHopType specifies whether a hop is an internal RFC NAT gateway or the primary external ISP public handoff.
type FirstMileHopType int

const (
	HopTypeTransit FirstMileHopType = iota
	HopTypeLocalNAT
	HopTypeISPHandoff
)

// FindFirstMileHopIndices inspects discovered hops in topological sequence (ascending hop index)
// and identifies all first-mile hops that receive 1.0s fast probes:
// 1. All contiguous pre-public RFC NAT gateway hops (HopTypeLocalNAT).
// 2. The first public routable ISP gateway hop (HopTypeISPHandoff).
// Hops beyond the first public ISP handoff are deep transit and stay on the standard WAN interval.
func FindFirstMileHopIndices(hops map[int]*HopTelemetry, targetIP string) (map[int]bool, map[int]FirstMileHopType) {
	fastHops := make(map[int]bool)
	hopTypes := make(map[int]FirstMileHopType)
	if len(hops) == 0 {
		return fastHops, hopTypes
	}

	var sortedIndices []int
	for idx := range hops {
		sortedIndices = append(sortedIndices, idx)
	}
	sort.Ints(sortedIndices)

	foundFirstPublic := false
	for _, idx := range sortedIndices {
		h := hops[idx]
		if h == nil {
			continue
		}

		ip := strings.TrimSpace(h.GetCurrentIP())
		if ip == "" || ip == "???" || ip == "*" {
			continue
		}

		if IsRFCPrePublicNetwork(ip) {
			if !foundFirstPublic {
				fastHops[idx] = true
				hopTypes[idx] = HopTypeLocalNAT
			}
		} else {
			// First public routable internet hop reached!
			if !foundFirstPublic {
				foundFirstPublic = true
				// Include the ISP's first public gateway handoff in the 1.0s fast tier
				// (unless this hop is the final destination target and there are multiple hops)
				hostname := h.GetHostname()
				isFinalDest := (ip == targetIP || (hostname != "" && hostname == targetIP))
				if !isFinalDest || len(sortedIndices) == 1 {
					fastHops[idx] = true
					hopTypes[idx] = HopTypeISPHandoff
				}
			} else {
				// Deep public transit backbone & upstream carriers — terminate first-mile fast tier
				break
			}
		}
	}

	return fastHops, hopTypes
}

// FindPrePublicNATHopIndices returns all hops in the first-mile fast-polling tier (pre-public NAT + ISP handoff).
func FindPrePublicNATHopIndices(hops map[int]*HopTelemetry) map[int]bool {
	fastHops, _ := FindFirstMileHopIndices(hops, "")
	return fastHops
}

// DetectDefaultGateway discovers the local machine's primary default gateway IP
// across Linux, macOS, and Windows operating systems.
func DetectDefaultGateway() string {
	return netutil.DetectDefaultGateway()
}
