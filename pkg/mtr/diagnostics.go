package mtr

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"netpulse/internal/netutil"
)

// DiagnosticSeverity defines the severity level of an automated diagnostic finding.
type DiagnosticSeverity string

const (
	SeverityCritical DiagnosticSeverity = "CRITICAL"
	SeverityWarning  DiagnosticSeverity = "WARNING"
	SeverityInfo     DiagnosticSeverity = "INFO"
	SeverityHealthy  DiagnosticSeverity = "HEALTHY"
)

// DiagnosticFinding represents an automated rule-based advisory and root-cause analysis.
type DiagnosticFinding struct {
	RuleID             string                 `json:"rule_id"`
	Severity           DiagnosticSeverity     `json:"severity"`
	Title              string                 `json:"title"`
	Finding            string                 `json:"finding"`
	RootCause          string                 `json:"root_cause"`
	TechnicianTraining string                 `json:"technician_training"`
	ImpactedHops       []int                  `json:"impacted_hops"`
	Metrics            map[string]interface{} `json:"metrics,omitempty"`
}

func (d *DiagnosticFinding) FormatBadge() string {
	switch d.Severity {
	case SeverityCritical:
		return fmt.Sprintf("%s%s[CRITICAL]%s", C_BOLD, C_RED, C_RESET)
	case SeverityWarning:
		return fmt.Sprintf("%s%s[WARNING]%s", C_BOLD, C_YELLOW, C_RESET)
	case SeverityInfo:
		return fmt.Sprintf("%s%s[INFO]%s", C_BOLD, C_CYAN, C_RESET)
	case SeverityHealthy:
		return fmt.Sprintf("%s%s[HEALTHY]%s", C_BOLD, C_GREEN, C_RESET)
	default:
		return fmt.Sprintf("%s[%s]%s", C_BOLD, d.Severity, C_RESET)
	}
}

// NormalizedHop standardizes telemetry across both continuous monitor and snapshot cycles.
type NormalizedHop struct {
	HopNum          int
	IP              string
	Hostname        string
	ASN             string
	Org             string
	LossPct         float64
	ProbesSent      int
	ProbesRcvd      int
	AvgMs           float64
	MinMs           float64
	MaxMs           float64
	JitterMs        float64
	SpikeCount      int
	WorstSpikeDelta float64
	WorstSpikePeak  float64
	RouteFlaps      int
}

func lookupIPsWithTimeout(host string, timeout time.Duration) []net.IP {
	clean := strings.TrimSpace(host)
	if clean == "" {
		return nil
	}
	if ip := net.ParseIP(clean); ip != nil {
		return []net.IP{ip}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, clean)
	if err != nil || len(addrs) == 0 {
		return nil
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if a.IP != nil {
			ips = append(ips, a.IP)
		}
	}
	return ips
}

func isCGNATIP(ipStr string) bool {
	return netutil.IsCGNAT(ipStr)
}

func isRFC1918IP(ipStr string) bool {
	return netutil.IsRFC1918(ipStr)
}

func isLocalOrPrivateIP(ipStr string) bool {
	return netutil.IsRFCPrePublic(ipStr)
}

// AnalyzeTelemetryHeuristics executes the deterministic expert diagnostic rules on MTR telemetry.
func AnalyzeTelemetryHeuristics(hops []NormalizedHop, target, targetIP string, totalFlaps int) []DiagnosticFinding {
	var findings []DiagnosticFinding
	if len(hops) == 0 {
		return findings
	}

	targetStr := strings.TrimSpace(target)
	resolvedTargetIP := targetIP
	targetIPs := make(map[string]bool)
	if targetStr != "" {
		targetIPs[targetStr] = true
		if net.ParseIP(targetStr) != nil {
			if resolvedTargetIP == "" {
				resolvedTargetIP = targetStr
			}
		} else {
			ips := lookupIPsWithTimeout(targetStr, 2*time.Second)
			if resolvedTargetIP == "" && len(ips) > 0 {
				resolvedTargetIP = ips[0].String()
			}
			for _, ip := range ips {
				targetIPs[ip.String()] = true
			}
		}
	}
	if resolvedTargetIP != "" {
		targetIPs[resolvedTargetIP] = true
	}

	matchesTarget := func(ip string, hostname string) bool {
		if ip == "" || ip == "???" {
			return false
		}
		if targetIPs[ip] {
			return true
		}
		if hostname != "" && (targetIPs[hostname] || (targetStr != "" && strings.EqualFold(hostname, targetStr))) {
			return true
		}
		pip := net.ParseIP(ip)
		if pip != nil && targetIPs[pip.String()] {
			return true
		}
		return false
	}

	// Prune trailing initial-sweep TTL-overshoot duplicate destination hops where no route flap occurred
	for len(hops) >= 2 {
		lastH := hops[len(hops)-1]
		prevH := hops[len(hops)-2]
		lastIsTarget := matchesTarget(lastH.IP, lastH.Hostname)
		prevIsTarget := matchesTarget(prevH.IP, prevH.Hostname)

		if lastH.IP != "???" &&
			(lastH.IP == prevH.IP || (lastIsTarget && prevIsTarget)) &&
			(lastIsTarget || lastH.ProbesSent <= 2) &&
			prevH.RouteFlaps == 0 && lastH.RouteFlaps == 0 {
			if prevH.Hostname == "" && lastH.Hostname != "" {
				prevH.Hostname = lastH.Hostname
			}
			if prevH.ASN == "" && lastH.ASN != "" {
				prevH.ASN = lastH.ASN
			}
			if prevH.Org == "" && lastH.Org != "" {
				prevH.Org = lastH.Org
			}
			hops[len(hops)-2] = prevH
			hops = hops[:len(hops)-1]
		} else {
			break
		}
	}

	var responsiveHops []NormalizedHop
	for _, h := range hops {
		if h.IP != "???" && h.ProbesRcvd > 0 {
			responsiveHops = append(responsiveHops, h)
		}
	}
	targetHop := hops[len(hops)-1]

	// --------------------------------------------------------------------------
	// Rule 1: Dynamic Path Expansion / Target Multi-TTL Anomaly Detection
	// --------------------------------------------------------------------------
	var matchingTargetHops []NormalizedHop
	if resolvedTargetIP != "" {
		for _, h := range hops {
			if h.IP == resolvedTargetIP && h.ProbesRcvd > 0 {
				matchingTargetHops = append(matchingTargetHops, h)
			}
		}
	} else if targetStr != "" {
		for _, h := range hops {
			if (h.IP == targetStr || h.Hostname == targetStr) && h.ProbesRcvd > 0 {
				matchingTargetHops = append(matchingTargetHops, h)
			}
		}
	}

	if len(matchingTargetHops) <= 1 && len(responsiveHops) > 1 {
		lastIP := responsiveHops[len(responsiveHops)-1].IP
		var sameIPHops []NormalizedHop
		for _, h := range hops {
			if h.IP == lastIP && h.ProbesRcvd > 0 {
				sameIPHops = append(sameIPHops, h)
			}
		}
		if len(sameIPHops) > 1 {
			matchingTargetHops = sameIPHops
		}
	}

	if len(matchingTargetHops) > 1 {
		sort.Slice(matchingTargetHops, func(i, j int) bool {
			return matchingTargetHops[i].HopNum < matchingTargetHops[j].HopNum
		})
		primaryHop := matchingTargetHops[0]
		for _, h := range matchingTargetHops {
			if h.ProbesSent > primaryHop.ProbesSent {
				primaryHop = h
			}
		}
		var altHops []NormalizedHop
		var impactedHopNums []int
		var detailsParts []string
		for _, h := range matchingTargetHops {
			impactedHopNums = append(impactedHopNums, h.HopNum)
			detailsParts = append(detailsParts, fmt.Sprintf("Hop %d (%d probes, avg %.1fms, loss %.1f%%)",
				h.HopNum, h.ProbesSent, h.AvgMs, h.LossPct))
			if h.HopNum != primaryHop.HopNum {
				altHops = append(altHops, h)
			}
		}

		targetName := resolvedTargetIP
		if targetName == "" {
			targetName = matchingTargetHops[0].IP
		}

		var altHopNames []string
		for _, h := range altHops {
			altHopNames = append(altHopNames, fmt.Sprintf("Hop %d", h.HopNum))
		}

		findingText := fmt.Sprintf("Destination IP '%s' responded across %d distinct TTL distances: %s. Primary route is Hop %d (%d probes). Alternate/expanded route(s): %s.",
			targetName, len(matchingTargetHops), strings.Join(detailsParts, "; "),
			primaryHop.HopNum, primaryHop.ProbesSent, strings.Join(altHopNames, ", "))

		rootCause := fmt.Sprintf("Dynamic BGP / IGP Route Expansion (Path Lengthening). MTR assigns row indices strictly by outgoing packet Time-To-Live (TTL). During this session, upstream transit providers reconverged or rerouted traffic through an alternate path containing additional intermediate router hops. Packets sent during the expanded routing state required a higher TTL (%s) to reach the destination.",
			strings.Join(altHopNames, ", "))

		training := "Junior Engineer Note: Think of this like GPS rerouting you around traffic: the destination didn't move, the detour just added an extra intersection (hop) along the way. Compare the probe counts—the hop with the highest probe count is your main route, and the other is the temporary detour. Textbook Context: MTR maps each row to a specific Time-To-Live (TTL) hop distance, so any mid-test route length change makes the target appear on multiple rows."

		var hopStrList []string
		for _, n := range impactedHopNums {
			hopStrList = append(hopStrList, fmt.Sprintf("Hop %d", n))
		}

		findings = append(findings, DiagnosticFinding{
			RuleID:             "PATH_EXPANSION",
			Severity:           SeverityWarning,
			Title:              fmt.Sprintf("Dynamic Path Expansion: Destination Responded on Multiple TTLs (%s)", strings.Join(hopStrList, ", ")),
			Finding:            findingText,
			RootCause:          rootCause,
			TechnicianTraining: training,
			ImpactedHops:       impactedHopNums,
		})
	}

	// --------------------------------------------------------------------------
	// Rule 2: Control-Plane ICMP Suppression / Rate-Limiting vs. True Loss
	// --------------------------------------------------------------------------
	if len(hops) > 1 {
		for i := 0; i < len(hops)-1; i++ {
			h := hops[i]
			if resolvedTargetIP != "" && h.IP == resolvedTargetIP {
				continue
			}
			if targetStr != "" && (h.IP == targetStr || h.Hostname == targetStr) {
				continue
			}

			if h.ProbesSent >= 3 && h.LossPct >= 15.0 {
				var downstream []NormalizedHop
				for _, d := range hops[i+1:] {
					if d.ProbesRcvd > 0 && d.ProbesSent >= 3 {
						downstream = append(downstream, d)
					}
				}
				if len(downstream) > 0 {
					minDownstreamLoss := downstream[0].LossPct
					for _, d := range downstream {
						if d.LossPct < minDownstreamLoss {
							minDownstreamLoss = d.LossPct
						}
					}
					endLoss := downstream[len(downstream)-1].LossPct

					if (h.LossPct-minDownstreamLoss >= 15.0) && (minDownstreamLoss <= 10.0 || endLoss <= 5.0) {
						vendorHint := ""
						hostLower := strings.ToLower(h.Hostname + " " + h.Org)
						if strings.Contains(hostLower, "fortigate") || strings.Contains(hostLower, "fortinet") {
							vendorHint = " (FortiGate Firewall DoS / ICMP Rate Limiter)"
						} else if strings.Contains(hostLower, "cisco") {
							vendorHint = " (Cisco Control Plane Policing / CoPP)"
						} else if strings.Contains(hostLower, "juniper") {
							vendorHint = " (Juniper Junos Routing Engine Rate Limiter)"
						}

						dispHost := h.Hostname
						if dispHost == "" {
							dispHost = h.IP
						}

						findingText := fmt.Sprintf("Hop %d (%s)%s reports %.1f%% packet loss, but downstream Hop %d (%s) reports %.1f%% loss and the destination reports %.1f%% loss.",
							h.HopNum, dispHost, vendorHint, h.LossPct, downstream[0].HopNum, downstream[0].IP, downstream[0].LossPct, endLoss)

						rootCause := "Control-Plane ICMP Deprioritization / Rate-Limiting. Transit routers and perimeter firewalls switch user traffic in hardware ASICs at line speed without packet loss. However, generating ICMP Time-To-Live Exceeded replies requires punting packets to the device's main CPU (Control Plane). Network devices enforce aggressive rate-limiters on ICMP generation to protect their CPU against DoS attacks. The dropped probes are an ICMP diagnostic artifact, NOT actual transit traffic loss."

						training := fmt.Sprintf("Junior Engineer Note: Golden Rule of MTR: Always read an MTR from the bottom up! Think of a router like a 10-lane highway (Data Plane) with a small side office (Control Plane). Your real traffic flies straight down the highway at full speed, while MTR probes have to pull over and ask the office clerk for a 'Time Exceeded' receipt—and when the clerk is busy or told not to answer strangers, they ignore the probe. Because the destination at the bottom shows %.1f%% loss, NO ACTUAL CUSTOMER TRAFFIC IS BEING LOST. Never escalate a ticket or declare an ISP outage based on an intermediate hop's loss if downstream delivery is clean.",
							endLoss)

						sev := SeverityInfo

						findings = append(findings, DiagnosticFinding{
							RuleID:             "ICMP_RATE_LIMIT",
							Severity:           sev,
							Title:              fmt.Sprintf("Control-Plane ICMP Rate-Limiting on Hop %d (%s)", h.HopNum, h.IP),
							Finding:            findingText,
							RootCause:          rootCause,
							TechnicianTraining: training,
							ImpactedHops:       []int{h.HopNum},
						})
					}
				}
			}
		}
	}

	// --------------------------------------------------------------------------
	// Rule 3: Cascading Packet Loss vs. Isolated Target Loss Attribution
	// --------------------------------------------------------------------------
	if targetHop.LossPct >= 3.0 && targetHop.ProbesSent >= 3 && targetHop.LossPct < 99.9 {
		cascadeStartIdx := -1
		for i := 0; i < len(hops); i++ {
			subsequent := hops[i:]
			var subResponsive []NormalizedHop
			for _, x := range subsequent {
				if x.ProbesSent >= 3 && x.LossPct < 99.9 {
					subResponsive = append(subResponsive, x)
				}
			}
			allHigh := len(subResponsive) > 0
			for _, x := range subResponsive {
				if x.LossPct < 2.0 {
					allHigh = false
					break
				}
			}
			if allHigh {
				if i == 0 || hops[i-1].LossPct < 2.0 {
					cascadeStartIdx = i
					break
				}
			}
		}

		if cascadeStartIdx >= 0 {
			cHop := hops[cascadeStartIdx]
			var prevDesc string
			if cascadeStartIdx > 0 {
				prevHop := hops[cascadeStartIdx-1]
				prevDesc = fmt.Sprintf("Hop %d (%s)", prevHop.HopNum, prevHop.IP)
			} else {
				prevDesc = "Local Gateway"
			}

			isIsolatedTarget := (cascadeStartIdx == len(hops)-1)

			if isIsolatedTarget {
				cHost := cHop.Hostname
				if cHost == "" {
					cHost = cHop.IP
				}
				sev := SeverityWarning
				if targetHop.LossPct <= 25.0 && targetHop.ProbesSent <= 10 {
					sev = SeverityInfo
				}

				findingText := fmt.Sprintf("Destination host %s experienced %.1f%% packet loss (%d/%d probes received), despite all upstream transit hops delivering packets cleanly (0.0%% loss).",
					cHost, targetHop.LossPct, targetHop.ProbesRcvd, targetHop.ProbesSent)

				rootCause := fmt.Sprintf("Destination Host Ingress Drop, OS Network Stack Saturation, or Local Firewall Policing beyond %s; upstream WAN transit is clean (0.0%% loss).",
					prevDesc)

				training := fmt.Sprintf("Junior Engineer Note: The delivery made it all the way to the loading dock (%s) with 0%% loss, and packets were only dropped at the destination server's front door. Don't call the ISP—check the target server's CPU load, NIC error counters, or local firewall rules. Textbook Context: Zero loss through the penultimate hop proves WAN forwarding is intact; drops isolated to the final hop occur at the target interface or host firewall.",
					prevDesc)

				findings = append(findings, DiagnosticFinding{
					RuleID:             "TARGET_LOSS",
					Severity:           sev,
					Title:              fmt.Sprintf("Isolated Destination Packet Loss (%.1f%%) on Target (%s)", targetHop.LossPct, cHost),
					Finding:            findingText,
					RootCause:          rootCause,
					TechnicianTraining: training,
					ImpactedHops:       []int{targetHop.HopNum},
				})
			} else {
				var impacted []int
				for _, x := range hops[cascadeStartIdx:] {
					impacted = append(impacted, x.HopNum)
				}

				cHost := cHop.Hostname
				if cHost == "" {
					cHost = cHop.IP
				}

				findingText := fmt.Sprintf("Sustained packet loss of %.1f%% begins at Hop %d (%s) and cascades across all downstream hops to the target (%.1f%% end-to-end loss).",
					cHop.LossPct, cHop.HopNum, cHost, targetHop.LossPct)

				rootCause := fmt.Sprintf("Physical Link Degradation / Interface Congestion. The interconnect between %s and Hop %d (%s) is experiencing physical link errors (CRC/framing errors, dirty fiber optics, transceiver faults) or severe egress queue tail-drops under bandwidth saturation, cascading across Hops %v to destination (%.1f%% loss).",
					prevDesc, cHop.HopNum, cHop.IP, impacted, targetHop.LossPct)

				training := fmt.Sprintf("Junior Engineer Note: Real packet loss works like a leak in a pipe: once packets leak out at Hop %d, they stay missing for every hop after it all the way to the bottom. Don't blame hops further down the list—they're just inheriting the missing packets. Focus troubleshooting right where the leak starts: the link between %s and Hop %d.",
					cHop.HopNum, prevDesc, cHop.HopNum)

				sev := SeverityWarning
				if targetHop.LossPct >= 10.0 {
					sev = SeverityCritical
				}

				findings = append(findings, DiagnosticFinding{
					RuleID:             "CASCADING_LOSS",
					Severity:           sev,
					Title:              fmt.Sprintf("Cascading Packet Loss (%.1f%%) Originating at Hop %d", targetHop.LossPct, cHop.HopNum),
					Finding:            findingText,
					RootCause:          rootCause,
					TechnicianTraining: training,
					ImpactedHops:       impacted,
				})
			}
		}
	}

	// --------------------------------------------------------------------------
	// Rule 4: Latency Step-Increase & Bufferbloat vs. Fiber Distance Attribution
	// --------------------------------------------------------------------------
	for i := 1; i < len(hops); i++ {
		hCurr := hops[i]
		hPrev := hops[i-1]
		if hCurr.AvgMs > 0 && hPrev.AvgMs > 0 && hCurr.ProbesRcvd > 0 && hPrev.ProbesRcvd > 0 {
			delta := hCurr.AvgMs - hPrev.AvgMs
			ratio := hCurr.AvgMs / mathMax(0.1, hPrev.AvgMs)
			if delta >= 35.0 || (delta >= 20.0 && ratio >= 2.0) {
				var downstream []NormalizedHop
				for _, d := range hops[i:] {
					if d.AvgMs > 0 && d.ProbesRcvd > 0 {
						downstream = append(downstream, d)
					}
				}
				if len(downstream) > 0 && downstream[len(downstream)-1].AvgMs >= (hCurr.AvgMs-15.0) {
					dest := downstream[len(downstream)-1]
					destHasVariance := dest.JitterMs >= 10.0 || (dest.MaxMs-dest.MinMs) >= 50.0
					currHasVariance := hCurr.JitterMs >= 15.0 || (hCurr.MaxMs-hCurr.MinMs) >= 80.0 || hCurr.WorstSpikeDelta >= 50.0
					isBufferbloat := currHasVariance && destHasVariance

					currHost := hCurr.Hostname
					if currHost == "" {
						currHost = hCurr.IP
					}

					if isBufferbloat {
						findingText := fmt.Sprintf("RTT jumped from %.1fms at Hop %d (%s) to %.1fms at Hop %d (%s) (+%.1fms). Latency varied widely from %.1fms min to %.1fms max with %.1fms jitter, propagating downstream to destination (avg %.1fms).",
							hPrev.AvgMs, hPrev.HopNum, hPrev.IP, hCurr.AvgMs, hCurr.HopNum, currHost, delta, hCurr.MinMs, hCurr.MaxMs, hCurr.JitterMs, downstream[len(downstream)-1].AvgMs)

						rootCause := fmt.Sprintf("Transit Bufferbloat / Queuing Congestion. Router buffers on the link entering Hop %d (%s) are filling during traffic bursts, holding packets in deep FIFO queues before servicing. This introduces up to %.1fms of variable queuing delay.",
							hCurr.HopNum, currHost, hCurr.MaxMs)

						training := fmt.Sprintf("Junior Engineer Note: Compare the 'Min/Best' and 'Max/Wrst' columns: the low Min time (%.1fms) proves the router is physically close, while the huge Max spike (%.1fms) means packets are getting stuck waiting in a long 'drive-thru line' (memory buffer) during traffic bursts. Enabling Smart Queue Management (SQM / FQ-CoDel) or QoS traffic shaping at the bottleneck link keeps that line short.",
							hCurr.MinMs, hCurr.MaxMs)

						sev := SeverityWarning
						if delta >= 100.0 || hCurr.MaxMs >= 500.0 {
							sev = SeverityCritical
						}

						findings = append(findings, DiagnosticFinding{
							RuleID:             "LATENCY_STEP",
							Severity:           sev,
							Title:              fmt.Sprintf("Bufferbloat Queuing Spike (+%.1fms) Introduced at Hop %d (%s)", delta, hCurr.HopNum, hCurr.IP),
							Finding:            findingText,
							RootCause:          rootCause,
							TechnicianTraining: training,
							ImpactedHops:       []int{hCurr.HopNum},
						})
					} else {
						findingText := fmt.Sprintf("RTT stepped up from %.1fms at Hop %d (%s) to %.1fms at Hop %d (%s) (+%.1fms) with stable jitter (%.1fms), persisting cleanly to destination (%.1fms).",
							hPrev.AvgMs, hPrev.HopNum, hPrev.IP, hCurr.AvgMs, hCurr.HopNum, currHost, delta, hCurr.JitterMs, downstream[len(downstream)-1].AvgMs)

						rootCause := fmt.Sprintf("Long-Haul Fiber Propagation Delay. Hop %d (%s) marks a physical transition across a regional, trans-continental, or subsea fiber backbone. Because latency increases with near-zero jitter and stable minimums, the delay is dictated by the speed of light through silica glass (~5ms/1,000 km).",
							hCurr.HopNum, currHost)

						training := "Junior Engineer Note: When latency jumps up and stays rock-steady (Min and Max stay close together and Jitter is low), packets aren't stuck in traffic—they just traveled across a long regional or cross-country fiber cable. You can't tune away the speed of light, unless routing is taking an unintended detour ('tromboning') to a distant city and back. Textbook Context: Light travels through fiber-optic glass at ~200,000 km/s, adding roughly 1ms of round-trip propagation delay per 100 km (62 miles) of physical cable path."

						sev := SeverityInfo
						if delta >= 120.0 {
							sev = SeverityWarning
						}

						findings = append(findings, DiagnosticFinding{
							RuleID:             "LATENCY_STEP",
							Severity:           sev,
							Title:              fmt.Sprintf("Geographical Backbone Fiber Transition (+%.1fms) at Hop %d (%s)", delta, hCurr.HopNum, hCurr.IP),
							Finding:            findingText,
							RootCause:          rootCause,
							TechnicianTraining: training,
							ImpactedHops:       []int{hCurr.HopNum},
						})
					}
				}
			}
		}
	}

	// --------------------------------------------------------------------------
	// Rule 5: Inter-Carrier / BGP Peering Handoff Transition
	// --------------------------------------------------------------------------
	for i := 1; i < len(hops); i++ {
		hCurr := hops[i]
		hPrev := hops[i-1]
		if hPrev.ASN != "" && hCurr.ASN != "" && hPrev.ASN != hCurr.ASN {
			delta := hCurr.AvgMs - hPrev.AvgMs
			// Only flag loss if it actually propagates (not control-plane rate-limiting), and only flag latency shift if accompanied by jitter.
			endLoss := targetHop.LossPct
			cascadingLoss := hCurr.LossPct >= 5.0 && endLoss >= 2.0
			jitteredHandoff := delta >= 25.0 && (hCurr.JitterMs >= 10.0 || targetHop.JitterMs >= 10.0)
			if cascadingLoss || jitteredHandoff {
				prevDesc := fmt.Sprintf("%s (%s)", hPrev.ASN, hPrev.Org)
				currDesc := fmt.Sprintf("%s (%s)", hCurr.ASN, hCurr.Org)

				findingText := fmt.Sprintf("Inter-Carrier peering handoff between Hop %d [%s] and Hop %d [%s] introduces +%.1fms latency shift (jitter: %.1fms, loss: %.1f%%).",
					hPrev.HopNum, prevDesc, hCurr.HopNum, currDesc, delta, hCurr.JitterMs, hCurr.LossPct)

				rootCause := fmt.Sprintf("Inter-Carrier BGP Peering / IXP Handoff Bottleneck between %s and %s. Public peering links or transit interconnects between autonomous systems are experiencing queue depth or geographical handoff delay.",
					prevDesc, currDesc)

				training := "Junior Engineer Note: Think of this like switching airlines at a busy hub airport: your local ISP's network is clear and the destination network is clear, but the handoff bridge (peering point) where the two carriers exchange traffic is backed up or located in a distant city. Share this exact Hop and ASN pair with your ISP NOC so their traffic engineers can adjust BGP routing over a cleaner peering link."

				findings = append(findings, DiagnosticFinding{
					RuleID:             "PEERING_CONGESTION",
					Severity:           SeverityWarning,
					Title:              fmt.Sprintf("Inter-Carrier Peering Handoff Delay (Hop %d -> Hop %d)", hPrev.HopNum, hCurr.HopNum),
					Finding:            findingText,
					RootCause:          rootCause,
					TechnicianTraining: training,
					ImpactedHops:       []int{hPrev.HopNum, hCurr.HopNum},
				})
				break
			}
		}
	}

	// --------------------------------------------------------------------------
	// Rule 6: First-Mile / Local LAN & Wi-Fi Degradation Triage
	// --------------------------------------------------------------------------
	maxCheck := 2
	if len(hops) < maxCheck {
		maxCheck = len(hops)
	}
	for _, h := range hops[:maxCheck] {
		if h.HopNum == 1 || (isLocalOrPrivateIP(h.IP) && !netutil.IsCGNAT(h.IP)) {
			// If this hop's loss is isolated ICMP rate-limiting (downstream delivery is clean), skip LAN fault attribution
			if h.LossPct >= 10.0 {
				var downstream []NormalizedHop
				for _, d := range hops {
					if d.HopNum > h.HopNum && d.ProbesRcvd > 0 && d.ProbesSent >= 3 {
						downstream = append(downstream, d)
					}
				}
				if len(downstream) > 0 {
					minLoss := downstream[0].LossPct
					for _, d := range downstream {
						if d.LossPct < minLoss {
							minLoss = d.LossPct
						}
					}
					endLoss := downstream[len(downstream)-1].LossPct
					if (h.LossPct-minLoss >= 10.0) && (minLoss <= 5.0 || endLoss <= 5.0) {
						continue
					}
				}
			}

			hasLanLoss := h.LossPct >= 2.0 && h.ProbesSent >= 5
			hasLanJitter := h.JitterMs >= 10.0 && h.ProbesRcvd >= 5
			hasLanSpike := h.MaxMs >= 50.0 && (h.MaxMs-h.MinMs) >= 40.0 && h.JitterMs >= 8.0

			if hasLanLoss || hasLanJitter || hasLanSpike {
				details := fmt.Sprintf("loss %.1f%%, jitter %.1fms, peak %.1fms (min %.1fms)",
					h.LossPct, h.JitterMs, h.MaxMs, h.MinMs)

				findingText := fmt.Sprintf("First-mile local network interface at Hop %d (%s) shows performance degradation: %s.",
					h.HopNum, h.IP, details)

				rootCause := "Local Wi-Fi Contention, RF Interference, or LAN Cable Fault. Latency variance and drops on Hop 1–3 originate on the local premises (wireless access point channel congestion, 2.4GHz interference, damaged Cat5e/Cat6 patch cable, or CPU overload on the local firewall/router). This local distortion pollutes all upstream metrics."

				training := "Junior Engineer Note: Check your own driveway before blaming the highway! Because every packet has to pass through your local network first, any Wi-Fi hiccup or bad cable on Hops 1–2 gets added to every single hop below it. Plug directly into the router with an Ethernet cable and confirm Hop 1 is steady (<2ms, 0% loss) before escalating to an external ISP."

				sev := SeverityWarning
				if h.LossPct >= 5.0 || h.MaxMs >= 150.0 {
					sev = SeverityCritical
				}

				findings = append(findings, DiagnosticFinding{
					RuleID:             "LAN_DEGRADATION",
					Severity:           sev,
					Title:              fmt.Sprintf("First-Mile / Local LAN Degradation on Hop %d (%s)", h.HopNum, h.IP),
					Finding:            findingText,
					RootCause:          rootCause,
					TechnicianTraining: training,
					ImpactedHops:       []int{h.HopNum},
				})
			}
		}
	}

	// --------------------------------------------------------------------------
	// Rule 7: Double-NAT & Carrier-Grade NAT (CGNAT RFC 6598) Topology Detection
	// --------------------------------------------------------------------------
	var rfc1918Hops []NormalizedHop
	var cgnatHops []NormalizedHop
	for i := 0; i < len(hops) && i < 5; i++ {
		h := hops[i]
		if isCGNATIP(h.IP) || strings.Contains(h.Org, "Carrier-Grade NAT") {
			cgnatHops = append(cgnatHops, h)
		} else if isRFC1918IP(h.IP) || strings.Contains(h.Org, "RFC1918") || strings.Contains(h.Org, "Private") {
			rfc1918Hops = append(rfc1918Hops, h)
		}
	}

	hasDoubleNAT := len(rfc1918Hops) >= 2
	hasCGNAT := len(cgnatHops) >= 1

	if hasDoubleNAT || hasCGNAT {
		var natHopNums []int
		var natClauses []string
		for _, h := range rfc1918Hops {
			natHopNums = append(natHopNums, h.HopNum)
			natClauses = append(natClauses, fmt.Sprintf("Hop %d (%s - RFC1918)", h.HopNum, h.IP))
		}
		for _, h := range cgnatHops {
			natHopNums = append(natHopNums, h.HopNum)
			natClauses = append(natClauses, fmt.Sprintf("Hop %d (%s - CGNAT 100.64.0.0/10)", h.HopNum, h.IP))
		}

		title := "Double-NAT Topology Detected Across First-Mile Gateways"
		if hasDoubleNAT && hasCGNAT {
			title = "Multi-Layer NAT + ISP Carrier-Grade NAT (CGNAT) Detected"
		} else if hasCGNAT {
			title = "ISP Carrier-Grade NAT (CGNAT RFC 6598) Detected"
		}

		findings = append(findings, DiagnosticFinding{
			RuleID:   "DOUBLE_NAT_CGNAT",
			Severity: SeverityInfo,
			Title:    title,
			Finding:  fmt.Sprintf("Multiple sequential address translation hops detected before public Internet transit: %s.", strings.Join(natClauses, "; ")),
			RootCause: "Chained Network Address Translation (Double-NAT or RFC 6598 Carrier-Grade NAT). The router WAN port receives a non-routable private or shared carrier IP rather than a dedicated public IPv4 address.",
			TechnicianTraining: "Junior Engineer Note: Your packets are passing through two separate 'front desks' (NAT routers) before reaching the public internet. Normal web browsing works fine, but Double-NAT or ISP CGNAT can break inbound port forwarding, site-to-site VPNs, and VoIP phone audio (SIP NAT traversal). If you control both local routers, put the ISP modem/gateway into 'Bridge / IP Passthrough' mode; if your ISP uses CGNAT (100.64.x.x), request a static/public IPv4 address if you host VPNs or servers.",
			ImpactedHops: natHopNums,
		})
	}

	// --------------------------------------------------------------------------
	// Rule 8: Asymmetric Return Routing & MPLS Tunneling Latency Inversion
	// --------------------------------------------------------------------------
	if len(hops) > 2 && targetHop.AvgMs > 0 && targetHop.ProbesRcvd >= 3 {
		for i := 0; i < len(hops)-1; i++ {
			h := hops[i]
			if h.ProbesRcvd >= 3 && h.AvgMs > 0 {
				if (h.AvgMs - targetHop.AvgMs) >= 15.0 && (h.MinMs - targetHop.MinMs) >= 10.0 {
					findings = append(findings, DiagnosticFinding{
						RuleID:   "ASYMMETRIC_OR_MPLS",
						Severity: SeverityInfo,
						Title:    fmt.Sprintf("Asymmetric Return Path / MPLS Latency Inversion at Hop %d (Higher RTT Than Destination)", h.HopNum),
						Finding:  fmt.Sprintf("Intermediate Hop %d (%s) reports an average RTT of %.1fms (min %.1fms), which is +%.1fms HIGHER than the final destination (%.1fms).", h.HopNum, h.IP, h.AvgMs, h.MinMs, h.AvgMs-targetHop.AvgMs, targetHop.AvgMs),
						RootCause: fmt.Sprintf("Asymmetric return routing or MPLS ICMP tunneling (RFC 3443). Forward-path packets reach the destination in %.1fms, while TTL-expired replies from Hop %d traverse a longer return route or ride to an MPLS tunnel egress before returning.", targetHop.AvgMs, h.HopNum),
						TechnicianTraining: fmt.Sprintf("Junior Engineer Note: How can a middle hop take longer (%.1fms) than the final destination (%.1fms)? Because every hop's timer measures a round trip back to you! Your outbound traffic zooms straight through to the destination, while that middle router's reply postcard had to take a longer scenic detour (or ride to the end of an ISP MPLS tunnel) on its way back. Since the destination RTT at the bottom is fast, this middle-hop number does not slow you down.", h.AvgMs, targetHop.AvgMs),
						ImpactedHops: []int{h.HopNum, targetHop.HopNum},
					})
					break
				}
			}
		}
	}

	// --------------------------------------------------------------------------
	// Rule 9: End-to-End High Jitter vs. Control-Plane Jitter
	// --------------------------------------------------------------------------
	var evalTarget *NormalizedHop
	if len(matchingTargetHops) > 0 {
		maxSent := matchingTargetHops[0]
		for _, h := range matchingTargetHops {
			if h.ProbesSent > maxSent.ProbesSent {
				maxSent = h
			}
		}
		evalTarget = &maxSent
	} else {
		for i := len(hops) - 1; i >= 0; i-- {
			if hops[i].ProbesRcvd >= 3 {
				evalTarget = &hops[i]
				break
			}
		}
	}

	if evalTarget != nil && evalTarget.ProbesRcvd >= 3 {
		swing := evalTarget.MaxMs - evalTarget.MinMs
		if evalTarget.JitterMs >= 15.0 || swing >= 80.0 {
			worstUpstream := hops[0]
			for _, x := range hops {
				if x.ProbesRcvd > 1 && x.JitterMs > worstUpstream.JitterMs {
					worstUpstream = x
				}
			}

			worstHost := worstUpstream.Hostname
			if worstHost == "" {
				worstHost = worstUpstream.IP
			}

			findingText := fmt.Sprintf("Destination (Hop %d - %s) experiences elevated jitter of %.1fms with latency swinging between %.1fms min and %.1fms peak (spread: %.1fms). Worst upstream jitter observed at Hop %d (%s: %.1fms).",
				evalTarget.HopNum, evalTarget.IP, evalTarget.JitterMs, evalTarget.MinMs, evalTarget.MaxMs, swing, worstUpstream.HopNum, worstHost, worstUpstream.JitterMs)

			rootCause := "Micro-Burst Queuing & Variable Propagation Delay. Bursting TCP flows sharing transit queues cause packets to experience widely differing wait times. High jitter degrades interactive real-time applications (causing robotic VoIP audio, video meeting frame freezes, and erratic gaming latency)."

			training := fmt.Sprintf("Junior Engineer Note: Think of Latency as how long your commute takes, and Jitter as how unpredictable that commute is. Even with 0%% packet loss, a connection that bounces between %.1fms and %.1fms makes voice calls sound robotic and video meetings freeze. Trace upstream to Hop %d to identify the congestion boundary. Resolution requires implementing DiffServ/QoS queuing or Smart Queue Management (SQM/Cake/FQ-CoDel) on bandwidth-constrained egress interfaces.",
				evalTarget.MinMs, evalTarget.MaxMs, worstUpstream.HopNum)

			findings = append(findings, DiagnosticFinding{
				RuleID:             "HIGH_JITTER",
				Severity:           SeverityWarning,
				Title:              fmt.Sprintf("High End-to-End Jitter (%.1fms PDV at Destination)", evalTarget.JitterMs),
				Finding:            findingText,
				RootCause:          rootCause,
				TechnicianTraining: training,
				ImpactedHops:       []int{evalTarget.HopNum, worstUpstream.HopNum},
			})
		} else {
			// Check if intermediate hop had jitter but destination is rock steady!
			for _, h := range hops {
				if h.HopNum < evalTarget.HopNum && h.JitterMs >= 20.0 && evalTarget.JitterMs < 8.0 && swing < 30.0 {
					findings = append(findings, DiagnosticFinding{
						RuleID:   "CONTROL_PLANE_JITTER",
						Severity: SeverityInfo,
						Title:    fmt.Sprintf("Isolated Control-Plane Jitter on Intermediate Router Hop %d (%s)", h.HopNum, h.IP),
						Finding:  fmt.Sprintf("Intermediate Hop %d (%s) reported elevated jitter (%.1fms), while the final destination remained rock-steady (%.1fms jitter, %.1fms spread).", h.HopNum, h.IP, h.JitterMs, evalTarget.JitterMs, swing),
						RootCause: fmt.Sprintf("Transient control-plane CPU scheduling delay for ICMP generation on Hop %d. Low end-to-end jitter (%.1fms) confirms hardware data-plane forwarding is unaffected.", h.HopNum, evalTarget.JitterMs),
						TechnicianTraining: fmt.Sprintf("Junior Engineer Note: Just like routers can ignore pings when their side-office CPU is busy, they can also reply a little late without slowing down highway traffic. Even though Hop %d had spiky response times, look at the destination at the bottom: jitter is only %.1fms! Real traffic is gliding smoothly through those routers.", h.HopNum, evalTarget.JitterMs),
						ImpactedHops: []int{h.HopNum},
					})
					break
				}
			}
		}
	}

	// --------------------------------------------------------------------------
	// Rule 10: Dynamic Route Flapping / ECMP Load-Balancing vs. BGP Instability
	// --------------------------------------------------------------------------
	var flappingHops []NormalizedHop
	for _, h := range hops {
		if h.RouteFlaps > 0 {
			flappingHops = append(flappingHops, h)
		}
	}
	if len(flappingHops) > 0 || totalFlaps > 0 {
		countFlaps := totalFlaps
		if countFlaps <= 0 {
			for _, h := range flappingHops {
				countFlaps += h.RouteFlaps
			}
		}
		var impacted []int
		var hopSummaries []string
		for _, h := range flappingHops {
			impacted = append(impacted, h.HopNum)
			hopSummaries = append(hopSummaries, fmt.Sprintf("Hop %d (%d flaps, IP: %s)", h.HopNum, h.RouteFlaps, h.IP))
		}

		findingText := fmt.Sprintf("Detected %d route change(s) across intermediate path hops: %s.",
			countFlaps, strings.Join(hopSummaries, "; "))

		isCleanECMP := (targetHop.LossPct < 1.0 && targetHop.JitterMs < 10.0) || countFlaps < 3

		if isCleanECMP {
			findings = append(findings, DiagnosticFinding{
				RuleID:             "ROUTE_FLAP",
				Severity:           SeverityInfo,
				Title:              fmt.Sprintf("Active ECMP Multi-Path Load Balancing (%d Transitions)", countFlaps),
				Finding:            findingText,
				RootCause:          "Active Equal-Cost Multi-Path (ECMP) load balancing across parallel carrier next-hop routers with 0.0% destination loss and stable end-to-end RTT.",
				TechnicianTraining: "Junior Engineer Note: The network is switching lanes between parallel routers. When destination loss is 0% and latency stays flat, this is normal ISP load-balancing (ECMP) spreading traffic across twin highway lanes; if lane changes line up with drops or big latency jumps, an upstream link is flapping.",
				ImpactedHops:       impacted,
			})
		} else {
			findings = append(findings, DiagnosticFinding{
				RuleID:             "ROUTE_FLAP",
				Severity:           SeverityWarning,
				Title:              fmt.Sprintf("BGP / IGP Path Instability (%d Route Flaps Detected)", countFlaps),
				Finding:            findingText,
				RootCause:          "Upstream Dynamic BGP/IGP Routing Instability. Peering routers or autonomous systems are actively alternating between forwarding paths due to flapping external links or BGP dampening cycles.",
				TechnicianTraining: "Junior Engineer Note: Route flaps cause out-of-order packet delivery and sudden jitter spikes during TCP sessions. Occasional flaps (1–2) reflect normal network maintenance or rapid convergence. Frequent flapping indicates an unstable physical circuit upstream that requires carrier escalation.",
				ImpactedHops:       impacted,
			})
		}
	}

	// --------------------------------------------------------------------------
	// Rule 11: Sub-Optimal / Hairpin ("Trombone") Routing Detection
	// --------------------------------------------------------------------------
	if targetHop.ProbesRcvd >= 3 {
		isAnycastCommon := targetStr == "1.1.1.1" || targetStr == "1.0.0.1" || targetStr == "8.8.8.8" || targetStr == "8.8.4.4" || targetStr == "9.9.9.9" ||
			targetHop.IP == "1.1.1.1" || targetHop.IP == "1.0.0.1" || targetHop.IP == "8.8.8.8" || targetHop.IP == "8.8.4.4" || targetHop.IP == "9.9.9.9"
		excessiveHops := len(hops) >= 20
		anycastHairpin := isAnycastCommon && targetHop.MinMs >= 75.0

		if excessiveHops || anycastHairpin {
			title := fmt.Sprintf("Extended Network Path Length (%d Hops to Destination)", len(hops))
			sev := SeverityInfo
			if anycastHairpin {
				title = fmt.Sprintf("Sub-Optimal Anycast / Hairpin ('Trombone') Routing Detected (%.1fms Min RTT)", targetHop.MinMs)
				sev = SeverityWarning
			}

			findings = append(findings, DiagnosticFinding{
				RuleID:   "SUBOPTIMAL_ROUTING",
				Severity: sev,
				Title:    title,
				Finding:  fmt.Sprintf("Path to destination traverses %d hops with a minimum baseline RTT of %.1fms (avg %.1fms).", len(hops), targetHop.MinMs, targetHop.AvgMs),
				RootCause: fmt.Sprintf("Geographic BGP hairpinning ('trombone routing'), full-tunnel VPN/SASE backhaul, or non-local Anycast PoP selection routing traffic across an extended %d-hop / %.1fms physical path.", len(hops), targetHop.MinMs),
				TechnicianTraining: "Junior Engineer Note: Your packets are taking a cross-country sightseeing tour to reach a service that usually lives in a nearby city! This often happens when a corporate VPN or cloud security proxy (like Zscaler) hauls all your traffic to a distant headquarters data center first, or when an ISP routes an Anycast IP (like 1.1.1.1 or 8.8.8.8) to a far-away city. Check if a VPN is active or if split-tunneling should be enabled.",
				ImpactedHops: []int{targetHop.HopNum},
			})
		}
	}

	// --------------------------------------------------------------------------
	// Rule 12: Destination Host Unreachable / Blackhole Detection
	// --------------------------------------------------------------------------
	if len(hops) > 0 && targetHop.LossPct >= 99.9 && targetHop.ProbesSent >= 3 {
		var lastResp *NormalizedHop
		if len(responsiveHops) > 0 {
			lastResp = &responsiveHops[len(responsiveHops)-1]
		}

		lastRespDesc := "No intermediate hops responded."
		lastHopNum := 0
		if lastResp != nil {
			host := lastResp.Hostname
			if host == "" {
				host = lastResp.IP
			}
			lastRespDesc = fmt.Sprintf("Last responsive router before the drop was Hop %d (%s).", lastResp.HopNum, host)
			lastHopNum = lastResp.HopNum
		}

		findingText := fmt.Sprintf("Target host failed to respond to any probes (100%% packet loss). %s", lastRespDesc)

		rootCause := "Destination Host Offline, Firewall Drop, or Blackhole Routing. The target machine is either powered off, an upstream perimeter firewall is silently discarding ICMP Echo Requests, or the last responsive router lacks a valid route."

		training := fmt.Sprintf("Junior Engineer Note: Probes made it as far as Hop %d and then hit a brick wall. Note that many cloud servers and firewalls block pings on purpose for security—test the actual application port (e.g. `nc -zv <host> 443` or `curl`) to see if the server is awake and just ignoring pings. Textbook Context: Perimeter firewalls frequently drop inbound ICMP Echo Requests (Type 8) while permitting TCP application handshakes.",
			lastHopNum)

		findings = append(findings, DiagnosticFinding{
			RuleID:             "DESTINATION_UNREACHABLE",
			Severity:           SeverityCritical,
			Title:              fmt.Sprintf("Destination Unreachable / Blackhole Beyond Hop %d", lastHopNum),
			Finding:            findingText,
			RootCause:          rootCause,
			TechnicianTraining: training,
			ImpactedHops:       []int{targetHop.HopNum},
		})
	}

	// --------------------------------------------------------------------------
	// Rule 13: Healthy Telemetry Baseline Verification
	// --------------------------------------------------------------------------
	hasTransportWarning := false
	for _, f := range findings {
		if f.Severity == SeverityWarning || f.Severity == SeverityCritical {
			hasTransportWarning = true
			break
		}
	}
	if !hasTransportWarning {
		findings = append(findings, DiagnosticFinding{
			RuleID:   "HEALTHY_BASELINE",
			Severity: SeverityHealthy,
			Title:    "Healthy Network Path & Stable Telemetry Baseline",
			Finding: fmt.Sprintf("Data transport passed cleanly across all %d hops with 0.0%% destination loss, stable end-to-end RTT, and no warning/critical anomalies.",
				len(hops)),
			RootCause: "Optimal Network Operations. All intermediate routers and transit carriers are operating within nominal SLA performance boundaries.",
			TechnicianTraining: "Junior Engineer Note: Network transport layer is fully healthy. If a user reports application slowness, the root cause lies in application processing, backend database query latency, or client endpoint resource saturation.",
			ImpactedHops:       []int{},
		})
	}

	return findings
}

func mathMax(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}
