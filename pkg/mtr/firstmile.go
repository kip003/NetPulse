package mtr

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

// PingIP executes a single ICMP echo probe to measure round-trip time in milliseconds.
// Delegates to the unified cross-platform PingHost implementation.
func PingIP(ip string, timeout time.Duration) (float64, error) {
	if ip == "" || ip == "???" || ip == "-" {
		return 0, fmt.Errorf("invalid probe target IP")
	}
	return PingHost(ip, timeout)
}

// GetFirstMileHops inspects currently discovered hops and returns all sequential RFC 1918 /
// RFC 6598 private address hops, plus the very first public IP handoff visible on the route.
func (m *ContinuousMTRMonitor) GetFirstMileHops() []*HopTelemetry {
	m.mu.RLock()
	defer m.mu.RUnlock()

	indices := make([]int, 0, len(m.Hops))
	for idx := range m.Hops {
		indices = append(indices, idx)
	}
	sort.Ints(indices)

	var firstMile []*HopTelemetry
	foundFirstPublic := false

	for _, idx := range indices {
		h := m.Hops[idx]
		if h == nil {
			continue
		}
		curIP := h.GetCurrentIP()
		if curIP == "" || curIP == "???" {
			continue
		}

		if isLocalOrPrivateIP(curIP) {
			firstMile = append(firstMile, h)
		} else {
			if !foundFirstPublic {
				firstMile = append(firstMile, h)
				foundFirstPublic = true
			}
			break
		}
	}

	return firstMile
}

// DetectRateLimitingHops analyzes first-mile and local subnet hops to identify ICMP rate limiting
// (control plane policing) and transitions identified hops to a 5-second backoff schedule.
func (m *ContinuousMTRMonitor) DetectRateLimitingHops() []*MTREvent {
	m.mu.Lock()
	defer m.mu.Unlock()

	var newEvents []*MTREvent
	nowStr := time.Now().Format("15:04:05")

	for _, h := range m.Hops {
		if h == nil {
			continue
		}

		h.mu.Lock()
		curIP := h.CurrentIP
		curHost := h.Hostname
		sent := h.ProbesSent
		rcvd := h.ProbesRcvd
		lost := h.ProbesLost
		jitter := h.JitterMs
		isRL := h.IsRateLimiting
		hopIdx := h.HopIdx
		hopNum := h.HopNum
		h.mu.Unlock()

		if curIP == "" || curIP == "???" {
			continue
		}

		// Don't mark the final destination target as rate-limited (target loss is true end-to-end loss)
		if m.isTargetIP(curIP) || (m.TargetIP != "" && curIP == m.TargetIP) {
			continue
		}

		if sent < 8 || rcvd < 2 {
			continue
		}

		lossPct := (float64(lost) / float64(sent)) * 100.0

		if lossPct >= 15.0 && jitter <= 8.0 {
			downstreamClean := false
			checkedDownstream := false
			for dIdx, dHop := range m.Hops {
				if dIdx > hopIdx && dHop != nil {
					dHop.mu.Lock()
					dSent := dHop.ProbesSent
					dRcvd := dHop.ProbesRcvd
					dLost := dHop.ProbesLost
					dHop.mu.Unlock()
					if dSent >= 5 && dRcvd > 0 {
						checkedDownstream = true
						dLoss := (float64(dLost) / float64(dSent)) * 100.0
						if dLoss <= 5.0 || dLoss < (lossPct-15.0) {
							downstreamClean = true
							break
						}
					}
				}
			}

			if (checkedDownstream && downstreamClean) || (!checkedDownstream && isLocalOrPrivateIP(curIP) && lossPct >= 25.0 && jitter <= 4.0) {
				if !isRL {
					h.SetRateLimiting(true)
					ev := &MTREvent{
						Timestamp: nowStr,
						Epoch:     time.Now(),
						EventType: "ICMP_RATE_LIMIT",
						HopNum:    hopNum,
						IP:        curIP,
						Hostname:  curHost,
						Details:   fmt.Sprintf("Hop %d (%s) ICMP rate-limiting detected (%.1f%% loss, stable %.1fms jitter); probe interval throttled to 5.0s", hopNum, curIP, lossPct, jitter),
					}
					m.appendEventLocked(ev)
					newEvents = append(newEvents, ev)
				}
			}
		}
	}

	return newEvents
}

// StartFirstMilePinger initiates a dedicated concurrent 1-second polling loop for RFC private hops
// and the first public IP handoff, delivering high-resolution first-mile traffic continuity.
func (m *ContinuousMTRMonitor) StartFirstMilePinger() {
	m.mu.RLock()
	mainInterval := m.Interval
	gwInt := m.GatewayInterval
	m.mu.RUnlock()

	// Redundant when the primary MTR interval is already at or faster than the gateway cadence.
	if mainInterval > 0 && (gwInt <= 0 && mainInterval <= 1.0 || gwInt > 0 && mainInterval <= gwInt) {
		return
	}

	go func() {
		intervalMs := int(gwInt * 1000)
		if intervalMs <= 0 {
			intervalMs = 1000
		}
		ticker := time.NewTicker(time.Duration(intervalMs) * time.Millisecond)
		defer ticker.Stop()

		// Track direct-ICMP Echo unreachability per hop IP so TTL-only carrier routers
		// (which answer MTR TTL-exceeded probes cleanly but silently drop unicast Echo Requests)
		// do not get polluted with false packet loss.
		var echoMu sync.Mutex
		directEchoFails := make(map[string]int)
		directEchoBlocked := make(map[string]bool)

		for {
			select {
			case <-m.stopCh:
				return
			case <-ticker.C:
				if !m.IsRunning() {
					return
				}

				m.DetectRateLimitingHops()

				firstMileHops := m.GetFirstMileHops()
				if len(firstMileHops) == 0 {
					continue
				}

				m.mu.RLock()
				curMainInterval := m.Interval
				m.mu.RUnlock()

				nowStr := time.Now().Format("15:04:05")
				nowTime := time.Now()
				var wg sync.WaitGroup

				for _, h := range firstMileHops {
					ip := h.GetCurrentIP()
					if ip == "" || ip == "???" {
						continue
					}

					echoMu.Lock()
					blocked := directEchoBlocked[ip]
					echoMu.Unlock()
					if blocked {
						continue
					}

					if h.IsRateLimited() {
						if curMainInterval <= 5.0 {
							continue
						}
						lastProbe := h.GetLastFastProbe()
						if !lastProbe.IsZero() && nowTime.Sub(lastProbe) < 5*time.Second {
							continue
						}
					}
					h.SetLastFastProbe(nowTime)

					wg.Add(1)
					go func(hop *HopTelemetry, targetIP string) {
						defer wg.Done()

						isRL := hop.IsRateLimited()
						rttMs, err := PingIP(targetIP, 850*time.Millisecond)

						m.mu.Lock()
						defer m.mu.Unlock()
						if !m.Running {
							return
						}

						if err != nil {
							// Check if MTR TTL-exceeded probes to this hop are healthy; if so,
							// the router likely drops direct ICMP Echo Requests (common on carrier CMTS/CGNAT hops).
							hop.mu.Lock()
							ttlHealthy := hop.ProbesRcvd >= 2 && hop.ProbesLost == 0
							hop.mu.Unlock()

							echoMu.Lock()
							directEchoFails[targetIP]++
							fails := directEchoFails[targetIP]
							if ttlHealthy && fails >= 2 {
								directEchoBlocked[targetIP] = true
							}
							echoMu.Unlock()

							if ttlHealthy {
								return
							}

							if !isRL {
								hop.RecordProbeSent()
								if ev := hop.RecordProbeDrop(nowStr); ev != nil {
									m.appendEventLocked(ev)
									m.triggerAlertLocked(ev.EventType)
								}
							}
						} else {
							echoMu.Lock()
							directEchoFails[targetIP] = 0
							echoMu.Unlock()

							hop.RecordProbeSent()
							evs := hop.RecordProbeReply(rttMs, nowStr, m.SpikeThresholdMs, m.SpikeFactor, m.WarmupProbes)
							for _, ev := range evs {
								if isRL && ev.EventType == "PACKET_LOSS" {
									continue
								}
								m.appendEventLocked(ev)
								if ev.EventType == "LATENCY_SPIKE" {
									m.triggerAlertLocked(ev.EventType)
								} else if ev.EventType == "PACKET_LOSS" && !isRL {
									m.triggerAlertLocked(ev.EventType)
								}
							}
						}
					}(h, ip)
				}
				wg.Wait()
			}
		}
	}()
}
