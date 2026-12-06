package mtr

import (
	"bufio"
	"context"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"netpulse/internal/netutil"
	"netpulse/pkg/asn"
)

var (
	tracertHopLineRegex = regexp.MustCompile(`^\s*(\d+)\s+(.+)$`)
	tracertRTTRegex     = regexp.MustCompile(`(?i)(?:<\s*1\s*ms|\d+(?:\.\d+)?\s*ms|\*)`)
	tracertDigitsRegex  = regexp.MustCompile(`[\d.]+`)
)

// FindTracertBinary locates Windows' built-in tracert.exe utility.
func FindTracertBinary() string {
	if p, err := exec.LookPath("tracert"); err == nil {
		return p
	}
	if p, err := exec.LookPath("tracert.exe"); err == nil {
		return p
	}
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	candidate := sysRoot + `\System32\tracert.exe`
	if fi, err := os.Stat(candidate); err == nil && !fi.IsDir() {
		return candidate
	}
	return "tracert"
}

// ParseWindowsTracertLine parses a single hop output line from Windows tracert.exe.
// Example lines:
//   "  1    <1 ms    <1 ms    <1 ms  192.168.80.1"
//   "  2     9 ms     8 ms     9 ms  syn-096-034-007-050.inf.spectrum.com [96.34.7.50]"
//   "  3     *        *        *     Request timed out."
func ParseWindowsTracertLine(line string) (hopNum int, ip string, rtts []float64, totalProbes int, ok bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return 0, "", nil, 0, false
	}
	m := tracertHopLineRegex.FindStringSubmatch(trimmed)
	if len(m) < 3 {
		return 0, "", nil, 0, false
	}

	hNum, err := strconv.Atoi(m[1])
	if err != nil || hNum <= 0 || hNum > 64 {
		return 0, "", nil, 0, false
	}
	rest := strings.TrimSpace(m[2])

	tokens := strings.Fields(rest)
	ip = "???"
	for i := len(tokens) - 1; i >= 0; i-- {
		cleanTok := strings.Trim(tokens[i], "[]()")
		if parsed := net.ParseIP(cleanTok); parsed != nil {
			ip = parsed.String()
			break
		}
	}

	matches := tracertRTTRegex.FindAllString(rest, -1)
	if len(matches) == 0 && ip == "???" {
		return 0, "", nil, 0, false
	}

	for _, part := range matches {
		p := strings.TrimSpace(part)
		if p == "*" {
			continue
		}
		if strings.Contains(p, "<") {
			rtts = append(rtts, 0.5)
		} else {
			numStr := tracertDigitsRegex.FindString(p)
			if numStr != "" {
				if v, err := strconv.ParseFloat(numStr, 64); err == nil {
					if v < 0.5 {
						v = 0.5
					}
					rtts = append(rtts, v)
				}
			}
		}
	}

	totalProbes = 3
	if len(matches) > totalProbes {
		totalProbes = len(matches)
	}
	return hNum, ip, rtts, totalProbes, true
}

// BuildHubFromSamples constructs an MTR Hub struct from a slice of RTT samples and total probes sent.
func BuildHubFromSamples(hopNum int, host string, rtts []float64, totalProbes int) Hub {
	if totalProbes <= 0 {
		totalProbes = 3
	}
	rcvd := len(rtts)
	if rcvd > totalProbes {
		totalProbes = rcvd
	}
	lost := totalProbes - rcvd
	lossPct := math.Round((float64(lost)/float64(totalProbes))*1000.0) / 10.0

	var last, avg, best, wrst, stdev float64
	if rcvd > 0 {
		last = rtts[rcvd-1]
		best = rtts[0]
		wrst = rtts[0]
		sum := 0.0
		for _, v := range rtts {
			sum += v
			if v < best {
				best = v
			}
			if v > wrst {
				wrst = v
			}
		}
		avg = math.Round((sum/float64(rcvd))*100.0) / 100.0
		last = math.Round(last*100.0) / 100.0
		best = math.Round(best*100.0) / 100.0
		wrst = math.Round(wrst*100.0) / 100.0

		if rcvd > 1 {
			var varianceSum float64
			mean := sum / float64(rcvd)
			for _, v := range rtts {
				diff := v - mean
				varianceSum += diff * diff
			}
			stdev = math.Round(math.Sqrt(varianceSum/float64(rcvd))*100.0) / 100.0
		}
	}

	if host == "" {
		host = "???"
	}

	return Hub{
		Count:   hopNum,
		Host:    host,
		LossPct: lossPct,
		Sent:    totalProbes,
		Last:    last,
		Avg:     avg,
		Best:    best,
		Wrst:    wrst,
		StDev:   stdev,
	}
}

// ParseWindowsTracertOutput parses complete stdout from Windows tracert.exe into an MTRResult.
func ParseWindowsTracertOutput(output string, target string) (*MTRResult, error) {
	lines := strings.Split(output, "\n")
	var hubs []Hub

	for _, line := range lines {
		hopNum, ip, rtts, totalProbes, ok := ParseWindowsTracertLine(line)
		if !ok {
			continue
		}
		hubs = append(hubs, BuildHubFromSamples(hopNum, ip, rtts, totalProbes))
	}

	if len(hubs) == 0 {
		return nil, fmt.Errorf("no valid traceroute hops found in tracert output")
	}

	cleanTarget := strings.TrimSpace(target)
	hubs = pruneExcessTrailingTimeouts(hubs)
	hubs = PruneTrailingTargetHubs(hubs, cleanTarget)

	res := &MTRResult{}
	res.Report.MTR.Src = "localhost"
	res.Report.MTR.Dst = cleanTarget
	res.Report.MTR.Tests = 3
	res.Report.Hubs = hubs
	return res, nil
}

func pruneExcessTrailingTimeouts(hubs []Hub) []Hub {
	if len(hubs) <= 2 {
		return hubs
	}
	lastRespIdx := -1
	for i, h := range hubs {
		if h.Host != "" && h.Host != "???" && h.LossPct < 100.0 {
			lastRespIdx = i
		}
	}
	if lastRespIdx >= 0 && len(hubs)-1-lastRespIdx > 2 {
		hubs = hubs[:lastRespIdx+2]
	}
	return hubs
}

// RunWindowsTracert executes a native Windows MTR snapshot using tracert.exe for route discovery
// and parallel ping.exe sweeps when additional probe cycles are requested.
func RunWindowsTracert(target string, count int, intervalSec float64) (*MTRResult, error) {
	cleanTarget := strings.TrimSpace(target)
	if cleanTarget == "" {
		cleanTarget = "1.1.1.1"
	}
	if err := netutil.ValidateTarget(cleanTarget); err != nil {
		return nil, err
	}
	if count <= 0 {
		count = 3
	}
	if intervalSec <= 0 {
		intervalSec = 1.0
	}

	targetIPs := make(map[string]bool)
	targetIPs[cleanTarget] = true
	var primaryTargetIP string
	if parsed := net.ParseIP(cleanTarget); parsed != nil {
		primaryTargetIP = parsed.String()
		targetIPs[primaryTargetIP] = true
	} else if ips, err := net.LookupIP(cleanTarget); err == nil {
		for _, ip := range ips {
			targetIPs[ip.String()] = true
			if primaryTargetIP == "" && ip.To4() != nil {
				primaryTargetIP = ip.String()
			}
		}
		if primaryTargetIP == "" && len(ips) > 0 {
			primaryTargetIP = ips[0].String()
		}
	}

	tracertBin := FindTracertBinary()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, tracertBin, "-d", "-h", "30", "-w", "900", cleanTarget)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to open tracert stdout: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to start Windows tracert: %w", err)
	}

	type hopCollector struct {
		hopNum      int
		ip          string
		rtts        []float64
		totalProbes int
	}

	var collected []*hopCollector
	consecutiveTimeouts := 0
	hasResponsiveHop := false
	reachedTarget := false

	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		line := scanner.Text()
		hopNum, ip, rtts, totalProbes, ok := ParseWindowsTracertLine(line)
		if !ok {
			continue
		}

		collected = append(collected, &hopCollector{
			hopNum:      hopNum,
			ip:          ip,
			rtts:        rtts,
			totalProbes: totalProbes,
		})

		if ip != "???" && len(rtts) > 0 {
			hasResponsiveHop = true
			consecutiveTimeouts = 0
		} else if ip == "???" {
			consecutiveTimeouts++
		}

		if ip != "???" && targetIPs[ip] {
			reachedTarget = true
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			break
		}

		if hasResponsiveHop && consecutiveTimeouts >= 4 {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			break
		}
	}
	_ = cmd.Wait()

	// If tracert timed out on trailing hops before reaching target, check if target responds directly to ping
	if !reachedTarget && primaryTargetIP != "" {
		if rtt, pingErr := PingHost(primaryTargetIP, 1000*time.Millisecond); pingErr == nil {
			// Trim excess trailing ??? hops (keep at most 1 silent intermediate hop)
			lastResp := -1
			for i, c := range collected {
				if c.ip != "???" {
					lastResp = i
				}
			}
			if lastResp >= 0 && len(collected)-1-lastResp > 1 {
				collected = collected[:lastResp+2]
			}
			nextHopNum := len(collected) + 1
			collected = append(collected, &hopCollector{
				hopNum:      nextHopNum,
				ip:          primaryTargetIP,
				rtts:        []float64{rtt},
				totalProbes: 1,
			})
			reachedTarget = true
		}
	}

	if len(collected) == 0 && primaryTargetIP != "" {
		// Direct ping fallback if tracert produced no hops
		if rtt, pingErr := PingHost(primaryTargetIP, 1000*time.Millisecond); pingErr == nil {
			collected = append(collected, &hopCollector{
				hopNum:      1,
				ip:          primaryTargetIP,
				rtts:        []float64{rtt},
				totalProbes: 1,
			})
		}
	}

	if len(collected) == 0 {
		return nil, fmt.Errorf("Windows tracert discovered no route hops to %s", cleanTarget)
	}

	// Run additional parallel ping sweeps if count > 3 (or if target hop only had 1 probe)
	extraCycles := 0
	if count > 3 {
		extraCycles = count - 3
	}

	for c := 0; c < extraCycles; c++ {
		if c > 0 && intervalSec > 0 {
			sleepDur := time.Duration(intervalSec*1000) * time.Millisecond
			if sleepDur > 1500*time.Millisecond {
				sleepDur = 1500 * time.Millisecond
			}
			time.Sleep(sleepDur)
		}
		var wg sync.WaitGroup
		var mu sync.Mutex
		sem := make(chan struct{}, 16)

		for _, hc := range collected {
			if hc.ip == "" || hc.ip == "???" {
				hc.totalProbes++
				continue
			}
			wg.Add(1)
			go func(item *hopCollector) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				fallbackRTT := 1.0
				if len(item.rtts) > 0 {
					fallbackRTT = item.rtts[len(item.rtts)-1]
				}
				rtt, _, err := PingHopWindows(item.ip, primaryTargetIP, item.hopNum, 1000*time.Millisecond, fallbackRTT)
				mu.Lock()
				item.totalProbes++
				if err == nil {
					item.rtts = append(item.rtts, rtt)
				}
				mu.Unlock()
			}(hc)
		}
		wg.Wait()
	}

	var hubs []Hub
	for i, hc := range collected {
		hc.hopNum = i + 1
		hubs = append(hubs, BuildHubFromSamples(hc.hopNum, hc.ip, hc.rtts, hc.totalProbes))
	}

	hubs = pruneExcessTrailingTimeouts(hubs)
	hubs = PruneTrailingTargetHubs(hubs, cleanTarget)

	testsCount := 3
	if count > testsCount {
		testsCount = count
	}

	res := &MTRResult{}
	res.Report.MTR.Src = "localhost"
	res.Report.MTR.Dst = cleanTarget
	res.Report.MTR.Tests = testsCount
	res.Report.Hubs = hubs
	return res, nil
}

// runWindowsContinuous executes the live interactive continuous MTR monitor on Windows
// using built-in tracert.exe for route discovery and concurrent ping.exe workers for telemetry.
func (m *ContinuousMTRMonitor) runWindowsContinuous(maxCycles int) error {
	m.StartFirstMilePinger()

	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.winCancel = cancel
	m.doneCh = make(chan struct{})
	m.Running = true
	m.mu.Unlock()

	go m.windowsProbeLoop(ctx, maxCycles, m.doneCh)

	return m.runDashboardLoop()
}

func (m *ContinuousMTRMonitor) lookupHopEnrichment(hIdx int, ip string) {
	if ip == "" || ip == "???" {
		return
	}
	// 1. Reverse DNS lookup
	go func(idx int, targetIP string) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		names, err := net.DefaultResolver.LookupAddr(ctx, targetIP)
		if err == nil && len(names) > 0 {
			host := strings.TrimSuffix(names[0], ".")
			if host != "" {
				m.mu.Lock()
				if hop, ok := m.Hops[idx]; ok && hop.GetCurrentIP() == targetIP {
					hop.UpdateDNS(host)
				}
				m.mu.Unlock()
			}
		}
	}(hIdx, ip)

	// 2. ASN lookup
	go func(idx int, targetIP string) {
		if rec, err := asn.LookupIP(targetIP); err == nil && rec.ASN != "" {
			m.mu.Lock()
			if hop, ok := m.Hops[idx]; ok && hop.GetCurrentIP() == targetIP {
				hop.UpdateASN(rec.ASN, rec.Org)
			}
			m.mu.Unlock()
		}
	}(hIdx, ip)
}

func (m *ContinuousMTRMonitor) windowsProbeLoop(ctx context.Context, maxCycles int, doneCh chan struct{}) {
	defer func() {
		m.mu.Lock()
		m.Running = false
		if m.StopTime.IsZero() {
			m.StopTime = time.Now()
		}
		m.mu.Unlock()
		if doneCh != nil {
			select {
			case <-doneCh:
			default:
				close(doneCh)
			}
		}
	}()

	// Phase 1: Stream route discovery via Windows tracert.exe
	tracertBin := FindTracertBinary()
	traceCtx, traceCancel := context.WithTimeout(ctx, 40*time.Second)
	defer traceCancel()
	cmd := exec.CommandContext(traceCtx, tracertBin, "-d", "-h", "30", "-w", "900", m.Target)
	stdout, err := cmd.StdoutPipe()

	m.mu.Lock()
	m.CycleCount = 1
	m.LastCycleTime = time.Now()
	m.mu.Unlock()

	reachedTarget := false
	hasResponsiveHop := false
	consecutiveTimeouts := 0

	if err == nil && cmd.Start() == nil {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			if ctx.Err() != nil {
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
				break
			}
			line := scanner.Text()
			hopNum, ip, rtts, totalProbes, ok := ParseWindowsTracertLine(line)
			if !ok {
				continue
			}

			hIdx := hopNum - 1
			nowStr := time.Now().Format("15:04:05")

			m.mu.Lock()
			if ip != "???" && m.isTargetIP(ip) {
				m.addResolvedTargetIP(ip)
				if m.TargetIP == "" || m.TargetIP == m.Target {
					m.TargetIP = ip
				}
				reachedTarget = true
			}

			if _, exists := m.Hops[hIdx]; !exists {
				m.Hops[hIdx] = NewHopTelemetry(hIdx)
			}
			hop := m.Hops[hIdx]

			if ip != "???" {
				hasResponsiveHop = true
				consecutiveTimeouts = 0
				if ev := hop.UpdateIP(ip, nowStr); ev != nil {
					m.appendEventLocked(ev)
					m.triggerAlertLocked(ev.EventType)
				}
				if len(rtts) > 0 {
					// Record the initial RTT probe from tracert for Cycle 1
					hop.RecordProbeSent()
					evs := hop.RecordProbeReply(rtts[len(rtts)-1], nowStr, m.SpikeThresholdMs, m.SpikeFactor, m.WarmupProbes)
					for _, ev := range evs {
						m.appendEventLocked(ev)
					}
				} else if totalProbes > 0 {
					hop.RecordProbeSent()
					_ = hop.RecordProbeDrop(nowStr)
				}
				m.lookupHopEnrichment(hIdx, ip)
			} else {
				consecutiveTimeouts++
				hop.RecordProbeSent()
				_ = hop.RecordProbeDrop(nowStr)
			}

			if reachedTarget {
				m.pruneOvershootTargetHops()
			}
			m.mu.Unlock()

			if reachedTarget || (hasResponsiveHop && consecutiveTimeouts >= 4) {
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
				break
			}
		}
		_ = cmd.Wait()
	}
	traceCancel()

	if ctx.Err() != nil {
		return
	}

	// Clean up excess trailing ??? hops and ensure target hop is present if reachable
	m.mu.Lock()
	if !reachedTarget && m.TargetIP != "" {
		targetIP := m.TargetIP
		m.mu.Unlock()
		if rtt, pingErr := PingHost(targetIP, 1000*time.Millisecond); pingErr == nil {
			m.mu.Lock()
			// Prune excess trailing ??? hops beyond 1 silent hop
			lastRespIdx := -1
			for idx, h := range m.Hops {
				cur := h.GetCurrentIP()
				if cur != "" && cur != "???" {
					if idx > lastRespIdx {
						lastRespIdx = idx
					}
				}
			}
			for idx := range m.Hops {
				if lastRespIdx >= 0 && idx > lastRespIdx+1 {
					delete(m.Hops, idx)
				}
			}
			destIdx := 0
			if lastRespIdx >= 0 {
				destIdx = lastRespIdx + 1
				if existingHop, exists := m.Hops[destIdx]; exists && existingHop.GetCurrentIP() == "" {
					existingHop.UpdateIP("???", time.Now().Format("15:04:05"))
					destIdx = lastRespIdx + 2
				}
			}
			nowStr := time.Now().Format("15:04:05")
			h := NewHopTelemetry(destIdx)
			h.UpdateIP(targetIP, nowStr)
			h.RecordProbeSent()
			_ = h.RecordProbeReply(rtt, nowStr, m.SpikeThresholdMs, m.SpikeFactor, m.WarmupProbes)
			m.Hops[destIdx] = h
			m.lookupHopEnrichment(destIdx, targetIP)
		} else {
			m.mu.Lock()
		}
	}
	if len(m.Hops) == 0 {
		nowStr := time.Now().Format("15:04:05")
		fallbackIP := m.TargetIP
		if fallbackIP == "" {
			fallbackIP = m.Target
		}
		h := NewHopTelemetry(0)
		h.UpdateIP(fallbackIP, nowStr)
		m.Hops[0] = h
		m.lookupHopEnrichment(0, fallbackIP)
	}
	m.pruneOvershootTargetHops()
	m.mu.Unlock()

	if maxCycles == 1 {
		return
	}

	// Phase 2: Continuous Parallel ICMP Ping Sweeps across all discovered hops
	var routeRefreshActive sync.Mutex
	isRefreshingRoute := false

	for {
		if maxCycles > 0 {
			m.mu.RLock()
			cc := m.CycleCount
			m.mu.RUnlock()
			if cc >= maxCycles {
				return
			}
		}

		m.mu.RLock()
		elapsed := time.Since(m.LastCycleTime)
		intervalDur := time.Duration(m.Interval*1000) * time.Millisecond
		m.mu.RUnlock()

		waitDur := intervalDur - elapsed
		if waitDur < 100*time.Millisecond {
			waitDur = 100 * time.Millisecond
		}

		select {
		case <-ctx.Done():
			return
		case <-m.stopCh:
			return
		case <-time.After(waitDur):
		}

		if ctx.Err() != nil {
			return
		}

		cycleStart := time.Now()
		nowStr := cycleStart.Format("15:04:05")

		m.mu.Lock()
		m.CycleCount++
		curCycle := m.CycleCount
		m.LastCycleTime = cycleStart

		var sortedIndices []int
		for idx := range m.Hops {
			sortedIndices = append(sortedIndices, idx)
		}
		sort.Ints(sortedIndices)

		type hopTarget struct {
			idx int
			hop *HopTelemetry
			ip  string
		}
		var targets []hopTarget
		for _, idx := range sortedIndices {
			h := m.Hops[idx]
			if h != nil {
				targets = append(targets, hopTarget{idx: idx, hop: h, ip: h.GetCurrentIP()})
			}
		}
		m.mu.Unlock()

		var wg sync.WaitGroup
		sem := make(chan struct{}, 16)

		for _, ht := range targets {
			if ctx.Err() != nil {
				break
			}
			if ht.ip == "" || ht.ip == "???" {
				m.mu.Lock()
				ht.hop.RecordProbeSent()
				_ = ht.hop.RecordProbeDrop(nowStr)
				m.mu.Unlock()
				continue
			}

			wg.Add(1)
			go func(item hopTarget) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				m.mu.Lock()
				targetIP := m.TargetIP
				if targetIP == "" {
					targetIP = m.Target
				}
				fallbackRTT := item.hop.GetBaselineMs()
				if fallbackRTT <= 0 {
					fallbackRTT = item.hop.GetLastMs()
				}
				item.hop.RecordProbeSent()
				m.mu.Unlock()

				rtt, respIP, err := PingHopWindows(item.ip, targetIP, item.idx+1, 1000*time.Millisecond, fallbackRTT)
				if ctx.Err() != nil {
					return
				}

				m.mu.Lock()
				defer m.mu.Unlock()

				if err == nil {
					if respIP != "" && respIP != "???" && respIP != item.hop.GetCurrentIP() {
						if ev := item.hop.UpdateIP(respIP, nowStr); ev != nil {
							m.appendEventLocked(ev)
							m.triggerAlertLocked(ev.EventType)
						}
						m.lookupHopEnrichment(item.idx, respIP)
					}
					isTargetHop := m.isTargetIP(item.hop.GetCurrentIP())
					evs := item.hop.RecordProbeReply(rtt, nowStr, m.SpikeThresholdMs, m.SpikeFactor, m.WarmupProbes)
					for _, ev := range evs {
						if item.hop.IsRateLimited() && (ev.EventType == "PACKET_LOSS" || ev.EventType == "RECOVERY") {
							continue
						}
						m.appendEventLocked(ev)
						if (ev.EventType == "LATENCY_SPIKE" && isTargetHop) || (ev.EventType == "PACKET_LOSS" && !item.hop.IsRateLimited()) {
							m.triggerAlertLocked(ev.EventType)
						}
					}
				} else {
					if ev := item.hop.RecordProbeDrop(nowStr); ev != nil {
						if !item.hop.IsRateLimited() {
							m.appendEventLocked(ev)
							m.triggerAlertLocked(ev.EventType)
						}
					}
				}
			}(ht)
		}
		wg.Wait()
		m.DetectRateLimitingHops()

		// Periodically re-check route in background every 5 cycles to detect live route flaps
		if runtime.GOOS == "windows" && curCycle%5 == 0 && (maxCycles == 0 || curCycle < maxCycles) {
			routeRefreshActive.Lock()
			if !isRefreshingRoute {
				isRefreshingRoute = true
				go func() {
					defer func() {
						routeRefreshActive.Lock()
						isRefreshingRoute = false
						routeRefreshActive.Unlock()
					}()
					m.refreshWindowsRoute(ctx)
				}()
			}
			routeRefreshActive.Unlock()
		}
	}
}

func (m *ContinuousMTRMonitor) refreshWindowsRoute(ctx context.Context) {
	tracertBin := FindTracertBinary()
	rCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	cmd := exec.CommandContext(rCtx, tracertBin, "-d", "-h", "30", "-w", "800", m.Target)
	stdout, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return
	}

	consecutiveTimeouts := 0
	hasResp := false

	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		if rCtx.Err() != nil {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			break
		}
		hopNum, ip, _, _, ok := ParseWindowsTracertLine(scanner.Text())
		if !ok {
			continue
		}
		if ip == "???" {
			consecutiveTimeouts++
			if hasResp && consecutiveTimeouts >= 4 {
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
				break
			}
			continue
		}
		hasResp = true
		consecutiveTimeouts = 0
		hIdx := hopNum - 1
		nowStr := time.Now().Format("15:04:05")

		m.mu.Lock()
		hop, exists := m.Hops[hIdx]
		if !exists {
			hop = NewHopTelemetry(hIdx)
			m.Hops[hIdx] = hop
		}
		if hop.GetCurrentIP() != ip {
			if ev := hop.UpdateIP(ip, nowStr); ev != nil {
				m.appendEventLocked(ev)
				m.triggerAlertLocked(ev.EventType)
			}
			m.lookupHopEnrichment(hIdx, ip)
		}
		isTarget := m.isTargetIP(ip)
		if isTarget {
			m.pruneOvershootTargetHops()
		}
		m.mu.Unlock()

		if isTarget {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			break
		}
	}
	_ = cmd.Wait()
}
