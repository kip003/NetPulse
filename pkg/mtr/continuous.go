package mtr

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"math"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"
	"netpulse/internal/netutil"
	"netpulse/internal/termui"
	"netpulse/pkg/asn"
	"netpulse/pkg/session"
)

const (
	C_MAGENTA = "\033[35m"
	maxEvents = 5000
)

var sparkChars = []rune{' ', '▂', '▃', '▄', '▅', '▆', '▇', '█'}

// RenderSparkline converts a slice of latency numbers into a compact Unicode sparkline.
func RenderSparkline(values []float64) string {
	if len(values) == 0 {
		return ""
	}
	minV := values[0]
	maxV := values[0]
	for _, v := range values {
		if v < minV {
			minV = v
		}
		if v > maxV {
			maxV = v
		}
	}
	span := maxV - minV
	if span <= 0 {
		return strings.Repeat(string(sparkChars[0]), len(values))
	}
	var sb strings.Builder
	for _, v := range values {
		idx := int(((v - minV) / span) * float64(len(sparkChars)-1))
		if idx < 0 {
			idx = 0
		}
		if idx >= len(sparkChars) {
			idx = len(sparkChars) - 1
		}
		sb.WriteRune(sparkChars[idx])
	}
	return sb.String()
}

// FindMTRBinary locates the MTR binary across Linux, macOS, and BSD environments.
func FindMTRBinary() string {
	if p, err := exec.LookPath("mtr"); err == nil {
		return p
	}
	for _, candidate := range []string{
		"/opt/homebrew/sbin/mtr",
		"/opt/homebrew/bin/mtr",
		"/usr/local/sbin/mtr",
		"/usr/local/bin/mtr",
		"/usr/sbin/mtr",
		"/sbin/mtr",
	} {
		if fi, err := os.Stat(candidate); err == nil && !fi.IsDir() {
			return candidate
		}
	}
	return ""
}

// MTREvent records significant telemetry changes (route flaps, latency spikes, drops, recoveries).
type MTREvent struct {
	Timestamp string    `json:"timestamp"`
	Epoch     time.Time `json:"epoch"`
	EventType string    `json:"event_type"` // ROUTE_CHANGE, LATENCY_SPIKE, PACKET_LOSS, RECOVERY
	HopNum    int       `json:"hop_num"`
	IP        string    `json:"ip"`
	Hostname  string    `json:"hostname"`
	Details   string    `json:"details"`
	OldIP     string    `json:"old_ip,omitempty"`
	NewIP     string    `json:"new_ip,omitempty"`
	OldASN    string    `json:"old_asn,omitempty"`
	RTTMs     float64   `json:"rtt_ms,omitempty"`
	DeltaMs   float64   `json:"delta_ms,omitempty"`
}

func (e *MTREvent) FormatBadge() string {
	switch e.EventType {
	case "ROUTE_CHANGE":
		return fmt.Sprintf("%s%s[ROUTE_CHANGE]%s", C_BOLD, C_MAGENTA, C_RESET)
	case "LATENCY_SPIKE":
		return fmt.Sprintf("%s%s[LATENCY_SPIKE]%s", C_BOLD, C_RED, C_RESET)
	case "PACKET_LOSS":
		return fmt.Sprintf("%s%s[PACKET_LOSS]%s", C_BOLD, C_YELLOW, C_RESET)
	case "ICMP_RATE_LIMIT":
		return fmt.Sprintf("%s%s[RATE_LIMIT (5s)]%s", C_BOLD, C_CYAN, C_RESET)
	case "RECOVERY":
		return fmt.Sprintf("%s%s[RECOVERY]%s", C_BOLD, C_GREEN, C_RESET)
	case "REPORT_SAVED":
		return fmt.Sprintf("%s%s[SAVED]%s", C_BOLD, C_GREEN, C_RESET)
	default:
		return fmt.Sprintf("%s%s[%s]%s", C_BOLD, C_CYAN, e.EventType, C_RESET)
	}
}

// HopTelemetry maintains rolling stats, baseline, and events for a single hop.
type HopTelemetry struct {
	HopIdx           int
	HopNum           int
	CurrentIP        string
	PreviousIP       string
	Hostname         string
	ASN              string
	Org              string
	RouteFlaps       int
	ProbesSent       int
	ProbesRcvd       int
	ProbesLost        int
	ConsecutiveDrops  int
	ConsecutiveSpikes int
	SeenIPs           map[string]int
	LastMs            float64
	MinMs            float64
	MaxMs            float64
	SumMs            float64
	BaselineMs       float64
	JitterMs         float64
	PrevMs           float64
	RecentSamples    []float64
	InSpike          bool
	InLoss           bool
	SpikeCount       int
	WorstSpikeDelta  float64
	WorstSpikePeak   float64
	WorstSpikeTime   string
	IsRateLimiting   bool
	LastFastProbe    time.Time
	mu               sync.Mutex
}

func (h *HopTelemetry) SetRateLimiting(rl bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.IsRateLimiting = rl
	if rl {
		h.InLoss = false
		h.ConsecutiveDrops = 0
		// Reset artificial control-plane drops so they don't distort real transit loss
		if h.ProbesLost > 0 && h.ProbesRcvd > 0 {
			h.ProbesLost = 0
			h.ProbesSent = h.ProbesRcvd
		}
	}
}

func (h *HopTelemetry) IsRateLimited() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.IsRateLimiting
}

func (h *HopTelemetry) GetLastFastProbe() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.LastFastProbe
}

func (h *HopTelemetry) SetLastFastProbe(t time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.LastFastProbe = t
}

func (h *HopTelemetry) GetCurrentIP() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.CurrentIP
}

func (h *HopTelemetry) GetPreviousIP() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.PreviousIP
}

func (h *HopTelemetry) GetHostname() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.Hostname
}

func (h *HopTelemetry) GetASN() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ASN
}

func (h *HopTelemetry) GetOrg() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.Org
}

func (h *HopTelemetry) GetRouteFlaps() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.RouteFlaps
}

func (h *HopTelemetry) GetLastMs() float64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.LastMs
}

func (h *HopTelemetry) GetBaselineMs() float64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.BaselineMs
}

func NewHopTelemetry(hopIdx int) *HopTelemetry {
	return &HopTelemetry{
		HopIdx:        hopIdx,
		HopNum:        hopIdx + 1,
		MinMs:         math.MaxFloat64,
		RecentSamples: make([]float64, 0, 16),
	}
}

func (h *HopTelemetry) UpdateIP(ip string, nowStr string) *MTREvent {
	h.mu.Lock()
	defer h.mu.Unlock()

	if ip == "" || ip == "???" {
		return nil
	}
	if h.SeenIPs == nil {
		h.SeenIPs = make(map[string]int)
	}

	if h.CurrentIP != "" && h.CurrentIP != ip {
		oldIP := h.CurrentIP
		oldASN := h.ASN
		_, alreadySeen := h.SeenIPs[ip]
		h.SeenIPs[ip]++
		h.PreviousIP = oldIP
		h.CurrentIP = ip

		// Suppress ECMP A -> B -> A alternation chatter: only record RouteFlaps & ROUTE_CHANGE on unseen IPs.
		if alreadySeen {
			return nil
		}
		h.RouteFlaps++

		return &MTREvent{
			Timestamp: nowStr,
			Epoch:     time.Now(),
			EventType: "ROUTE_CHANGE",
			HopNum:    h.HopNum,
			IP:        ip,
			Hostname:  h.Hostname,
			Details:   fmt.Sprintf("Hop %d path shifted: %s ➔ %s", h.HopNum, oldIP, ip),
			OldIP:     oldIP,
			NewIP:     ip,
			OldASN:    oldASN,
		}
	} else if h.CurrentIP == "" {
		h.CurrentIP = ip
		h.SeenIPs[ip]++
	}
	return nil
}

func (h *HopTelemetry) UpdateDNS(dns string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.Hostname = dns
	if h.Org == "" || h.Org == "Unknown" {
		if inferred := InferISPFromDomain(dns); inferred != "" {
			h.Org = inferred
		}
	}
}

func (h *HopTelemetry) UpdateASN(asnStr, orgStr string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ASN = asnStr
	if orgStr != "" && orgStr != "Unknown" {
		h.Org = orgStr
	} else if h.Org == "" {
		h.Org = InferISPFromDomain(h.Hostname)
	}
}

func (h *HopTelemetry) RecordProbeSent() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ProbesSent++
}

func (h *HopTelemetry) RecordProbeReply(ms float64, nowStr string, spikeThresholdMs, spikeFactor float64, warmupProbes int) []*MTREvent {
	h.mu.Lock()
	defer h.mu.Unlock()

	var events []*MTREvent
	h.ProbesRcvd++
	h.LastMs = ms
	if ms < h.MinMs {
		h.MinMs = ms
	}
	if ms > h.MaxMs {
		h.MaxMs = ms
	}
	h.SumMs += ms

	if len(h.RecentSamples) >= 16 {
		h.RecentSamples = h.RecentSamples[1:]
	}
	h.RecentSamples = append(h.RecentSamples, ms)

	if h.InLoss {
		h.InLoss = false
		h.ConsecutiveDrops = 0
		events = append(events, &MTREvent{
			Timestamp: nowStr,
			Epoch:     time.Now(),
			EventType: "RECOVERY",
			HopNum:    h.HopNum,
			IP:        h.CurrentIP,
			Hostname:  h.Hostname,
			Details:   fmt.Sprintf("Hop %d (%s) packet reply restored (RTT %.1fms)", h.HopNum, h.CurrentIP, ms),
			RTTMs:     ms,
		})
	}
	h.ConsecutiveDrops = 0

	// RFC 3550 / RFC 1889 Jitter computation
	if h.PrevMs > 0 {
		delta := math.Abs(ms - h.PrevMs)
		h.JitterMs += (delta - h.JitterMs) / 16.0
	}
	h.PrevMs = ms

	// Baseline calculation
	avg := h.SumMs / float64(h.ProbesRcvd)
	if h.ProbesRcvd <= warmupProbes {
		h.BaselineMs = avg
	} else if h.BaselineMs > 0 {
		h.BaselineMs = 0.05*ms + 0.95*h.BaselineMs
	}

	// Latency spike detection: require 2+ consecutive spikes (or an extreme >=100ms & 3x jump) to filter single-packet control-plane jitter.
	if h.BaselineMs > 0 && h.ProbesRcvd >= warmupProbes {
		delta := ms - h.BaselineMs
		if ms >= (h.BaselineMs*spikeFactor) && delta >= spikeThresholdMs {
			h.ConsecutiveSpikes++
			extremeSpike := delta >= 100.0 && ms >= (h.BaselineMs*3.0)
			if !h.InSpike && (h.ConsecutiveSpikes >= 2 || extremeSpike) {
				h.InSpike = true
				h.SpikeCount++
				if delta > h.WorstSpikeDelta {
					h.WorstSpikeDelta = delta
					h.WorstSpikePeak = ms
					h.WorstSpikeTime = nowStr
				}
				events = append(events, &MTREvent{
					Timestamp: nowStr,
					Epoch:     time.Now(),
					EventType: "LATENCY_SPIKE",
					HopNum:    h.HopNum,
					IP:        h.CurrentIP,
					Hostname:  h.Hostname,
					Details:   fmt.Sprintf("Hop %d latency spike: %.1fms (+%.1fms above %.1fms baseline)", h.HopNum, ms, delta, h.BaselineMs),
					RTTMs:     ms,
					DeltaMs:   delta,
				})
			}
		} else {
			h.InSpike = false
			h.ConsecutiveSpikes = 0
		}
	}

	return events
}

func (h *HopTelemetry) RecordProbeDrop(nowStr string) *MTREvent {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.ProbesLost++
	h.ConsecutiveDrops++

	if h.IsRateLimiting || h.CurrentIP == "" || h.CurrentIP == "???" {
		return nil
	}

	if h.ProbesRcvd > 0 && h.ConsecutiveDrops >= 3 && !h.InLoss {
		h.InLoss = true
		return &MTREvent{
			Timestamp: nowStr,
			Epoch:     time.Now(),
			EventType: "PACKET_LOSS",
			HopNum:    h.HopNum,
			IP:        h.CurrentIP,
			Hostname:  h.Hostname,
			Details:   fmt.Sprintf("Hop %d (%s) packet drop detected (%d consecutive drops)", h.HopNum, h.CurrentIP, h.ConsecutiveDrops),
		}
	}
	return nil
}

func (h *HopTelemetry) GetLossPct() float64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ProbesSent == 0 {
		return 0.0
	}
	lost := h.ProbesSent - h.ProbesRcvd
	if lost < 0 {
		lost = 0
	}
	return (float64(lost) / float64(h.ProbesSent)) * 100.0
}

func (h *HopTelemetry) GetAvgMs() float64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ProbesRcvd == 0 {
		return 0.0
	}
	return h.SumMs / float64(h.ProbesRcvd)
}

type pendingProbe struct {
	HopIdx   int
	SendTime time.Time
}

// ContinuousMTRMonitor coordinates continuous real-time MTR telemetry and dashboard streaming.
type ContinuousMTRMonitor struct {
	Target           string
	TargetIP         string
	TargetIPs        map[string]bool
	Interval         float64
	GatewayInterval  float64
	SpikeThresholdMs float64
	SpikeFactor      float64
	WarmupProbes     int
	AlertBell        bool
	LastBellTime     time.Time
	NonInteractive   bool

	Hops          map[int]*HopTelemetry
	Events        []*MTREvent
	PendingProbes map[int]pendingProbe

	StartTime     time.Time
	StopTime      time.Time
	Running       bool
	CycleCount    int
	MaxCycles     int
	LastCycleTime time.Time
	mu            sync.RWMutex
	stopCh        chan struct{}

	id         string
	cmd        *exec.Cmd
	doneCh     chan struct{}
	winCancel  context.CancelFunc
	isPinned   bool
	sessionObj *MTRSession
	asnQueried map[string]bool
	mtrErr     error
}

// MTRSession adapts ContinuousMTRMonitor to the session.Session interface.
type MTRSession struct {
	monitor *ContinuousMTRMonitor
	id      string
}

func (s *MTRSession) ID() string                { return s.id }
func (s *MTRSession) Type() session.SessionType { return session.SessionTypeMTR }
func (s *MTRSession) Title() string             { return "MTR: " + s.monitor.Target }
func (s *MTRSession) Target() string            { return s.monitor.Target }
func (s *MTRSession) StartTime() time.Time {
	s.monitor.mu.RLock()
	defer s.monitor.mu.RUnlock()
	return s.monitor.StartTime
}
func (s *MTRSession) StatusSummary() string     { return s.monitor.StatusSummary() }
func (s *MTRSession) Resume() error             { return s.monitor.ResumeDashboard() }
func (s *MTRSession) Stop() error               { return s.monitor.Stop() }
func (s *MTRSession) IsRunning() bool           { return s.monitor.IsRunning() }

func NewContinuousMTRMonitor(target string, interval float64, alertBell bool) *ContinuousMTRMonitor {
	if interval <= 0 {
		interval = 4.0
	}
	cleanTarget := strings.TrimSpace(target)
	if cleanTarget == "" {
		cleanTarget = "1.1.1.1"
	}
	targetIPs := make(map[string]bool)
	targetIPs[cleanTarget] = true
	return &ContinuousMTRMonitor{
		Target:           cleanTarget,
		TargetIPs:        targetIPs,
		Interval:         interval,
		GatewayInterval:  1.0,
		SpikeThresholdMs: 40.0,
		SpikeFactor:      2.0,
		WarmupProbes:     5,
		AlertBell:        alertBell,
		Hops:             make(map[int]*HopTelemetry),
		Events:           make([]*MTREvent, 0),
		PendingProbes:    make(map[int]pendingProbe),
		stopCh:           make(chan struct{}),
		id:               fmt.Sprintf("mtr-%d", time.Now().UnixNano()),
		doneCh:           make(chan struct{}),
		asnQueried:       make(map[string]bool),
	}
}

// appendEventLocked appends an event while capping the slice at maxEvents to bound memory usage.
// Caller must hold m.mu.Lock().
func (m *ContinuousMTRMonitor) appendEventLocked(ev *MTREvent) {
	if ev == nil {
		return
	}
	if len(m.Events) >= maxEvents {
		copy(m.Events, m.Events[1:])
		m.Events[len(m.Events)-1] = ev
		return
	}
	m.Events = append(m.Events, ev)
}

// ID returns the unique session ID safely without upgrading an RLock to a write.
func (m *ContinuousMTRMonitor) ID() string {
	m.mu.RLock()
	id := m.id
	m.mu.RUnlock()
	if id != "" {
		return id
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.id == "" {
		m.id = fmt.Sprintf("mtr-%d", time.Now().UnixNano())
	}
	return m.id
}

// AsSession returns a session.Session interface wrapper.
func (m *ContinuousMTRMonitor) AsSession() *MTRSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessionObj == nil {
		if m.id == "" {
			m.id = fmt.Sprintf("mtr-%d", time.Now().UnixNano())
		}
		m.sessionObj = &MTRSession{
			monitor: m,
			id:      m.id,
		}
	}
	return m.sessionObj
}

// Pin registers the running MTR monitor into the global session manager.
func (m *ContinuousMTRMonitor) Pin() {
	m.mu.Lock()
	m.isPinned = true
	m.mu.Unlock()
	session.Register(m.AsSession())
}

// IsPinned reports whether this session is currently pinned.
func (m *ContinuousMTRMonitor) IsPinned() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.isPinned
}

// IsRunning reports whether this session is actively running.
func (m *ContinuousMTRMonitor) IsRunning() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.Running
}

// Stop terminates the background mtr process and first-mile pinger.
func (m *ContinuousMTRMonitor) Stop() error {
	m.mu.Lock()
	m.Running = false
	m.StopTime = time.Now()
	select {
	case <-m.stopCh:
	default:
		close(m.stopCh)
	}
	if m.cmd != nil && m.cmd.Process != nil {
		_ = m.cmd.Process.Kill()
	}
	if m.winCancel != nil {
		m.winCancel()
	}
	m.mu.Unlock()
	session.Unregister(m.ID())
	return nil
}

// StatusSummary returns a high-density, 1-line real-time status summary.
func (m *ContinuousMTRMonitor) StatusSummary() string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	targetIdx := m.getActiveTargetHopIdx()
	var curLoss float64
	var curRTT float64
	var avgRTT float64
	hasTarget := false

	if targetIdx != -1 {
		if h, ok := m.Hops[targetIdx]; ok {
			curLoss = h.GetLossPct()
			curRTT = h.GetLastMs()
			avgRTT = h.GetAvgMs()
			hasTarget = true
		}
	}
	if !hasTarget && len(m.Hops) > 0 {
		var maxIdx int
		for idx := range m.Hops {
			if idx > maxIdx {
				maxIdx = idx
			}
		}
		if h, ok := m.Hops[maxIdx]; ok {
			curLoss = h.GetLossPct()
			curRTT = h.GetLastMs()
			avgRTT = h.GetAvgMs()
		}
	}

	totalFlaps := 0
	for _, h := range m.Hops {
		if h != nil {
			totalFlaps += h.GetRouteFlaps()
		}
	}

	totalSpikes := 0
	for _, ev := range m.Events {
		if ev.EventType == "LATENCY_SPIKE" {
			totalSpikes++
		}
	}

	uptime := 0
	if !m.StartTime.IsZero() {
		uptime = int(time.Since(m.StartTime).Seconds())
		if uptime < 0 {
			uptime = 0
		}
	}
	uptimeStr := fmt.Sprintf("%02d:%02d:%02d", uptime/3600, (uptime/60)%60, uptime%60)

	return fmt.Sprintf("%s | Loss: %.1f%% | Cur: %.1fms (avg %.1fms) | Flaps: %d | Spikes: %d | Up: %s",
		m.Target, curLoss, curRTT, avgRTT, totalFlaps, totalSpikes, uptimeStr)
}

func (m *ContinuousMTRMonitor) TriggerAlert(eventType string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.triggerAlertLocked(eventType)
}

// triggerAlertLocked emits a rate-limited terminal bell when AlertBell is enabled.
// Caller must hold m.mu.Lock().
func (m *ContinuousMTRMonitor) triggerAlertLocked(eventType string) {
	if m.AlertBell {
		if time.Since(m.LastBellTime) >= 800*time.Millisecond {
			fmt.Print("\a")
			m.LastBellTime = time.Now()
		}
	}
}

func (m *ContinuousMTRMonitor) ResolveTargetIP() {
	m.mu.RLock()
	target := m.Target
	m.mu.RUnlock()

	var resolved []net.IP
	if net.ParseIP(target) == nil {
		resolved = lookupIPsWithTimeout(target, 2*time.Second)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.TargetIPs == nil {
		m.TargetIPs = make(map[string]bool)
	}
	m.TargetIPs[target] = true

	if net.ParseIP(target) != nil {
		m.TargetIP = target
		m.TargetIPs[target] = true
		return
	}
	if len(resolved) > 0 {
		m.TargetIP = resolved[0].String()
		for _, ip := range resolved {
			m.TargetIPs[ip.String()] = true
		}
	} else {
		m.TargetIP = target
	}
}

func (m *ContinuousMTRMonitor) addResolvedTargetIP(ip string) {
	if ip == "" || ip == "???" {
		return
	}
	if m.TargetIPs == nil {
		m.TargetIPs = make(map[string]bool)
	}
	m.TargetIPs[ip] = true
	pip := net.ParseIP(ip)
	if pip != nil {
		m.TargetIPs[pip.String()] = true
	}
}

func (m *ContinuousMTRMonitor) isTargetIP(ip string) bool {
	if ip == "" || ip == "???" {
		return false
	}
	if ip == m.Target || ip == m.TargetIP {
		return true
	}
	if m.TargetIPs != nil && m.TargetIPs[ip] {
		return true
	}
	pip := net.ParseIP(ip)
	if pip != nil {
		if m.TargetIPs != nil && m.TargetIPs[pip.String()] {
			return true
		}
		if m.TargetIP != "" {
			tip := net.ParseIP(m.TargetIP)
			if tip != nil && tip.Equal(pip) {
				return true
			}
		}
	}
	return false
}

func (m *ContinuousMTRMonitor) getActiveTargetHopIdx() int {
	var sortedKeys []int
	for k := range m.Hops {
		sortedKeys = append(sortedKeys, k)
	}
	sort.Ints(sortedKeys)

	for _, idx := range sortedKeys {
		h := m.Hops[idx]
		if h == nil {
			continue
		}
		curIP := h.GetCurrentIP()
		curHost := h.GetHostname()
		prevIP := h.GetPreviousIP()
		isTarget := m.isTargetIP(curIP) || (curHost != "" && (curHost == m.Target || strings.EqualFold(curHost, m.Target)))
		if isTarget {
			hasTransitHistory := false
			if prevIP != "" && prevIP != "???" && !m.isTargetIP(prevIP) {
				hasTransitHistory = true
			}
			if hasTransitHistory {
				continue
			}

			higherHasTransit := false
			for j, hj := range m.Hops {
				if j > idx && hj != nil {
					hjCur := hj.GetCurrentIP()
					hjPrev := hj.GetPreviousIP()
					if hjCur != "" && hjCur != "???" && !m.isTargetIP(hjCur) {
						higherHasTransit = true
						break
					}
					if hjPrev != "" && hjPrev != "???" && !m.isTargetIP(hjPrev) {
						higherHasTransit = true
						break
					}
				}
			}
			if !higherHasTransit {
				return idx
			}
		}
	}
	return -1
}

func (m *ContinuousMTRMonitor) pruneOvershootTargetHops() {
	targetIdx := m.getActiveTargetHopIdx()
	if targetIdx == -1 {
		return
	}
	primary, ok := m.Hops[targetIdx]
	if !ok || primary == nil {
		return
	}

	var overshootIndices []int
	for j := range m.Hops {
		if j > targetIdx {
			overshootIndices = append(overshootIndices, j)
		}
	}
	if len(overshootIndices) == 0 {
		return
	}
	sort.Ints(overshootIndices)

	overshootHopNums := make(map[int]bool)
	for _, j := range overshootIndices {
		hj := m.Hops[j]
		if hj != nil {
			overshootHopNums[hj.HopNum] = true
			if primary.GetHostname() == "" {
				if hHost := hj.GetHostname(); hHost != "" {
					primary.UpdateDNS(hHost)
				}
			}
			if primary.GetASN() == "" {
				if hASN := hj.GetASN(); hASN != "" {
					primary.UpdateASN(hASN, hj.GetOrg())
				}
			}
		}
		delete(m.Hops, j)
	}

	for seq, p := range m.PendingProbes {
		if p.HopIdx > targetIdx {
			delete(m.PendingProbes, seq)
		}
	}

	if len(overshootHopNums) > 0 {
		var filteredEvents []*MTREvent
		for _, ev := range m.Events {
			if !overshootHopNums[ev.HopNum] {
				filteredEvents = append(filteredEvents, ev)
			}
		}
		m.Events = filteredEvents
	}
}

func (m *ContinuousMTRMonitor) GetSessionStats() map[string]interface{} {
	m.mu.Lock()
	m.pruneOvershootTargetHops()
	m.mu.Unlock()

	m.mu.RLock()
	defer m.mu.RUnlock()

	uptimeSec := 0
	if !m.StartTime.IsZero() {
		var endTime time.Time
		if !m.StopTime.IsZero() {
			endTime = m.StopTime
		} else {
			endTime = time.Now()
		}
		uptimeSec = int(endTime.Sub(m.StartTime).Seconds())
		if uptimeSec < 0 {
			uptimeSec = 0
		}
	}
	mins := (uptimeSec / 60) % 60
	hrs := uptimeSec / 3600
	secs := uptimeSec % 60
	uptimeStr := fmt.Sprintf("%02d:%02d:%02d", hrs, mins, secs)

	totalFlaps := 0
	totalSpikes := 0
	totalSent := 0
	totalLost := 0

	for _, h := range m.Hops {
		h.mu.Lock()
		totalFlaps += h.RouteFlaps
		totalSpikes += h.SpikeCount
		totalSent += h.ProbesSent
		lost := h.ProbesSent - h.ProbesRcvd
		if lost > 0 && !h.IsRateLimiting {
			totalLost += lost
		}
		h.mu.Unlock()
	}

	return map[string]interface{}{
		"uptime_sec":   uptimeSec,
		"uptime_str":   uptimeStr,
		"total_flaps":  totalFlaps,
		"total_spikes": totalSpikes,
		"total_sent":   totalSent,
		"total_lost":   totalLost,
		"hop_count":    len(m.Hops),
		"event_count":  len(m.Events),
	}
}

// RenderDashboard generates the live terminal dashboard string.
func (m *ContinuousMTRMonitor) RenderDashboard() string {
	stats := m.GetSessionStats()
	var b strings.Builder

	// ANSI cursor home (flicker-free redraw)
	b.WriteString("\033[H")

	// Banner
	b.WriteString(fmt.Sprintf("%s%s╔═════════════════════════════════════════════════════════════════════════════════════════════════════╗%s\n", C_BOLD, C_CYAN, C_RESET))
	b.WriteString(fmt.Sprintf("%s%s║  %-99s║%s\n", C_BOLD, C_CYAN, "NetPulse Continuous MTR Telemetry & Route Event Logger", C_RESET))
	b.WriteString(fmt.Sprintf("%s%s╚═════════════════════════════════════════════════════════════════════════════════════════════════════╝%s\n", C_BOLD, C_CYAN, C_RESET))

	m.mu.RLock()
	targetStr := m.Target
	targetIP := m.TargetIP
	cycleCount := m.CycleCount
	maxCycles := m.MaxCycles
	alertBell := m.AlertBell
	intervalVal := m.Interval
	m.mu.RUnlock()

	targetDisp := targetStr
	if targetIP != "" && targetIP != targetStr {
		targetDisp = fmt.Sprintf("%s (%s)", targetStr, targetIP)
	}

	cycleStr := fmt.Sprintf("#%d", cycleCount)
	if maxCycles > 0 {
		cycleStr = fmt.Sprintf("#%d/%d", cycleCount, maxCycles)
	}

	bellStatus := fmt.Sprintf("%sOFF%s", C_DIM, C_RESET)
	if alertBell {
		bellStatus = fmt.Sprintf("%sON (🔔)%s", C_GREEN, C_RESET)
	}

	b.WriteString(fmt.Sprintf("%sTarget:%s %s%s%s | %sUptime:%s %s | %sPoll Rate:%s %.1fs | %sCycle:%s %s\n",
		C_BOLD, C_RESET, C_GREEN, targetDisp, C_RESET,
		C_BOLD, C_RESET, stats["uptime_str"],
		C_BOLD, C_RESET, intervalVal,
		C_BOLD, C_RESET, cycleStr))

	flapCol := C_GREEN
	if stats["total_flaps"].(int) > 0 {
		flapCol = C_MAGENTA
	}
	spikeCol := C_GREEN
	if stats["total_spikes"].(int) > 0 {
		spikeCol = C_RED
	}
	lossCol := C_GREEN
	if stats["total_lost"].(int) > 0 {
		lossCol = C_YELLOW
	}

	b.WriteString(fmt.Sprintf("Route Flaps: %s%d%s | Latency Spikes: %s%d%s | Packet Drops: %s%d%s | Hops: %d | Audio Bell: %s\n",
		flapCol, stats["total_flaps"], C_RESET,
		spikeCol, stats["total_spikes"], C_RESET,
		lossCol, stats["total_lost"], C_RESET,
		stats["hop_count"], bellStatus))

	// Pinned Active Critical Alerts (last 60s)
	m.mu.RLock()
	now := time.Now()
	var recentAlerts []*MTREvent
	for i := len(m.Events) - 1; i >= 0; i-- {
		ev := m.Events[i]
		if now.Sub(ev.Epoch) <= 60*time.Second {
			recentAlerts = append(recentAlerts, ev)
			if len(recentAlerts) >= 3 {
				break
			}
		}
	}
	m.mu.RUnlock()

	if len(recentAlerts) > 0 {
		b.WriteString(fmt.Sprintf("\n%s%s▲ ACTIVE / RECENT CRITICAL ALERTS (Last 60s):%s\n", C_BOLD, C_RED, C_RESET))
		b.WriteString(fmt.Sprintf("%s%s%s\n", C_RED, strings.Repeat("═", 105), C_RESET))
		for _, a := range recentAlerts {
			b.WriteString(fmt.Sprintf("  🚨 %s%s%s %s %s\n", C_BOLD, a.Timestamp, C_RESET, a.FormatBadge(), a.Details))
		}
		b.WriteString(fmt.Sprintf("%s%s%s\n", C_RED, strings.Repeat("═", 105), C_RESET))
	} else {
		b.WriteString("\n")
	}

	// Hop Table Header
	header := fmt.Sprintf("%-4s %-28s %-6s %-7s %-6s %-7s %-11s %-6s %-7s %s",
		"HOP", "HOST / IP", "LOSS", "S/R", "CUR", "AVG", "MIN/MAX", "JTR", "TREND", "ASN & ORGANIZATION")
	b.WriteString(header + "\n")
	b.WriteString(strings.Repeat("─", 105) + "\n")

	m.mu.RLock()
	var sortedIndices []int
	for idx := range m.Hops {
		sortedIndices = append(sortedIndices, idx)
	}
	sort.Ints(sortedIndices)

	for _, idx := range sortedIndices {
		h := m.Hops[idx]
		h.mu.Lock()

		dispHost := h.CurrentIP
		if dispHost == "" {
			dispHost = "???"
		}
		if h.Hostname != "" && h.Hostname != h.CurrentIP {
			dispHost = fmt.Sprintf("%s (%s)", h.CurrentIP, h.Hostname)
		}
		if len(dispHost) > 28 {
			dispHost = dispHost[:26] + ".."
		}

		lossPct := 0.0
		if h.ProbesSent > 0 {
			lost := h.ProbesSent - h.ProbesRcvd
			if lost < 0 {
				lost = 0
			}
			lossPct = (float64(lost) / float64(h.ProbesSent)) * 100.0
		}

		plainLoss := fmt.Sprintf("%5.1f%%", lossPct)
		var lossStr string
		if h.IsRateLimiting {
			lossStr = C_CYAN + plainLoss + C_RESET
		} else if lossPct >= 10.0 {
			lossStr = C_RED + plainLoss + C_RESET
		} else if lossPct > 0.0 {
			lossStr = C_YELLOW + plainLoss + C_RESET
		} else {
			lossStr = C_GREEN + plainLoss + C_RESET
		}

		srStr := fmt.Sprintf("%-7s", fmt.Sprintf("%d/%d", h.ProbesRcvd, h.ProbesSent))

		var curStr string
		if h.ProbesRcvd > 0 {
			plainCur := fmt.Sprintf("%5.1fm", h.LastMs)
			if h.InSpike {
				curStr = C_RED + plainCur + C_RESET
			} else {
				curStr = plainCur
			}
		} else {
			curStr = "    * "
		}

		avgStr := "    *  "
		minMaxStr := "   * / *   "
		jtrStr := "  0.0m"
		if h.ProbesRcvd > 0 {
			avgStr = fmt.Sprintf("%5.1fm", h.SumMs/float64(h.ProbesRcvd))
			minMaxStr = fmt.Sprintf("%4.0f/%-4.0fm", h.MinMs, h.MaxMs)
			jtrStr = fmt.Sprintf("%4.1fm", h.JitterMs)
		}

		// Strictly clamp sparkline to exactly 7 characters for rock-solid table alignment
		sparkRunes := []rune(RenderSparkline(h.RecentSamples))
		if len(sparkRunes) > 7 {
			sparkRunes = sparkRunes[len(sparkRunes)-7:]
		}
		spark := string(sparkRunes)
		if len(sparkRunes) < 7 {
			spark += strings.Repeat(" ", 7-len(sparkRunes))
		}

		asnDisp := "-"
		if h.IsRateLimiting {
			if h.ASN != "" {
				asnDisp = fmt.Sprintf("%s [RL: 5s poll]", h.ASN)
			} else if isCGNATIP(h.CurrentIP) {
				asnDisp = "CG-NAT [RL: 5s poll]"
			} else {
				asnDisp = "[ICMP Rate-Limited: 5s poll]"
			}
		} else if h.ASN != "" {
			orgPart := h.Org
			if len(orgPart) > 22 {
				orgPart = orgPart[:20] + ".."
			}
			asnDisp = fmt.Sprintf("%s (%s)", h.ASN, orgPart)
		} else if isCGNATIP(h.CurrentIP) {
			asnDisp = "CG-NAT (ISP Distribution)"
		} else if h.Org != "" {
			asnDisp = fmt.Sprintf("(%s)", h.Org)
		}

		row := fmt.Sprintf("%-4d %-28s %s %s %s %-7s %-11s %-6s %s%s%s %s%s%s",
			h.HopNum, dispHost, lossStr, srStr, curStr, avgStr, minMaxStr, jtrStr,
			C_CYAN, spark, C_RESET,
			C_BLUE, asnDisp, C_RESET)
		b.WriteString(row + "\n")
		h.mu.Unlock()
	}
	m.mu.RUnlock()

	b.WriteString(strings.Repeat("─", 105) + "\n")

	// Real-Time Event Feed
	b.WriteString(fmt.Sprintf("\n%s❖ Live Anomaly & Route Flap Event Feed (Most Recent):%s\n", C_BOLD, C_RESET))
	m.mu.RLock()
	if len(m.Events) == 0 {
		b.WriteString(fmt.Sprintf("%s  [No anomalies detected yet — network route is stable and within baseline]%s\n", C_DIM, C_RESET))
	} else {
		startIdx := len(m.Events) - 6
		if startIdx < 0 {
			startIdx = 0
		}
		for i := startIdx; i < len(m.Events); i++ {
			ev := m.Events[i]
			b.WriteString(fmt.Sprintf("  • %s %s %s\n", ev.Timestamp, ev.FormatBadge(), ev.Details))
		}
	}
	m.mu.RUnlock()

	bellHint := "b: mute bell"
	if !alertBell {
		bellHint = "b: unmute bell"
	}
	b.WriteString(fmt.Sprintf("\n%s[Hotkeys: 'p' pin to background | 'q' stop & summary | '%s' | 's' save snapshot | 'c' clear log]%s\n", C_DIM, bellHint, C_RESET))

	// Format lines with \033[K (clear to end of line) and \r\n (CRLF) for clean rendering in raw terminal mode
	rawLines := strings.Split(b.String(), "\n")
	var formatted strings.Builder
	for i, l := range rawLines {
		formatted.WriteString(l)
		if i < len(rawLines)-1 {
			formatted.WriteString("\033[K\r\n")
		}
	}
	formatted.WriteString("\033[J")
	return formatted.String()
}

// RenderExecutiveSummary generates the final post-run telemetry audit report.
func (m *ContinuousMTRMonitor) RenderExecutiveSummary() string {
	stats := m.GetSessionStats()
	var b strings.Builder

	b.WriteString("\n" + strings.Repeat("═", 90) + "\n")
	b.WriteString(fmt.Sprintf("%s%s         NetPulse Continuous MTR Telemetry Executive Audit Report%s\n", C_BOLD, C_CYAN, C_RESET))
	b.WriteString(strings.Repeat("═", 90) + "\n\n")

	targetDisp := m.Target
	if m.TargetIP != "" && m.TargetIP != m.Target {
		targetDisp = fmt.Sprintf("%s (%s)", m.Target, m.TargetIP)
	}

	b.WriteString(fmt.Sprintf("%sTarget Host:%s       %s\n", C_BOLD, C_RESET, targetDisp))
	b.WriteString(fmt.Sprintf("%sSession Duration:%s  %s (%d seconds)\n", C_BOLD, C_RESET, stats["uptime_str"], stats["uptime_sec"]))
	b.WriteString(fmt.Sprintf("%sTotal Probes Sent:%s %d\n", C_BOLD, C_RESET, stats["total_sent"]))
	b.WriteString(fmt.Sprintf("%sHops Discovered:%s   %d\n", C_BOLD, C_RESET, stats["hop_count"]))

	// Stability rating
	flaps := stats["total_flaps"].(int)
	var stability string
	if flaps == 0 {
		stability = fmt.Sprintf("%sROCK SOLID (0 route changes / 0 path flaps detected)%s", C_GREEN, C_RESET)
	} else if flaps <= 2 {
		stability = fmt.Sprintf("%sMODERATE FLAPPING (%d path changes detected)%s", C_YELLOW, flaps, C_RESET)
	} else {
		stability = fmt.Sprintf("%sHIGH INSTABILITY (%d path changes detected)%s", C_RED, flaps, C_RESET)
	}
	b.WriteString(fmt.Sprintf("%sRoute Stability:%s   %s\n", C_BOLD, C_RESET, stability))
	b.WriteString(fmt.Sprintf("%sTotal Anomalies:%s   %d latency spikes, %d dropped packets\n\n",
		C_BOLD, C_RESET, stats["total_spikes"], stats["total_lost"]))

	// Route Changes Section
	m.mu.RLock()
	var routeChanges []*MTREvent
	for _, ev := range m.Events {
		if ev.EventType == "ROUTE_CHANGE" {
			routeChanges = append(routeChanges, ev)
		}
	}
	m.mu.RUnlock()

	if len(routeChanges) > 0 {
		b.WriteString(fmt.Sprintf("%s%s--- Route Changes & Path Transitions (%d) ---%s\n", C_BOLD, C_MAGENTA, len(routeChanges), C_RESET))
		for _, rc := range routeChanges {
			b.WriteString(fmt.Sprintf("  • [%s] Hop %d: %s ➔ %s (%s)\n", rc.Timestamp, rc.HopNum, rc.OldIP, rc.NewIP, rc.Details))
		}
		b.WriteString("\n")
	} else {
		b.WriteString(fmt.Sprintf("%s✓ No route changes or BGP path flaps occurred during this session.%s\n\n", C_GREEN, C_RESET))
	}

	// Final Hop Table
	b.WriteString(fmt.Sprintf("%s--- Hop-by-Hop Final Telemetry Table ---%s\n", C_BOLD, C_RESET))
	b.WriteString(fmt.Sprintf("%-4s %-28s %-7s %-8s %-8s %-8s %-8s %-8s %s\n",
		"HOP", "HOST / IP", "LOSS", "S/R", "AVG(ms)", "MIN(ms)", "MAX(ms)", "JTR(ms)", "ASN & ORGANIZATION"))
	b.WriteString(strings.Repeat("─", 95) + "\n")

	m.mu.RLock()
	var sortedIndices []int
	for idx := range m.Hops {
		sortedIndices = append(sortedIndices, idx)
	}
	sort.Ints(sortedIndices)

	for _, idx := range sortedIndices {
		h := m.Hops[idx]
		h.mu.Lock()
		dispHost := h.CurrentIP
		if dispHost == "" {
			dispHost = "???"
		}
		if h.Hostname != "" && h.Hostname != h.CurrentIP {
			dispHost = fmt.Sprintf("%s (%s)", h.CurrentIP, h.Hostname)
		}
		if len(dispHost) > 26 {
			dispHost = dispHost[:24] + ".."
		}

		lossPct := 0.0
		if h.ProbesSent > 0 {
			lost := h.ProbesSent - h.ProbesRcvd
			if lost < 0 {
				lost = 0
			}
			lossPct = (float64(lost) / float64(h.ProbesSent)) * 100.0
		}
		lossStr := fmt.Sprintf("%.1f%%", lossPct)
		srStr := fmt.Sprintf("%d/%d", h.ProbesRcvd, h.ProbesSent)

		avgStr := "  *  "
		minStr := "  *  "
		maxStr := "  *  "
		jtrStr := " 0.0"
		if h.ProbesRcvd > 0 {
			avgStr = fmt.Sprintf("%5.1f", h.SumMs/float64(h.ProbesRcvd))
			minStr = fmt.Sprintf("%5.1f", h.MinMs)
			maxStr = fmt.Sprintf("%5.1f", h.MaxMs)
			jtrStr = fmt.Sprintf("%4.1f", h.JitterMs)
		}

		asnDisp := "-"
		if h.IsRateLimiting {
			if h.ASN != "" {
				asnDisp = fmt.Sprintf("%s [RL: 5s poll]", h.ASN)
			} else if isCGNATIP(h.CurrentIP) {
				asnDisp = "CG-NAT [RL: 5s poll]"
			} else {
				asnDisp = "[ICMP Rate-Limited: 5s poll]"
			}
		} else if h.ASN != "" {
			asnDisp = fmt.Sprintf("%s (%s)", h.ASN, h.Org)
		} else if isCGNATIP(h.CurrentIP) {
			asnDisp = "CG-NAT (ISP Distribution)"
		}

		b.WriteString(fmt.Sprintf("%-4d %-28s %-7s %-8s %-8s %-8s %-8s %-8s %s\n",
			h.HopNum, dispHost, lossStr, srStr, avgStr, minStr, maxStr, jtrStr, asnDisp))
		h.mu.Unlock()
	}
	m.mu.RUnlock()

	b.WriteString(strings.Repeat("─", 95) + "\n")

	// Automated Expert Diagnostics & Root-Cause Advisories
	diagnostics := m.GetDiagnostics()
	if len(diagnostics) > 0 {
		b.WriteString(fmt.Sprintf("\n%s❖ Automated Expert Diagnostics & Technician Advisories:%s\n", C_BOLD, C_RESET))
		b.WriteString(strings.Repeat("═", 95) + "\n")
		for idx, d := range diagnostics {
			hopsStr := ""
			if len(d.ImpactedHops) > 0 {
				var hopStrs []string
				for _, h := range d.ImpactedHops {
					hopStrs = append(hopStrs, fmt.Sprintf("%d", h))
				}
				hopsStr = fmt.Sprintf(" [Hops: %s]", strings.Join(hopStrs, ", "))
			}
			b.WriteString(fmt.Sprintf("%s %s%d. %s%s%s\n", d.FormatBadge(), C_BOLD, idx+1, d.Title, hopsStr, C_RESET))
			b.WriteString(fmt.Sprintf("  • %sTelemetry Finding:%s %s\n", C_CYAN, C_RESET, d.Finding))
			b.WriteString(fmt.Sprintf("  • %sTechnical Root Cause:%s %s\n", C_YELLOW, C_RESET, d.RootCause))
			b.WriteString(fmt.Sprintf("  • %sJunior Engineer Guidance:%s %s\n\n", C_GREEN, C_RESET, d.TechnicianTraining))
		}
		b.WriteString(strings.Repeat("═", 95) + "\n")
	}

	output := b.String()
	output = strings.ReplaceAll(output, "\r\n", "\n")
	output = strings.ReplaceAll(output, "\n", "\r\n")
	return output
}

// GetDiagnostics extracts normalized hops and executes rule-based diagnostic analysis.
func (m *ContinuousMTRMonitor) GetDiagnostics() []DiagnosticFinding {
	m.mu.Lock()
	m.pruneOvershootTargetHops()
	m.mu.Unlock()

	m.mu.RLock()
	defer m.mu.RUnlock()

	var sortedIndices []int
	for idx := range m.Hops {
		sortedIndices = append(sortedIndices, idx)
	}
	sort.Ints(sortedIndices)

	totalFlaps := 0
	var normalized []NormalizedHop
	for _, idx := range sortedIndices {
		h := m.Hops[idx]
		h.mu.Lock()
		minV := h.MinMs
		if h.ProbesRcvd == 0 || minV == math.MaxFloat64 {
			minV = 0.0
		}
		maxV := h.MaxMs
		if h.ProbesRcvd == 0 {
			maxV = 0.0
		}
		loss := 0.0
		if h.ProbesSent > 0 {
			lost := h.ProbesSent - h.ProbesRcvd
			if lost < 0 {
				lost = 0
			}
			loss = (float64(lost) / float64(h.ProbesSent)) * 100.0
		}
		avg := 0.0
		if h.ProbesRcvd > 0 {
			avg = h.SumMs / float64(h.ProbesRcvd)
		}
		totalFlaps += h.RouteFlaps

		normalized = append(normalized, NormalizedHop{
			HopNum:          h.HopNum,
			IP:              h.CurrentIP,
			Hostname:        h.Hostname,
			ASN:             h.ASN,
			Org:             h.Org,
			LossPct:         loss,
			ProbesSent:      h.ProbesSent,
			ProbesRcvd:      h.ProbesRcvd,
			AvgMs:           avg,
			MinMs:           minV,
			MaxMs:           maxV,
			JitterMs:        h.JitterMs,
			SpikeCount:      h.SpikeCount,
			WorstSpikeDelta: h.WorstSpikeDelta,
			WorstSpikePeak:  h.WorstSpikePeak,
			RouteFlaps:      h.RouteFlaps,
		})
		h.mu.Unlock()
	}

	return AnalyzeTelemetryHeuristics(normalized, m.Target, m.TargetIP, totalFlaps)
}

// ExportContinuousMarkdown writes an executive markdown telemetry audit report to disk.
func (m *ContinuousMTRMonitor) ExportContinuousMarkdown(targetPath string) error {
	pwd, err := os.Getwd()
	if err == nil && !filepath.IsAbs(targetPath) {
		targetPath = filepath.Join(pwd, targetPath)
	}
	if abs, err := filepath.Abs(targetPath); err == nil {
		targetPath = abs
	}

	stats := m.GetSessionStats()
	var b strings.Builder

	b.WriteString("# NetPulse MTR Continuous Telemetry & Event Report\n\n")
	b.WriteString(fmt.Sprintf("- **Target:** `%s` (%s)\n", m.Target, m.TargetIP))
	b.WriteString(fmt.Sprintf("- **Generated:** %s\n", time.Now().Format("2006-01-02 15:04:05")))
	b.WriteString(fmt.Sprintf("- **Session Duration:** %s (%d seconds)\n", stats["uptime_str"], stats["uptime_sec"]))
	b.WriteString(fmt.Sprintf("- **Total Probes Sent:** %d\n", stats["total_sent"]))
	b.WriteString(fmt.Sprintf("- **Total Hops:** %d\n", stats["hop_count"]))
	b.WriteString(fmt.Sprintf("- **Route Flaps Detected:** %d\n", stats["total_flaps"]))
	b.WriteString(fmt.Sprintf("- **Latency Spikes Detected:** %d\n\n", stats["total_spikes"]))

	b.WriteString("### Hop-by-Hop Telemetry Table\n\n")
	b.WriteString("| Hop | Host / IP | Loss % | Sent / Rcvd | Avg (ms) | Min (ms) | Max (ms) | Jitter (ms) | ASN & Organization |\n")
	b.WriteString("|:---:|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---|\n")

	m.mu.RLock()
	var sortedIndices []int
	for idx := range m.Hops {
		sortedIndices = append(sortedIndices, idx)
	}
	sort.Ints(sortedIndices)

	for _, idx := range sortedIndices {
		h := m.Hops[idx]
		h.mu.Lock()
		host := h.CurrentIP
		if h.Hostname != "" && h.Hostname != h.CurrentIP {
			host = fmt.Sprintf("%s (%s)", h.CurrentIP, h.Hostname)
		}
		lossPct := 0.0
		if h.ProbesSent > 0 {
			lost := h.ProbesSent - h.ProbesRcvd
			if lost < 0 {
				lost = 0
			}
			lossPct = (float64(lost) / float64(h.ProbesSent)) * 100.0
		}
		sr := fmt.Sprintf("%d/%d", h.ProbesRcvd, h.ProbesSent)
		avg := "N/A"
		minV := "N/A"
		maxV := "N/A"
		if h.ProbesRcvd > 0 {
			avg = fmt.Sprintf("%.1f", h.SumMs/float64(h.ProbesRcvd))
			if h.MinMs != math.MaxFloat64 {
				minV = fmt.Sprintf("%.1f", h.MinMs)
			}
			maxV = fmt.Sprintf("%.1f", h.MaxMs)
		}
		jtr := fmt.Sprintf("%.1f", h.JitterMs)
		asnOrg := "-"
		if h.IsRateLimiting {
			if h.ASN != "" {
				asnOrg = fmt.Sprintf("`%s` (%s) `[RL: 5s poll]`", h.ASN, h.Org)
			} else if isCGNATIP(h.CurrentIP) {
				asnOrg = "`CG-NAT` `[RL: 5s poll]`"
			} else {
				asnOrg = "`[ICMP Rate-Limited: 5s poll]`"
			}
		} else if h.ASN != "" {
			asnOrg = fmt.Sprintf("`%s` (%s)", h.ASN, h.Org)
		} else if isCGNATIP(h.CurrentIP) {
			asnOrg = "`CG-NAT (ISP Distribution)`"
		}
		b.WriteString(fmt.Sprintf("| %d | `%s` | %.1f%% | %s | %s | %s | %s | %s | %s |\n",
			h.HopNum, host, lossPct, sr, avg, minV, maxV, jtr, asnOrg))
		h.mu.Unlock()
	}

	b.WriteString("\n### Chronological Anomaly & Route Flap Events\n\n")
	if len(m.Events) == 0 {
		b.WriteString("_No anomalies or route flaps detected during this session._\n")
	} else {
		b.WriteString("| Timestamp | Event Type | Hop | Details |\n")
		b.WriteString("|:---|:---:|:---:|:---|\n")
		for _, ev := range m.Events {
			b.WriteString(fmt.Sprintf("| %s | `%s` | %d | %s |\n", ev.Timestamp, ev.EventType, ev.HopNum, ev.Details))
		}
	}
	m.mu.RUnlock()

	// Automated Diagnostic Analysis & Technician Training Insights
	diagnostics := m.GetDiagnostics()
	if len(diagnostics) > 0 {
		b.WriteString("\n## Automated Diagnostic Analysis & Technician Training Insights\n\n")
		b.WriteString("### Executive Diagnostic Summary\n\n")
		b.WriteString("| # | Severity | Diagnostic Rule | Title | Impacted Hops |\n")
		b.WriteString("| :-: | :---: | :--- | :--- | :--- |\n")
		for idx, d := range diagnostics {
			hopsStr := "Global / Path"
			if len(d.ImpactedHops) > 0 {
				var hopStrs []string
				for _, h := range d.ImpactedHops {
					hopStrs = append(hopStrs, fmt.Sprintf("Hop %d", h))
				}
				hopsStr = strings.Join(hopStrs, ", ")
			}
			b.WriteString(fmt.Sprintf("| %d | **`%s`** | `%s` | %s | %s |\n",
				idx+1, d.Severity, d.RuleID, d.Title, hopsStr))
		}

		b.WriteString("\n### Detailed Root-Cause Findings & Technician Training Notes\n\n")
		for idx, d := range diagnostics {
			hopsStr := "Global / Path"
			if len(d.ImpactedHops) > 0 {
				var hopStrs []string
				for _, h := range d.ImpactedHops {
					hopStrs = append(hopStrs, fmt.Sprintf("Hop %d", h))
				}
				hopsStr = strings.Join(hopStrs, ", ")
			}
			b.WriteString(fmt.Sprintf("#### %d. %s\n\n", idx+1, d.Title))
			b.WriteString(fmt.Sprintf("- **Severity**: `%s`\n", d.Severity))
			b.WriteString(fmt.Sprintf("- **Diagnostic Rule ID**: `%s`\n", d.RuleID))
			b.WriteString(fmt.Sprintf("- **Impacted Hops**: %s\n", hopsStr))
			b.WriteString(fmt.Sprintf("- **Telemetry Finding**: %s\n", d.Finding))
			b.WriteString(fmt.Sprintf("- **Technical Root Cause**: %s\n", d.RootCause))

			alertType := "NOTE"
			switch d.Severity {
			case SeverityCritical:
				alertType = "CAUTION"
			case SeverityWarning:
				alertType = "WARNING"
			case SeverityHealthy:
				alertType = "TIP"
			}

			b.WriteString(fmt.Sprintf("- **Technician Training & Guidance**:\n"))
			b.WriteString(fmt.Sprintf("  > [!%s]\n", alertType))
			for _, line := range strings.Split(d.TechnicianTraining, "\n") {
				b.WriteString(fmt.Sprintf("  > %s\n", line))
			}
			b.WriteString("\n")
		}
	}

	if dir := filepath.Dir(targetPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(targetPath, []byte(b.String()), 0o644)
}

// Run executes the continuous live MTR telemetry monitoring loop.
func (m *ContinuousMTRMonitor) Run(maxCycles int) error {
	termui.EnableVirtualTerminal()
	if err := netutil.ValidateTarget(m.Target); err != nil {
		return err
	}
	m.ResolveTargetIP()
	m.mu.Lock()
	m.StartTime = time.Now()
	m.Running = true
	m.MaxCycles = maxCycles
	m.mu.Unlock()

	mtrBin := FindMTRBinary()
	if mtrBin == "" {
		if runtime.GOOS == "windows" {
			return m.runWindowsContinuous(maxCycles)
		}
		return fmt.Errorf("the 'mtr' utility is not found in system PATH (install via 'brew install mtr' on macOS or 'apt-get install mtr' on Linux)")
	}

	var args []string
	args = append(args, "-l")
	cycles := maxCycles
	if cycles <= 0 {
		cycles = 2000000000
	}
	args = append(args, "-c", strconv.Itoa(cycles))
	args = append(args, "-i", fmt.Sprintf("%.2f", m.Interval))
	args = append(args, "--", m.Target)

	// Launch mtr in raw line mode (-l) and capture stderr for actionable error reporting
	cmd := exec.Command(mtrBin, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("failed to open mtr stdout pipe: %w", err)
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start mtr process: %w", err)
	}

	m.mu.Lock()
	m.cmd = cmd
	m.doneCh = make(chan struct{})
	m.mtrErr = nil
	m.mu.Unlock()

	// Launch concurrent 1.0s First-Mile Continuity pinger (RFC private hops + first public handoff)
	m.StartFirstMilePinger()

	// Reader goroutine for parsing mtr -l stdout; always reaps child process to prevent zombies.
	go func() {
		defer close(m.doneCh)
		defer func() {
			waitErr := cmd.Wait()
			m.mu.Lock()
			if waitErr != nil {
				// Only record an error if the monitor was not explicitly stopped by the user
				// and we captured stderr or never saw any hops.
				stderrText := strings.TrimSpace(stderrBuf.String())
				if m.Running && (stderrText != "" || len(m.Hops) == 0) {
					if stderrText != "" {
						m.mtrErr = fmt.Errorf("mtr exited with error: %s (%v)", stderrText, waitErr)
					} else {
						m.mtrErr = fmt.Errorf("mtr exited unexpectedly with no hop telemetry: %w", waitErr)
					}
				}
			}
			m.Running = false
			if m.StopTime.IsZero() {
				m.StopTime = time.Now()
			}
			m.mu.Unlock()
		}()
		scanner := bufio.NewScanner(stdout)
		lastSweep := time.Now()
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			parts := strings.Fields(line)
			if len(parts) < 2 {
				continue
			}
			tag := parts[0]
			nowStr := time.Now().Format("15:04:05")

			switch tag {
			case "x": // Probe transmitted: x <hop> <seq>
				if len(parts) >= 3 {
					hIdx, err1 := strconv.Atoi(parts[1])
					seq, err2 := strconv.Atoi(parts[2])
					if err1 != nil || err2 != nil || hIdx < 0 {
						continue
					}

					m.mu.Lock()
					if hIdx == 0 {
						if m.CycleCount >= 1 && len(m.Hops) > 0 {
							m.pruneOvershootTargetHops()
						}
						m.CycleCount++
						m.LastCycleTime = time.Now()
					}
					targetIdx := m.getActiveTargetHopIdx()
					if targetIdx != -1 && hIdx > targetIdx {
						m.mu.Unlock()
						continue
					}
					if _, exists := m.Hops[hIdx]; !exists {
						m.Hops[hIdx] = NewHopTelemetry(hIdx)
					}
					m.Hops[hIdx].RecordProbeSent()
					m.PendingProbes[seq] = pendingProbe{HopIdx: hIdx, SendTime: time.Now()}
					m.mu.Unlock()
				}

			case "h": // Host discovered: h <hop> <ip>
				if len(parts) >= 3 {
					hIdx, err1 := strconv.Atoi(parts[1])
					if err1 != nil || hIdx < 0 {
						continue
					}
					ip := parts[2]

					m.mu.Lock()
					if m.isTargetIP(ip) {
						m.addResolvedTargetIP(ip)
						if m.TargetIP == "" || m.TargetIP == m.Target {
							m.TargetIP = ip
						}
					}
					targetIdx := m.getActiveTargetHopIdx()
					if targetIdx != -1 && hIdx > targetIdx && m.isTargetIP(ip) {
						m.pruneOvershootTargetHops()
						m.mu.Unlock()
						continue
					}
					if _, exists := m.Hops[hIdx]; !exists {
						m.Hops[hIdx] = NewHopTelemetry(hIdx)
					}
					h := m.Hops[hIdx]
					ev := h.UpdateIP(ip, nowStr)
					if ev != nil {
						m.appendEventLocked(ev)
						m.triggerAlertLocked(ev.EventType)
					}
					if m.isTargetIP(ip) {
						m.pruneOvershootTargetHops()
					}
					// Deduplicated async ASN lookup: query at most once per unique IP
					if h.GetASN() == "" && ip != "" && ip != "???" {
						if m.asnQueried == nil {
							m.asnQueried = make(map[string]bool)
						}
						if !m.asnQueried[ip] {
							m.asnQueried[ip] = true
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
					}
					m.mu.Unlock()
				}

			case "d": // Domain / rDNS: d <hop> <domain>
				if len(parts) >= 3 {
					hIdx, err1 := strconv.Atoi(parts[1])
					if err1 != nil || hIdx < 0 {
						continue
					}
					domain := parts[2]
					m.mu.Lock()
					if hop, exists := m.Hops[hIdx]; exists {
						hop.UpdateDNS(domain)
					} else {
						targetIdx := m.getActiveTargetHopIdx()
						if targetIdx != -1 && hIdx > targetIdx {
							if primary, ok := m.Hops[targetIdx]; ok && primary.GetHostname() == "" {
								primary.UpdateDNS(domain)
							}
						}
					}
					m.mu.Unlock()
				}

			case "p": // Ping reply: p <hop> <usec> <seq>
				if len(parts) >= 4 {
					hIdx, err1 := strconv.Atoi(parts[1])
					usec, err2 := strconv.Atoi(parts[2])
					seq, err3 := strconv.Atoi(parts[3])
					if err1 != nil || err2 != nil || err3 != nil || hIdx < 0 {
						continue
					}
					ms := float64(usec) / 1000.0

					m.mu.Lock()
					delete(m.PendingProbes, seq)
					isTargetHop := m.isTargetIP(m.Hops[hIdx].GetCurrentIP())
					if hop, exists := m.Hops[hIdx]; exists {
						evs := hop.RecordProbeReply(ms, nowStr, m.SpikeThresholdMs, m.SpikeFactor, m.WarmupProbes)
						for _, ev := range evs {
							if hop.IsRateLimited() && (ev.EventType == "PACKET_LOSS" || ev.EventType == "RECOVERY") {
								continue
							}
							m.appendEventLocked(ev)
							if (ev.EventType == "LATENCY_SPIKE" && isTargetHop) || (ev.EventType == "PACKET_LOSS" && !hop.IsRateLimited()) {
								m.triggerAlertLocked(ev.EventType)
							}
						}
					}
					m.mu.Unlock()
				}
			}

			// Throttle pending-probe timeout sweeps to at most once every 500ms instead of every stdout line
			nowT := time.Now()
			if nowT.Sub(lastSweep) >= 500*time.Millisecond {
				lastSweep = nowT
				m.mu.Lock()
				dropTimeout := time.Duration(m.Interval*2000+1000) * time.Millisecond
				for seq, pp := range m.PendingProbes {
					if nowT.Sub(pp.SendTime) > dropTimeout {
						delete(m.PendingProbes, seq)
						if hop, exists := m.Hops[pp.HopIdx]; exists {
							if ev := hop.RecordProbeDrop(nowStr); ev != nil {
								if !hop.IsRateLimited() {
									m.appendEventLocked(ev)
									m.triggerAlertLocked(ev.EventType)
								}
							}
						}
					}
				}
				m.mu.Unlock()
				m.DetectRateLimitingHops()
			}
		}
	}()

	return m.runDashboardLoop()
}

// promptCtrlCOptions displays options when Ctrl+C is detected in the dashboard.
func (m *ContinuousMTRMonitor) promptCtrlCOptions() rune {
	fmt.Print("\033[?25h") // restore cursor visibility
	fmt.Printf("\r\n%s%s[Ctrl+C Detected] Options:%s [p] Pin to background | [q] Stop & exit | [c] Continue\r\n", C_BOLD, C_YELLOW, C_RESET)
	fmt.Print("Action [p/q/c, default p]: ")
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil {
		return 'p'
	}
	choice := strings.ToLower(strings.TrimSpace(line))
	if choice == "" || choice == "p" || strings.HasPrefix(choice, "pin") {
		return 'p'
	}
	if choice == "q" || strings.HasPrefix(choice, "stop") || strings.HasPrefix(choice, "exit") {
		return 'q'
	}
	return 'c'
}

// ResumeDashboard resumes rendering the continuous live MTR dashboard after being pinned.
func (m *ContinuousMTRMonitor) ResumeDashboard() error {
	m.mu.RLock()
	running := m.Running
	m.mu.RUnlock()
	if !running {
		return fmt.Errorf("session is not running")
	}
	return m.runDashboardLoop()
}

// runDashboardLoop manages terminal raw mode, periodic screen rendering, and interactive keypresses.
func (m *ContinuousMTRMonitor) runDashboardLoop() error {
	isTerm := term.IsTerminal(int(os.Stdin.Fd())) && !m.NonInteractive
	var oldTermState *term.State
	if isTerm {
		if state, err := term.MakeRaw(int(os.Stdin.Fd())); err == nil {
			oldTermState = state
		}
		// Hide cursor during dashboard rendering
		fmt.Print("\033[?25l")
	}

	restoreTerm := func() {
		if isTerm {
			fmt.Print("\033[?25h")
		}
		if oldTermState != nil {
			_ = term.Restore(int(os.Stdin.Fd()), oldTermState)
			oldTermState = nil
		}
		DrainStdin()
	}
	defer restoreTerm()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	// Screen render loop (refreshes 5 times per second)
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	// Initial render
	fmt.Print(m.RenderDashboard())

	for {
		select {
		case <-sigCh: // Ctrl+C OS signal
			restoreTerm()
			action := m.promptCtrlCOptions()
			if action == 'p' {
				m.Pin()
				fmt.Printf("\r\n%s%s📌 MTR session for %s pinned to background.%s\r\n", C_BOLD, C_MAGENTA, m.Target, C_RESET)
				fmt.Printf("%sTelemetry continues tracking in background. Press 'p' or select [0] in any menu to resume.%s\r\n\r\n", C_DIM, C_RESET)
				return nil
			} else if action == 'q' {
				_ = m.Stop()
				session.Unregister(m.ID())
				fmt.Print(m.RenderExecutiveSummary())
				return nil
			} else {
				// Continue running
				if isTerm {
					if state, err := term.MakeRaw(int(os.Stdin.Fd())); err == nil {
						oldTermState = state
					}
					fmt.Print("\033[?25l")
				}
			}

		case <-m.doneCh: // MTR process completed (e.g. if maxCycles reached or mtr exited with error)
			m.mu.Lock()
			m.Running = false
			m.StopTime = time.Now()
			runErr := m.mtrErr
			hopCount := len(m.Hops)
			m.mu.Unlock()
			restoreTerm()
			session.Unregister(m.ID())
			if runErr != nil && hopCount == 0 {
				return runErr
			}
			fmt.Print(m.RenderExecutiveSummary())
			return runErr

		case <-ticker.C:
			// Non-blocking keyboard check
			if isTerm {
				pinned := false
				shouldExit := false
				for {
					k, ok := PollStdinKey()
					if !ok {
						break
					}
					if k == 'p' || k == 'P' {
						// Instant Pin to background
						m.Pin()
						restoreTerm()
						fmt.Printf("\r\n%s%s📌 MTR session for %s pinned to background.%s\r\n", C_BOLD, C_MAGENTA, m.Target, C_RESET)
						fmt.Printf("%sTelemetry continues tracking in background. Press 'p' or select [0] in any menu to resume.%s\r\n\r\n", C_DIM, C_RESET)
						pinned = true
						break
					} else if k == 3 { // Ctrl+C in raw mode
						restoreTerm()
						action := m.promptCtrlCOptions()
						if action == 'p' {
							m.Pin()
							fmt.Printf("\r\n%s%s📌 MTR session for %s pinned to background.%s\r\n", C_BOLD, C_MAGENTA, m.Target, C_RESET)
							fmt.Printf("%sTelemetry continues tracking in background. Press 'p' or select [0] in any menu to resume.%s\r\n\r\n", C_DIM, C_RESET)
							pinned = true
							break
						} else if action == 'q' {
							_ = m.Stop()
							session.Unregister(m.ID())
							fmt.Print(m.RenderExecutiveSummary())
							shouldExit = true
							break
						} else {
							// Continue running: re-enter raw mode
							if isTerm {
								if state, err := term.MakeRaw(int(os.Stdin.Fd())); err == nil {
									oldTermState = state
								}
								fmt.Print("\033[?25l")
							}
						}
					} else if k == 'q' || k == 'Q' {
						_ = m.Stop()
						restoreTerm()
						session.Unregister(m.ID())
						fmt.Print(m.RenderExecutiveSummary())
						shouldExit = true
						break
					} else if k == 'b' || k == 'B' {
						m.mu.Lock()
						m.AlertBell = !m.AlertBell
						m.mu.Unlock()
					} else if k == 's' || k == 'S' {
						cleanTarget := netutil.SanitizeFilename(m.Target)
						filename := fmt.Sprintf("netpulse_mtr_events_%s_%s.md", cleanTarget, time.Now().Format("20060102_150405"))
						pwd, _ := os.Getwd()
						absPath := filepath.Join(pwd, filename)
						_ = m.ExportContinuousMarkdown(absPath)
						m.mu.Lock()
						m.appendEventLocked(&MTREvent{
							Timestamp: time.Now().Format("15:04:05"),
							Epoch:     time.Now(),
							EventType: "REPORT_SAVED",
							Details:   fmt.Sprintf("Snapshot report saved to %s", absPath),
						})
						m.mu.Unlock()
					} else if k == 'c' || k == 'C' {
						m.mu.Lock()
						m.Events = make([]*MTREvent, 0)
						m.mu.Unlock()
					}
				}
				if pinned || shouldExit {
					return nil
				}
			}
			fmt.Print(m.RenderDashboard())
		}
	}
}

// RunSimulated executes a simulated continuous MTR telemetry session (for demos and testing).
// The simulation runs in a background goroutine so pinning ('p') and resuming work identically to live MTR.
func (m *ContinuousMTRMonitor) RunSimulated(cycles int) error {
	termui.EnableVirtualTerminal()
	if cycles <= 0 {
		cycles = 18
	}
	m.ResolveTargetIP()

	m.mu.Lock()
	m.StartTime = time.Now()
	m.Running = true
	m.MaxCycles = cycles
	m.doneCh = make(chan struct{})
	targetIP := m.TargetIP
	targetName := m.Target

	// Setup simulated topology (8 hops)
	hopsData := []struct {
		ip   string
		host string
		asn  string
		org  string
		rtt  float64
	}{
		{"192.168.1.1", "gateway.local", "AS-PRIVATE", "Private Network", 0.8},
		{"172.29.152.1", "cmts.hub.net", "AS-PRIVATE", "Private Hub", 7.5},
		{"96.34.7.50", "syn-096-034-007-050.inf.spectrum.com", "AS10796", "Charter Communications", 10.2},
		{"96.34.30.64", "lag-214.crr01euclwi.netops.charter.com", "AS10796", "Charter Communications", 24.1},
		{"96.34.2.153", "lag-100-10.bbr01euclwi.netops.charter.com", "AS10796", "Charter Communications", 25.3},
		{"96.34.3.65", "lag-801.prr01mplsmn.netops.charter.com", "AS10796", "Charter Communications", 31.0},
		{"162.158.212.6", "cloudflare.edge.net", "AS13335", "Cloudflare, Inc.", 31.5},
		{targetIP, targetName, "AS13335", "Cloudflare, Inc.", 32.1},
	}

	for i, hd := range hopsData {
		h := NewHopTelemetry(i)
		h.CurrentIP = hd.ip
		h.Hostname = hd.host
		h.ASN = hd.asn
		h.Org = hd.org
		m.Hops[i] = h
	}
	doneCh := m.doneCh
	stopCh := m.stopCh
	nonInteractive := m.NonInteractive
	m.mu.Unlock()

	go func() {
		defer close(doneCh)
		defer func() {
			m.mu.Lock()
			m.Running = false
			if m.StopTime.IsZero() {
				m.StopTime = time.Now()
			}
			m.mu.Unlock()
		}()
		delay := 500 * time.Millisecond
		if nonInteractive {
			delay = 10 * time.Millisecond
		}
		for c := 1; c <= cycles; c++ {
			select {
			case <-stopCh:
				return
			default:
			}

			nowStr := time.Now().Format("15:04:05")
			m.mu.Lock()
			m.CycleCount = c
			m.LastCycleTime = time.Now()

			// Route flap simulation on Hop 4 at cycle 6
			if c == 6 {
				if h, ok := m.Hops[3]; ok {
					if ev := h.UpdateIP("96.34.30.70", nowStr); ev != nil {
						m.appendEventLocked(ev)
						m.triggerAlertLocked(ev.EventType)
					}
				}
			}

			for i, hd := range hopsData {
				h := m.Hops[i]
				if h == nil {
					continue
				}
				h.RecordProbeSent()

				jitter := (rand.Float64()*3.0 - 1.5)
				rtt := hd.rtt + jitter
				if rtt < 0.2 {
					rtt = 0.2
				}
				if c == 10 && i == 5 {
					rtt = 145.2
				}
				if c == 8 && i == 2 {
					if ev := h.RecordProbeDrop(nowStr); ev != nil {
						m.appendEventLocked(ev)
					}
					continue
				}

				evs := h.RecordProbeReply(rtt, nowStr, m.SpikeThresholdMs, m.SpikeFactor, m.WarmupProbes)
				for _, ev := range evs {
					m.appendEventLocked(ev)
					m.triggerAlertLocked(ev.EventType)
				}
			}
			m.mu.Unlock()

			select {
			case <-stopCh:
				return
			case <-time.After(delay):
			}
		}
	}()

	return m.runDashboardLoop()
}

// InferISPFromDomain matches common ISP domain patterns to organization names.
func InferISPFromDomain(domain string) string {
	if domain == "" {
		return ""
	}
	lower := strings.ToLower(domain)
	ispMap := []struct {
		needle string
		name   string
	}{
		{"charter.com", "Charter Communications"},
		{"spectrum.com", "Charter / Spectrum"},
		{"comcast.net", "Comcast Cable"},
		{"xfinity", "Comcast / Xfinity"},
		{"att.net", "AT&T"},
		{"att.com", "AT&T"},
		{"sbcglobal", "AT&T / SBC"},
		{"verizon.net", "Verizon"},
		{"verizon.com", "Verizon"},
		{"dns.google", "Google LLC"},
		{"google", "Google LLC"},
		{"1e100.net", "Google LLC"},
		{"one.one.one.one", "Cloudflare, Inc."},
		{"cloudflare", "Cloudflare, Inc."},
		{"fastly.net", "Fastly"},
		{"akamai.net", "Akamai Technologies"},
		{"amazonaws.com", "Amazon AWS"},
		{"msn.net", "Microsoft Corporation"},
		{"microsoft.com", "Microsoft Corporation"},
		{"lumen.com", "Lumen Technologies"},
		{"centurylink.net", "Lumen / CenturyLink"},
		{"level3.net", "Level 3 / Lumen"},
		{"cox.net", "Cox Communications"},
		{"frontier.com", "Frontier Communications"},
		{"windstream.net", "Windstream"},
		{"cogentco.com", "Cogent Communications"},
		{"he.net", "Hurricane Electric"},
		{"arelion.com", "Arelion / Telia"},
		{"telia.net", "Telia Carrier"},
		{"t-mobile.com", "T-Mobile"},
	}

	for _, entry := range ispMap {
		if strings.Contains(lower, entry.needle) {
			return entry.name
		}
	}
	return ""
}
