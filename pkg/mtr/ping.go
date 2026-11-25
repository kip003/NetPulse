package mtr

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"netpulse/internal/netutil"
)

var (
	// Regex for Linux/macOS: "time=12.3 ms" or "time=0.088 ms"
	pingRegexUnix = regexp.MustCompile(`time=([0-9.]+)\s*ms`)
	// Regex for Linux summary: "rtt min/avg/max/mdev = 0.060/0.090/0.120"
	pingRegexSummary = regexp.MustCompile(`(?:rtt|round-trip)\s+min/avg/max/(?:mdev|stddev)\s*=\s*[0-9.]+/([0-9.]+)/`)
	// Regex for Windows: "time=12ms" or "time<1ms"
	pingRegexWin = regexp.MustCompile(`time[=<]([0-9.]+)\s*ms`)
	// Regex for Windows TTL-expired reply: "Reply from 172.29.152.1: TTL expired in transit."
	pingTTLExpiredRegexWin = regexp.MustCompile(`(?i)Reply from\s+([0-9a-fA-F.:]+):\s*TTL expired in transit`)

	// Cache of intermediate hop IPs that block direct ICMP Echo Requests but reply to TTL-limited probes.
	ttlOnlyHops sync.Map
)

// ParsePingRTT extracts the RTT in milliseconds from ping command output.
func ParsePingRTT(output string) (float64, error) {
	// If Windows reported "time<1ms", return 0.5ms before regex matches "1"
	lowerOut := strings.ToLower(output)
	if strings.Contains(lowerOut, "time<1ms") || strings.Contains(lowerOut, "time<1 ms") {
		return 0.5, nil
	}
	// Try single probe time match
	if m := pingRegexUnix.FindStringSubmatch(output); len(m) >= 2 {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			return v, nil
		}
	}
	if m := pingRegexWin.FindStringSubmatch(output); len(m) >= 2 {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			return v, nil
		}
	}
	// Try summary average match
	if m := pingRegexSummary.FindStringSubmatch(output); len(m) >= 2 {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			return v, nil
		}
	}
	return 0, fmt.Errorf("no valid RTT pattern matched in ping output: %s", strings.TrimSpace(output))
}

// PingHost executes a single, fast ICMP ping to the specified host with timeout.
// Returns the round-trip time (RTT) in milliseconds, or an error if unreachable.
func PingHost(ip string, timeout time.Duration) (float64, error) {
	cleanIP := strings.TrimSpace(ip)
	if cleanIP == "" || cleanIP == "???" || cleanIP == "*" {
		return 0, fmt.Errorf("invalid ping target: %q", ip)
	}
	if err := netutil.ValidateTarget(cleanIP); err != nil {
		return 0, err
	}
	if timeout <= 0 {
		timeout = 900 * time.Millisecond
	}

	// Allow extra buffer for OS process creation overhead so ping -w / -W finishes cleanly
	ctx, cancel := context.WithTimeout(context.Background(), timeout+500*time.Millisecond)
	defer cancel()

	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		timeoutMs := int(timeout.Milliseconds())
		if timeoutMs < 100 {
			timeoutMs = 100
		}
		cmd = exec.CommandContext(ctx, "ping", "-n", "1", "-w", strconv.Itoa(timeoutMs), cleanIP)
	case "darwin":
		timeoutMs := int(timeout.Milliseconds())
		if timeoutMs < 500 {
			timeoutMs = 500
		}
		// macOS ping supports -W <waittime_ms> and -c 1; use ping6 for IPv6 targets
		if strings.Contains(cleanIP, ":") {
			cmd = exec.CommandContext(ctx, "ping6", "-c", "1", "--", cleanIP)
		} else {
			cmd = exec.CommandContext(ctx, "ping", "-c", "1", "-W", strconv.Itoa(timeoutMs), "--", cleanIP)
		}
	default:
		// Linux / BSD
		timeoutSec := int(timeout.Seconds())
		if timeoutSec < 1 {
			timeoutSec = 1
		}
		cmd = exec.CommandContext(ctx, "ping", "-c", "1", "-W", strconv.Itoa(timeoutSec), "--", cleanIP)
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	output := stdout.String() + "\n" + stderr.String()
	if err != nil {
		return 0, fmt.Errorf("ping execution failed (%w): %s", err, strings.TrimSpace(output))
	}

	return ParsePingRTT(output)
}

// PingHopWindows probes a specific route hop on Windows using ping.exe.
// It first attempts a direct ping to hopIP (unless hopIP is cached as TTL-only).
// If direct ping times out (common on ISP CMTS / carrier internal RFC1918 hops that block
// direct unicast ICMP Echo Requests), it falls back to `ping.exe -n 1 -w <ms> -i <hopNum> <targetIP>`
// to verify hop reachability via TTL expiration and measures the hop RTT.
func PingHopWindows(hopIP, targetIP string, hopNum int, timeout time.Duration, fallbackRTT float64) (float64, string, error) {
	if timeout <= 0 {
		timeout = 900 * time.Millisecond
	}
	_, isTTLOnly := ttlOnlyHops.Load(hopIP)
	if !isTTLOnly {
		if rtt, err := PingHost(hopIP, timeout); err == nil {
			return rtt, hopIP, nil
		}
	}

	if runtime.GOOS != "windows" || hopNum <= 0 || targetIP == "" || hopIP == targetIP {
		return 0, hopIP, fmt.Errorf("direct ping to %s timed out", hopIP)
	}

	timeoutMs := int(timeout.Milliseconds())
	if timeoutMs < 100 {
		timeoutMs = 100
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout+500*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(ctx, "ping", "-n", "1", "-w", strconv.Itoa(timeoutMs), "-i", strconv.Itoa(hopNum), targetIP)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	_ = cmd.Run()
	output := stdout.String() + "\n" + stderr.String()

	if m := pingTTLExpiredRegexWin.FindStringSubmatch(output); len(m) >= 2 {
		responderIP := strings.TrimSpace(m[1])
		if responderIP == hopIP {
			ttlOnlyHops.Store(hopIP, true)
		}
		rtt := MeasureWindowsTTLRTT(targetIP, hopNum, timeout, fallbackRTT)
		return rtt, responderIP, nil
	}

	if rtt, err := ParsePingRTT(output); err == nil {
		return rtt, hopIP, nil
	}

	return 0, hopIP, fmt.Errorf("TTL ping to hop %d (%s) timed out", hopNum, hopIP)
}
