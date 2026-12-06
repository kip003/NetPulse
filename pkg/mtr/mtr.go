package mtr

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"netpulse/internal/netutil"
	"netpulse/internal/termui"
	"netpulse/pkg/asn"
)

const (
	C_RESET  = "\033[0m"
	C_BOLD   = "\033[1m"
	C_DIM    = "\033[2m"
	C_RED    = "\033[31m"
	C_GREEN  = "\033[32m"
	C_YELLOW = "\033[33m"
	C_BLUE   = "\033[34m"
	C_CYAN   = "\033[36m"
)

type Hub struct {
	Count   int     `json:"count"`
	Host    string  `json:"host"`
	LossPct float64 `json:"Loss%"`
	Sent    int     `json:"Snt"`
	Last    float64 `json:"Last"`
	Avg     float64 `json:"Avg"`
	Best    float64 `json:"Best"`
	Wrst    float64 `json:"Wrst"`
	StDev   float64 `json:"StDev"`
}

type MTRResult struct {
	Report struct {
		Hubs []Hub `json:"hubs"`
		MTR  struct {
			Src   string `json:"src"`
			Dst   string `json:"dst"`
			Tests int    `json:"tests"`
		} `json:"mtr"`
	} `json:"report"`
}

func RunMTRCycle(target string, count int, intervalSec ...float64) (*MTRResult, error) {
	EnableWindowsANSIAndUTF8()
	if count <= 0 {
		count = 3
	}
	interval := 4.0
	if len(intervalSec) > 0 && intervalSec[0] > 0 {
		interval = intervalSec[0]
	}
	cleanTarget := strings.TrimSpace(target)
	if cleanTarget == "" {
		cleanTarget = "1.1.1.1"
	}
	if err := netutil.ValidateTarget(cleanTarget); err != nil {
		return nil, err
	}

	mtrBin := FindMTRBinary()
	if mtrBin == "" {
		if runtime.GOOS == "windows" {
			return RunWindowsTracert(cleanTarget, count, interval)
		}
		return nil, fmt.Errorf("'mtr' utility is not installed in system PATH or standard sbin locations")
	}

	timeoutDur := time.Duration(float64(count)*interval*1000)*time.Millisecond + 30*time.Second
	if timeoutDur < 30*time.Second {
		timeoutDur = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeoutDur)
	defer cancel()

	cmd := exec.CommandContext(ctx, mtrBin, "-j", "-c", fmt.Sprintf("%d", count), "-i", fmt.Sprintf("%.2f", interval), "--", cleanTarget)
	output, err := cmd.CombinedOutput()
	if err != nil {
		// Fall back to text mode report if -j failed
		ctx2, cancel2 := context.WithTimeout(context.Background(), timeoutDur)
		defer cancel2()
		cmd = exec.CommandContext(ctx2, mtrBin, "-r", "-c", fmt.Sprintf("%d", count), "-i", fmt.Sprintf("%.2f", interval), "--", cleanTarget)
		output, err = cmd.CombinedOutput()
		if err != nil {
			if runtime.GOOS == "windows" {
				return RunWindowsTracert(cleanTarget, count, interval)
			}
			return nil, fmt.Errorf("mtr execution failed: %w (output: %s)", err, string(output))
		}
	}

	result := &MTRResult{}
	// Try parsing JSON
	trimmedOutput := strings.TrimSpace(string(output))
	if strings.HasPrefix(trimmedOutput, "{") {
		if err := json.Unmarshal([]byte(trimmedOutput), result); err == nil {
			result.Report.Hubs = PruneTrailingTargetHubs(result.Report.Hubs, cleanTarget)
			return result, nil
		}
	}

	// Fallback: parse plain-text MTR report
	result.Report.MTR.Dst = cleanTarget
	result.Report.MTR.Tests = count

	lines := strings.Split(trimmedOutput, "\n")
	hopIndex := 1
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, "|--") {
			parts := strings.Fields(trimmed)
			// Format: "1.|--" or ["1.", "|--", host, loss, snt, last, avg, best, wrst, stdev]
			var host string
			var loss, last, avg, best, wrst float64
			var snt int

			hostIdx := 1
			if strings.HasPrefix(parts[0], "|--") || parts[0] == "|--" {
				hostIdx = 1
			} else if len(parts) > 2 && parts[1] == "|--" {
				hostIdx = 2
			}

			if len(parts) > hostIdx {
				host = parts[hostIdx]
			}
			if len(parts) > hostIdx+1 {
				lossStr := strings.TrimSuffix(parts[hostIdx+1], "%")
				_, _ = fmt.Sscanf(lossStr, "%f", &loss)
			}
			if len(parts) > hostIdx+2 {
				_, _ = fmt.Sscanf(parts[hostIdx+2], "%d", &snt)
			}
			if len(parts) > hostIdx+3 {
				_, _ = fmt.Sscanf(parts[hostIdx+3], "%f", &last)
			}
			if len(parts) > hostIdx+4 {
				_, _ = fmt.Sscanf(parts[hostIdx+4], "%f", &avg)
			}
			if len(parts) > hostIdx+5 {
				_, _ = fmt.Sscanf(parts[hostIdx+5], "%f", &best)
			}
			if len(parts) > hostIdx+6 {
				_, _ = fmt.Sscanf(parts[hostIdx+6], "%f", &wrst)
			}

			if host != "" {
				result.Report.Hubs = append(result.Report.Hubs, Hub{
					Count:   hopIndex,
					Host:    host,
					LossPct: loss,
					Sent:    snt,
					Last:    last,
					Avg:     avg,
					Best:    best,
					Wrst:    wrst,
				})
				hopIndex++
			}
		}
	}

	if len(result.Report.Hubs) > 0 {
		result.Report.Hubs = PruneTrailingTargetHubs(result.Report.Hubs, cleanTarget)
		return result, nil
	}

	return nil, fmt.Errorf("failed to parse MTR output:\n%s", trimmedOutput)
}

// PruneTrailingTargetHubs strips duplicate overshoot destination hops from the end of an MTR report.
func PruneTrailingTargetHubs(hubs []Hub, target string) []Hub {
	if len(hubs) < 2 {
		return hubs
	}
	targetIPs := make(map[string]bool)
	cleanTarget := strings.TrimSpace(target)
	if cleanTarget != "" {
		targetIPs[cleanTarget] = true
		if net.ParseIP(cleanTarget) == nil {
			for _, ip := range lookupIPsWithTimeout(cleanTarget, 2*time.Second) {
				targetIPs[ip.String()] = true
			}
		}
	}

	matchesTarget := func(host string) bool {
		if host == "" || host == "???" {
			return false
		}
		if targetIPs[host] || strings.EqualFold(host, cleanTarget) {
			return true
		}
		pip := net.ParseIP(host)
		if pip != nil && targetIPs[pip.String()] {
			return true
		}
		return false
	}

	for len(hubs) >= 2 {
		last := hubs[len(hubs)-1]
		prev := hubs[len(hubs)-2]
		lastIsTarget := matchesTarget(last.Host)
		prevIsTarget := matchesTarget(prev.Host)

		if last.Host != "???" && (last.Host == prev.Host || (lastIsTarget && prevIsTarget)) {
			hubs = hubs[:len(hubs)-1]
		} else {
			break
		}
	}
	return hubs
}

func resolveHubEnrichment(hubs []Hub, markdown bool) map[string]string {
	result := make(map[string]string, len(hubs))
	uniqueHosts := make([]string, 0, len(hubs))
	seen := make(map[string]bool)
	for _, h := range hubs {
		if h.Host != "" && h.Host != "???" && !strings.HasSuffix(h.Host, ".local") && !seen[h.Host] {
			seen[h.Host] = true
			uniqueHosts = append(uniqueHosts, h.Host)
		}
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)

	for _, host := range uniqueHosts {
		wg.Add(1)
		go func(hName string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			ip := hName
			if net.ParseIP(ip) == nil {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				resolved, err := net.DefaultResolver.LookupIPAddr(ctx, hName)
				cancel()
				if err == nil && len(resolved) > 0 {
					ip = resolved[0].IP.String()
				}
			}

			info := "-"
			if IsRFCPrePublicNetwork(ip) {
				info = RFCNetworkCategory(ip)
			} else if rec, err := asn.LookupIP(ip); err == nil && rec.ASN != "" {
				if markdown {
					if rec.Org != "" {
						info = fmt.Sprintf("`%s` (%s)", rec.ASN, rec.Org)
					} else {
						info = fmt.Sprintf("`%s`", rec.ASN)
					}
				} else {
					if rec.Org != "" {
						info = fmt.Sprintf("%s (%s)", rec.ASN, rec.Org)
					} else {
						info = rec.ASN
					}
				}
			} else {
				ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
				names, err := net.DefaultResolver.LookupAddr(ctx, ip)
				cancel()
				if err == nil && len(names) > 0 {
					rDNS := strings.TrimSuffix(names[0], ".")
					if inferred := InferISPFromDomain(rDNS); inferred != "" {
						info = inferred
					}
				}
			}

			mu.Lock()
			result[hName] = info
			mu.Unlock()
		}(host)
	}
	wg.Wait()
	return result
}

func FormatMTRTable(data *MTRResult, target string) string {
	if data == nil || len(data.Report.Hubs) == 0 {
		return "No route hops discovered."
	}
	hubs := PruneTrailingTargetHubs(data.Report.Hubs, target)
	enriched := resolveHubEnrichment(hubs, false)

	lines := []string{
		fmt.Sprintf("%s%sNetPulse MTR Diagnostics — Target: %s%s", C_BOLD, C_CYAN, target, C_RESET),
		fmt.Sprintf("%sHops: %d | Probes: %d cycle(s)%s\n", C_DIM, len(hubs), data.Report.MTR.Tests, C_RESET),
	}

	header := fmt.Sprintf("%-4s %-32s %-8s %-5s %-8s %-8s %-8s %-8s %s",
		"HOP", "HOST / IP", "LOSS", "SNT", "LAST", "AVG", "BEST", "WRST", "ASN & ORGANIZATION")
	lines = append(lines, header)
	lines = append(lines, strings.Repeat("─", 105))

	for _, h := range hubs {
		loss := h.LossPct
		var lossStr string
		if loss >= 10.0 {
			lossStr = fmt.Sprintf("%s%5.1f%%%s", C_RED, loss, C_RESET)
		} else if loss > 0.0 {
			lossStr = fmt.Sprintf("%s%5.1f%%%s", C_YELLOW, loss, C_RESET)
		} else {
			lossStr = fmt.Sprintf("%s%5.1f%%%s", C_GREEN, loss, C_RESET)
		}

		dispHost := termui.Truncate(h.Host, 30)
		asnInfo := enriched[h.Host]
		if asnInfo == "" {
			asnInfo = "-"
		}

		row := fmt.Sprintf("%-4d %-32s %s %-5d %-8.1f %-8.1f %-8.1f %-8.1f %s",
			h.Count, dispHost, termui.PadVisible(lossStr, 8), h.Sent, h.Last, h.Avg, h.Best, h.Wrst, C_BLUE+asnInfo+C_RESET)
		lines = append(lines, row)
	}

	lines = append(lines, strings.Repeat("─", 105))

	summary := GenerateDiagnosticSummary(data, target)
	lines = append(lines, fmt.Sprintf("\n%s%sDiagnostic Summary:%s", C_BOLD, C_CYAN, C_RESET))
	lines = append(lines, fmt.Sprintf("  • Path Integrity : %s", summary["network_path"]))
	lines = append(lines, fmt.Sprintf("  • Average Latency: %s", summary["latency"]))
	lines = append(lines, fmt.Sprintf("  • Target Status  : %s", summary["target_status"]))

	diagnostics := AnalyzeTelemetryHeuristics(convertHubsToNormalized(hubs), target, "", 0)
	if len(diagnostics) > 0 {
		lines = append(lines, fmt.Sprintf("\n%s❖ Automated Expert Diagnostics & Root-Cause Advisories:%s", C_BOLD, C_RESET))
		lines = append(lines, strings.Repeat("═", 105))
		for idx, d := range diagnostics {
			hopsStr := ""
			if len(d.ImpactedHops) > 0 {
				var hopStrs []string
				for _, h := range d.ImpactedHops {
					hopStrs = append(hopStrs, fmt.Sprintf("%d", h))
				}
				hopsStr = fmt.Sprintf(" [Hops: %s]", strings.Join(hopStrs, ", "))
			}
			lines = append(lines, fmt.Sprintf("%s %s%d. %s%s%s", d.FormatBadge(), C_BOLD, idx+1, d.Title, hopsStr, C_RESET))
			lines = append(lines, fmt.Sprintf("  • %sTelemetry Finding:%s %s", C_CYAN, C_RESET, d.Finding))
			lines = append(lines, fmt.Sprintf("  • %sTechnical Root Cause:%s %s", C_YELLOW, C_RESET, d.RootCause))
			lines = append(lines, fmt.Sprintf("  • %sJunior Engineer Guidance:%s %s\n", C_GREEN, C_RESET, d.TechnicianTraining))
		}
	}

	return strings.Join(lines, "\n")
}

func convertHubsToNormalized(hubs []Hub) []NormalizedHop {
	var normalized []NormalizedHop
	for _, h := range hubs {
		rcvd := int(float64(h.Sent) * (1.0 - h.LossPct/100.0) + 0.5)
		normalized = append(normalized, NormalizedHop{
			HopNum:     h.Count,
			IP:         h.Host,
			Hostname:   h.Host,
			LossPct:    h.LossPct,
			ProbesSent: h.Sent,
			ProbesRcvd: rcvd,
			AvgMs:      h.Avg,
			MinMs:      h.Best,
			MaxMs:      h.Wrst,
			JitterMs:   h.StDev,
		})
	}
	return normalized
}

func GenerateDiagnosticSummary(data *MTRResult, target string) map[string]string {
	summary := make(map[string]string)
	if data == nil || len(data.Report.Hubs) == 0 {
		summary["network_path"] = "Unreachable"
		summary["latency"] = "N/A"
		summary["target_status"] = "No response"
		return summary
	}

	hubs := data.Report.Hubs
	lastHub := hubs[len(hubs)-1]

	if lastHub.LossPct >= 100.0 {
		summary["target_status"] = fmt.Sprintf("%sDOWN (100%% packet loss)%s", C_RED, C_RESET)
	} else if lastHub.LossPct > 0.0 {
		summary["target_status"] = fmt.Sprintf("%sDEGRADED (%.1f%% loss)%s", C_YELLOW, lastHub.LossPct, C_RESET)
	} else {
		summary["target_status"] = fmt.Sprintf("%sONLINE & RESPONSIVE%s", C_GREEN, C_RESET)
	}

	summary["latency"] = fmt.Sprintf("%.1f ms (RTT to destination)", lastHub.Avg)

	highLossHops := 0
	for _, h := range hubs {
		if h.LossPct > 20.0 && h.LossPct < 100.0 {
			highLossHops++
		}
	}
	if highLossHops > 0 {
		summary["network_path"] = fmt.Sprintf("%sIntermediate hop congestion / rate-limiting detected (%d hops)%s", C_YELLOW, highLossHops, C_RESET)
	} else {
		summary["network_path"] = fmt.Sprintf("%sClean / Stable route (%d hops)%s", C_GREEN, len(hubs), C_RESET)
	}

	return summary
}

func ExportMarkdownReport(data *MTRResult, target, filepathStr string) error {
	if data == nil {
		return fmt.Errorf("no MTR telemetry to export")
	}
	hubs := data.Report.Hubs

	lines := []string{
		"# NetPulse Network Diagnostic Report",
		"",
		fmt.Sprintf("- **Target Host:** `%s`", target),
		fmt.Sprintf("- **Timestamp:** %s", time.Now().Format("2006-01-02 15:04:05")),
		fmt.Sprintf("- **Total Hops:** %d", len(hubs)),
		"",
	}

	summary := GenerateDiagnosticSummary(data, target)
	enriched := resolveHubEnrichment(hubs, true)
	lines = append(lines, "### Diagnostic Summary", "")
	lines = append(lines, fmt.Sprintf("- **Network Path:** %s", termui.StripANSI(summary["network_path"])))
	lines = append(lines, fmt.Sprintf("- **Latency:** %s", termui.StripANSI(summary["latency"])))
	lines = append(lines, fmt.Sprintf("- **Target Status:** %s", termui.StripANSI(summary["target_status"])))
	lines = append(lines, "", "### Hop-by-Hop Telemetry Table", "")
	lines = append(lines, "| Hop | Host / IP | Loss % | Sent | Last (ms) | Avg (ms) | Best (ms) | Worst (ms) | ASN & Organization |")
	lines = append(lines, "|:---:|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---|")

	for _, h := range hubs {
		asnStr := enriched[h.Host]
		if asnStr == "" {
			asnStr = "-"
		}

		lines = append(lines, fmt.Sprintf("| %d | `%s` | %.1f%% | %d | %.1f | %.1f | %.1f | %.1f | %s |",
			h.Count, h.Host, h.LossPct, h.Sent, h.Last, h.Avg, h.Best, h.Wrst, asnStr))
	}

	diagnostics := AnalyzeTelemetryHeuristics(convertHubsToNormalized(hubs), target, "", 0)
	if len(diagnostics) > 0 {
		lines = append(lines, "", "### Automated Diagnostic Analysis & Technician Training Insights", "")
		lines = append(lines, "#### Executive Diagnostic Summary", "")
		lines = append(lines, "| # | Severity | Diagnostic Rule | Title | Impacted Hops |")
		lines = append(lines, "| :-: | :---: | :--- | :--- | :--- |")
		for idx, d := range diagnostics {
			hopsStr := "Global / Path"
			if len(d.ImpactedHops) > 0 {
				var hopStrs []string
				for _, h := range d.ImpactedHops {
					hopStrs = append(hopStrs, fmt.Sprintf("Hop %d", h))
				}
				hopsStr = strings.Join(hopStrs, ", ")
			}
			lines = append(lines, fmt.Sprintf("| %d | **`%s`** | `%s` | %s | %s |",
				idx+1, d.Severity, d.RuleID, d.Title, hopsStr))
		}

		lines = append(lines, "", "#### Detailed Root-Cause Findings & Technician Training Notes", "")
		for idx, d := range diagnostics {
			hopsStr := "Global / Path"
			if len(d.ImpactedHops) > 0 {
				var hopStrs []string
				for _, h := range d.ImpactedHops {
					hopStrs = append(hopStrs, fmt.Sprintf("Hop %d", h))
				}
				hopsStr = strings.Join(hopStrs, ", ")
			}
			lines = append(lines, fmt.Sprintf("##### %d. %s\n", idx+1, d.Title))
			lines = append(lines, fmt.Sprintf("- **Severity**: `%s`", d.Severity))
			lines = append(lines, fmt.Sprintf("- **Diagnostic Rule ID**: `%s`", d.RuleID))
			lines = append(lines, fmt.Sprintf("- **Impacted Hops**: %s", hopsStr))
			lines = append(lines, fmt.Sprintf("- **Telemetry Finding**: %s", d.Finding))
			lines = append(lines, fmt.Sprintf("- **Technical Root Cause**: %s", d.RootCause))

			alertType := "NOTE"
			switch d.Severity {
			case SeverityCritical:
				alertType = "CAUTION"
			case SeverityWarning:
				alertType = "WARNING"
			case SeverityHealthy:
				alertType = "TIP"
			}

			lines = append(lines, "- **Technician Training & Guidance**:")
			lines = append(lines, fmt.Sprintf("  > [!%s]", alertType))
			for _, line := range strings.Split(d.TechnicianTraining, "\n") {
				lines = append(lines, fmt.Sprintf("  > %s", line))
			}
			lines = append(lines, "")
		}
	}

	targetPath := filepathStr
	pwd, err := os.Getwd()
	if err == nil && !filepath.IsAbs(targetPath) {
		targetPath = filepath.Join(pwd, targetPath)
	}
	if abs, err := filepath.Abs(targetPath); err == nil {
		targetPath = abs
	}

	if dir := filepath.Dir(targetPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(targetPath, []byte(strings.Join(lines, "\n")), 0o644)
}
