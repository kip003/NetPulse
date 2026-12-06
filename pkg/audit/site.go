package audit

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"netpulse/internal/netutil"
	"netpulse/pkg/dns"
	"netpulse/pkg/mtr"
	"netpulse/pkg/scanner"
)

type AuditResult struct {
	Date       string    `json:"date"`
	ElapsedSec float64   `json:"elapsed_sec"`
	Target     string    `json:"target"`
	WANStats   WANStats  `json:"wan_stats"`
	DNSStats   DNSStats  `json:"dns_stats"`
	LANStats   LANStats  `json:"lan_stats"`
	SecStats   SecStats  `json:"sec_stats"`
	LANDevices []Device  `json:"lan_devices"`
	Scorecard  Scorecard `json:"scorecard"`
}

type WANStats struct {
	OK        bool    `json:"ok"`
	Error     string  `json:"error,omitempty"`
	TargetIP  string  `json:"target_ip"`
	TotalHops int     `json:"total_hops"`
	LossPct   float64 `json:"loss_pct"`
	MinRTTMs  float64 `json:"min_rtt_ms"`
	AvgRTTMs  float64 `json:"avg_rtt_ms"`
	MaxRTTMs  float64 `json:"max_rtt_ms"`
}

type DNSStats struct {
	OK              bool        `json:"ok"`
	Error           string      `json:"error,omitempty"`
	Results         []DNSResult `json:"results"`
	FastestResolver string      `json:"fastest_resolver"`
	FastestRTTMs    float64     `json:"fastest_rtt_ms"`
}

type DNSResult struct {
	Provider string  `json:"provider"`
	IP       string  `json:"ip"`
	AvgMs    float64 `json:"avg_ms"`
	Status   string  `json:"status"`
}

type LANStats struct {
	OK           bool    `json:"ok"`
	Error        string  `json:"error,omitempty"`
	Subnet       string  `json:"subnet"`
	GatewayIP    string  `json:"gateway_ip"`
	ActiveHosts  int     `json:"active_hosts"`
	GatewayRTTMs float64 `json:"gateway_rtt_ms"`
}

type SecStats struct {
	TelnetCount int  `json:"telnet_count"`
	HTTPGW      bool `json:"http_gw"`
	ExposedRDP  int  `json:"exposed_rdp"`
	ExposedSMB  int  `json:"exposed_smb"`
}

type Device struct {
	IP       string  `json:"ip"`
	Hostname string  `json:"hostname"`
	Vendor   string  `json:"vendor"`
	Role     string  `json:"role"`
	RTTMs    float64 `json:"rtt_ms"`
}

type Scorecard struct {
	GradeColor string   `json:"grade_color"`
	Grade      string   `json:"grade"`
	TotalScore float64  `json:"total_score"`
	WANScore   float64  `json:"wan_score"`
	DNSScore   float64  `json:"dns_score"`
	LANScore   float64  `json:"lan_score"`
	SecScore   float64  `json:"sec_score"`
	Deductions []string `json:"deductions"`
}

func RunSiteAudit(target string, subnet string, isDemo bool) (*AuditResult, error) {
	if strings.TrimSpace(target) == "" {
		target = "1.1.1.1"
	}
	startTime := time.Now()
	var (
		wanStats   WANStats
		dnsStats   DNSStats
		lanStats   LANStats
		secStats   SecStats
		lanDevices []Device
	)

	if isDemo {
		wanStats = WANStats{
			OK:        true,
			TargetIP:  "1.1.1.1",
			TotalHops: 7,
			LossPct:   0.0,
			MinRTTMs:  9.5,
			AvgRTTMs:  18.2,
			MaxRTTMs:  26.0,
		}
		dnsStats = DNSStats{
			OK: true,
			Results: []DNSResult{
				{Provider: "Cloudflare Primary", IP: "1.1.1.1", AvgMs: 12.0, Status: "OK"},
				{Provider: "Google Primary", IP: "8.8.8.8", AvgMs: 16.5, Status: "OK"},
			},
			FastestResolver: "Cloudflare Primary (1.1.1.1)",
			FastestRTTMs:    12.0,
		}
		lanStats = LANStats{
			OK:           true,
			Subnet:       "192.168.1.0/24",
			GatewayIP:    "192.168.1.1",
			ActiveHosts:  8,
			GatewayRTTMs: 0.8,
		}
		lanDevices = []Device{
			{IP: "192.168.1.1", Hostname: "gateway.lan", Vendor: "MikroTik", Role: "Gateway / Router", RTTMs: 0.8},
			{IP: "192.168.1.10", Hostname: "server.lan", Vendor: "Linux", Role: "Linux / Network Appliance", RTTMs: 1.2},
		}
	} else {
		// Real Telemetry Collection — run DNS, WAN MTR, and LAN Subnet Scan concurrently
		var wg sync.WaitGroup
		wg.Add(3)

		// 1. DNS Benchmark
		go func() {
			defer wg.Done()
			detectedResolvers, err := dns.DetectConfiguredDNSServers()
			if err != nil {
				dnsStats.Error = err.Error()
				return
			}
			if len(detectedResolvers) == 0 {
				dnsStats.Error = "no DNS resolvers detected"
				return
			}
			benchRes, errBench := dns.BenchmarkDNS("google.com", "A", detectedResolvers, 2, false)
			if errBench != nil {
				dnsStats.Error = errBench.Error()
				return
			}
			for _, r := range benchRes {
				dnsStats.Results = append(dnsStats.Results, DNSResult{
					Provider: r.Provider,
					IP:       r.ServerIP,
					AvgMs:    r.LatencyMS,
					Status:   r.Status,
				})
				if r.Status == "OK" && !dnsStats.OK {
					dnsStats.OK = true
					dnsStats.FastestResolver = fmt.Sprintf("%s (%s)", r.Provider, r.ServerIP)
					dnsStats.FastestRTTMs = r.LatencyMS
				}
			}
			if !dnsStats.OK {
				dnsStats.Error = "all DNS resolvers failed to respond"
			}
		}()

		// 2. WAN & Hop Telemetry via MTR
		go func() {
			defer wg.Done()
			mtrTarget := target
			if mtrTarget == "" {
				mtrTarget = "1.1.1.1"
			}
			wanStats.TargetIP = mtrTarget
			mtrRes, errMTR := mtr.RunMTRCycle(mtrTarget, 2)
			if errMTR != nil {
				wanStats.Error = errMTR.Error()
				return
			}
			if mtrRes == nil || len(mtrRes.Report.Hubs) == 0 {
				wanStats.Error = "MTR returned no hops"
				return
			}
			hubs := mtrRes.Report.Hubs
			dest := hubs[len(hubs)-1]
			wanStats = WANStats{
				OK:        true,
				TargetIP:  mtrTarget,
				TotalHops: len(hubs),
				LossPct:   dest.LossPct,
				MinRTTMs:  dest.Best,
				AvgRTTMs:  dest.Avg,
				MaxRTTMs:  dest.Wrst,
			}
		}()

		// 3. LAN Subnet Scan
		go func() {
			defer wg.Done()
			scanSubnet := subnet
			if scanSubnet == "" {
				scanSubnet = scanner.DetectLocalSubnetCIDR()
			}
			lanStats.Subnet = scanSubnet
			lanStats.GatewayIP = netutil.DetectDefaultGateway()

			subScanner := scanner.NewSubnetScanner(40)
			rawDevs, errScan := subScanner.ScanSubnet(scanSubnet)
			if errScan != nil {
				lanStats.Error = errScan.Error()
				return
			}
			lanStats.OK = true
			lanStats.ActiveHosts = len(rawDevs)
			for _, d := range rawDevs {
				lanDevices = append(lanDevices, Device{
					IP:       d.IP,
					Hostname: d.Hostname,
					Vendor:   d.Vendor,
					Role:     d.Role,
					RTTMs:    d.RTTMs,
				})
				if lanStats.GatewayIP != "" && d.IP == lanStats.GatewayIP {
					lanStats.GatewayRTTMs = d.RTTMs
				}
				isGW := (lanStats.GatewayIP != "" && d.IP == lanStats.GatewayIP) ||
					strings.HasSuffix(d.IP, ".1") || strings.HasSuffix(d.IP, ".254")
				for _, s := range d.Services {
					if s.Port == 23 {
						secStats.TelnetCount++
					}
					if s.Port == 3389 {
						secStats.ExposedRDP++
					}
					if s.Port == 445 {
						secStats.ExposedSMB++
					}
					if s.Port == 80 && isGW {
						secStats.HTTPGW = true
					}
				}
			}
		}()

		wg.Wait()
	}

	scorecard := CalculateScorecard(wanStats, dnsStats, lanStats, secStats)

	return &AuditResult{
		Date:       time.Now().Format("2006-01-02 15:04:05"),
		ElapsedSec: time.Since(startTime).Seconds(),
		Target:     target,
		WANStats:   wanStats,
		DNSStats:   dnsStats,
		LANStats:   lanStats,
		SecStats:   secStats,
		LANDevices: lanDevices,
		Scorecard:  scorecard,
	}, nil
}

func CalculateScorecard(wan WANStats, dns DNSStats, lan LANStats, sec SecStats) Scorecard {
	wanScore := 30.0
	dnsScore := 25.0
	lanScore := 20.0
	secScore := 25.0
	var deductions []string

	// WAN deductions
	if !wan.OK {
		wanScore = 0.0
		deductions = append(deductions, "WAN connectivity / MTR trace failed (-30.0 pts)")
	} else {
		if wan.LossPct > 0.0 {
			deduct := wan.LossPct * 3.0
			wanScore -= deduct
			deductions = append(deductions, fmt.Sprintf("WAN Packet Loss (-%.1f pts)", deduct))
		}
		if wan.AvgRTTMs > 80.0 {
			wanScore -= 5.0
			deductions = append(deductions, "Elevated WAN RTT latency (-5.0 pts)")
		}
	}

	// DNS deductions
	if !dns.OK {
		dnsScore = 0.0
		deductions = append(deductions, "DNS resolution benchmark failed (-25.0 pts)")
	} else if dns.FastestRTTMs > 40.0 {
		deduct := (dns.FastestRTTMs - 40.0) * 0.4
		dnsScore -= deduct
		deductions = append(deductions, fmt.Sprintf("Slow DNS response time (-%.1f pts)", deduct))
	}

	// LAN deductions
	if !lan.OK {
		lanScore = 0.0
		deductions = append(deductions, "LAN subnet scan failed (-20.0 pts)")
	} else if lan.GatewayRTTMs > 15.0 {
		lanScore -= 5.0
		deductions = append(deductions, fmt.Sprintf("Elevated local gateway RTT (%.1fms) (-5.0 pts)", lan.GatewayRTTMs))
	}

	// Security deductions
	if sec.TelnetCount > 0 {
		deduct := float64(sec.TelnetCount) * 8.0
		secScore -= deduct
		deductions = append(deductions, fmt.Sprintf("Clear-text Telnet exposed on %d LAN host(s) (-%.1f pts)", sec.TelnetCount, deduct))
	}
	if sec.ExposedRDP > 0 {
		deduct := float64(sec.ExposedRDP) * 6.0
		secScore -= deduct
		deductions = append(deductions, fmt.Sprintf("Exposed Remote Desktop (RDP) on %d LAN host(s) (-%.1f pts)", sec.ExposedRDP, deduct))
	}
	if sec.ExposedSMB > 0 {
		deduct := math.Min(float64(sec.ExposedSMB)*2.0, 6.0)
		secScore -= deduct
		deductions = append(deductions, fmt.Sprintf("Exposed SMB file sharing (port 445) on %d LAN host(s) (-%.1f pts)", sec.ExposedSMB, deduct))
	}
	if sec.HTTPGW {
		secScore -= 4.0
		deductions = append(deductions, "Gateway admin console accessible over unencrypted HTTP (-4.0 pts)")
	}

	if wanScore < 0 {
		wanScore = 0
	}
	if dnsScore < 0 {
		dnsScore = 0
	}
	if lanScore < 0 {
		lanScore = 0
	}
	if secScore < 0 {
		secScore = 0
	}

	total := wanScore + dnsScore + lanScore + secScore
	grade := "A"
	gradeColor := "green"

	switch {
	case total >= 90:
		grade = "A+"
		gradeColor = "green"
	case total >= 80:
		grade = "A"
		gradeColor = "green"
	case total >= 70:
		grade = "B"
		gradeColor = "cyan"
	case total >= 60:
		grade = "C"
		gradeColor = "yellow"
	case total >= 50:
		grade = "D"
		gradeColor = "yellow"
	default:
		grade = "F"
		gradeColor = "red"
	}

	return Scorecard{
		GradeColor: gradeColor,
		Grade:      grade,
		TotalScore: total,
		WANScore:   wanScore,
		DNSScore:   dnsScore,
		LANScore:   lanScore,
		SecScore:   secScore,
		Deductions: deductions,
	}
}

func ExportSiteAuditMarkdown(result *AuditResult, outPath string) error {
	lines := []string{
		"# NetPulse Unified Site Audit & Executive Scorecard",
		"",
		fmt.Sprintf("- **Audit Date:** `%s`", result.Date),
		fmt.Sprintf("- **Execution Time:** `%.2fs`", result.ElapsedSec),
		fmt.Sprintf("- **Executive Health Grade:** **%s** (`%.1f / 100`)", result.Scorecard.Grade, result.Scorecard.TotalScore),
		"",
		"## Scorecard Breakdown",
		"",
		"| Assessment Category | Category Score | Max Points | Posture Status |",
		"|:---|:---:|:---:|:---:|",
		fmt.Sprintf("| WAN Connectivity & Path | **%.1f** | 30.0 | %s |", result.Scorecard.WANScore, statusLabel(result.Scorecard.WANScore, 30.0)),
		fmt.Sprintf("| DNS Performance & Speed | **%.1f** | 25.0 | %s |", result.Scorecard.DNSScore, statusLabel(result.Scorecard.DNSScore, 25.0)),
		fmt.Sprintf("| LAN Topology & Hosts | **%.1f** | 20.0 | %s |", result.Scorecard.LANScore, statusLabel(result.Scorecard.LANScore, 20.0)),
		fmt.Sprintf("| Network Security Posture | **%.1f** | 25.0 | %s |", result.Scorecard.SecScore, statusLabel(result.Scorecard.SecScore, 25.0)),
		"",
	}

	if len(result.Scorecard.Deductions) > 0 {
		lines = append(lines, "### Identified Network Risks & Deductions", "")
		for _, d := range result.Scorecard.Deductions {
			lines = append(lines, fmt.Sprintf("- ⚠️ %s", d))
		}
		lines = append(lines, "")
	}

	lines = append(lines, "## Discovered LAN Equipment", "")
	lines = append(lines, "| IP Address | Hostname | Role | Vendor | Latency |")
	lines = append(lines, "|:---|:---|:---|:---|:---:|")
	for _, d := range result.LANDevices {
		lines = append(lines, fmt.Sprintf("| `%s` | %s | %s | %s | %.1fms |",
			d.IP, d.Hostname, d.Role, d.Vendor, d.RTTMs))
	}

	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(outPath, []byte(strings.Join(lines, "\n")), 0o644)
}

func statusLabel(score, max float64) string {
	pct := score / max
	if pct >= 0.85 {
		return "Optimal"
	} else if pct >= 0.70 {
		return "Acceptable"
	}
	return "Action Recommended"
}
