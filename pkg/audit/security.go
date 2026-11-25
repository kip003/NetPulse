package audit

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"netpulse/internal/termui"
	"netpulse/pkg/scanner"
)

// ANSI Colors
const (
	C_RESET   = "\033[0m"
	C_BOLD    = "\033[1m"
	C_DIM     = "\033[2m"
	C_GREEN   = "\033[32m"
	C_YELLOW  = "\033[33m"
	C_RED     = "\033[31m"
	C_CYAN    = "\033[36m"
	C_BLUE    = "\033[34m"
	C_MAGENTA = "\033[35m"
)

// Service defines a security-relevant TCP service port and risk metadata.
type Service struct {
	Port    int
	Proto   string
	Service string
	Risk    string
	Desc    string
}

var AuditServices = []Service{
	{23, "TCP", "Telnet", "HIGH", "Insecure unencrypted remote shell (clear-text passwords)"},
	{21, "TCP", "FTP", "HIGH", "Insecure clear-text file transfer protocol"},
	{3389, "TCP", "RDP", "HIGH", "Exposed Windows Remote Desktop (major ransomware attack vector)"},
	{5900, "TCP", "VNC", "HIGH", "Exposed graphical remote desktop (often weak or no authentication)"},
	{6379, "TCP", "Redis", "HIGH", "In-memory database (frequently unauthenticated by default)"},
	{27017, "TCP", "MongoDB", "HIGH", "NoSQL database (frequently exposed without authentication)"},
	{445, "TCP", "SMB", "MEDIUM", "Windows File Sharing / Netlogon (lateral movement & pass-the-hash risk)"},
	{139, "TCP", "NetBIOS-SSN", "MEDIUM", "Legacy SMB over NetBIOS session"},
	{2049, "TCP", "NFS", "MEDIUM", "Network File System (often exports shares without client auth)"},
	{3306, "TCP", "MySQL", "MEDIUM", "Database service accessible over LAN"},
	{5432, "TCP", "PostgreSQL", "MEDIUM", "Database service accessible over LAN"},
	{554, "TCP", "RTSP", "MEDIUM", "Real-Time Streaming Protocol (IP camera stream exposure)"},
	{80, "TCP", "HTTP", "MEDIUM", "Unencrypted Web Management console (HTTP clear-text admin)"},
	{8080, "TCP", "Alt-HTTP", "MEDIUM", "Secondary web service or development server"},
	{22, "TCP", "SSH", "LOW", "Encrypted Secure Shell (verify strong passwords/keys)"},
	{443, "TCP", "HTTPS", "LOW", "Encrypted Web Management console"},
}

var BannerPorts = map[int]struct{}{
	21:   {},
	22:   {},
	23:   {},
	80:   {},
	554:  {},
	3306: {},
	5900: {},
	8080: {},
}

type Banner struct {
	IP     string
	Port   int
	Banner string
}

type Finding struct {
	Port      int     `json:"port"`
	Proto     string  `json:"proto"`
	Service   string  `json:"service"`
	Risk      string  `json:"risk"`
	Desc      string  `json:"desc"`
	LatencyMs float64 `json:"latency_ms"`
	Banner    string  `json:"banner,omitempty"`
}

type DeviceResult struct {
	IP       string    `json:"ip"`
	Hostname string    `json:"hostname"`
	Findings []Finding `json:"findings"`
}

func readServiceBanner(conn net.Conn, ip string, port int, timeout time.Duration) string {
	if _, ok := BannerPorts[port]; !ok {
		return ""
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	switch port {
	case 80, 8080:
		if _, err := conn.Write([]byte("HEAD / HTTP/1.0\r\nHost: " + ip + "\r\n\r\n")); err != nil {
			return ""
		}
	case 554:
		if _, err := conn.Write([]byte("OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n")); err != nil {
			return ""
		}
	}

	buffer := make([]byte, 512)
	n, err := conn.Read(buffer)
	if err != nil || n == 0 {
		return ""
	}

	rawText := string(buffer[:n])
	var banner string
	switch port {
	case 80, 8080:
		for _, line := range strings.Split(rawText, "\n") {
			if strings.HasPrefix(strings.ToLower(line), "server:") {
				banner = strings.TrimSpace(line[len("server:"):])
				break
			}
		}
	case 21, 22:
		banner = strings.TrimSpace(strings.Split(rawText, "\n")[0])
	default:
		banner = strings.TrimSpace(strings.Split(rawText, "\n")[0])
		if len(banner) > 40 {
			banner = termui.Truncate(banner, 40)
		}
	}

	return banner
}

// ProbeHostSecurity probes a single host across AuditServices concurrently,
// reusing each open TCP connection for lightweight service banner extraction.
func ProbeHostSecurity(ip string, timeout time.Duration) ([]Finding, error) {
	return probeHostSecurityWithSem(ip, timeout, nil)
}

func probeHostSecurityWithSem(ip string, timeout time.Duration, dialSem chan struct{}) ([]Finding, error) {
	if timeout <= 0 {
		timeout = 600 * time.Millisecond
	}
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		findings []Finding
	)

	for _, svc := range AuditServices {
		wg.Add(1)
		go func(service Service) {
			defer wg.Done()
			if dialSem != nil {
				dialSem <- struct{}{}
				defer func() { <-dialSem }()
			}

			t0 := time.Now()
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, fmt.Sprintf("%d", service.Port)), timeout)
			if err != nil {
				return
			}
			latency := float64(time.Since(t0).Microseconds()) / 1000.0
			banner := readServiceBanner(conn, ip, service.Port, timeout)
			_ = conn.Close()

			mu.Lock()
			findings = append(findings, Finding{
				Port:      service.Port,
				Proto:     service.Proto,
				Service:   service.Service,
				Risk:      service.Risk,
				Desc:      service.Desc,
				LatencyMs: latency,
				Banner:    banner,
			})
			mu.Unlock()
		}(svc)
	}
	wg.Wait()

	sort.Slice(findings, func(i, j int) bool {
		return findings[i].Port < findings[j].Port
	})

	return findings, nil
}

func getHostname(ip string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ip
	}
	clean := strings.TrimSuffix(strings.TrimSpace(names[0]), ".")
	if clean == "" {
		return ip
	}
	return clean
}

// AuditSubnet scans an IPv4 CIDR subnet (capped at scanner.MaxScanHosts) for exposed client security risks.
func AuditSubnet(subnetStr string, maxThreads int) (map[string]DeviceResult, error) {
	parsedIP, ipNet, err := net.ParseCIDR(subnetStr)
	if err != nil {
		return nil, fmt.Errorf("invalid subnet specification '%s': %w", subnetStr, err)
	}
	if parsedIP.To4() == nil {
		return nil, fmt.Errorf("IPv6 subnet security audits are not supported (%s); please provide an IPv4 CIDR", subnetStr)
	}

	ones, bits := ipNet.Mask.Size()
	if bits != 32 {
		return nil, fmt.Errorf("invalid IPv4 subnet mask in '%s'", subnetStr)
	}
	hostCount := uint64(1) << uint(bits-ones)
	if ones < 31 && hostCount > 2 {
		hostCount -= 2
	}
	if hostCount > scanner.MaxScanHosts {
		return nil, fmt.Errorf("subnet '%s' contains %d hosts, exceeding the safety limit of %d hosts (use /20 or smaller)", subnetStr, hostCount, scanner.MaxScanHosts)
	}

	if maxThreads <= 0 {
		maxThreads = 40
	}

	ip4Net := ipNet.IP.To4()
	baseIP := make(net.IP, 4)
	copy(baseIP, ip4Net.Mask(ipNet.Mask))
	broadcast := make(net.IP, 4)
	for i := 0; i < 4; i++ {
		broadcast[i] = baseIP[i] | ^ipNet.Mask[i]
	}

	targetIPs := make([]string, 0, hostCount)
	if ones == 32 {
		targetIPs = append(targetIPs, ip4Net.String())
	} else if ones == 31 {
		targetIPs = append(targetIPs, baseIP.String(), broadcast.String())
	} else {
		curr := make(net.IP, 4)
		copy(curr, baseIP)
		for {
			incIP(curr)
			if curr.Equal(broadcast) {
				break
			}
			targetIPs = append(targetIPs, curr.String())
		}
	}

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results = make(map[string]DeviceResult)
		ips     = make(chan string, len(targetIPs))
		dialSem = make(chan struct{}, 160)
	)
	for _, tip := range targetIPs {
		ips <- tip
	}
	close(ips)

	workers := maxThreads
	if workers > len(targetIPs) {
		workers = len(targetIPs)
	}
	if workers < 1 {
		workers = 1
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ipStr := range ips {
				findings, err := probeHostSecurityWithSem(ipStr, 600*time.Millisecond, dialSem)
				if err != nil || len(findings) == 0 {
					continue
				}
				host := getHostname(ipStr)
				mu.Lock()
				results[ipStr] = DeviceResult{
					IP:       ipStr,
					Hostname: host,
					Findings: findings,
				}
				mu.Unlock()
			}
		}()
	}

	wg.Wait()
	return results, nil
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

// DisplaySecurityScorecard renders a formatted risk report for discovered host exposures.
func DisplaySecurityScorecard(deviceResults map[string]DeviceResult) {
	if len(deviceResults) == 0 {
		fmt.Printf("\n%s✓ No exposed client services or high-risk ports detected on scanned targets.%s\n\n", C_GREEN, C_RESET)
		return
	}

	ips := make([]string, 0, len(deviceResults))
	for ip := range deviceResults {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool {
		return compareIPv4Strings(ips[i], ips[j])
	})

	fmt.Printf("\n%sDiscovered %d Active Device(s) with Exposed Services:%s\n\n", C_BOLD, len(deviceResults), C_RESET)

	for _, ip := range ips {
		res := deviceResults[ip]
		hostname := res.Hostname
		if hostname == "" {
			hostname = ip
		}
		hostLabel := ip
		if hostname != ip {
			hostLabel = fmt.Sprintf("%s (%s)", ip, hostname)
		}

		hasHigh := false
		hasMed := false
		for _, f := range res.Findings {
			if f.Risk == "HIGH" {
				hasHigh = true
			} else if f.Risk == "MEDIUM" {
				hasMed = true
			}
		}

		var riskBadge string
		if hasHigh {
			riskBadge = fmt.Sprintf("%s%s[ 🚨 HIGH RISK EXPOSURE ]%s", C_RED, C_BOLD, C_RESET)
		} else if hasMed {
			riskBadge = fmt.Sprintf("%s%s[ ⚠️ MEDIUM CONCERN ]%s", C_YELLOW, C_BOLD, C_RESET)
		} else {
			riskBadge = fmt.Sprintf("%s%s[ ℹ️ STANDARD SERVICES ]%s", C_GREEN, C_BOLD, C_RESET)
		}

		fmt.Printf("┌─ %s%s%s%s %s\n", C_BOLD, C_CYAN, hostLabel, C_RESET, riskBadge)
		fmt.Println("│  Port       Service      Risk     Details & Security Concern")
		fmt.Println("├─────────────────────────────────────────────────────────────────────────────")

		for _, f := range res.Findings {
			p := fmt.Sprintf("%d/%s", f.Port, f.Proto)
			banner := ""
			if f.Banner != "" {
				banner = fmt.Sprintf(" %s[%s]%s", C_DIM, f.Banner, C_RESET)
			}

			var riskStr string
			switch f.Risk {
			case "HIGH":
				riskStr = fmt.Sprintf("%s%s%-6s%s", C_RED, C_BOLD, f.Risk, C_RESET)
			case "MEDIUM":
				riskStr = fmt.Sprintf("%s%-6s%s", C_YELLOW, f.Risk, C_RESET)
			default:
				riskStr = fmt.Sprintf("%s%-6s%s", C_GREEN, f.Risk, C_RESET)
			}

			fmt.Printf("│  %-10s %-12s %s  %s%s\n", p, f.Service, riskStr, f.Desc, banner)
		}
		fmt.Println("└─────────────────────────────────────────────────────────────────────────────")
		fmt.Println()
	}
}

func compareIPv4Strings(a, b string) bool {
	ipA := net.ParseIP(a).To4()
	ipB := net.ParseIP(b).To4()
	if ipA != nil && ipB != nil {
		for k := 0; k < 4; k++ {
			if ipA[k] != ipB[k] {
				return ipA[k] < ipB[k]
			}
		}
		return false
	}
	return a < b
}

// RunSecuritySimulation displays a simulated client security audit scorecard.
func RunSecuritySimulation() {
	fmt.Printf("\n%s%s❖ NetPulse Client Security Audit (Demonstration Simulation)%s\n", C_BOLD, C_CYAN, C_RESET)
	fmt.Printf("%sSimulating common client device exposures found on corporate and home networks%s\n", C_DIM, C_RESET)

	mockDevices := map[string]DeviceResult{
		"192.168.1.45": {
			IP:       "192.168.1.45",
			Hostname: "ws-accounting-04.lan",
			Findings: []Finding{
				{Port: 445, Proto: "TCP", Service: "SMB", Risk: "MEDIUM", Desc: "Windows File Sharing / Netlogon (lateral movement & pass-the-hash risk)", Banner: "Windows 11 Pro 23H2"},
				{Port: 3389, Proto: "TCP", Service: "RDP", Risk: "HIGH", Desc: "Exposed Windows Remote Desktop (major ransomware attack vector)"},
			},
		},
		"192.168.1.92": {
			IP:       "192.168.1.92",
			Hostname: "nas-backup-01.lan",
			Findings: []Finding{
				{Port: 80, Proto: "TCP", Service: "HTTP", Risk: "MEDIUM", Desc: "Unencrypted Web Management console (HTTP clear-text admin)", Banner: "nginx/1.20 (Synology DSM)"},
				{Port: 443, Proto: "TCP", Service: "HTTPS", Risk: "LOW", Desc: "Encrypted Web Management console", Banner: "Synology DiskStation"},
				{Port: 445, Proto: "TCP", Service: "SMB", Risk: "MEDIUM", Desc: "Windows File Sharing / Netlogon (lateral movement & pass-the-hash risk)", Banner: "Samba 4.15"},
				{Port: 2049, Proto: "TCP", Service: "NFS", Risk: "MEDIUM", Desc: "Network File System (often exports shares without client auth)", Banner: "NFSv4"},
			},
		},
		"192.168.1.105": {
			IP:       "192.168.1.105",
			Hostname: "cam-lobby-01.lan",
			Findings: []Finding{
				{Port: 23, Proto: "TCP", Service: "Telnet", Risk: "HIGH", Desc: "Insecure unencrypted remote shell (clear-text passwords)", Banner: "BusyBox v1.22.1"},
				{Port: 80, Proto: "TCP", Service: "HTTP", Risk: "MEDIUM", Desc: "Unencrypted Web Management console (HTTP clear-text admin)", Banner: "Boa/0.94.14rc21"},
				{Port: 554, Proto: "TCP", Service: "RTSP", Risk: "MEDIUM", Desc: "Real-Time Streaming Protocol (IP camera stream exposure)", Banner: "H.264 IP Camera Feed"},
			},
		},
		"192.168.1.150": {
			IP:       "192.168.1.150",
			Hostname: "app-dev-01.lan",
			Findings: []Finding{
				{Port: 22, Proto: "TCP", Service: "SSH", Risk: "LOW", Desc: "Encrypted Secure Shell (verify strong passwords/keys)", Banner: "OpenSSH_9.6p1 Ubuntu"},
				{Port: 5432, Proto: "TCP", Service: "PostgreSQL", Risk: "MEDIUM", Desc: "Database service accessible over LAN", Banner: "PostgreSQL 16.1"},
				{Port: 6379, Proto: "TCP", Service: "Redis", Risk: "HIGH", Desc: "In-memory database (frequently unauthenticated by default)", Banner: "Redis 7.0"},
			},
		},
	}

	DisplaySecurityScorecard(mockDevices)
}
