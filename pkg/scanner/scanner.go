package scanner

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"netpulse/internal/termui"
)

const (
	C_BOLD    = "\033[1m"
	C_RESET   = "\033[0m"
	C_CYAN    = "\033[36m"
	C_MAGENTA = "\033[35m"
	C_GREEN   = "\033[32m"
	C_RED     = "\033[31m"
	C_DIM     = "\033[2m"
	C_YELLOW  = "\033[33m"
)

type Device struct {
	IP              string    `json:"ip"`
	Hostname        string    `json:"hostname"`
	MACAddress      string    `json:"mac_address"`
	Vendor          string    `json:"vendor"`
	Role            string    `json:"role"`
	RTTMs           float64   `json:"rtt_ms"`
	LivenessTrigger string    `json:"liveness_trigger"`
	RiskRating      string    `json:"risk_rating"`
	Services        []Service `json:"services"`
}

type Service struct {
	Port       int    `json:"port"`
	Proto      string `json:"proto"`
	Service    string `json:"service"`
	Risk       string `json:"risk"`
	Desc       string `json:"desc"`
	Mitigation string `json:"mitigation"`
	Banner     string `json:"banner,omitempty"`
}

type SubnetScanner struct {
	maxThreads int
}

func NewSubnetScanner(maxThreads int) *SubnetScanner {
	if maxThreads <= 0 {
		maxThreads = 50
	}
	return &SubnetScanner{maxThreads: maxThreads}
}

// readARPTable delegates to ReadSystemARPTable to map IP -> MAC across /proc/net/arp, OS neighbor tables, and local interfaces.
func readARPTable() map[string]string {
	return ReadSystemARPTable()
}

type rawProbeResult struct {
	ipStr        string
	openServices []Service
	minRTT       float64
	alive        bool
	trigger      string
}

const (
	// MaxScanHosts caps CIDR expansion to prevent accidental OOM/hang on /8 or IPv6 subnets.
	MaxScanHosts = 4096
)

func (s *SubnetScanner) ScanSubnet(subnet string) ([]Device, error) {
	parsedIP, ipnet, err := net.ParseCIDR(subnet)
	if err != nil {
		return nil, fmt.Errorf("invalid subnet CIDR '%s': %w", subnet, err)
	}
	if parsedIP.To4() == nil {
		return nil, fmt.Errorf("IPv6 subnet scanning is not supported (%s); please provide an IPv4 CIDR (e.g. 192.168.1.0/24)", subnet)
	}

	ones, bits := ipnet.Mask.Size()
	if bits != 32 {
		return nil, fmt.Errorf("invalid IPv4 subnet mask in '%s'", subnet)
	}
	hostCount := uint64(1) << uint(bits-ones)
	if ones < 31 && hostCount > 2 {
		hostCount -= 2 // exclude network & broadcast
	}
	if hostCount > MaxScanHosts {
		return nil, fmt.Errorf("subnet '%s' contains %d hosts, exceeding the safety limit of %d hosts (use /20 or smaller)", subnet, hostCount, MaxScanHosts)
	}

	arpCache := readARPTable()

	// Compute start and broadcast addresses
	ip4Net := ipnet.IP.To4()
	ip := make(net.IP, 4)
	copy(ip, ip4Net.Mask(ipnet.Mask))

	broadcast := make(net.IP, 4)
	for i := 0; i < 4; i++ {
		broadcast[i] = ip[i] | ^ipnet.Mask[i]
	}

	// Collect IPs to scan
	targetIPs := make([]string, 0, hostCount)
	if ones == 32 {
		targetIPs = append(targetIPs, ip4Net.String())
	} else if ones == 31 {
		targetIPs = append(targetIPs, ip.String(), broadcast.String())
	} else {
		curr := make(net.IP, 4)
		copy(curr, ip)
		for {
			incIP(curr)
			if curr.Equal(broadcast) {
				break
			}
			targetIPs = append(targetIPs, curr.String())
		}
	}

	// Phase 1: Probe TCP/UDP services across all target IPs (which also triggers kernel ARP resolution on local LAN)
	dialLimit := s.maxThreads * 4
	if dialLimit > 160 {
		dialLimit = 160
	}
	if dialLimit < 16 {
		dialLimit = 16
	}
	var (
		mu         sync.Mutex
		rawResults = make(map[string]*rawProbeResult, len(targetIPs))
		wg         sync.WaitGroup
		sem        = make(chan struct{}, s.maxThreads)
		dialSem    = make(chan struct{}, dialLimit)
	)

	for _, targetIP := range targetIPs {
		sem <- struct{}{}
		wg.Add(1)

		go func(ipStr string) {
			defer wg.Done()
			defer func() { <-sem }()

			res := s.probePortsConcurrent(ipStr, dialSem)
			mu.Lock()
			rawResults[ipStr] = res
			mu.Unlock()
		}(targetIP)
	}
	wg.Wait()

	// Phase 2: Refresh system ARP table now that kernel neighbor discovery has completed
	freshARP := readARPTable()
	for k, v := range freshARP {
		arpCache[k] = v
	}
	localIfaces := GetLocalInterfaceMap()

	// Phase 3: Finalize live devices with multi-protocol hostname resolution and IEEE OUI fallback
	var devices []Device
	for _, targetIP := range targetIPs {
		res := rawResults[targetIP]
		mac := arpCache[targetIP]
		if !res.alive && mac == "" {
			continue
		}

		sem <- struct{}{}
		wg.Add(1)
		go func(ipStr string, r *rawProbeResult, arpMac string) {
			defer wg.Done()
			defer func() { <-sem }()

			dev := s.finalizeDevice(ipStr, r, arpMac, localIfaces)
			if dev != nil {
				mu.Lock()
				devices = append(devices, *dev)
				mu.Unlock()
			}
		}(targetIP, res, mac)
	}

	wg.Wait()

	sort.Slice(devices, func(i, j int) bool {
		return compareIPStrings(devices[i].IP, devices[j].IP)
	})
	return devices, nil
}

func compareIPStrings(a, b string) bool {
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

type probePortDef struct {
	port    int
	proto   string
	service string
	risk    string
	desc    string
	mitig   string
}

var commonProbePorts = []probePortDef{
	{22, "TCP", "SSH", "LOW", "Encrypted Remote Administration", "Ensure strong key auth or disable password logins"},
	{23, "TCP", "Telnet", "HIGH", "Insecure Unencrypted Remote Shell", "Disable Telnet immediately and migrate to SSH"},
	{53, "UDP", "DNS", "LOW", "Domain Name System", "Ensure query recursion is restricted to LAN clients"},
	{80, "TCP", "HTTP", "MEDIUM", "Clear-Text Web Service", "Migrate administration consoles to HTTPS (port 443)"},
	{135, "TCP", "MSRPC", "MEDIUM", "Microsoft RPC Endpoint Mapper", "Block at network perimeter; restrict lateral RPC"},
	{139, "TCP", "NetBIOS", "MEDIUM", "NetBIOS Session Service", "Disable legacy NetBIOS over TCP/IP if SMB2/3 is active"},
	{443, "TCP", "HTTPS", "LOW", "Encrypted Web Management", "Verify valid SSL certificates & modern TLS ciphers"},
	{445, "TCP", "SMB", "MEDIUM", "Direct Host File Sharing / Netlogon", "Enforce SMB3 signing, disable SMBv1"},
	{3389, "TCP", "RDP", "HIGH", "Exposed Remote Desktop Protocol", "Enforce MFA/NLA, never expose directly outside LAN"},
	{8080, "TCP", "HTTP-Alt", "MEDIUM", "Alternative Web Application Console", "Ensure authentication is enforced on alt ports"},
	{8443, "TCP", "HTTPS-Alt", "LOW", "Alternative HTTPS Console", "Verify authentication credentials and TLS posture"},
}

func (s *SubnetScanner) probePorts(ipStr string) *rawProbeResult {
	return s.probePortsConcurrent(ipStr, nil)
}

func (s *SubnetScanner) probePortsConcurrent(ipStr string, dialSem chan struct{}) *rawProbeResult {
	var (
		mu           sync.Mutex
		openServices []Service
		minRTT       = 9999.0
		alive        = false
		trigger      = ""
		wg           sync.WaitGroup
	)

	// Quick concurrent check of common ports (350ms timeout)
	timeout := 350 * time.Millisecond
	for _, p := range commonProbePorts {
		wg.Add(1)
		go func(pd probePortDef) {
			defer wg.Done()
			if dialSem != nil {
				dialSem <- struct{}{}
				defer func() { <-dialSem }()
			}

			addr := net.JoinHostPort(ipStr, fmt.Sprintf("%d", pd.port))
			t0 := time.Now()
			var conn net.Conn
			var err error

			if pd.proto == "TCP" {
				conn, err = net.DialTimeout("tcp", addr, timeout)
			} else {
				// For UDP DNS, write basic query
				conn, err = net.DialTimeout("udp", addr, timeout)
				if err == nil {
					_ = conn.SetDeadline(time.Now().Add(timeout))
					_, _ = conn.Write([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01})
					buf := make([]byte, 64)
					_, err = conn.Read(buf)
					if err != nil {
						_ = conn.Close()
					}
				}
			}

			if err == nil {
				rtt := float64(time.Since(t0).Microseconds()) / 1000.0
				_ = conn.Close()
				mu.Lock()
				alive = true
				if rtt < minRTT {
					minRTT = rtt
				}
				if trigger == "" {
					trigger = fmt.Sprintf("%s:%d", pd.proto, pd.port)
				}
				openServices = append(openServices, Service{
					Port:       pd.port,
					Proto:      pd.proto,
					Service:    pd.service,
					Risk:       pd.risk,
					Desc:       pd.desc,
					Mitigation: pd.mitig,
				})
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()

	sort.Slice(openServices, func(i, j int) bool {
		return openServices[i].Port < openServices[j].Port
	})

	return &rawProbeResult{
		ipStr:        ipStr,
		openServices: openServices,
		minRTT:       minRTT,
		alive:        alive,
		trigger:      trigger,
	}
}

func (s *SubnetScanner) finalizeDevice(ipStr string, r *rawProbeResult, arpMac string, localIfaces map[string]string) *Device {
	alive := r.alive
	trigger := r.trigger
	minRTT := r.minRTT
	openServices := r.openServices

	// If no ports responded but host is present in local ARP table, it's alive!
	if !alive && arpMac != "" {
		alive = true
		trigger = "ARP"
		minRTT = 0.5
	}

	if !alive {
		return nil
	}

	// Resolve hostname, MAC, OUI Vendor, and Role (falls back to OUI device identification when hostname fails)
	hostname, resolvedMAC, vendor, role := ResolveHostIdentityWithLocalIfaces(ipStr, arpMac, openServices, localIfaces)

	// Risk Rating
	riskRating := "LOW"
	for _, s := range openServices {
		if s.Risk == "HIGH" {
			riskRating = "HIGH"
			break
		} else if s.Risk == "MEDIUM" && riskRating != "HIGH" {
			riskRating = "MEDIUM"
		}
	}

	mac := resolvedMAC
	if mac == "" {
		mac = "Local/Direct"
	}

	if minRTT > 9000 {
		minRTT = 1.0
	}

	return &Device{
		IP:              ipStr,
		Hostname:        hostname,
		MACAddress:      mac,
		Vendor:          vendor,
		Role:            role,
		RTTMs:           minRTT,
		LivenessTrigger: trigger,
		RiskRating:      riskRating,
		Services:        openServices,
	}
}

func (s *SubnetScanner) probeHost(ipStr string, arpMac string) *Device {
	res := s.probePorts(ipStr)
	return s.finalizeDevice(ipStr, res, arpMac, GetLocalInterfaceMap())
}

func (s *SubnetScanner) DisplayResults(devices []Device, subnet string) {
	fmt.Printf("\n%s%s╔══════════════════════════════════════════════════════════════════════════════════════════════════════════════╗%s\n", C_BOLD, C_CYAN, C_RESET)
	fmt.Printf("%s%s║                                  NetPulse Subnet Auto-Scanner Results                                        ║%s\n", C_BOLD, C_CYAN, C_RESET)
	fmt.Printf("%s%s╚══════════════════════════════════════════════════════════════════════════════════════════════════════════════╝%s\n", C_BOLD, C_CYAN, C_RESET)
	fmt.Printf("%sSubnet: %s | %d Active Devices Discovered (DNS / NetBIOS / mDNS / TLS / IEEE OUI Fingerprinting)%s\n\n", C_DIM, subnet, len(devices), C_RESET)

	fmt.Printf("%-16s %-24s %-18s %-22s %-24s %-9s %s\n", "IP ADDRESS", "HOSTNAME / OUI ID", "MAC ADDRESS", "OUI VENDOR", "DEVICE ROLE", "RTT", "RISK")
	fmt.Println(strings.Repeat("─", 125))

	for _, d := range devices {
		ratingStr := fmt.Sprintf("%sSECURE%s", C_GREEN, C_RESET)
		if d.RiskRating == "HIGH" {
			ratingStr = fmt.Sprintf("%s%sHIGH RISK%s", C_RED, C_BOLD, C_RESET)
		} else if d.RiskRating == "MEDIUM" {
			ratingStr = fmt.Sprintf("%sMEDIUM%s", C_YELLOW, C_RESET)
		}

		vendorStr := d.Vendor
		if vendorStr == "" {
			vendorStr = "Generic"
		}

		fmt.Printf("%-16s %-24s %-18s %-22s %-24s %-6.1fms  %s\n",
			d.IP,
			truncateStr(d.Hostname, 24),
			d.MACAddress,
			truncateStr(vendorStr, 22),
			truncateStr(d.Role, 24),
			d.RTTMs,
			ratingStr,
		)
	}
	fmt.Println()
}

// GenerateMarkdown formats the subnet scan results as a Markdown document.
func (s *SubnetScanner) GenerateMarkdown(devices []Device, subnet string) string {
	lines := []string{
		"# NetPulse Subnet Scan Results",
		fmt.Sprintf("## Subnet: `%s`", subnet),
		fmt.Sprintf("- **Scan Time:** %s", time.Now().Format("2006-01-02 15:04:05")),
		fmt.Sprintf("- **Total Live Hosts:** %d", len(devices)),
		"",
		"| IP | Hostname / OUI ID | MAC | OUI Vendor | Role | RTT (ms) | Risk Rating |",
		"|:---|:---|:---|:---|:---|:---:|:---:|",
	}

	for _, d := range devices {
		vendorStr := d.Vendor
		if vendorStr == "" {
			vendorStr = "Generic"
		}
		lines = append(lines, fmt.Sprintf("| `%s` | %s | %s | %s | %s | %.1f ms | **%s** |",
			d.IP, d.Hostname, d.MACAddress, vendorStr, d.Role, d.RTTMs, d.RiskRating))
	}

	lines = append(lines, "\n## Security Findings & Service Exposures\n")
	hasFindings := false
	for _, d := range devices {
		if len(d.Services) == 0 {
			continue
		}
		hasFindings = true
		lines = append(lines, fmt.Sprintf("### Host: `%s` (%s — %s)", d.IP, d.Hostname, d.Role))
		for _, srv := range d.Services {
			lines = append(lines, fmt.Sprintf("- **Port %d/%s (%s)** — [%s] %s", srv.Port, srv.Proto, srv.Service, srv.Risk, srv.Desc))
			lines = append(lines, fmt.Sprintf("  - *Remediation:* %s", srv.Mitigation))
		}
		lines = append(lines, "")
	}

	if !hasFindings {
		lines = append(lines, "No exposed services detected on scanned hosts.\n")
	}

	return strings.Join(lines, "\n")
}

// ExportMarkdown writes the subnet scan results to the specified file, overwriting existing content.
func (s *SubnetScanner) ExportMarkdown(devices []Device, subnet string, outPath string) error {
	content := s.GenerateMarkdown(devices, subnet)
	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(outPath, []byte(content), 0o644)
}

// ExportMarkdownAppend appends the subnet scan results to the specified file.
// If the target file already exists and is non-empty, a markdown horizontal rule separator is prepended.
func (s *SubnetScanner) ExportMarkdownAppend(devices []Device, subnet string, outPath string) error {
	content := s.GenerateMarkdown(devices, subnet)
	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}

	info, err := os.Stat(outPath)
	if err == nil && info.Size() > 0 {
		content = "\n\n---\n\n" + content
	}

	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()

	_, err = f.WriteString(content)
	return err
}

func (s *SubnetScanner) ExportJSON(devices []Device, subnet string, outPath string) error {
	payload := map[string]interface{}{
		"scanner":      "NetPulse",
		"version":      "1.0",
		"timestamp":    time.Now().Format(time.RFC3339),
		"subnet":       subnet,
		"device_count": len(devices),
		"devices":      devices,
	}

	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(outPath, data, 0o644)
}

func truncateStr(s string, maxLen int) string {
	return termui.Truncate(s, maxLen)
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}
