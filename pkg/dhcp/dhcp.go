package dhcp

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"netpulse/internal/termui"
)

// Record represents a DHCP lease, offer, or Active Directory SRV record.
type Record struct {
	SourceFile string   `json:"source_file,omitempty"`
	ServerIP   string   `json:"server_ip,omitempty"`
	IP         string   `json:"ip,omitempty"`
	Gateway    string   `json:"gateway,omitempty"`
	SubnetMask string   `json:"subnet_mask,omitempty"`
	DNSServers []string `json:"dns_servers,omitempty"`
	LeaseTime  int      `json:"lease_time,omitempty"`
	DomainName string   `json:"domain_name,omitempty"`
	Hostname   string   `json:"hostname,omitempty"`
	Port       int      `json:"port,omitempty"`
	Label      string   `json:"label,omitempty"`
	Open       bool     `json:"open,omitempty"`
	LatencyMS  float64  `json:"latency_ms,omitempty"`
	Priority   int      `json:"priority,omitempty"`
	Weight     int      `json:"weight,omitempty"`
	SourceSRV  string   `json:"source_srv,omitempty"`
}

// ADPortDef defines a well-known Active Directory service port.
type ADPortDef struct {
	Port  int
	Label string
}

// ADProbeResult captures reachability and handshake latency for a single AD service port.
type ADProbeResult struct {
	Port      int     `json:"port"`
	Label     string  `json:"label"`
	Open      bool    `json:"open"`
	LatencyMS float64 `json:"latency_ms"`
}

// ADKeyPorts lists the core Active Directory Domain Controller TCP ports.
var ADKeyPorts = []ADPortDef{
	{53, "DNS Service"},
	{88, "Kerberos"},
	{389, "LDAP"},
	{445, "SMB / Netlogon"},
	{636, "LDAPS (SSL)"},
	{3268, "Global Catalog"},
}

var (
	reISCServerID   = regexp.MustCompile(`option dhcp-server-identifier\s+([0-9.]+);`)
	reISCFixedAddr  = regexp.MustCompile(`fixed-address\s+([0-9.]+);`)
	reISCRouters    = regexp.MustCompile(`option routers\s+([0-9.,\s]+);`)
	reISCSubnetMask = regexp.MustCompile(`option subnet-mask\s+([0-9.]+);`)
	reISCDNS        = regexp.MustCompile(`option domain-name-servers\s+([0-9.,\s]+);`)
	reISCLeaseTime  = regexp.MustCompile(`option dhcp-lease-time\s+([0-9]+);`)
	reISCLeaseAlt   = regexp.MustCompile(`option lease-time\s+([0-9]+);`)
	reISCDomainName = regexp.MustCompile(`option domain-name\s+"([^"]+)";`)
	reISCHostName   = regexp.MustCompile(`option host-name\s+"([^"]+)";`)
	reIPv4Token     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

// ParseISCDHCPLeases parses ISC dhclient lease blocks from lease file text.
func ParseISCDHCPLeases(content string, sourceFile string) []Record {
	var records []Record
	if !strings.Contains(content, "lease {") {
		return records
	}

	blocks := strings.Split(content, "lease {")
	for _, block := range blocks[1:] {
		entry := Record{SourceFile: sourceFile}
		if m := reISCServerID.FindStringSubmatch(block); m != nil {
			entry.ServerIP = strings.TrimSpace(m[1])
		}
		if m := reISCFixedAddr.FindStringSubmatch(block); m != nil {
			entry.IP = strings.TrimSpace(m[1])
		}
		if m := reISCRouters.FindStringSubmatch(block); m != nil {
			parts := strings.Split(m[1], ",")
			if len(parts) > 0 {
				entry.Gateway = strings.TrimSpace(parts[0])
			}
		}
		if m := reISCSubnetMask.FindStringSubmatch(block); m != nil {
			entry.SubnetMask = strings.TrimSpace(m[1])
		}
		if m := reISCDNS.FindStringSubmatch(block); m != nil {
			for _, raw := range strings.Split(m[1], ",") {
				if ns := strings.TrimSpace(raw); ns != "" {
					entry.DNSServers = append(entry.DNSServers, ns)
				}
			}
		}
		if m := reISCLeaseTime.FindStringSubmatch(block); m != nil {
			entry.LeaseTime, _ = strconv.Atoi(m[1])
		} else if m := reISCLeaseAlt.FindStringSubmatch(block); m != nil {
			entry.LeaseTime, _ = strconv.Atoi(m[1])
		}
		if m := reISCDomainName.FindStringSubmatch(block); m != nil {
			entry.DomainName = strings.TrimSpace(m[1])
		}
		if m := reISCHostName.FindStringSubmatch(block); m != nil {
			entry.Hostname = strings.TrimSpace(m[1])
		}

		if entry.ServerIP != "" || entry.IP != "" {
			records = append(records, entry)
		}
	}

	return records
}

// ParseSystemdDHCPLease parses key=value lease files under /run/systemd/netif/leases/.
func ParseSystemdDHCPLease(content string, sourceFile string) *Record {
	entry := Record{SourceFile: sourceFile}
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "SERVER_ADDRESS":
			entry.ServerIP = v
		case "ADDRESS":
			entry.IP = v
		case "ROUTER":
			fields := strings.Fields(v)
			if len(fields) > 0 {
				entry.Gateway = fields[0]
			}
		case "NETMASK":
			entry.SubnetMask = v
		case "DNS":
			entry.DNSServers = strings.Fields(v)
		case "DOMAINNAME":
			entry.DomainName = v
		case "HOSTNAME":
			entry.Hostname = v
		case "LIFETIME":
			entry.LeaseTime, _ = strconv.Atoi(v)
		}
	}
	if entry.ServerIP == "" && entry.IP == "" {
		return nil
	}
	return &entry
}

// DiscoverDHCPLeases inspects OS-native DHCP lease stores across Linux, macOS, and Windows.
func DiscoverDHCPLeases() ([]Record, error) {
	switch runtime.GOOS {
	case "darwin":
		return discoverDarwinDHCPLeases(), nil
	case "windows":
		return discoverWindowsDHCPLeases(), nil
	default:
		return discoverLinuxDHCPLeases()
	}
}

func discoverLinuxDHCPLeases() ([]Record, error) {
	var servers []Record
	leasePatterns := []string{
		"/var/lib/dhcp/dhclient.eth0.leases",
		"/var/lib/dhcp/dhclient.leases",
		"/var/lib/dhcp/*.leases",
		"/var/lib/NetworkManager/*.lease",
		"/run/systemd/netif/leases/*",
	}

	var leaseFiles []string
	for _, pat := range leasePatterns {
		matches, err := filepath.Glob(pat)
		if err != nil {
			continue
		}
		for _, matched := range matches {
			if !containsString(leaseFiles, matched) {
				leaseFiles = append(leaseFiles, matched)
			}
		}
	}

	for _, lf := range leaseFiles {
		content, err := os.ReadFile(lf)
		if err != nil {
			continue
		}
		text := string(content)
		if strings.Contains(text, "lease {") {
			for _, rec := range ParseISCDHCPLeases(text, lf) {
				if !containsLeaseRecord(servers, rec) {
					servers = append(servers, rec)
				}
			}
		} else if rec := ParseSystemdDHCPLease(text, lf); rec != nil {
			if !containsLeaseRecord(servers, *rec) {
				servers = append(servers, *rec)
			}
		}
	}

	return servers, nil
}

func discoverDarwinDHCPLeases() []Record {
	var records []Record
	ifaces, err := net.Interfaces()
	if err != nil {
		return records
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if !strings.HasPrefix(iface.Name, "en") {
			continue
		}
		out, err := exec.CommandContext(ctx, "ipconfig", "getpacket", iface.Name).Output()
		if err != nil || len(out) == 0 {
			continue
		}
		if rec := parseDarwinIPConfigPacket(string(out), "ipconfig:"+iface.Name); rec != nil {
			if !containsLeaseRecord(records, *rec) {
				records = append(records, *rec)
			}
		}
	}
	return records
}

func parseDarwinIPConfigPacket(text string, source string) *Record {
	rec := Record{SourceFile: source}
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "yiaddr ="):
			rec.IP = strings.TrimSpace(strings.TrimPrefix(line, "yiaddr ="))
		case strings.HasPrefix(line, "server_identifier"):
			if ip := reIPv4Token.FindString(line); ip != "" {
				rec.ServerIP = ip
			}
		case strings.HasPrefix(line, "router"):
			if ip := reIPv4Token.FindString(line); ip != "" {
				rec.Gateway = ip
			}
		case strings.HasPrefix(line, "subnet_mask"):
			if ip := reIPv4Token.FindString(line); ip != "" {
				rec.SubnetMask = ip
			}
		case strings.HasPrefix(line, "domain_name_server"):
			rec.DNSServers = append(rec.DNSServers, reIPv4Token.FindAllString(line, -1)...)
		case strings.HasPrefix(line, "domain_name "):
			if _, val, ok := strings.Cut(line, ":"); ok {
				rec.DomainName = strings.TrimSpace(val)
			}
		case strings.HasPrefix(line, "lease_time"):
			if _, val, ok := strings.Cut(line, ":"); ok {
				val = strings.TrimSpace(val)
				if strings.HasPrefix(val, "0x") || strings.HasPrefix(val, "0X") {
					if parsed, err := strconv.ParseInt(val[2:], 16, 64); err == nil {
						rec.LeaseTime = int(parsed)
					}
				} else if parsed, err := strconv.Atoi(val); err == nil {
					rec.LeaseTime = parsed
				}
			}
		}
	}
	if rec.ServerIP == "" && rec.IP == "" {
		return nil
	}
	return &rec
}

func discoverWindowsDHCPLeases() []Record {
	var records []Record
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ipconfig", "/all").Output()
	if err != nil {
		return records
	}

	var cur Record
	inDNS := false
	flush := func() {
		if cur.ServerIP != "" {
			if !containsLeaseRecord(records, cur) {
				records = append(records, cur)
			}
		}
		cur = Record{SourceFile: "ipconfig /all"}
		inDNS = false
	}

	cur = Record{SourceFile: "ipconfig /all"}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if line == "" {
			inDNS = false
			continue
		}
		if !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "\t") && strings.HasSuffix(line, ":") {
			flush()
			continue
		}
		low := strings.ToLower(line)
		if strings.Contains(low, "dhcp server") {
			inDNS = false
			if ip := reIPv4Token.FindString(line); ip != "" {
				cur.ServerIP = ip
			}
		} else if strings.Contains(low, "ipv4 address") {
			inDNS = false
			if ip := reIPv4Token.FindString(line); ip != "" {
				cur.IP = ip
			}
		} else if strings.Contains(low, "subnet mask") {
			inDNS = false
			if ip := reIPv4Token.FindString(line); ip != "" {
				cur.SubnetMask = ip
			}
		} else if strings.Contains(low, "default gateway") {
			inDNS = false
			if ip := reIPv4Token.FindString(line); ip != "" {
				cur.Gateway = ip
			}
		} else if strings.Contains(low, "connection-specific dns suffix") {
			inDNS = false
			if _, val, ok := strings.Cut(line, ":"); ok {
				cur.DomainName = strings.TrimSpace(val)
			}
		} else if strings.Contains(low, "dns servers") {
			inDNS = true
			if ip := reIPv4Token.FindString(line); ip != "" {
				cur.DNSServers = append(cur.DNSServers, ip)
			}
		} else if inDNS && !strings.Contains(line, ":") {
			if ip := reIPv4Token.FindString(line); ip != "" {
				cur.DNSServers = append(cur.DNSServers, ip)
			}
		} else {
			inDNS = false
		}
	}
	flush()
	return records
}

// containsLeaseRecord deduplicates DHCP leases by (ServerIP, IP).
func containsLeaseRecord(slice []Record, element Record) bool {
	for _, item := range slice {
		if item.ServerIP == element.ServerIP && item.IP == element.IP {
			return true
		}
	}
	return false
}

// containsDCRecord deduplicates Active Directory Domain Controller records by (Hostname, IP).
func containsDCRecord(slice []Record, element Record) bool {
	for _, item := range slice {
		if strings.EqualFold(item.Hostname, element.Hostname) && item.IP == element.IP {
			return true
		}
	}
	return false
}

func containsString(slice []string, s string) bool {
	for _, item := range slice {
		if item == s {
			return true
		}
	}
	return false
}

// DiscoverADDomainControllers queries standard Active Directory DNS SRV records using Go's native resolver.
func DiscoverADDomainControllers(domain string) ([]Record, error) {
	domain = strings.TrimSpace(strings.TrimSuffix(domain, "."))
	if domain == "" {
		return nil, fmt.Errorf("domain name is required")
	}

	type srvQuery struct {
		service string
		proto   string
		name    string
		label   string
	}
	queries := []srvQuery{
		{"ldap", "tcp", "dc._msdcs." + domain, "_ldap._tcp.dc._msdcs." + domain},
		{"kerberos", "tcp", "dc._msdcs." + domain, "_kerberos._tcp.dc._msdcs." + domain},
		{"ldap", "tcp", domain, "_ldap._tcp." + domain},
	}

	var dcRecords []Record
	var lastErr error

	for _, q := range queries {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, srvs, err := net.DefaultResolver.LookupSRV(ctx, q.service, q.proto, q.name)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}

		for _, srv := range srvs {
			targetHost := strings.TrimSuffix(strings.TrimSpace(srv.Target), ".")
			if targetHost == "" {
				continue
			}

			ipStr := ""
			hostCtx, hostCancel := context.WithTimeout(context.Background(), 2*time.Second)
			addrs, errHost := net.DefaultResolver.LookupHost(hostCtx, targetHost)
			hostCancel()
			if errHost == nil && len(addrs) > 0 {
				ipStr = addrs[0]
			}

			rec := Record{
				Hostname:  targetHost,
				IP:        ipStr,
				Port:      int(srv.Port),
				Priority:  int(srv.Priority),
				Weight:    int(srv.Weight),
				SourceSRV: q.label,
			}
			if !containsDCRecord(dcRecords, rec) {
				dcRecords = append(dcRecords, rec)
			}
		}
	}

	if len(dcRecords) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return dcRecords, nil
}

// ProbeADServices tests TCP reachability and handshake latency across key Active Directory ports concurrently.
func ProbeADServices(hostOrIP string, timeout time.Duration) []ADProbeResult {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	results := make([]ADProbeResult, len(ADKeyPorts))
	var wg sync.WaitGroup

	for i, portDef := range ADKeyPorts {
		wg.Add(1)
		go func(idx int, pd ADPortDef) {
			defer wg.Done()
			t0 := time.Now()
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(hostOrIP, strconv.Itoa(pd.Port)), timeout)
			if err != nil {
				results[idx] = ADProbeResult{
					Port:  pd.Port,
					Label: pd.Label,
					Open:  false,
				}
				return
			}
			latency := float64(time.Since(t0).Microseconds()) / 1000.0
			_ = conn.Close()
			results[idx] = ADProbeResult{
				Port:      pd.Port,
				Label:     pd.Label,
				Open:      true,
				LatencyMS: latency,
			}
		}(i, portDef)
	}
	wg.Wait()
	return results
}

// DisplayDHCPReport prints discovered DHCP server leases and offers.
func DisplayDHCPReport(leases []Record, offers []Record) {
	fmt.Printf("\n%s%s❖ NetPulse DHCP Lease & Server Discovery%s\n", colorBold, colorCyan, colorReset)
	fmt.Printf("%sLocal OS Lease Stores & Active Network Configuration%s\n\n", colorDim, colorReset)

	if len(leases) == 0 {
		fmt.Printf("%sNo local DHCP leases found on this host (interface may use a static IP or restricted lease path).%s\n", colorYellow, colorReset)
		return
	}

	fmt.Printf("%s✓ Discovered %d DHCP lease record(s):%s\n\n", colorGreen, len(leases), colorReset)
	fmt.Printf("%s%-16s %-16s %-20s %-10s %-16s %s%s\n",
		colorBold, "DHCP Server", "Client IP", "Domain", "Lease (s)", "Gateway", "DNS Servers", colorReset)
	fmt.Println(strings.Repeat("─", 100))

	for _, lease := range leases {
		serverIP := lease.ServerIP
		if serverIP == "" {
			serverIP = "-"
		}
		clientIP := lease.IP
		if clientIP == "" {
			clientIP = "-"
		}
		dom := lease.DomainName
		if dom == "" {
			dom = "-"
		}
		gw := lease.Gateway
		if gw == "" {
			gw = "-"
		}
		dnsServers := strings.Join(lease.DNSServers, ", ")
		if dnsServers == "" {
			dnsServers = "-"
		}
		fmt.Printf("%s%-16s%s %-16s %-20s %-10d %-16s %s\n",
			colorCyan, serverIP, colorReset,
			clientIP,
			termui.Truncate(dom, 20),
			lease.LeaseTime,
			gw,
			dnsServers,
		)
	}

	if len(offers) > 0 {
		fmt.Printf("\n%sActive DHCP Offers:%s\n", colorBold, colorReset)
		for _, offer := range offers {
			fmt.Printf("  • %s%s%s\n", colorCyan, offer.ServerIP, colorReset)
		}
	}
	fmt.Println()
}

// DisplayADReport prints discovered Active Directory Domain Controllers and optional service probes.
func DisplayADReport(domain string, dcRecords []Record, runPortProbes bool) {
	fmt.Printf("\n%s%s❖ NetPulse Active Directory Domain Controller Discovery%s\n", colorBold, colorCyan, colorReset)
	fmt.Printf("%sDomain Target: %s | DNS SRV Records & Service Probes%s\n\n", colorDim, domain, colorReset)

	if len(dcRecords) == 0 {
		fmt.Printf("%sNo Active Directory Domain Controllers discovered for domain: '%s'%s\n", colorYellow, domain, colorReset)
		fmt.Printf("%sVerify DNS server points to internal AD DNS and domain name is fully qualified (e.g. corp.contoso.com).%s\n\n", colorDim, colorReset)
		return
	}

	fmt.Printf("%s✓ Discovered %d Domain Controller(s) via DNS SRV records:%s\n\n", colorGreen, len(dcRecords), colorReset)
	fmt.Printf("%s%-30s %-16s %-6s %-8s %-6s %s%s\n",
		colorBold, "DC Hostname", "IP Address", "Port", "Priority", "Weight", "Status", colorReset)
	fmt.Println(strings.Repeat("─", 85))

	for _, dc := range dcRecords {
		ip := dc.IP
		status := fmt.Sprintf("%sActive%s", colorGreen, colorReset)
		if ip == "" {
			ip = "-"
			status = fmt.Sprintf("%sDNS Fail%s", colorRed, colorReset)
		}
		fmt.Printf("%s%-30s%s %-16s %-6d %-8d %-6d %s\n",
			colorCyan, termui.Truncate(dc.Hostname, 30), colorReset,
			ip, dc.Port, dc.Priority, dc.Weight, status)
	}

	if runPortProbes {
		fmt.Printf("\n%sActive Directory Service Reachability & Latency:%s\n", colorBold, colorReset)
		for _, dc := range dcRecords {
			target := dc.IP
			if target == "" {
				target = dc.Hostname
			}
			fmt.Printf("\n  %sDC: %s (%s)%s\n", colorBold, dc.Hostname, target, colorReset)
			probeResults := ProbeADServices(target, 1500*time.Millisecond)
			for _, info := range probeResults {
				status := fmt.Sprintf("%sCLOSED%s", colorRed, colorReset)
				if info.Open {
					status = fmt.Sprintf("%sOPEN (%.1f ms)%s", colorGreen, info.LatencyMS, colorReset)
				}
				fmt.Printf("    • Port %-4d (%-15s): %s\n", info.Port, info.Label, status)
			}
		}
		fmt.Println()
	}
}

// RunDemo displays representative simulated DHCP and Active Directory discovery output.
func RunDemo() {
	leases := []Record{
		{
			SourceFile: "simulation",
			ServerIP:   "192.168.1.1",
			IP:         "192.168.1.105",
			Gateway:    "192.168.1.1",
			SubnetMask: "255.255.255.0",
			DNSServers: []string{"192.168.1.10", "1.1.1.1"},
			LeaseTime:  86400,
			DomainName: "corp.example.local",
		},
	}
	DisplayDHCPReport(leases, nil)

	dcs := []Record{
		{Hostname: "dc01.corp.example.local", IP: "192.168.1.10", Port: 389, Priority: 0, Weight: 100},
		{Hostname: "dc02.corp.example.local", IP: "192.168.1.11", Port: 389, Priority: 0, Weight: 100},
	}
	DisplayADReport("corp.example.local", dcs, false)
}

const (
	colorReset  = "\033[0m"
	colorDim    = "\033[2m"
	colorBold   = "\033[1m"
	colorCyan   = "\033[36m"
	colorGreen  = "\033[32m"
	colorYellow = "\033[33m"
	colorRed    = "\033[31m"
)
