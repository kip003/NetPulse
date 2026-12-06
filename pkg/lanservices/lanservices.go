package lanservices

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"netpulse/internal/netutil"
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

// ServiceDef defines a LAN infrastructure service endpoint to probe.
type ServiceDef struct {
	Name  string
	Port  int
	Proto string
}

// CommonLANServices lists common LAN infrastructure services to probe on a gateway or server.
var CommonLANServices = []ServiceDef{
	{"DNS (Name Resolution)", 53, "UDP"},
	{"DNS (TCP Fallback)", 53, "TCP"},
	{"NTP (Network Time)", 123, "UDP"},
	{"WINS / NetBIOS Name", 137, "UDP"},
	{"WINS (Replication)", 42, "TCP"},
	{"SNMP (Monitoring)", 161, "UDP"},
	{"TFTP / PXE Boot", 69, "UDP"},
	{"Syslog", 514, "UDP"},
	{"Kerberos / AD", 88, "TCP"},
	{"LDAP Directory", 389, "TCP"},
	{"SMB / File Sharing", 445, "TCP"},
	{"HTTP Web Admin", 80, "TCP"},
	{"HTTPS Web Admin", 443, "TCP"},
	{"Alt Web Admin", 8080, "TCP"},
	{"SSH Management", 22, "TCP"},
}

// Record represents the result of a network service query.
type Record struct {
	Host          string  `json:"host,omitempty"`
	IP            string  `json:"ip,omitempty"`
	Name          string  `json:"name"`
	Port          int     `json:"port"`
	Proto         string  `json:"proto"`
	Open          bool    `json:"open"`
	RttMs         float64 `json:"rtt_ms"`
	Stratum       uint8   `json:"stratum,omitempty"`
	Version       uint8   `json:"version,omitempty"`
	Mode          uint8   `json:"mode,omitempty"`
	LeapIndicator uint8   `json:"leap_indicator,omitempty"`
	RootDelayMs   float64 `json:"root_delay_ms,omitempty"`
	RefID         string  `json:"ref_id,omitempty"`
	Synchronized  bool    `json:"synchronized,omitempty"`
	ComputerName  string  `json:"computer_name,omitempty"`
	Workgroup     string  `json:"workgroup,omitempty"`
	MacAddress    string  `json:"mac_address,omitempty"`
	Extra         string  `json:"extra,omitempty"`
}

// ParseNTPResponse decodes a 48-byte NTP v3/v4 server response packet.
func ParseNTPResponse(data []byte) (*Record, error) {
	if len(data) < 48 {
		return nil, fmt.Errorf("invalid NTP response length: %d bytes (expected >= 48)", len(data))
	}

	liVnMode := data[0]
	leap := (liVnMode >> 6) & 0x03
	version := (liVnMode >> 3) & 0x07
	mode := liVnMode & 0x07

	stratum := data[1]
	rootDelay := float64(binary.BigEndian.Uint32(data[4:8])) / 65536.0

	var refID string
	if stratum <= 1 {
		// Kiss-o'-Death (stratum 0) or Primary reference clock (stratum 1): 4-char ASCII identifier (e.g. GPS, PPS, NIST)
		var b strings.Builder
		for _, ch := range data[12:16] {
			if ch >= 32 && ch <= 126 {
				b.WriteByte(ch)
			}
		}
		refID = strings.TrimSpace(b.String())
	} else {
		// Secondary reference (stratum 2..15): IPv4 address of upstream reference server
		refID = net.IP(data[12:16]).String()
	}

	return &Record{
		Open:          true,
		Stratum:       stratum,
		Version:       version,
		Mode:          mode,
		LeapIndicator: leap,
		RootDelayMs:   rootDelay * 1000.0,
		RefID:         refID,
		Synchronized:  stratum > 0 && stratum < 16 && leap != 3,
	}, nil
}

// QueryNTPServer sends a standard 48-byte NTP v3 client request and decodes the reply.
func QueryNTPServer(host string, port int, timeout time.Duration) (*Record, error) {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	pkt := make([]byte, 48)
	pkt[0] = 0x1b // LI=0, VN=3, Mode=3 (Client)

	target := net.JoinHostPort(host, strconv.Itoa(port))
	addr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("udp", addr.String(), timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	t0 := time.Now()
	if _, err = conn.Write(pkt); err != nil {
		return nil, err
	}

	data := make([]byte, 128)
	n, err := conn.Read(data)
	if err != nil {
		return nil, err
	}
	rttMs := float64(time.Since(t0).Microseconds()) / 1000.0

	rec, err := ParseNTPResponse(data[:n])
	if err != nil {
		return nil, err
	}
	rec.Host = host
	rec.IP = addr.IP.String()
	rec.Port = port
	rec.Proto = "UDP"
	rec.RttMs = rttMs
	return rec, nil
}

// QueryLocalDNS probes a UDP DNS server on host:port with a standard root NS query.
func QueryLocalDNS(host string, port int, timeout time.Duration) (*Record, error) {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	conn, err := net.DialTimeout("udp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	query := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01}
	t0 := time.Now()
	if _, err = conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n < 12 {
		return nil, fmt.Errorf("timeout or invalid DNS response")
	}
	return &Record{
		Host:  host,
		IP:    host,
		Port:  port,
		Proto: "UDP",
		Open:  true,
		RttMs: float64(time.Since(t0).Microseconds()) / 1000.0,
	}, nil
}

// ParseNetBIOSStatusResponse parses a raw UDP 137 NBSTAT response into a Record.
func ParseNetBIOSStatusResponse(host string, buf []byte) (*Record, error) {
	if len(buf) < 57 {
		return nil, fmt.Errorf("invalid NetBIOS response length: %d", len(buf))
	}

	compName := host
	workgroup := ""
	macAddr := ""

	numNames := int(buf[56])
	if numNames > 0 && 57+(numNames*18) <= len(buf) {
		offset := 57
		for i := 0; i < numNames; i++ {
			entry := buf[offset : offset+18]
			offset += 18
			rawName := strings.TrimSpace(string(entry[0:15]))
			clean := strings.Map(func(r rune) rune {
				if r >= 32 && r <= 126 {
					return r
				}
				return -1
			}, rawName)
			clean = strings.TrimSpace(clean)
			if clean == "" {
				continue
			}
			suffix := entry[15]
			isGroup := (entry[16] & 0x80) != 0
			if !isGroup && (suffix == 0x00 || suffix == 0x20) {
				if compName == host || suffix == 0x00 {
					compName = clean
				}
			} else if isGroup && suffix == 0x00 && workgroup == "" {
				workgroup = clean
			}
		}
		if offset+6 <= len(buf) {
			m := buf[offset : offset+6]
			if !(m[0] == 0 && m[1] == 0 && m[2] == 0 && m[3] == 0 && m[4] == 0 && m[5] == 0) {
				macAddr = fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5])
			}
		}
	}

	extra := compName
	if workgroup != "" {
		extra += fmt.Sprintf(" [%s]", workgroup)
	}
	if macAddr != "" {
		extra += fmt.Sprintf(" (%s)", macAddr)
	}

	return &Record{
		Host:         host,
		IP:           host,
		Port:         137,
		Proto:        "UDP",
		Open:         true,
		ComputerName: compName,
		Workgroup:    workgroup,
		MacAddress:   macAddr,
		Extra:        extra,
	}, nil
}

// QueryNetBIOSNodeStatus sends a UDP 137 NBSTAT request to host and decodes the response.
func QueryNetBIOSNodeStatus(host string, timeout time.Duration) (*Record, error) {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	conn, err := net.DialTimeout("udp", net.JoinHostPort(host, "137"), timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	pkt := append([]byte{0x13, 0x37, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, []byte("\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01")...)
	t0 := time.Now()
	if _, err = conn.Write(pkt); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("timeout or invalid NetBIOS response: %w", err)
	}
	rec, err := ParseNetBIOSStatusResponse(host, buf[:n])
	if err != nil {
		return nil, err
	}
	rec.RttMs = float64(time.Since(t0).Microseconds()) / 1000.0
	return rec, nil
}

// ProbeSingleService probes a single TCP or supported UDP LAN infrastructure service.
func ProbeSingleService(ip, name string, port int, proto string, timeout time.Duration) *Record {
	if timeout <= 0 {
		timeout = 800 * time.Millisecond
	}
	if proto == "TCP" {
		t0 := time.Now()
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(port)), timeout)
		if err == nil {
			_ = conn.Close()
			return &Record{
				Host:  ip,
				IP:    ip,
				Name:  name,
				Port:  port,
				Proto: proto,
				Open:  true,
				RttMs: float64(time.Since(t0).Microseconds()) / 1000.0,
			}
		}
		return nil
	}

	if proto == "UDP" {
		switch port {
		case 123:
			if res, err := QueryNTPServer(ip, 123, timeout); err == nil && res != nil {
				res.Name = name
				res.Extra = fmt.Sprintf("Stratum %d (%s)", res.Stratum, res.RefID)
				return res
			}
		case 53:
			if res, err := QueryLocalDNS(ip, 53, timeout); err == nil && res != nil {
				res.Name = name
				return res
			}
		case 137:
			if res, err := QueryNetBIOSNodeStatus(ip, timeout); err == nil && res != nil {
				res.Name = name
				return res
			}
		}
	}
	return nil
}

// ScanHostServices concurrently probes CommonLANServices on ip and returns detected open records sorted by port.
func ScanHostServices(ip string) []*Record {
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		records []*Record
	)

	for _, service := range CommonLANServices {
		wg.Add(1)
		go func(svc ServiceDef) {
			defer wg.Done()
			if res := ProbeSingleService(ip, svc.Name, svc.Port, svc.Proto, 800*time.Millisecond); res != nil {
				mu.Lock()
				records = append(records, res)
				mu.Unlock()
			}
		}(service)
	}
	wg.Wait()

	sort.Slice(records, func(i, j int) bool {
		if records[i].Port != records[j].Port {
			return records[i].Port < records[j].Port
		}
		return records[i].Proto < records[j].Proto
	})

	return records
}

// DisplayHostServicesReport prints the discovered LAN infrastructure services for a target IP.
func DisplayHostServicesReport(ip string, records []*Record) {
	fmt.Printf("\n%s%s❖ NetPulse LAN Infrastructure Services Audit: %s%s\n", C_BOLD, C_CYAN, ip, C_RESET)
	fmt.Printf("%sTesting NTP, DNS, WINS/NetBIOS, Active Directory, SMB, SSH, and Web Management%s\n\n", C_DIM, C_RESET)

	fmt.Printf("%s%-26s %-8s %-6s %-10s %s%s\n", C_BOLD, "Service Name", "Port", "Proto", "Status", "Latency / Details", C_RESET)
	fmt.Println(strings.Repeat("─", 80))

	if len(records) == 0 {
		fmt.Printf("%sNo open infrastructure services detected on %s.%s\n\n", C_YELLOW, ip, C_RESET)
		return
	}

	for _, res := range records {
		detail := fmt.Sprintf("%5.1f ms", res.RttMs)
		if res.Extra != "" {
			detail += fmt.Sprintf(" · %s", res.Extra)
		}
		fmt.Printf("%s%-26s%s %-8d %-6s %s%-10s%s %s\n",
			C_CYAN, res.Name, C_RESET,
			res.Port, res.Proto,
			C_GREEN, "DETECTED", C_RESET,
			detail,
		)
	}
	fmt.Println()
}

// DisplayNTPAudit probes NTP on candidate IPs and prints stratum/reference clock telemetry.
func DisplayNTPAudit(candidates []string) {
	fmt.Printf("\n%s%s❖ NetPulse Local NTP Server Audit%s\n\n", C_BOLD, C_CYAN, C_RESET)
	for _, ip := range candidates {
		res, err := QueryNTPServer(ip, 123, 1500*time.Millisecond)
		if err == nil && res != nil {
			syncLabel := "Unsynchronized"
			if res.Synchronized {
				syncLabel = "Synchronized"
			}
			fmt.Printf("  %s✓ NTP Server Detected:%s %s (%.1f ms)\n", C_GREEN, C_RESET, ip, res.RttMs)
			fmt.Printf("    Stratum: %d | Version: NTPv%d | Status: %s | RefID: %s | Root Delay: %.2f ms\n",
				res.Stratum, res.Version, syncLabel, res.RefID, res.RootDelayMs)
		} else {
			fmt.Printf("  %s• %s: No NTP response%s\n", C_DIM, ip, C_RESET)
		}
	}
	fmt.Println()
}

// AutoDetectLANTargets returns candidate LAN infrastructure IPs (Default Gateway, local DNS nameservers, common gateways).
func AutoDetectLANTargets() []string {
	var targets []string
	addTarget := func(ip string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || ip == "0.0.0.0" || ip == "127.0.0.1" || ip == "::1" {
			return
		}
		for _, existing := range targets {
			if existing == ip {
				return
			}
		}
		targets = append(targets, ip)
	}

	// 1. Cross-platform default gateway detection
	if gw := netutil.DetectDefaultGateway(); gw != "" {
		addTarget(gw)
	}

	// 2. Local DNS resolvers from /etc/resolv.conf (Linux/macOS)
	if file, err := os.Open("/etc/resolv.conf"); err == nil {
		sc := bufio.NewScanner(file)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) >= 2 && fields[0] == "nameserver" {
				addTarget(fields[1])
			}
		}
		_ = file.Close()
	}

	// 3. Fallback standard private gateways if nothing was detected
	if len(targets) == 0 {
		for _, fb := range []string{"192.168.1.1", "192.168.0.1", "10.0.0.1"} {
			addTarget(fb)
		}
	}

	return targets
}
