package scanner

import (
	"bufio"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"netpulse/internal/netutil"
)

// AdapterInfo captures the host's active network adapter telemetry.
type AdapterInfo struct {
	Name       string `json:"name"`
	IP         string `json:"ip"`
	Netmask    string `json:"netmask"`
	SubnetCIDR string `json:"subnet_cidr"`
	Gateway    string `json:"gateway,omitempty"`
}

var (
	// Windows ipconfig regexes
	winIPv4Regex    = regexp.MustCompile(`(?i)(?:IPv4 Address|Autoconfiguration IPv4 Address)[^:]*:\s*([0-9.]+)`)
	winMaskRegex    = regexp.MustCompile(`(?i)Subnet Mask[^:]*:\s*([0-9.]+)`)
	winGatewayRegex = regexp.MustCompile(`(?i)Default Gateway[^:]*:\s*([0-9.]+)`)

	// Unix / Linux / macOS ifconfig regexes
	// Supports standard "inet 192.168.80.3 netmask 255.255.254.0",
	// legacy net-tools "inet addr:192.168.80.3 ... Mask:255.255.254.0",
	// and macOS hex netmask "inet 192.168.80.3 netmask 0xfffffe00"
	ifconfigInetRegex    = regexp.MustCompile(`(?i)\binet\s+(?:addr:)?([0-9.]+)\s+(?:.*?\bnetmask\s+|.*?\bmask:)\s*([0-9a-fx.]+)`)
	ifconfigPrefixRegex  = regexp.MustCompile(`(?i)\binet\s+([0-9.]+)/(\d+)`)
	ipRouteDefaultRegex  = regexp.MustCompile(`(?i)default\s+via\s+([0-9.]+)\s+dev\s+([a-zA-Z0-9_\-\.]+)`)
	ipAddrCIDRRegex      = regexp.MustCompile(`(?i)\binet\s+([0-9.]+/\d+)`)
)

// DetectActiveAdapter inspects the operating system's routing table and network adapters
// to identify the primary outbound adapter currently handling LAN/WAN traffic.
// Works seamlessly across Linux (ip route / addr / ifconfig), macOS, and Windows (ipconfig).
func DetectActiveAdapter() AdapterInfo {
	if runtime.GOOS == "windows" {
		if info := detectWindowsAdapter(); info.SubnetCIDR != "" {
			return info
		}
	} else {
		if info := detectUnixAdapter(); info.SubnetCIDR != "" {
			return info
		}
	}

	// Portable Go standard library fallback
	if info := detectGoNetAdapter(); info.SubnetCIDR != "" {
		return info
	}

	return AdapterInfo{
		Name:       "eth0",
		IP:         "192.168.1.100",
		Netmask:    "255.255.255.0",
		SubnetCIDR: "192.168.1.0/24",
	}
}

// DetectLocalSubnetCIDR detects the active LAN IPv4 subnet CIDR of the host.
// It prioritizes querying the OS network utilities (`ip` / `ifconfig` on Linux/macOS, `ipconfig` on Windows),
// resolving the connected LAN adapter and computing its network CIDR (e.g. "192.168.1.0/24").
// Falls back to Go's routing table / network interfaces, and finally "192.168.1.0/24".
func DetectLocalSubnetCIDR() string {
	info := DetectActiveAdapter()
	if info.SubnetCIDR != "" {
		return info.SubnetCIDR
	}
	return "192.168.1.0/24"
}

// detectUnixAdapter resolves adapter details on Linux and macOS.
func detectUnixAdapter() AdapterInfo {
	// On macOS, UDP routing-table lookup via detectGoNetAdapter reliably finds the active default-route interface
	// (avoiding arbitrary inactive en0/bridge interfaces returned first by ifconfig).
	if runtime.GOOS == "darwin" {
		if info := detectGoNetAdapter(); info.SubnetCIDR != "" {
			if info.Gateway == "" {
				info.Gateway = netutil.DetectDefaultGateway()
			}
			return info
		}
	}
	// 1. Linux: Query `ip -4 route get 1.1.1.1` to find the exact outbound interface, gateway, and source IP
	if ipPath, err := exec.LookPath("ip"); err == nil && ipPath != "" {
		if out, err := exec.Command(ipPath, "-4", "route", "get", "1.1.1.1").Output(); err == nil {
			info := parseLinuxRouteGet(string(out))
			if info.Name != "" {
				// Query `ip -4 addr show dev <dev>` to extract exact CIDR prefix length & mask
				if addrOut, err := exec.Command(ipPath, "-4", "addr", "show", "dev", info.Name).Output(); err == nil {
					enrichAdapterFromAddrOutput(&info, string(addrOut))
					if info.SubnetCIDR != "" {
						return info
					}
				}
			}
		}

		// 2. Linux fallback: `ip -4 route show default`
		if routeOut, err := exec.Command(ipPath, "-4", "route", "show", "default").Output(); err == nil {
			if m := ipRouteDefaultRegex.FindStringSubmatch(string(routeOut)); len(m) > 2 {
				gw := m[1]
				dev := m[2]
				info := AdapterInfo{Name: dev, Gateway: gw}
				if addrOut, err := exec.Command(ipPath, "-4", "addr", "show", "dev", dev).Output(); err == nil {
					enrichAdapterFromAddrOutput(&info, string(addrOut))
					if info.SubnetCIDR != "" {
						return info
					}
				}
			}
		}
	}

	// 3. Fallback: Parse `ifconfig`
	if ifconfigPath, err := exec.LookPath("ifconfig"); err == nil && ifconfigPath != "" {
		if out, err := exec.Command(ifconfigPath).Output(); err == nil {
			if info := parseIfconfigAdapter(string(out)); info.SubnetCIDR != "" {
				return info
			}
		}
	}

	return AdapterInfo{}
}

// parseLinuxRouteGet parses output of `ip -4 route get 1.1.1.1`
// Example output: "1.1.1.1 via 192.168.80.1 dev eno1 src 192.168.80.3 uid 1000"
func parseLinuxRouteGet(output string) AdapterInfo {
	var info AdapterInfo
	fields := strings.Fields(output)
	for i := 0; i < len(fields)-1; i++ {
		switch fields[i] {
		case "dev":
			info.Name = fields[i+1]
		case "via":
			info.Gateway = fields[i+1]
		case "src":
			info.IP = fields[i+1]
		}
	}
	return info
}

// enrichAdapterFromAddrOutput extracts IP, Netmask, and SubnetCIDR from `ip -4 addr show dev <dev>`
func enrichAdapterFromAddrOutput(info *AdapterInfo, addrOutput string) {
	scanner := bufio.NewScanner(strings.NewReader(addrOutput))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if m := ipAddrCIDRRegex.FindStringSubmatch(line); len(m) > 1 {
			cidr := m[1]
			ip, ipNet, err := net.ParseCIDR(cidr)
			if err == nil && ipNet != nil {
				ip4 := ip.To4()
				if ip4 != nil && !ip4.IsLoopback() {
					if info.IP == "" {
						info.IP = ip4.String()
					}
					ones, _ := ipNet.Mask.Size()
					networkIP := ip4.Mask(ipNet.Mask)
					info.SubnetCIDR = fmt.Sprintf("%s/%d", networkIP.String(), ones)
					info.Netmask = fmt.Sprintf("%d.%d.%d.%d", ipNet.Mask[0], ipNet.Mask[1], ipNet.Mask[2], ipNet.Mask[3])
					return
				}
			}
		}
	}
}

// parseIfconfigAdapter parses Unix/macOS ifconfig text into AdapterInfo.
func parseIfconfigAdapter(text string) AdapterInfo {
	scanner := bufio.NewScanner(strings.NewReader(text))
	var currentIface string
	var candidates []AdapterInfo

	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		// New interface header (e.g. "eno1: flags=..." or "eth0 Link encap:...")
		if len(line) > 0 && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			parts := strings.Fields(line)
			if len(parts) > 0 {
				currentIface = strings.ToLower(strings.TrimSuffix(parts[0], ":"))
			}
			continue
		}

		if isVirtualAdapter(currentIface) || strings.HasPrefix(currentIface, "lo") {
			continue
		}

		// Check for `inet <ip> netmask <mask/hex>` or `inet addr:<ip> Mask:<mask/hex>`
		if m := ifconfigInetRegex.FindStringSubmatch(trimmed); len(m) > 2 {
			ipStr := m[1]
			maskStr := m[2]
			if !strings.HasPrefix(ipStr, "127.") && !strings.HasPrefix(ipStr, "169.254.") {
				if cidr, maskDec := cidrAndMaskFromIPAndNetmask(ipStr, maskStr); cidr != "" {
					candidates = append(candidates, AdapterInfo{
						Name:       currentIface,
						IP:         ipStr,
						Netmask:    maskDec,
						SubnetCIDR: cidr,
					})
				}
			}
		} else if m := ifconfigPrefixRegex.FindStringSubmatch(trimmed); len(m) > 2 {
			cidr := fmt.Sprintf("%s/%s", m[1], m[2])
			if ip, ipNet, err := net.ParseCIDR(cidr); err == nil && ipNet != nil {
				ip4 := ip.To4()
				if ip4 != nil && !ip4.IsLoopback() {
					ones, _ := ipNet.Mask.Size()
					networkIP := ip4.Mask(ipNet.Mask)
					candidates = append(candidates, AdapterInfo{
						Name:       currentIface,
						IP:         ip4.String(),
						Netmask:    fmt.Sprintf("%d.%d.%d.%d", ipNet.Mask[0], ipNet.Mask[1], ipNet.Mask[2], ipNet.Mask[3]),
						SubnetCIDR: fmt.Sprintf("%s/%d", networkIP.String(), ones),
					})
				}
			}
		}
	}

	if len(candidates) > 0 {
		return candidates[0]
	}
	return AdapterInfo{}
}

// detectWindowsAdapter parses `ipconfig` output on Windows.
func detectWindowsAdapter() AdapterInfo {
	cmd := exec.Command("ipconfig")
	out, err := cmd.Output()
	if err != nil {
		return AdapterInfo{}
	}

	var adapters []AdapterInfo
	var current AdapterInfo

	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		// Adapter section header ends with ':' (e.g. "Ethernet adapter Ethernet:")
		if strings.HasSuffix(line, ":") && !strings.Contains(line, ". :") {
			if current.IP != "" && current.Netmask != "" {
				adapters = append(adapters, current)
			}
			current = AdapterInfo{Name: strings.ToLower(strings.TrimSuffix(line, ":"))}
			continue
		}

		if m := winIPv4Regex.FindStringSubmatch(line); len(m) > 1 {
			current.IP = strings.TrimSpace(m[1])
		} else if m := winMaskRegex.FindStringSubmatch(line); len(m) > 1 {
			current.Netmask = strings.TrimSpace(m[1])
		} else if m := winGatewayRegex.FindStringSubmatch(line); len(m) > 1 {
			current.Gateway = strings.TrimSpace(m[1])
		}
	}
	if current.IP != "" && current.Netmask != "" {
		adapters = append(adapters, current)
	}

	// Pass 1: Prioritize non-virtual adapter with an active Default Gateway
	for _, a := range adapters {
		if isVirtualAdapter(a.Name) {
			continue
		}
		if a.Gateway != "" && a.Gateway != "0.0.0.0" {
			if cidr := cidrFromIPAndMask(a.IP, a.Netmask); cidr != "" {
				a.SubnetCIDR = cidr
				return a
			}
		}
	}

	// Pass 2: Any non-virtual adapter with IPv4 and mask
	for _, a := range adapters {
		if isVirtualAdapter(a.Name) {
			continue
		}
		if a.IP != "" && a.Netmask != "" && !strings.HasPrefix(a.IP, "127.") && !strings.HasPrefix(a.IP, "169.254.") {
			if cidr := cidrFromIPAndMask(a.IP, a.Netmask); cidr != "" {
				a.SubnetCIDR = cidr
				return a
			}
		}
	}

	return AdapterInfo{}
}

// detectGoNetAdapter uses net.Dial and net.Interfaces as a portable fallback.
func detectGoNetAdapter() AdapterInfo {
	var localIP net.IP
	conn, err := net.Dial("udp", "1.1.1.1:80")
	if err == nil {
		defer conn.Close()
		localIP = conn.LocalAddr().(*net.UDPAddr).IP
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return AdapterInfo{}
	}

	// Pass 1: exact match with localIP if detected via routing table
	if localIP != nil {
		for _, iface := range ifaces {
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				if ipnet, ok := addr.(*net.IPNet); ok {
					if ip4 := ipnet.IP.To4(); ip4 != nil && ip4.Equal(localIP) {
						ones, _ := ipnet.Mask.Size()
						networkIP := ip4.Mask(ipnet.Mask)
						return AdapterInfo{
							Name:       iface.Name,
							IP:         ip4.String(),
							Netmask:    fmt.Sprintf("%d.%d.%d.%d", ipnet.Mask[0], ipnet.Mask[1], ipnet.Mask[2], ipnet.Mask[3]),
							SubnetCIDR: fmt.Sprintf("%s/%d", networkIP.String(), ones),
						}
					}
				}
			}
		}
	}

	// Pass 2: fallback to first active UP non-loopback interface
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtualAdapter(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok {
				if ip4 := ipnet.IP.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() {
					ones, _ := ipnet.Mask.Size()
					networkIP := ip4.Mask(ipnet.Mask)
					return AdapterInfo{
						Name:       iface.Name,
						IP:         ip4.String(),
						Netmask:    fmt.Sprintf("%d.%d.%d.%d", ipnet.Mask[0], ipnet.Mask[1], ipnet.Mask[2], ipnet.Mask[3]),
						SubnetCIDR: fmt.Sprintf("%s/%d", networkIP.String(), ones),
					}
				}
			}
		}
	}

	return AdapterInfo{}
}

func isVirtualAdapter(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "vethernet") ||
		strings.Contains(n, "wsl") ||
		strings.Contains(n, "virtual") ||
		strings.Contains(n, "vmware") ||
		strings.Contains(n, "docker") ||
		strings.Contains(n, "veth") ||
		strings.Contains(n, "br-") ||
		strings.Contains(n, "loopback") ||
		strings.Contains(n, "bluetooth") ||
		strings.Contains(n, "tap")
}

// cidrFromIPAndMask calculates network CIDR from dotted IP and dotted mask.
func cidrFromIPAndMask(ipStr, maskStr string) string {
	ip := net.ParseIP(ipStr).To4()
	maskIP := net.ParseIP(maskStr).To4()
	if ip == nil || maskIP == nil {
		return ""
	}
	mask := net.IPv4Mask(maskIP[0], maskIP[1], maskIP[2], maskIP[3])
	networkIP := ip.Mask(mask)
	ones, _ := mask.Size()
	return fmt.Sprintf("%s/%d", networkIP.String(), ones)
}

// cidrAndMaskFromIPAndNetmask handles both dotted-decimal ("255.255.254.0") and hex ("0xfffffe00") masks.
func cidrAndMaskFromIPAndNetmask(ipStr, maskStr string) (string, string) {
	if strings.HasPrefix(strings.ToLower(maskStr), "0x") {
		cleanHex := strings.TrimPrefix(strings.ToLower(maskStr), "0x")
		if val, err := strconv.ParseUint(cleanHex, 16, 32); err == nil {
			b0 := byte(val >> 24)
			b1 := byte(val >> 16)
			b2 := byte(val >> 8)
			b3 := byte(val)
			mask := net.IPv4Mask(b0, b1, b2, b3)
			ip := net.ParseIP(ipStr).To4()
			if ip != nil {
				networkIP := ip.Mask(mask)
				ones, _ := mask.Size()
				return fmt.Sprintf("%s/%d", networkIP.String(), ones), fmt.Sprintf("%d.%d.%d.%d", b0, b1, b2, b3)
			}
		}
	}
	cidr := cidrFromIPAndMask(ipStr, maskStr)
	return cidr, maskStr
}
