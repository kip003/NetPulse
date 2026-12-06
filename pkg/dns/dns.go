package dns

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"netpulse/internal/netutil"
	"netpulse/internal/termui"
)

func runCmdWithTimeout(timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).Output()
}

func stripIPZone(ip string) string {
	ip = strings.TrimSpace(ip)
	if idx := strings.Index(ip, "%"); idx != -1 {
		ip = ip[:idx]
	}
	return ip
}

const (
	dnsHeaderSize       = 12
	dnsAnswerHeaderSize = 10
	C_RESET             = "\033[0m"
	C_BOLD              = "\033[1m"
	C_RED               = "\033[31m"
	C_GREEN             = "\033[32m"
	C_YELLOW            = "\033[33m"
	C_CYAN              = "\033[36m"
	C_MAGENTA           = "\033[35m"
	C_DIM               = "\033[2m"
)

// HostDNSConfig details the host system's active DNS resolver configuration,
// assignment mode (DHCP vs Statically assigned), source interface, and network topology.
type HostDNSConfig struct {
	Servers       []string `json:"servers"`
	IPv4Servers   []string `json:"ipv4_servers"`
	IPv6Servers   []string `json:"ipv6_servers"`
	Primary       string   `json:"primary"`
	Secondary     string   `json:"secondary"`
	Origin        string   `json:"origin"` // "DHCP Leased", "Statically Assigned", "System Resolv"
	IsDHCP        bool     `json:"is_dhcp"`
	Interface     string   `json:"interface"`
	DHCPServer    string   `json:"dhcp_server"`
	Gateway       string   `json:"gateway"`
	SearchDomains []string `json:"search_domains"`
	Source        string   `json:"source"`
}

// DNSResult contains benchmark metrics for a single resolver.
type DNSResult struct {
	Name             string                   `json:"name"`
	Provider         string                   `json:"provider"`
	ServerIP         string                   `json:"server_ip"`
	LatencyMS        float64                  `json:"latency_ms"`
	Status           string                   `json:"status"`
	Answer           string                   `json:"answer"`
	Probes           int                      `json:"probes,omitempty"`
	Category         string                   `json:"category"`
	Interface        string                   `json:"interface"`
	IsDHCP           bool                     `json:"is_dhcp"`
	IsActive         bool                     `json:"is_active"`
	WasAlreadyInList bool                     `json:"was_already_in_list"`
	Source           string                   `json:"source"`
	DetectedServers  []map[string]interface{} `json:"detected_servers"`
	HostConfig       *HostDNSConfig           `json:"host_config,omitempty"`
}

// DEFAULT_RESOLVERS defines standard global Anycast benchmark targets.
var DEFAULT_RESOLVERS = [][]string{
	{"Cloudflare Primary", "1.1.1.1", "Cloudflare"},
	{"Cloudflare Secondary", "1.0.0.1", "Cloudflare"},
	{"Google Primary", "8.8.8.8", "Google"},
	{"Google Secondary", "8.8.4.4", "Google"},
	{"Quad9 Secure", "9.9.9.9", "Quad9"},
	{"Quad9 Secondary", "149.112.112.112", "Quad9"},
	{"Cisco OpenDNS Home", "208.67.222.222", "Cisco OpenDNS"},
	{"Cisco OpenDNS Secondary", "208.67.220.220", "Cisco OpenDNS"},
}

// DetectHostDNSConfig inspects host operating system network stacks to extract
// DNS resolvers, distinguishing DHCP assignments from static configurations.
func DetectHostDNSConfig() (*HostDNSConfig, error) {
	switch runtime.GOOS {
	case "darwin":
		cfg := detectDarwinHostDNS()
		if cfg != nil && len(cfg.Servers) > 0 {
			return cfg, nil
		}
	case "windows":
		cfg := detectWindowsHostDNS()
		if cfg != nil && len(cfg.Servers) > 0 {
			return cfg, nil
		}
	case "linux":
		cfg := detectLinuxHostDNS()
		if cfg != nil && len(cfg.Servers) > 0 {
			return cfg, nil
		}
	}

	// Universal fallback via /etc/resolv.conf and default route
	return detectUnixResolvConf()
}

// DetectConfiguredDNSServers maintains backward compatibility with earlier callers.
func DetectConfiguredDNSServers() ([]map[string]interface{}, error) {
	cfg, err := DetectHostDNSConfig()
	if err != nil || cfg == nil {
		return detectLegacyResolvConf()
	}

	var results []map[string]interface{}
	for _, ip := range cfg.Servers {
		name := fmt.Sprintf("Host Active (%s)", ip)
		if ip == cfg.Primary {
			name = fmt.Sprintf("Host Primary (%s)", ip)
		} else if ip == cfg.Secondary {
			name = fmt.Sprintf("Host Secondary (%s)", ip)
		}
		results = append(results, map[string]interface{}{
			"name":      name,
			"ip":        ip,
			"interface": cfg.Interface,
			"source":    cfg.Source,
			"is_dhcp":   cfg.IsDHCP,
			"origin":    cfg.Origin,
		})
	}
	return results, nil
}

// detectDarwinHostDNS queries macOS scutil --dns and ipconfig getpacket.
func detectDarwinHostDNS() *HostDNSConfig {
	cfg := &HostDNSConfig{
		Origin: "System Resolv",
		Source: "macOS scutil & ipconfig",
	}

	out, err := runCmdWithTimeout(4*time.Second, "scutil", "--dns")
	if err != nil {
		return nil
	}

	lines := strings.Split(string(out), "\n")
	inResolver1 := false
	var servers []string
	var searchDomains []string
	iface := ""

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "resolver #1") {
			inResolver1 = true
			continue
		}
		if inResolver1 && (strings.HasPrefix(trimmed, "resolver #") || strings.HasPrefix(trimmed, "DNS configuration (for scoped queries)")) {
			// Finished unscoped resolver #1
			break
		}
		if !inResolver1 {
			continue
		}

		if strings.HasPrefix(trimmed, "nameserver[") {
			parts := strings.SplitN(trimmed, ":", 2)
			if len(parts) == 2 {
				ip := stripIPZone(parts[1])
				if net.ParseIP(ip) != nil {
					servers = append(servers, ip)
				}
			}
		} else if strings.HasPrefix(trimmed, "if_index") {
			// Format: if_index : 24 (en5)
			if idx := strings.Index(trimmed, "("); idx != -1 {
				end := strings.Index(trimmed[idx:], ")")
				if end != -1 {
					iface = strings.TrimSpace(trimmed[idx+1 : idx+end])
				}
			}
		} else if strings.HasPrefix(trimmed, "search domain[") || strings.HasPrefix(trimmed, "domain :") {
			parts := strings.SplitN(trimmed, ":", 2)
			if len(parts) == 2 {
				d := strings.TrimSpace(parts[1])
				if d != "" && !strings.Contains(d, "arpa") {
					searchDomains = append(searchDomains, d)
				}
			}
		}
	}

	cfg.Interface = iface
	cfg.SearchDomains = searchDomains

	// Check DHCP packet information for the discovered interface
	isDHCP := false
	var dhcpDNS []string
	var dhcpServer string
	var gateway string

	if iface != "" {
		pktOut, pktErr := runCmdWithTimeout(4*time.Second, "ipconfig", "getpacket", iface)
		if pktErr == nil && len(pktOut) > 0 {
			pktLines := strings.Split(string(pktOut), "\n")
			for _, pLine := range pktLines {
				pLine = strings.TrimSpace(pLine)
				if strings.HasPrefix(pLine, "server_identifier") {
					parts := strings.SplitN(pLine, ":", 2)
					if len(parts) == 2 {
						dhcpServer = strings.TrimSpace(parts[1])
					}
				} else if strings.HasPrefix(pLine, "router") {
					parts := strings.SplitN(pLine, ":", 2)
					if len(parts) == 2 {
						gwRaw := strings.Trim(strings.TrimSpace(parts[1]), "{}")
						gwList := strings.Split(gwRaw, ",")
						if len(gwList) > 0 {
							gateway = strings.TrimSpace(gwList[0])
						}
					}
				} else if strings.HasPrefix(pLine, "domain_name_server") {
					parts := strings.SplitN(pLine, ":", 2)
					if len(parts) == 2 {
						dnsRaw := strings.Trim(strings.TrimSpace(parts[1]), "{}")
						for _, dnsPart := range strings.Split(dnsRaw, ",") {
							ip := strings.TrimSpace(dnsPart)
							if net.ParseIP(ip) != nil {
								dhcpDNS = append(dhcpDNS, ip)
							}
						}
					}
				}
			}

			if len(dhcpDNS) > 0 || dhcpServer != "" {
				isDHCP = true
			}
		}
	}

	// Reconcile whether host DNS matched DHCP or was statically configured
	if isDHCP && len(dhcpDNS) > 0 {
		// Compare configured servers with DHCP lease
		matchedDHCP := false
		for _, s := range servers {
			for _, d := range dhcpDNS {
				if s == d {
					matchedDHCP = true
					break
				}
			}
		}
		if matchedDHCP {
			cfg.IsDHCP = true
			cfg.Origin = "DHCP Leased"
		} else {
			cfg.IsDHCP = false
			cfg.Origin = "Statically Assigned"
		}
	} else if len(servers) > 0 {
		cfg.IsDHCP = false
		cfg.Origin = "Statically Assigned"
	}

	// If scutil had no nameservers, use dhcpDNS if available
	if len(servers) == 0 && len(dhcpDNS) > 0 {
		servers = dhcpDNS
		cfg.IsDHCP = true
		cfg.Origin = "DHCP Leased"
	}

	cfg.DHCPServer = dhcpServer
	cfg.Gateway = gateway
	populateHostServers(cfg, servers)
	return cfg
}

// detectWindowsHostDNS runs ipconfig /all to extract adapter DNS & DHCP properties.
func detectWindowsHostDNS() *HostDNSConfig {
	out, err := runCmdWithTimeout(5*time.Second, "ipconfig", "/all")
	if err != nil {
		return nil
	}

	cfg := &HostDNSConfig{
		Origin: "System Resolv",
		Source: "Windows ipconfig /all",
	}

	lines := strings.Split(string(out), "\n")
	var currentAdapter string
	var bestAdapter string
	var adapterOrder []string
	seenAdapter := make(map[string]bool)
	var adapterDNS map[string][]string = make(map[string][]string)
	var adapterDHCP map[string]bool = make(map[string]bool)
	var adapterDHCPServer map[string]string = make(map[string]string)
	var adapterGateway map[string]string = make(map[string]string)
	var readingDNS bool

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)

		// Adapter header: e.g. "Ethernet adapter Ethernet:" or "Wireless LAN adapter Wi-Fi:"
		if strings.HasSuffix(trimmed, ":") && (strings.Contains(line, "adapter") || strings.Contains(line, "Adapter")) {
			adapterName := strings.TrimSuffix(trimmed, ":")
			if idx := strings.Index(adapterName, "adapter "); idx != -1 {
				currentAdapter = strings.TrimSpace(adapterName[idx+8:])
			} else {
				currentAdapter = adapterName
			}
			if currentAdapter != "" && !seenAdapter[currentAdapter] {
				seenAdapter[currentAdapter] = true
				adapterOrder = append(adapterOrder, currentAdapter)
			}
			readingDNS = false
			continue
		}

		if currentAdapter == "" {
			continue
		}

		if strings.Contains(line, "DHCP Enabled") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				val := strings.ToLower(strings.TrimSpace(parts[1]))
				adapterDHCP[currentAdapter] = strings.HasPrefix(val, "yes")
			}
			readingDNS = false
		} else if strings.Contains(line, "DHCP Server") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				adapterDHCPServer[currentAdapter] = strings.TrimSpace(parts[1])
			}
			readingDNS = false
		} else if strings.Contains(line, "Default Gateway") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				gw := strings.TrimSpace(parts[1])
				if idx := strings.Index(gw, "%"); idx != -1 {
					gw = gw[:idx]
				}
				if net.ParseIP(gw) != nil {
					adapterGateway[currentAdapter] = gw
					bestAdapter = currentAdapter
				}
			}
			readingDNS = false
		} else if strings.Contains(line, "DNS Servers") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				ip := strings.TrimSpace(parts[1])
				if idx := strings.Index(ip, "%"); idx != -1 {
					ip = ip[:idx]
				}
				if net.ParseIP(ip) != nil {
					adapterDNS[currentAdapter] = append(adapterDNS[currentAdapter], ip)
				}
				readingDNS = true
			}
		} else if readingDNS {
			// Indented continuation line for additional DNS servers
			ip := strings.TrimSpace(trimmed)
			if idx := strings.Index(ip, "%"); idx != -1 {
				ip = ip[:idx]
			}
			if net.ParseIP(ip) != nil {
				adapterDNS[currentAdapter] = append(adapterDNS[currentAdapter], ip)
			} else if trimmed != "" {
				readingDNS = false
			}
		}
	}

	// Pick adapter with gateway, or first with DNS in deterministic encounter order
	selected := bestAdapter
	if selected == "" {
		for _, ad := range adapterOrder {
			if len(adapterDNS[ad]) > 0 {
				selected = ad
				break
			}
		}
	}

	if selected != "" {
		cfg.Interface = selected
		cfg.IsDHCP = adapterDHCP[selected]
		if cfg.IsDHCP {
			cfg.Origin = "DHCP Leased"
		} else {
			cfg.Origin = "Statically Assigned"
		}
		cfg.DHCPServer = adapterDHCPServer[selected]
		cfg.Gateway = adapterGateway[selected]
		populateHostServers(cfg, adapterDNS[selected])
		return cfg
	}

	return nil
}

// detectLinuxHostDNS inspects Linux network configuration across systemd-resolved,
// NetworkManager, /etc/network/interfaces (ifupdown), Netplan, sysconfig, and resolv.conf.
func detectLinuxHostDNS() *HostDNSConfig {
	// 1. Try resolvectl status or systemd-resolve --status
	if resolvedCfg := detectSystemdResolvedDNS(); resolvedCfg != nil && len(resolvedCfg.Servers) > 0 {
		return resolvedCfg
	}

	// 2. Try Debian/Ubuntu /etc/network/interfaces and /etc/network/interfaces.d/*
	if ifupCfg := detectInterfacesFileDNS(); ifupCfg != nil && len(ifupCfg.Servers) > 0 {
		return ifupCfg
	}

	// 3. Try Netplan (/etc/netplan/*.yaml, *.yml)
	if netplanCfg := detectNetplanDNS(); netplanCfg != nil && len(netplanCfg.Servers) > 0 {
		return netplanCfg
	}

	// 4. Try nmcli (NetworkManager)
	if nmCfg := detectNetworkManagerDNS(); nmCfg != nil && len(nmCfg.Servers) > 0 {
		return nmCfg
	}

	// 5. Try Red Hat / CentOS / Fedora /etc/sysconfig/network-scripts/ifcfg-*
	if sysCfg := detectSysconfigDNS(); sysCfg != nil && len(sysCfg.Servers) > 0 {
		return sysCfg
	}

	// 6. Try NetworkManager keyfiles (/etc/NetworkManager/system-connections/*.nmconnection)
	if nmConnCfg := detectNMConnectionDNS(); nmConnCfg != nil && len(nmConnCfg.Servers) > 0 {
		return nmConnCfg
	}

	// 7. Fallback to /run/systemd/resolve/resolv.conf, /run/NetworkManager/resolv.conf, /etc/resolv.conf
	uCfg, _ := detectUnixResolvConf()
	if uCfg != nil && len(uCfg.Servers) > 0 {
		return uCfg
	}

	// 8. Gateway DNS Fallback:
	// If no explicit DNS servers were discovered, but the host has an active default gateway
	// (e.g. router at 192.168.80.1), check if it serves DNS.
	gw := detectDefaultGateway()
	if gw != "" && net.ParseIP(gw) != nil {
		if testGatewayDNS(gw) {
			cfg := &HostDNSConfig{
				Origin:    "DHCP / Gateway Forwarder",
				Source:    fmt.Sprintf("Default Gateway DNS (%s)", gw),
				Interface: "default",
				Gateway:   gw,
				IsDHCP:    true,
			}
			populateHostServers(cfg, []string{gw})
			return cfg
		}
	}

	return uCfg
}

func detectSystemdResolvedDNS() *HostDNSConfig {
	var out []byte
	var err error
	if out, err = runCmdWithTimeout(4*time.Second, "resolvectl", "status"); err != nil {
		out, err = runCmdWithTimeout(4*time.Second, "systemd-resolve", "--status")
	}
	if err != nil || len(out) == 0 {
		return nil
	}

	lines := strings.Split(string(out), "\n")
	var servers []string
	var currentLink string
	isDHCP := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Link ") {
			currentLink = trimmed
		}
		if strings.HasPrefix(trimmed, "DNS Servers:") || strings.HasPrefix(trimmed, "Current DNS Server:") {
			parts := strings.SplitN(trimmed, ":", 2)
			if len(parts) == 2 {
				for _, f := range strings.Fields(parts[1]) {
					if net.ParseIP(f) != nil && f != "127.0.0.53" {
						servers = append(servers, f)
					}
				}
			}
		}
		if strings.Contains(trimmed, "DHCP4: yes") || strings.Contains(trimmed, "+DHCP") {
			isDHCP = true
		}
	}

	if len(servers) == 0 {
		return nil
	}

	cfg := &HostDNSConfig{
		Origin:    "Statically Assigned",
		Source:    "systemd-resolved",
		Interface: currentLink,
		IsDHCP:    isDHCP,
		Gateway:   detectDefaultGateway(),
	}
	if isDHCP {
		cfg.Origin = "DHCP Leased"
	}
	populateHostServers(cfg, servers)
	return cfg
}

func detectInterfacesFileDNS() *HostDNSConfig {
	paths := []string{"/etc/network/interfaces"}
	if entries, err := os.ReadDir("/etc/network/interfaces.d"); err == nil {
		for _, e := range entries {
			if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
				paths = append(paths, filepath.Join("/etc/network/interfaces.d", e.Name()))
			}
		}
	}

	var servers []string
	var searchDomains []string
	var ifaceName string
	var gateway string
	isDHCP := false
	var sourceFile string

	for _, p := range paths {
		content, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(content), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") || trimmed == "" {
				continue
			}

			if strings.HasPrefix(trimmed, "iface ") {
				parts := strings.Fields(trimmed)
				if len(parts) >= 4 {
					ifaceName = parts[1]
					if parts[3] == "dhcp" {
						isDHCP = true
					}
				}
			}

			if strings.HasPrefix(trimmed, "dns-nameservers ") || strings.HasPrefix(trimmed, "dns-nameserver ") {
				parts := strings.Fields(trimmed)
				for _, ip := range parts[1:] {
					ip = strings.TrimSpace(ip)
					if net.ParseIP(ip) != nil {
						servers = append(servers, ip)
						sourceFile = p
					}
				}
			}

			if strings.HasPrefix(trimmed, "dns-search ") {
				parts := strings.Fields(trimmed)
				for _, d := range parts[1:] {
					if d != "" && !strings.Contains(d, "arpa") {
						searchDomains = append(searchDomains, d)
					}
				}
			}

			if strings.HasPrefix(trimmed, "gateway ") {
				parts := strings.Fields(trimmed)
				if len(parts) >= 2 {
					gateway = parts[1]
				}
			}
		}
		if len(servers) > 0 {
			break
		}
	}

	if len(servers) == 0 {
		return nil
	}

	cfg := &HostDNSConfig{
		Origin:        "Statically Assigned",
		Source:        sourceFile,
		Interface:     ifaceName,
		Gateway:       gateway,
		SearchDomains: searchDomains,
		IsDHCP:        isDHCP,
	}
	if isDHCP {
		cfg.Origin = "DHCP Leased"
	}
	if cfg.Gateway == "" {
		cfg.Gateway = detectDefaultGateway()
	}
	populateHostServers(cfg, servers)
	return cfg
}

func yamlIndentLevel(line string) int {
	n := 0
	for _, r := range line {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

// parseNetplanYAML extracts DNS addresses and search domains from Netplan YAML content
// while respecting YAML indentation blocks so sibling sections (e.g. routes:) are not misparsed.
func parseNetplanYAML(content string) (servers []string, searchDomains []string) {
	lines := strings.Split(content, "\n")
	inNameservers := false
	nameserversIndent := -1
	inAddressesList := false
	inSearchList := false

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := yamlIndentLevel(line)

		if inNameservers && indent <= nameserversIndent {
			inNameservers = false
			inAddressesList = false
			inSearchList = false
		}

		if strings.HasPrefix(trimmed, "nameservers:") {
			inNameservers = true
			nameserversIndent = indent
			inAddressesList = false
			inSearchList = false
			continue
		}

		if !inNameservers {
			continue
		}

		if strings.HasPrefix(trimmed, "addresses:") {
			inAddressesList = true
			inSearchList = false
			addrPart := strings.TrimSpace(strings.TrimPrefix(trimmed, "addresses:"))
			if addrPart != "" {
				addrPart = strings.Trim(addrPart, " []")
				for _, item := range strings.Split(addrPart, ",") {
					item = strings.Trim(strings.TrimSpace(item), `"'`)
					if net.ParseIP(item) != nil {
						servers = append(servers, item)
					}
				}
				inAddressesList = false
			}
		} else if strings.HasPrefix(trimmed, "search:") {
			inSearchList = true
			inAddressesList = false
			searchPart := strings.TrimSpace(strings.TrimPrefix(trimmed, "search:"))
			if searchPart != "" {
				searchPart = strings.Trim(searchPart, " []")
				for _, item := range strings.Split(searchPart, ",") {
					item = strings.Trim(strings.TrimSpace(item), `"'`)
					if item != "" && !strings.Contains(item, "arpa") {
						searchDomains = append(searchDomains, item)
					}
				}
				inSearchList = false
			}
		} else if strings.HasPrefix(trimmed, "- ") {
			item := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")), `"'`)
			if inAddressesList && net.ParseIP(item) != nil {
				servers = append(servers, item)
			} else if inSearchList && item != "" && !strings.Contains(item, "arpa") {
				searchDomains = append(searchDomains, item)
			}
		} else if strings.Contains(trimmed, ":") {
			inAddressesList = false
			inSearchList = false
		}
	}
	return servers, searchDomains
}

func detectNetplanDNS() *HostDNSConfig {
	matches, err := filepath.Glob("/etc/netplan/*.y*ml")
	if err != nil || len(matches) == 0 {
		return nil
	}

	var servers []string
	var searchDomains []string
	var sourceFile string

	for _, p := range matches {
		content, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		fileServers, fileSearch := parseNetplanYAML(string(content))
		if len(fileServers) > 0 {
			servers = append(servers, fileServers...)
			searchDomains = append(searchDomains, fileSearch...)
			sourceFile = p
			break
		}
	}

	if len(servers) == 0 {
		return nil
	}

	cfg := &HostDNSConfig{
		Origin:        "Statically Assigned",
		Source:        sourceFile,
		SearchDomains: searchDomains,
		Gateway:       detectDefaultGateway(),
	}
	populateHostServers(cfg, servers)
	return cfg
}

func detectNetworkManagerDNS() *HostDNSConfig {
	out, err := runCmdWithTimeout(4*time.Second, "nmcli", "-t", "-f", "IP4.DNS,DEVICE", "dev", "show")
	if err != nil || len(out) == 0 {
		return nil
	}

	var servers []string
	var ifaceName string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "IP4.DNS") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				ip := strings.TrimSpace(parts[1])
				if net.ParseIP(ip) != nil {
					servers = append(servers, ip)
				}
			}
		} else if strings.HasPrefix(line, "GENERAL.DEVICE:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 && ifaceName == "" {
				ifaceName = strings.TrimSpace(parts[1])
			}
		}
	}

	if len(servers) == 0 {
		return nil
	}

	cfg := &HostDNSConfig{
		Origin:    "NetworkManager",
		Source:    "nmcli dev show",
		Interface: ifaceName,
		Gateway:   detectDefaultGateway(),
	}
	populateHostServers(cfg, servers)
	return cfg
}

func detectSysconfigDNS() *HostDNSConfig {
	matches, err := filepath.Glob("/etc/sysconfig/network-scripts/ifcfg-*")
	if err != nil || len(matches) == 0 {
		return nil
	}

	var servers []string
	var ifaceName string
	var sourceFile string
	isDHCP := false

	for _, p := range matches {
		content, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(content), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "DNS1=") || strings.HasPrefix(trimmed, "DNS2=") || strings.HasPrefix(trimmed, "DNS3=") {
				val := strings.Trim(strings.SplitN(trimmed, "=", 2)[1], `"'`)
				if net.ParseIP(val) != nil {
					servers = append(servers, val)
					sourceFile = p
				}
			} else if strings.HasPrefix(trimmed, "DEVICE=") {
				ifaceName = strings.Trim(strings.SplitN(trimmed, "=", 2)[1], `"'`)
			} else if strings.HasPrefix(trimmed, "BOOTPROTO=") {
				proto := strings.ToLower(strings.Trim(strings.SplitN(trimmed, "=", 2)[1], `"'`))
				if proto == "dhcp" {
					isDHCP = true
				}
			}
		}
		if len(servers) > 0 {
			break
		}
	}

	if len(servers) == 0 {
		return nil
	}

	cfg := &HostDNSConfig{
		Origin:    "Statically Assigned",
		Source:    sourceFile,
		Interface: ifaceName,
		IsDHCP:    isDHCP,
		Gateway:   detectDefaultGateway(),
	}
	if isDHCP {
		cfg.Origin = "DHCP Leased"
	}
	populateHostServers(cfg, servers)
	return cfg
}

func detectNMConnectionDNS() *HostDNSConfig {
	matches, err := filepath.Glob("/etc/NetworkManager/system-connections/*.nmconnection")
	if err != nil || len(matches) == 0 {
		return nil
	}

	var servers []string
	var sourceFile string

	for _, p := range matches {
		content, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(content), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "dns=") {
				val := strings.TrimPrefix(trimmed, "dns=")
				for _, s := range strings.Split(val, ";") {
					s = strings.TrimSpace(s)
					if net.ParseIP(s) != nil {
						servers = append(servers, s)
						sourceFile = p
					}
				}
			}
		}
		if len(servers) > 0 {
			break
		}
	}

	if len(servers) == 0 {
		return nil
	}

	cfg := &HostDNSConfig{
		Origin:  "NetworkManager Keyfile",
		Source:  sourceFile,
		Gateway: detectDefaultGateway(),
	}
	populateHostServers(cfg, servers)
	return cfg
}

func testGatewayDNS(gatewayIP string) bool {
	lat, status, _ := queryDNSUDPFallback(gatewayIP, "google.com", "A")
	return status == "OK" && lat > 0
}

// detectUnixResolvConf parses standard Unix /etc/resolv.conf files and default routes.
func detectUnixResolvConf() (*HostDNSConfig, error) {
	cfg := &HostDNSConfig{
		Origin: "System Resolv",
		Source: "/etc/resolv.conf",
	}

	paths := []string{
		"/run/systemd/resolve/resolv.conf",
		"/run/NetworkManager/resolv.conf",
		"/run/resolvconf/resolv.conf",
		"/etc/resolvconf/run/resolv.conf",
		"/etc/resolv.conf",
	}
	var servers []string
	var loopbackServers []string
	var searchDomains []string
	hasDHCPHints := false

	for _, p := range paths {
		content, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		raw := string(content)
		if strings.Contains(raw, "NetworkManager") || strings.Contains(raw, "dhcpcd") || strings.Contains(raw, "systemd-resolved") {
			hasDHCPHints = true
		}

		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "nameserver") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					ip := fields[1]
					if net.ParseIP(ip) != nil {
						if ip == "127.0.0.53" || ip == "127.0.0.1" {
							loopbackServers = append(loopbackServers, ip)
						} else {
							servers = append(servers, ip)
							cfg.Source = p
						}
					}
				}
			} else if strings.HasPrefix(line, "search") || strings.HasPrefix(line, "domain") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					for _, d := range fields[1:] {
						if d != "" && !strings.Contains(d, "arpa") {
							searchDomains = append(searchDomains, d)
						}
					}
				}
			}
		}
		if len(servers) > 0 {
			break
		}
	}

	if len(servers) == 0 && len(loopbackServers) > 0 {
		servers = loopbackServers
	}

	cfg.Gateway = detectDefaultGateway()
	if cfg.Gateway != "" {
		// If nameserver matches default gateway, it is typically DHCP routed
		for _, s := range servers {
			if s == cfg.Gateway {
				hasDHCPHints = true
				break
			}
		}
	}

	cfg.SearchDomains = searchDomains
	if hasDHCPHints {
		cfg.IsDHCP = true
		cfg.Origin = "DHCP Leased"
	} else if len(servers) > 0 {
		cfg.IsDHCP = false
		cfg.Origin = "Statically Assigned"
	}

	populateHostServers(cfg, servers)
	return cfg, nil
}

func populateHostServers(cfg *HostDNSConfig, rawServers []string) {
	seen := make(map[string]bool)
	for _, s := range rawServers {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		ipObj := net.ParseIP(s)
		if ipObj == nil {
			continue
		}
		seen[s] = true
		cfg.Servers = append(cfg.Servers, s)
		if ipObj.To4() != nil {
			cfg.IPv4Servers = append(cfg.IPv4Servers, s)
		} else {
			cfg.IPv6Servers = append(cfg.IPv6Servers, s)
		}
	}

	if len(cfg.IPv4Servers) > 0 {
		cfg.Primary = cfg.IPv4Servers[0]
		if len(cfg.IPv4Servers) > 1 {
			cfg.Secondary = cfg.IPv4Servers[1]
		}
	} else if len(cfg.Servers) > 0 {
		cfg.Primary = cfg.Servers[0]
		if len(cfg.Servers) > 1 {
			cfg.Secondary = cfg.Servers[1]
		}
	}
}

func detectDefaultGateway() string {
	return netutil.DetectDefaultGateway()
}

func detectLegacyResolvConf() ([]map[string]interface{}, error) {
	detected := make([]map[string]interface{}, 0)
	if content, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, line := range strings.Split(string(content), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "nameserver") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					nsIP := fields[1]
					if net.ParseIP(nsIP) != nil {
						detected = append(detected, map[string]interface{}{
							"name":      fmt.Sprintf("System Resolv (%s)", nsIP),
							"ip":        nsIP,
							"interface": "system",
							"source":    "/etc/resolv.conf",
							"is_dhcp":   false,
						})
					}
				}
			}
		}
	}
	return detected, nil
}

// BenchmarkDNS performs multi-cycle RTT latency measurements across configured
// local host DNS resolvers (DHCP or Static) and global Anycast benchmark providers.
func BenchmarkDNS(domain, recordType string, customResolvers []map[string]interface{}, probes int, detectActive bool) ([]DNSResult, error) {
	cleanDomain := strings.TrimSpace(domain)
	if cleanDomain == "" || strings.HasPrefix(cleanDomain, "-") || strings.HasPrefix(cleanDomain, "+") {
		return nil, fmt.Errorf("invalid domain name: %s", domain)
	}
	if probes <= 0 {
		probes = 3
	}

	type targetItem struct {
		Name             string
		Provider         string
		IP               string
		Category         string
		Interface        string
		IsDHCP           bool
		IsActive         bool
		WasAlreadyInList bool
		Source           string
	}

	var targets []targetItem
	seenIPs := make(map[string]int)

	var hostCfg *HostDNSConfig
	if detectActive {
		cfg, err := DetectHostDNSConfig()
		if err == nil && cfg != nil {
			hostCfg = cfg
		}
	}

	// 1. Add host DNS servers (DHCP or statically assigned)
	if hostCfg != nil {
		for idx, ip := range hostCfg.Servers {
			if net.ParseIP(ip) == nil {
				continue
			}

			// Check if host IP matches a known public benchmark resolver
			pubMatchName := ""
			for _, pub := range DEFAULT_RESOLVERS {
				if pub[1] == ip {
					pubMatchName = pub[0]
					break
				}
			}

			cat := fmt.Sprintf("Host Active (%s)", hostCfg.Origin)
			name := fmt.Sprintf("Host Active DNS (%s)", ip)
			if ip == hostCfg.Primary {
				name = fmt.Sprintf("Host Primary DNS (%s)", ip)
			} else if ip == hostCfg.Secondary {
				name = fmt.Sprintf("Host Secondary DNS (%s)", ip)
			}

			alreadyInList := false
			provider := "Local Host System"
			if pubMatchName != "" {
				alreadyInList = true
				name = fmt.Sprintf("%s (Host Active)", pubMatchName)
				cat = fmt.Sprintf("Host Active & %s", pubMatchName)
				provider = pubMatchName
			}

			seenIPs[ip] = len(targets)
			targets = append(targets, targetItem{
				Name:             name,
				Provider:         provider,
				IP:               ip,
				Category:         cat,
				Interface:        hostCfg.Interface,
				IsDHCP:           hostCfg.IsDHCP,
				IsActive:         true,
				WasAlreadyInList: alreadyInList,
				Source:           hostCfg.Origin,
			})
			_ = idx
		}
	}

	// 2. Add public benchmark servers ("unless they are one and the same")
	for _, pub := range DEFAULT_RESOLVERS {
		pubName := pub[0]
		ip := pub[1]
		provider := pubName
		if len(pub) >= 3 {
			provider = pub[2]
		}

		if idx, exists := seenIPs[ip]; exists {
			// One and the same! Do not duplicate. Enrich existing entry
			targets[idx].WasAlreadyInList = true
			targets[idx].IsActive = true
			if !strings.Contains(targets[idx].Name, pubName) {
				targets[idx].Name = fmt.Sprintf("%s (%s)", pubName, targets[idx].Name)
			}
			targets[idx].Provider = provider
			continue
		}

		seenIPs[ip] = len(targets)
		targets = append(targets, targetItem{
			Name:             pubName,
			Provider:         provider,
			IP:               ip,
			Category:         "Public Benchmark",
			Interface:        "",
			IsDHCP:           false,
			IsActive:         false,
			WasAlreadyInList: false,
			Source:           "Public Anycast",
		})
	}

	// 3. Add any additional custom resolvers
	for _, cr := range customResolvers {
		ip := mapStr(cr, "ip", "")
		if ip == "" || net.ParseIP(ip) == nil {
			continue
		}
		if _, exists := seenIPs[ip]; exists {
			continue
		}
		name := mapStr(cr, "name", "Custom Resolver")
		seenIPs[ip] = len(targets)
		targets = append(targets, targetItem{
			Name:             name,
			Provider:         "Custom Resolver",
			IP:               ip,
			Category:         mapStr(cr, "category", "Custom"),
			Interface:        mapStr(cr, "interface", ""),
			IsDHCP:           mapBool(cr, "is_dhcp", false),
			IsActive:         mapBool(cr, "is_active", false),
			WasAlreadyInList: false,
			Source:           mapStr(cr, "source", "User Input"),
		})
	}

	type probeResult struct {
		target  targetItem
		latency float64
		status  string
		answer  string
	}

	ch := make(chan probeResult, len(targets))
	for _, t := range targets {
		go func(item targetItem) {
			var totalLat float64
			var validCount int
			finalStatus := "TIMEOUT"
			finalAnswer := "No Response"

			for p := 0; p < probes; p++ {
				lat, status, ans := queryDNSUDPFallback(item.IP, cleanDomain, recordType)
				if status == "OK" {
					totalLat += lat
					validCount++
					finalStatus = "OK"
					if ans != "" && ans != "Resolved" && ans != "No Answer Records" {
						finalAnswer = ans
					}
				} else if finalStatus != "OK" {
					finalStatus = status
					finalAnswer = ans
				}
			}

			avgLat := 0.0
			if validCount > 0 {
				avgLat = totalLat / float64(validCount)
			}
			ch <- probeResult{
				target:  item,
				latency: avgLat,
				status:  finalStatus,
				answer:  finalAnswer,
			}
		}(t)
	}

	var results []DNSResult
	for i := 0; i < len(targets); i++ {
		pr := <-ch
		results = append(results, DNSResult{
			Name:             pr.target.Name,
			Provider:         pr.target.Provider,
			ServerIP:         pr.target.IP,
			LatencyMS:        pr.latency,
			Status:           pr.status,
			Answer:           pr.answer,
			Probes:           probes,
			Category:         pr.target.Category,
			Interface:        pr.target.Interface,
			IsDHCP:           pr.target.IsDHCP,
			IsActive:         pr.target.IsActive,
			WasAlreadyInList: pr.target.WasAlreadyInList,
			Source:           pr.target.Source,
			HostConfig:       hostCfg,
		})
	}

	// Sort results: OK statuses first, sorted ascending by latency (fastest first)
	sort.Slice(results, func(i, j int) bool {
		if (results[i].Status == "OK") != (results[j].Status == "OK") {
			return results[i].Status == "OK"
		}
		return results[i].LatencyMS < results[j].LatencyMS
	})

	return results, nil
}

// DisplayDNSResults renders the DNS benchmark speed ranking and host DNS configuration.
func DisplayDNSResults(domain, recordType string, results []DNSResult) {
	probes := 3
	if len(results) > 0 && results[0].Probes > 0 {
		probes = results[0].Probes
	}
	fmt.Printf("\n%s%s❖ NetPulse DNS Benchmark & Global Resolver Speed Ranking%s\n", C_BOLD, C_CYAN, C_RESET)
	fmt.Printf("%sTarget Domain: %s%s%s (Query Type: %s) | Probes: %d per resolver%s\n\n",
		C_DIM, C_BOLD, domain, C_DIM, recordType, probes, C_RESET)

	// Display Host System DNS Configuration block
	var hostCfg *HostDNSConfig
	for _, r := range results {
		if r.HostConfig != nil {
			hostCfg = r.HostConfig
			break
		}
	}

	if hostCfg != nil {
		fmt.Printf("%s❖ Host System DNS Configuration:%s\n", C_BOLD, C_RESET)
		ifaceDisp := hostCfg.Interface
		if ifaceDisp == "" {
			ifaceDisp = "default"
		}
		originColor := C_GREEN
		if !hostCfg.IsDHCP {
			originColor = C_CYAN
		}
		fmt.Printf("  • %sAssignment Mode%s : %s%s%s (Interface: %s)\n",
			C_BOLD, C_RESET, originColor+C_BOLD, hostCfg.Origin, C_RESET, ifaceDisp)
		if hostCfg.Primary != "" {
			fmt.Printf("  • %sPrimary DNS    %s : %s\n", C_BOLD, C_RESET, hostCfg.Primary)
		}
		if hostCfg.Secondary != "" {
			fmt.Printf("  • %sSecondary DNS  %s : %s\n", C_BOLD, C_RESET, hostCfg.Secondary)
		}
		if hostCfg.DHCPServer != "" {
			fmt.Printf("  • %sDHCP Server    %s : %s\n", C_BOLD, C_RESET, hostCfg.DHCPServer)
		}
		if hostCfg.Gateway != "" {
			fmt.Printf("  • %sDefault Gateway%s : %s\n", C_BOLD, C_RESET, hostCfg.Gateway)
		}
		if len(hostCfg.SearchDomains) > 0 {
			fmt.Printf("  • %sSearch Domains %s : %s\n", C_BOLD, C_RESET, strings.Join(hostCfg.SearchDomains, ", "))
		}
		if hostCfg.Source != "" {
			fmt.Printf("  • %sDetection Basis%s : %s\n", C_BOLD, C_RESET, hostCfg.Source)
		}
		fmt.Println()
	}

	header := fmt.Sprintf("%-4s %-32s %-16s %-12s %-8s %-24s %s",
		"#", "RESOLVER NAME", "SERVER IP", "LATENCY", "STATUS", "ROLE / SOURCE", "RESOLVED ANSWER")
	fmt.Println(C_BOLD + header + C_RESET)
	fmt.Println(strings.Repeat("─", 116))

	var fastestPub *DNSResult
	var activeHost *DNSResult

	for i, r := range results {
		latColor := C_GREEN
		if r.LatencyMS >= 60.0 {
			latColor = C_RED
		} else if r.LatencyMS >= 25.0 {
			latColor = C_YELLOW
		}

		statusColor := C_GREEN
		if r.Status != "OK" {
			statusColor = C_RED
		}

		roleDisp := r.Category
		if r.IsActive {
			if r.WasAlreadyInList {
				roleDisp = fmt.Sprintf("%s★ Host & Public%s", C_GREEN+C_BOLD, C_RESET)
			} else if r.IsDHCP {
				roleDisp = fmt.Sprintf("%s★ Host Active (DHCP)%s", C_GREEN+C_BOLD, C_RESET)
			} else {
				roleDisp = fmt.Sprintf("%s★ Host Active (Static)%s", C_CYAN+C_BOLD, C_RESET)
			}
			if activeHost == nil && r.Status == "OK" {
				activeHost = &results[i]
			}
		} else {
			if fastestPub == nil && r.Status == "OK" {
				fastestPub = &results[i]
			}
		}

		fmt.Printf("%-4d %-32s %-16s %s%6.1f ms%s   %s%-8s%s %s %s\n",
			i+1,
			truncate(r.Name, 32),
			r.ServerIP,
			latColor, r.LatencyMS, C_RESET,
			statusColor, r.Status, C_RESET,
			termui.PadVisible(roleDisp, 24),
			truncate(r.Answer, 32),
		)
	}
	fmt.Println(strings.Repeat("─", 116))

	// Executive Summary & DNS Tuning Recommendation
	if len(results) > 0 {
		fmt.Printf("\n%s❖ Executive Benchmark Summary & DNS Tuning Advisory:%s\n", C_BOLD, C_RESET)
		if fastestPub != nil {
			fmt.Printf("  • %sFastest Public DNS%s : %s%s (%s)%s in %.1f ms\n",
				C_BOLD, C_RESET, C_GREEN+C_BOLD, fastestPub.Name, fastestPub.ServerIP, C_RESET, fastestPub.LatencyMS)
		}
		if activeHost != nil {
			originLabel := "Configured"
			if activeHost.IsDHCP {
				originLabel = "DHCP Leased"
			} else if activeHost.HostConfig != nil && activeHost.HostConfig.Origin != "" {
				originLabel = activeHost.HostConfig.Origin
			}
			fmt.Printf("  • %sCurrent Host DNS  %s : %s%s (%s) [%s]%s in %.1f ms\n",
				C_BOLD, C_RESET, C_CYAN+C_BOLD, activeHost.Name, activeHost.ServerIP, originLabel, C_RESET, activeHost.LatencyMS)

			if fastestPub != nil {
				delta := activeHost.LatencyMS - fastestPub.LatencyMS
				if activeHost.ServerIP == fastestPub.ServerIP || activeHost.WasAlreadyInList {
					fmt.Printf("  • %sPerformance State%s  : %sYour host is configured directly with %s (%s), operating at top global Anycast performance.%s\n",
						C_BOLD, C_RESET, C_GREEN+C_BOLD, fastestPub.Name, fastestPub.ServerIP, C_RESET)
				} else if delta > 3.0 && activeHost.LatencyMS > 0 {
					pct := (delta / activeHost.LatencyMS) * 100.0
					fmt.Printf("  • %sPerformance Gain %s  : %sSwitching to %s (%s) would reduce DNS latency by %.1f ms (%.0f%% faster)%s\n",
						C_BOLD, C_RESET, C_GREEN+C_BOLD, fastestPub.Name, fastestPub.ServerIP, delta, pct, C_RESET)
				} else if delta < -2.0 && fastestPub.LatencyMS > 0 {
					adv := -delta
					pct := (adv / fastestPub.LatencyMS) * 100.0
					fmt.Printf("  • %sPerformance State%s  : %sYour local host DNS (%s) is outperforming public Anycast by %.1f ms (%.0f%% faster local cache).%s\n",
						C_BOLD, C_RESET, C_GREEN+C_BOLD, activeHost.ServerIP, adv, pct, C_RESET)
				} else {
					fmt.Printf("  • %sPerformance State%s  : %sYour current host DNS resolver is operating at parity with global Anycast (within %.1f ms).%s\n",
						C_BOLD, C_RESET, C_GREEN, delta, C_RESET)
				}
			}
		}
	}
	fmt.Println()
}

// ExportMarkdownReport exports the complete DNS benchmark scorecard and host DNS configuration to Markdown.
func ExportMarkdownReport(domain, recordType string, results []DNSResult, hostCfg *HostDNSConfig, filepathStr string) error {
	pwd, err := os.Getwd()
	if err != nil || pwd == "" {
		pwd = "."
	}
	if !filepath.IsAbs(filepathStr) {
		filepathStr = filepath.Join(pwd, filepathStr)
	}

	var b bytes.Buffer
	b.WriteString(fmt.Sprintf("# NetPulse DNS Benchmark & Global Resolver Speed Ranking\n\n"))
	b.WriteString(fmt.Sprintf("- **Target Domain**: `%s` (Record Type: `%s`)\n", domain, recordType))
	b.WriteString(fmt.Sprintf("- **Generated**: %s\n", time.Now().Format("2006-01-02 15:04:05")))
	b.WriteString(fmt.Sprintf("- **Report Location**: `%s`\n\n", filepathStr))

	if hostCfg != nil {
		b.WriteString("## Host System DNS Configuration\n\n")
		b.WriteString("| Property | Configuration Value |\n")
		b.WriteString("| :--- | :--- |\n")
		b.WriteString(fmt.Sprintf("| **Assignment Mode** | %s |\n", hostCfg.Origin))
		if hostCfg.Interface != "" {
			b.WriteString(fmt.Sprintf("| **Network Interface** | `%s` |\n", hostCfg.Interface))
		}
		if hostCfg.Primary != "" {
			b.WriteString(fmt.Sprintf("| **Primary DNS Server** | `%s` |\n", hostCfg.Primary))
		}
		if hostCfg.Secondary != "" {
			b.WriteString(fmt.Sprintf("| **Secondary DNS Server** | `%s` |\n", hostCfg.Secondary))
		}
		if hostCfg.DHCPServer != "" {
			b.WriteString(fmt.Sprintf("| **DHCP Server** | `%s` |\n", hostCfg.DHCPServer))
		}
		if hostCfg.Gateway != "" {
			b.WriteString(fmt.Sprintf("| **Default Gateway** | `%s` |\n", hostCfg.Gateway))
		}
		if len(hostCfg.SearchDomains) > 0 {
			b.WriteString(fmt.Sprintf("| **Search Domains** | `%s` |\n", strings.Join(hostCfg.SearchDomains, ", ")))
		}
		if hostCfg.Source != "" {
			b.WriteString(fmt.Sprintf("| **Detection Source** | %s |\n", hostCfg.Source))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Resolver Latency & Performance Rankings\n\n")
	b.WriteString("| # | Resolver Name | Server IP | Latency (ms) | Status | Role / Source | Resolved Answer |\n")
	b.WriteString("| :- | :--- | :--- | :---: | :---: | :--- | :--- |\n")

	var fastestPub *DNSResult
	var activeHost *DNSResult

	for i, r := range results {
		role := r.Category
		if r.IsActive {
			if r.WasAlreadyInList {
				role = "★ Host Active & Public"
			} else if r.IsDHCP {
				role = "★ Host Active (DHCP)"
			} else {
				role = "★ Host Active (Static)"
			}
			if activeHost == nil && r.Status == "OK" {
				activeHost = &results[i]
			}
		} else {
			if fastestPub == nil && r.Status == "OK" {
				fastestPub = &results[i]
			}
		}

		b.WriteString(fmt.Sprintf("| %d | %s | `%s` | %.1f | %s | %s | `%s` |\n",
			i+1, r.Name, r.ServerIP, r.LatencyMS, r.Status, role, r.Answer))
	}
	b.WriteString("\n")

	b.WriteString("## Executive Tuning Advisory\n\n")
	if fastestPub != nil {
		b.WriteString(fmt.Sprintf("- **Fastest Public DNS**: **%s** (`%s`) at **%.1f ms**\n",
			fastestPub.Name, fastestPub.ServerIP, fastestPub.LatencyMS))
	}
	if activeHost != nil {
		b.WriteString(fmt.Sprintf("- **Current Host DNS**: **%s** (`%s`) at **%.1f ms** (%s)\n",
			activeHost.Name, activeHost.ServerIP, activeHost.LatencyMS, activeHost.Source))

		if fastestPub != nil {
			delta := activeHost.LatencyMS - fastestPub.LatencyMS
			if activeHost.ServerIP == fastestPub.ServerIP || activeHost.WasAlreadyInList {
				b.WriteString(fmt.Sprintf("- **Recommendation**: Host is already using **%s** (`%s`), achieving top global Anycast performance.\n",
					fastestPub.Name, fastestPub.ServerIP))
			} else if delta > 3.0 && activeHost.LatencyMS > 0 {
				pct := (delta / activeHost.LatencyMS) * 100.0
				b.WriteString(fmt.Sprintf("- **Recommendation**: Switching to **%s** (`%s`) will reduce lookup latency by **%.1f ms (%.0f%% faster)**.\n",
					fastestPub.Name, fastestPub.ServerIP, delta, pct))
			} else if delta < -2.0 {
				adv := -delta
				b.WriteString(fmt.Sprintf("- **Recommendation**: Current local host DNS cache (`%s`) is outperforming public Anycast by **%.1f ms**.\n",
					activeHost.ServerIP, adv))
			} else {
				b.WriteString(fmt.Sprintf("- **Recommendation**: Current host DNS is operating at performance parity with global Anycast resolvers.\n"))
			}
		}
	}

	if dir := filepath.Dir(filepathStr); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(filepathStr, b.Bytes(), 0o644)
}

func writeDNSName(buf *bytes.Buffer, domain string) error {
	trimmed := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if trimmed == "" {
		return fmt.Errorf("empty domain name")
	}
	parts := strings.Split(trimmed, ".")
	for _, part := range parts {
		if len(part) == 0 || len(part) > 63 {
			return fmt.Errorf("invalid DNS label %q in domain %q", part, domain)
		}
		buf.WriteByte(byte(len(part)))
		buf.WriteString(part)
	}
	buf.WriteByte(0)
	return nil
}

func decodeDNSNamePacket(msg []byte, offset int, depth int) (string, int) {
	if depth > 12 || offset < 0 || offset >= len(msg) {
		return "", -1
	}
	var labels []string
	curr := offset
	nextOffset := -1
	jumped := false

	for curr < len(msg) {
		length := int(msg[curr])
		if length == 0 {
			if !jumped {
				nextOffset = curr + 1
			}
			break
		}
		if (length & 0xC0) == 0xC0 {
			if curr+1 >= len(msg) {
				return "", -1
			}
			ptr := ((length & 0x3F) << 8) | int(msg[curr+1])
			if !jumped {
				nextOffset = curr + 2
				jumped = true
			}
			sub, _ := decodeDNSNamePacket(msg, ptr, depth+1)
			if sub != "" {
				labels = append(labels, sub)
			}
			break
		}
		curr++
		if curr+length > len(msg) {
			return "", -1
		}
		labels = append(labels, string(msg[curr:curr+length]))
		curr += length
	}
	return strings.Join(labels, "."), nextOffset
}

func parseDNSAnswers(buf []byte, n int) []string {
	if n < dnsHeaderSize {
		return nil
	}
	qdcount := int(binary.BigEndian.Uint16(buf[4:6]))
	ancount := int(binary.BigEndian.Uint16(buf[6:8]))
	if ancount == 0 {
		return nil
	}

	offset := dnsHeaderSize
	for i := 0; i < qdcount && offset < n; i++ {
		_, nextOff := decodeDNSNamePacket(buf[:n], offset, 0)
		if nextOff < 0 || nextOff+4 > n {
			return nil
		}
		offset = nextOff + 4
	}

	var parsedAnswers []string
	for i := 0; i < ancount && offset < n; i++ {
		_, nextOff := decodeDNSNamePacket(buf[:n], offset, 0)
		if nextOff < 0 || nextOff+10 > n {
			break
		}
		offset = nextOff
		rrType := binary.BigEndian.Uint16(buf[offset : offset+2])
		rdlength := int(binary.BigEndian.Uint16(buf[offset+8 : offset+10]))
		rdataStart := offset + 10
		if rdataStart+rdlength > n {
			break
		}
		rdata := buf[rdataStart : rdataStart+rdlength]
		offset = rdataStart + rdlength

		switch rrType {
		case 1: // A
			if rdlength == 4 {
				parsedAnswers = append(parsedAnswers, net.IP(rdata).String())
			}
		case 28: // AAAA
			if rdlength == 16 {
				parsedAnswers = append(parsedAnswers, net.IP(rdata).String())
			}
		case 5: // CNAME
			if target, _ := decodeDNSNamePacket(buf[:n], rdataStart, 0); target != "" {
				parsedAnswers = append(parsedAnswers, target)
			}
		case 15: // MX
			if rdlength >= 3 {
				pref := binary.BigEndian.Uint16(rdata[0:2])
				if exchange, _ := decodeDNSNamePacket(buf[:n], rdataStart+2, 0); exchange != "" {
					parsedAnswers = append(parsedAnswers, fmt.Sprintf("%d %s", pref, exchange))
				}
			}
		case 16: // TXT
			var chunks []string
			pos := 0
			for pos < len(rdata) {
				segLen := int(rdata[pos])
				pos++
				if pos+segLen > len(rdata) {
					break
				}
				chunks = append(chunks, string(rdata[pos:pos+segLen]))
				pos += segLen
			}
			if joined := strings.Join(chunks, ""); joined != "" {
				parsedAnswers = append(parsedAnswers, joined)
			}
		}
	}
	return parsedAnswers
}

func queryDNSUDPFallback(serverIP, domain, recordType string) (float64, string, string) {
	isIPv6 := strings.Contains(serverIP, ":")
	var conn net.Conn
	var err error
	if isIPv6 {
		conn, err = net.DialTimeout("udp6", "["+serverIP+"]:53", 2*time.Second)
	} else {
		conn, err = net.DialTimeout("udp", serverIP+":53", 2*time.Second)
	}
	if err != nil {
		return 0, "ERROR", err.Error()
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))

	var txID [2]byte
	if _, err := rand.Read(txID[:]); err != nil {
		txID = [2]byte{0x4E, 0x50}
	}

	var packet bytes.Buffer
	// Random 16-bit Transaction ID, Flags 0x0100 (Standard Query, Recursion Desired)
	packet.Write([]byte{txID[0], txID[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	if err := writeDNSName(&packet, domain); err != nil {
		return 0, "ERROR", err.Error()
	}

	qType := uint16(1) // A
	if strings.EqualFold(recordType, "AAAA") {
		qType = 28
	} else if strings.EqualFold(recordType, "MX") {
		qType = 15
	} else if strings.EqualFold(recordType, "TXT") {
		qType = 16
	} else if strings.EqualFold(recordType, "CNAME") {
		qType = 5
	}

	_ = binary.Write(&packet, binary.BigEndian, qType)
	_ = binary.Write(&packet, binary.BigEndian, uint16(1)) // IN class

	start := time.Now()
	_, err = conn.Write(packet.Bytes())
	if err != nil {
		return 0, "ERROR", err.Error()
	}

	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, "TIMEOUT", "Query Timed Out"
	}

	elapsedMS := time.Since(start).Seconds() * 1000.0

	if n < dnsHeaderSize || buf[0] != txID[0] || buf[1] != txID[1] {
		return elapsedMS, "MALFORMED", "Invalid header or Transaction ID"
	}

	rcode := buf[3] & 0x0F
	if rcode != 0 {
		return elapsedMS, fmt.Sprintf("RCODE_%d", rcode), fmt.Sprintf("DNS RCODE %d", rcode)
	}

	ancount := binary.BigEndian.Uint16(buf[6:8])
	if ancount == 0 {
		return elapsedMS, "OK", "No Answer Records"
	}

	parsedAnswers := parseDNSAnswers(buf, n)
	ansDisplay := "Resolved"
	if len(parsedAnswers) > 0 {
		limit := min(2, len(parsedAnswers))
		ansDisplay = strings.Join(parsedAnswers[:limit], ", ")
	}
	return elapsedMS, "OK", ansDisplay
}

func mapStr(m map[string]interface{}, key, def string) string {
	if m == nil {
		return def
	}
	if v, ok := m[key].(string); ok {
		return v
	}
	return def
}

func mapBool(m map[string]interface{}, key string, def bool) bool {
	if m == nil {
		return def
	}
	if v, ok := m[key].(bool); ok {
		return v
	}
	return def
}

func truncate(s string, maxLen int) string {
	return termui.Truncate(s, maxLen)
}
