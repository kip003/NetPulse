package netutil

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var (
	_, cgnatCIDR, _     = net.ParseCIDR("100.64.0.0/10")
	_, testBenchCIDR, _ = net.ParseCIDR("198.18.0.0/15")
	_, doc1CIDR, _      = net.ParseCIDR("192.0.2.0/24")
	_, doc2CIDR, _      = net.ParseCIDR("198.51.100.0/24")
	_, doc3CIDR, _      = net.ParseCIDR("203.0.113.0/24")
	_, linkLocalCIDR, _ = net.ParseCIDR("169.254.0.0/16")
	_, rfc1918_10, _    = net.ParseCIDR("10.0.0.0/8")
	_, rfc1918_172, _   = net.ParseCIDR("172.16.0.0/12")
	_, rfc1918_192, _   = net.ParseCIDR("192.168.0.0/16")

	filenameUnsafeRE = regexp.MustCompile(`[^A-Za-z0-9._-]`)
	multiDotRE       = regexp.MustCompile(`\.{2,}`)

	// DefaultHTTPClient is a bounded HTTP client used for external lookups (e.g. DoH).
	DefaultHTTPClient = &http.Client{Timeout: 3 * time.Second}
)

// ValidateTarget verifies that a hostname or IP target is safe to pass to network tools
// (non-empty, does not start with '-', and contains no whitespace or control characters).
func ValidateTarget(target string) error {
	clean := strings.TrimSpace(target)
	if clean == "" {
		return fmt.Errorf("target host or IP cannot be empty")
	}
	if strings.HasPrefix(clean, "-") {
		return fmt.Errorf("invalid target %q: must not start with '-'", clean)
	}
	if len(clean) > 255 {
		return fmt.Errorf("invalid target %q: exceeds maximum length", clean)
	}
	for _, r := range clean {
		if r <= 32 || r == 127 || r == ';' || r == '|' || r == '&' || r == '`' || r == '$' ||
			r == '/' || r == '\\' || r == '?' || r == '*' || r == '\'' || r == '"' || r == '(' || r == ')' || r == '<' || r == '>' {
			return fmt.Errorf("invalid character in target %q", clean)
		}
	}
	return nil
}

// SanitizeFilename produces a safe filename component free of path separators, traversal sequences,
// or shell/Windows special characters.
func SanitizeFilename(name string) string {
	clean := strings.TrimSpace(name)
	clean = filenameUnsafeRE.ReplaceAllString(clean, "_")
	clean = multiDotRE.ReplaceAllString(clean, "_")
	clean = strings.Trim(clean, "._-")
	if clean == "" {
		return "unknown"
	}
	if len(clean) > 80 {
		clean = clean[:80]
	}
	return clean
}

// IsCGNAT reports whether ipStr falls in RFC 6598 Carrier-Grade NAT (100.64.0.0/10).
func IsCGNAT(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	return ip != nil && cgnatCIDR != nil && cgnatCIDR.Contains(ip)
}

// IsRFC1918 reports whether ipStr is a private RFC 1918 IPv4 address (or RFC 4193 IPv6 ULA).
func IsRFC1918(ipStr string) bool {
	clean := strings.TrimSpace(ipStr)
	if clean == "" || clean == "???" || clean == "*" {
		return false
	}
	ip := net.ParseIP(clean)
	if ip == nil {
		lower := strings.ToLower(clean)
		return strings.HasSuffix(lower, ".local") || strings.HasSuffix(lower, ".lan")
	}
	if ip.To4() != nil {
		return rfc1918_10.Contains(ip) || rfc1918_172.Contains(ip) || rfc1918_192.Contains(ip)
	}
	return ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
}

// IsRFCPrePublic reports whether ipStr belongs to a pre-public private, CGNAT, link-local,
// loopback, documentation, or lab benchmarking block.
func IsRFCPrePublic(ipStr string) bool {
	clean := strings.TrimSpace(ipStr)
	if clean == "" || clean == "???" || clean == "*" {
		return false
	}
	ip := net.ParseIP(clean)
	if ip == nil {
		lower := strings.ToLower(clean)
		return strings.HasSuffix(lower, ".local") || strings.HasSuffix(lower, ".lan") ||
			strings.HasSuffix(lower, ".home") || strings.HasSuffix(lower, ".internal")
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	if cgnatCIDR != nil && cgnatCIDR.Contains(ip) {
		return true
	}
	if linkLocalCIDR != nil && linkLocalCIDR.Contains(ip) {
		return true
	}
	if testBenchCIDR != nil && testBenchCIDR.Contains(ip) {
		return true
	}
	if (doc1CIDR != nil && doc1CIDR.Contains(ip)) ||
		(doc2CIDR != nil && doc2CIDR.Contains(ip)) ||
		(doc3CIDR != nil && doc3CIDR.Contains(ip)) {
		return true
	}
	return false
}

// DetectDefaultGateway discovers the host's primary default gateway IP across Linux, macOS, and Windows.
func DetectDefaultGateway() string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	switch runtime.GOOS {
	case "linux":
		if file, err := os.Open("/proc/net/route"); err == nil {
			defer file.Close()
			scanner := bufio.NewScanner(file)
			for scanner.Scan() {
				fields := strings.Fields(scanner.Text())
				if len(fields) >= 3 && fields[1] == "00000000" {
					if n, err := strconv.ParseUint(fields[2], 16, 32); err == nil && n != 0 {
						gwIP := net.IPv4(byte(n), byte(n>>8), byte(n>>16), byte(n>>24)).String()
						if gwIP != "0.0.0.0" {
							return gwIP
						}
					}
				}
			}
		}
		if out, err := exec.CommandContext(ctx, "ip", "route").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 3 && fields[0] == "default" && fields[1] == "via" && net.ParseIP(fields[2]) != nil {
					return fields[2]
				}
			}
		}

	case "darwin":
		if out, err := exec.CommandContext(ctx, "route", "-n", "get", "default").Output(); err == nil {
			scanner := bufio.NewScanner(bytes.NewReader(out))
			for scanner.Scan() {
				line := strings.TrimSpace(scanner.Text())
				if strings.HasPrefix(line, "gateway:") {
					parts := strings.Fields(line)
					if len(parts) >= 2 && net.ParseIP(parts[1]) != nil {
						return parts[1]
					}
				}
			}
		}

	case "windows":
		psCmd := "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1).NextHop"
		if out, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", psCmd).Output(); err == nil {
			ip := strings.TrimSpace(string(out))
			if net.ParseIP(ip) != nil && ip != "0.0.0.0" {
				return ip
			}
		}
	}

	conn, err := net.DialTimeout("udp", "8.8.8.8:53", 500*time.Millisecond)
	if err == nil {
		defer conn.Close()
		if localAddr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			if localIP := localAddr.IP.To4(); localIP != nil {
				return net.IPv4(localIP[0], localIP[1], localIP[2], 1).String()
			}
		}
	}

	return ""
}
