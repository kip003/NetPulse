//go:build linux

package switchprobe

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// DiscoverNeighbors sniffs live LLDP/CDP frames from physical Ethernet interfaces on Linux.
func DiscoverNeighbors(timeout time.Duration) ([]*SwitchNeighbor, error) {
	if timeout <= 0 {
		timeout = 35 * time.Second
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	localMACs := getLocalMACs(ifaces)
	defaultIface := getDefaultInterface(ifaces)

	// Try AF_PACKET raw socket first (ETH_P_ALL = 0x0003 in network byte order)
	fd, errRaw := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(0x0003)))
	if errRaw == nil {
		defer syscall.Close(fd)
		return discoverWithRawSocket(fd, ifaces, localMACs, timeout)
	}

	// Non-root or permission denied: fallback to tcpdump if available
	if tcpdumpPath, errLook := exec.LookPath("tcpdump"); errLook == nil && tcpdumpPath != "" {
		return discoverWithTcpdump(defaultIface, localMACs, timeout)
	}

	return nil, fmt.Errorf("raw packet capture requires root/sudo privileges (or CAP_NET_RAW capability, or installed tcpdump)")
}

func discoverWithRawSocket(fd int, ifaces []net.Interface, localMACs map[string]bool, timeout time.Duration) ([]*SwitchNeighbor, error) {
	_ = syscall.SetNonblock(fd, false)
	// Set 1-second timeout per read call so loop can evaluate deadline and update progress indicator
	tv := syscall.NsecToTimeval(1 * time.Second.Nanoseconds())
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	buf := make([]byte, 2048)
	deadline := time.Now().Add(timeout)
	totalSec := int(timeout.Seconds())
	var results []*SwitchNeighbor
	firstBeaconTime := time.Time{}

	defer fmt.Printf("\r\033[K") // Clear countdown line when done

	for time.Now().Before(deadline) {
		remaining := int(time.Until(deadline).Seconds())
		if remaining < 0 {
			remaining = 0
		}
		elapsed := totalSec - remaining
		fmt.Printf("\r\033[K  ⏳ Sniffing for switch beacons (AF_PACKET)... %d/%ds elapsed | Frames captured: %d", elapsed, totalSec, len(results))

		n, from, errRead := syscall.Recvfrom(fd, buf, 0)
		if errRead != nil {
			if errRead == syscall.EAGAIN || errRead == syscall.EWOULDBLOCK || errRead == syscall.EINTR {
				// Socket timeout without packet; keep waiting until deadline
				continue
			}
			break
		}
		if n < 14 {
			continue
		}

		var ifaceName string
		if fromAddr, ok := from.(*syscall.SockaddrLinklayer); ok {
			for _, iface := range ifaces {
				if iface.Index == fromAddr.Ifindex {
					ifaceName = iface.Name
					break
				}
			}
		}

		if processFrame(buf[:n], layers.LinkTypeEthernet, ifaceName, localMACs, &results) {
			if len(results) > 0 && strings.Contains(results[0].Protocol, "+") {
				break
			}
			if firstBeaconTime.IsZero() {
				firstBeaconTime = time.Now()
			} else if time.Since(firstBeaconTime) >= 4*time.Second {
				// Sister beacon wait window elapsed; return
				break
			}
		}
	}

	return results, nil
}

func discoverWithTcpdump(ifaceName string, localMACs map[string]bool, timeout time.Duration) ([]*SwitchNeighbor, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	bpfFilter := "ether proto 0x88cc or ether host 01:80:c2:00:00:0e or ether host 01:00:0c:cc:cc:cc or (vlan and (ether proto 0x88cc or ether host 01:80:c2:00:00:0e or ether host 01:00:0c:cc:cc:cc))"
	cmd := exec.CommandContext(ctx, "tcpdump", "-i", ifaceName, "-U", "-w", "-", "-s", "0", bpfFilter)
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to open tcpdump pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		stderrMsg := strings.TrimSpace(stderrBuf.String())
		if stderrMsg != "" {
			return nil, fmt.Errorf("failed to start tcpdump on interface %s: %w (%s)", ifaceName, err, stderrMsg)
		}
		return nil, fmt.Errorf("failed to start tcpdump: %w", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	// Real-time live countdown ticker
	stopTicker := make(chan struct{})
	totalSec := int(timeout.Seconds())
	start := time.Now()
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopTicker:
				fmt.Printf("\r\033[K")
				return
			case <-ticker.C:
				elapsed := int(time.Since(start).Seconds())
				if elapsed > totalSec {
					elapsed = totalSec
				}
				fmt.Printf("\r\033[K  ⏳ Sniffing for switch beacons (tcpdump on %s)... %d/%ds elapsed", ifaceName, elapsed, totalSec)
			}
		}
	}()
	defer func() {
		select {
		case <-stopTicker:
		default:
			close(stopTicker)
		}
	}()

	reader, err := pcapgo.NewReader(stdout)
	if err != nil {
		stderrMsg := strings.TrimSpace(stderrBuf.String())
		if stderrMsg != "" {
			return nil, fmt.Errorf("packet capture failed on '%s': %s (run with 'sudo netpulse switch' or use '--pcap <file>')", ifaceName, stderrMsg)
		}
		return nil, fmt.Errorf("failed to initialize pcap stream: %w (try running with sudo or check packet capture permissions)", err)
	}

	var results []*SwitchNeighbor
	firstBeaconTime := time.Time{}
	linkType := reader.LinkType()

	for {
		data, _, errRead := reader.ReadPacketData()
		if errRead != nil {
			break
		}
		if len(data) < 14 {
			continue
		}

		if processFrame(data, linkType, ifaceName, localMACs, &results) {
			if len(results) > 0 && strings.Contains(results[0].Protocol, "+") {
				// Both LLDP and CDP beacons caught and merged!
				break
			}
			if firstBeaconTime.IsZero() {
				firstBeaconTime = time.Now()
			} else if time.Since(firstBeaconTime) >= 4*time.Second {
				// Sister beacon wait window elapsed; return
				break
			}
		}
	}

	return results, nil
}

func processFrame(data []byte, linkType layers.LinkType, ifaceName string, localMACs map[string]bool, results *[]*SwitchNeighbor) bool {
	neighbor, _, srcMac, err := decodeSwitchFrame(data, linkType)
	if err != nil || neighbor == nil {
		return false
	}

	// Filter out locally transmitted beacons (e.g. lldpd running on the host itself)
	if srcMac != "" && localMACs[srcMac] {
		return false
	}
	if neighbor.ChassisID != "" && localMACs[strings.ToLower(neighbor.ChassisID)] {
		return false
	}

	neighbor.Interface = ifaceName

	// Resolve Management IP via local ARP cache if not provided in packet
	if neighbor.MgmtIP == "-" || neighbor.MgmtIP == "" {
		if arpIP := lookupARP(neighbor.ChassisID); arpIP != "" {
			neighbor.MgmtIP = arpIP
		} else if srcMac != "" {
			if arpIP := lookupARP(srcMac); arpIP != "" {
				neighbor.MgmtIP = arpIP
			}
		}
	}

	mergeNeighborIntoList(results, neighbor)
	return true
}

func getLocalMACs(ifaces []net.Interface) map[string]bool {
	macs := make(map[string]bool)
	for _, iface := range ifaces {
		if len(iface.HardwareAddr) > 0 {
			macs[strings.ToLower(iface.HardwareAddr.String())] = true
		}
	}
	return macs
}

func getDefaultInterface(ifaces []net.Interface) string {
	data, err := os.ReadFile("/proc/net/route")
	if err == nil {
		lines := strings.Split(string(data), "\n")
		for _, line := range lines[1:] {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[1] == "00000000" {
				return fields[0] // Default route interface
			}
		}
	}

	// Fallback to first UP physical ethernet interface
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if len(iface.HardwareAddr) == 6 {
			name := strings.ToLower(iface.Name)
			if !strings.HasPrefix(name, "docker") && !strings.HasPrefix(name, "veth") && !strings.HasPrefix(name, "br-") {
				return iface.Name
			}
		}
	}

	return "eno1"
}

func lookupARP(mac string) string {
	data, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return ""
	}
	macLower := strings.ToLower(mac)
	lines := strings.Split(string(data), "\n")
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) >= 4 {
			ip := fields[0]
			hw := strings.ToLower(fields[3])
			if hw == macLower {
				return ip
			}
		}
	}
	return ""
}

func htons(n uint16) uint16 {
	return (n << 8) | (n >> 8)
}
