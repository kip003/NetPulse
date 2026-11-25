//go:build darwin

package switchprobe

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/google/gopacket/pcapgo"
)

var (
	darwinARPMacRE = regexp.MustCompile(`([0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}`)
	darwinARPIPRE  = regexp.MustCompile(`\((\d{1,3}(?:\.\d{1,3}){3})\)`)
)

// DiscoverNeighbors sniffs live LLDP/CDP frames on macOS using built-in tcpdump over BPF.
func DiscoverNeighbors(timeout time.Duration) ([]*SwitchNeighbor, error) {
	if timeout <= 0 {
		timeout = 35 * time.Second
	}

	tcpdumpPath, err := exec.LookPath("tcpdump")
	if err != nil || tcpdumpPath == "" {
		tcpdumpPath = "/usr/sbin/tcpdump"
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	localMACs := make(map[string]bool)
	for _, iface := range ifaces {
		if len(iface.HardwareAddr) > 0 {
			localMACs[strings.ToLower(iface.HardwareAddr.String())] = true
		}
	}

	ifaceName := getDarwinDefaultInterface(ifaces)
	return discoverDarwinWithTcpdump(tcpdumpPath, ifaceName, localMACs, timeout)
}

func discoverDarwinWithTcpdump(tcpdumpPath, ifaceName string, localMACs map[string]bool, timeout time.Duration) ([]*SwitchNeighbor, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	bpfFilter := "ether proto 0x88cc or ether host 01:80:c2:00:00:0e or ether host 01:00:0c:cc:cc:cc or (vlan and (ether proto 0x88cc or ether host 01:80:c2:00:00:0e or ether host 01:00:0c:cc:cc:cc))"
	cmd := exec.CommandContext(ctx, tcpdumpPath, "-i", ifaceName, "-U", "-w", "-", "-s", "0", bpfFilter)
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to open tcpdump pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		stderrMsg := strings.TrimSpace(stderrBuf.String())
		if stderrMsg != "" {
			return nil, fmt.Errorf("failed to start tcpdump on %s: %w (%s)", ifaceName, err, stderrMsg)
		}
		return nil, fmt.Errorf("failed to start tcpdump on %s: %w", ifaceName, err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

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
				fmt.Printf("\r\033[K  ⏳ Sniffing for switch beacons (macOS tcpdump on %s)... %d/%ds elapsed", ifaceName, elapsed, totalSec)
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
			return nil, fmt.Errorf("macOS packet capture failed on '%s': %s (run with 'sudo netpulse switch' or use '--pcap <file>')", ifaceName, stderrMsg)
		}
		return nil, fmt.Errorf("failed to initialize pcap stream on macOS: %w (BPF capture requires sudo or ChmodBPF)", err)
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

		neighbor, _, srcMac, errDec := decodeSwitchFrame(data, linkType)
		if errDec != nil || neighbor == nil {
			continue
		}
		if srcMac != "" && localMACs[srcMac] {
			continue
		}
		if neighbor.ChassisID != "" && localMACs[strings.ToLower(neighbor.ChassisID)] {
			continue
		}

		neighbor.Interface = ifaceName
		if neighbor.MgmtIP == "-" || neighbor.MgmtIP == "" {
			if arpIP := lookupDarwinARP(neighbor.ChassisID); arpIP != "" {
				neighbor.MgmtIP = arpIP
			} else if srcMac != "" {
				if arpIP := lookupDarwinARP(srcMac); arpIP != "" {
					neighbor.MgmtIP = arpIP
				}
			}
		}

		mergeNeighborIntoList(&results, neighbor)
		if len(results) > 0 && strings.Contains(results[0].Protocol, "+") {
			break
		}
		if firstBeaconTime.IsZero() {
			firstBeaconTime = time.Now()
		} else if time.Since(firstBeaconTime) >= 4*time.Second {
			break
		}
	}

	return results, nil
}

func getDarwinDefaultInterface(ifaces []net.Interface) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "route", "-n", "get", "default").Output(); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(out)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "interface:") {
				if dev := strings.TrimSpace(strings.TrimPrefix(line, "interface:")); dev != "" {
					return dev
				}
			}
		}
	}

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if len(iface.HardwareAddr) == 6 && !IsVirtualMAC(iface.HardwareAddr) {
			name := strings.ToLower(iface.Name)
			if strings.HasPrefix(name, "en") {
				return iface.Name
			}
		}
	}

	return "en0"
}

func lookupDarwinARP(mac string) string {
	targetNorm := NormalizeDeviceID(mac)
	if targetNorm == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "arp", "-an").Output()
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := sc.Text()
		macMatch := darwinARPMacRE.FindString(line)
		if macMatch == "" {
			continue
		}
		// Pad single-digit hex octets printed by macOS arp (e.g. 0:11:2:aa:bb:cc)
		parts := strings.Split(macMatch, ":")
		if len(parts) == 6 {
			for i, p := range parts {
				if len(p) == 1 {
					parts[i] = "0" + p
				}
			}
			padded := strings.Join(parts, ":")
			if NormalizeDeviceID(padded) == targetNorm {
				if ipMatch := darwinARPIPRE.FindStringSubmatch(line); len(ipMatch) > 1 {
					return ipMatch[1]
				}
			}
		}
	}
	return ""
}
