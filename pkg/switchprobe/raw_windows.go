//go:build windows

package switchprobe

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type winInterface struct {
	idx          string
	devicePath   string
	friendlyName string
	desc         string
	isPhysical   bool
	isUp         bool
}

// DiscoverNeighbors sniffs live LLDP/CDP frames on Windows using Wireshark/Npcap (dumpcap or tshark).
func DiscoverNeighbors(timeout time.Duration) ([]*SwitchNeighbor, error) {
	if timeout <= 0 {
		timeout = 35 * time.Second
	}

	tool := findWindowsCaptureTool()
	if tool == "" {
		return nil, fmt.Errorf("no packet capture engine found on Windows.\n" +
			"Tip: Live switch sniffing on Windows requires Npcap or Wireshark (which provides dumpcap.exe or tshark.exe).\n" +
			"Please install Npcap (https://npcap.com) or Wireshark and ensure 'dumpcap.exe' is available.")
	}

	ifaces := resolveWindowsInterfaces(tool)
	if len(ifaces) == 0 {
		return nil, fmt.Errorf("no network interfaces discovered by %s on Windows.\n" +
			"Ensure Npcap is installed and your user account has packet capture permissions (or run as Administrator).", filepath.Base(tool))
	}

	return captureWithWindowsTool(tool, ifaces, timeout)
}

func findWindowsCaptureTool() string {
	candidates := []string{
		"dumpcap.exe",
		"dumpcap",
		"tshark.exe",
		"tshark",
		`C:\Program Files\Wireshark\dumpcap.exe`,
		`C:\Program Files\Wireshark\tshark.exe`,
		`C:\Program Files (x86)\Wireshark\dumpcap.exe`,
		`C:\Program Files (x86)\Wireshark\tshark.exe`,
	}

	for _, cand := range candidates {
		if filepath.IsAbs(cand) {
			if _, err := os.Stat(cand); err == nil {
				return cand
			}
		} else if path, err := exec.LookPath(cand); err == nil && path != "" {
			return path
		}
	}

	return ""
}

func resolveWindowsInterfaces(toolPath string) []winInterface {
	cmd := exec.Command(toolPath, "-D")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	_ = cmd.Run()

	if stdout.Len() == 0 {
		return []winInterface{{idx: "1", desc: "Ethernet", friendlyName: "Ethernet"}}
	}

	// Map OS network interfaces by lower-cased friendly name
	osIfaces, _ := net.Interfaces()
	ifaceMap := make(map[string]net.Interface)
	for _, iface := range osIfaces {
		ifaceMap[strings.ToLower(strings.TrimSpace(iface.Name))] = iface
	}

	re := regexp.MustCompile(`^(\d+)\.\s+(\S+)(?:\s+\((.+)\))?`)
	var physicalWired []winInterface
	var physicalOther []winInterface
	var virtualAdapters []winInterface

	scanner := bufio.NewScanner(strings.NewReader(stdout.String()))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		m := re.FindStringSubmatch(line)
		if len(m) < 3 {
			continue
		}
		idx := m[1]
		dev := m[2]
		friendly := ""
		if len(m) >= 4 {
			friendly = strings.TrimSpace(m[3])
		}
		if friendly == "" {
			friendly = dev
		}

		// Filter out tshark extra pipes/remote capture options (ciscodump, sshdump, etc.)
		if !strings.HasPrefix(dev, `\Device\NPF_`) {
			continue
		}

		friendlyLower := strings.ToLower(friendly)
		devLower := strings.ToLower(dev)

		// Filter out virtual names & wildcards (e.g. Local Area Connection* 1, Npcap Loopback Adapter, etc.)
		isVirtual := false
		if strings.Contains(friendly, "*") ||
			strings.Contains(friendlyLower, "loopback") ||
			strings.Contains(friendlyLower, "npf_loopback") ||
			strings.Contains(friendlyLower, "vethernet") ||
			strings.Contains(friendlyLower, "wsl") ||
			strings.Contains(friendlyLower, "virtual") ||
			strings.Contains(friendlyLower, "vmware") ||
			strings.Contains(friendlyLower, "hyper-v") ||
			strings.Contains(friendlyLower, "bluetooth") ||
			strings.Contains(friendlyLower, "tap-windows") {
			isVirtual = true
		}

		// Check adapter OUI & LAA bit via matching OS network interface
		var isUp bool
		var macDesc string
		if osIface, found := ifaceMap[friendlyLower]; found {
			if len(osIface.HardwareAddr) > 0 {
				macDesc = osIface.HardwareAddr.String()
				if IsVirtualMAC(osIface.HardwareAddr) {
					isVirtual = true
				}
			}
			if osIface.Flags&net.FlagUp != 0 {
				isUp = true
			}
		}

		desc := friendly
		if macDesc != "" {
			desc = fmt.Sprintf("%s (%s)", friendly, macDesc)
		}

		winIface := winInterface{
			idx:          idx,
			devicePath:   dev,
			friendlyName: friendly,
			desc:         desc,
			isPhysical:   !isVirtual,
			isUp:         isUp,
		}

		if isVirtual {
			virtualAdapters = append(virtualAdapters, winIface)
			continue
		}

		// Categorize physical interfaces: wired ethernet vs wifi/other
		if strings.Contains(friendlyLower, "ethernet") ||
			strings.Contains(friendlyLower, "gigabit") ||
			strings.Contains(friendlyLower, "gbe") ||
			strings.Contains(friendlyLower, "lan") ||
			strings.Contains(devLower, "ethernet") {
			if isUp {
				// Prioritize UP wired interfaces first
				physicalWired = append([]winInterface{winIface}, physicalWired...)
			} else {
				physicalWired = append(physicalWired, winIface)
			}
		} else {
			if isUp {
				physicalOther = append([]winInterface{winIface}, physicalOther...)
			} else {
				physicalOther = append(physicalOther, winIface)
			}
		}
	}

	if len(physicalWired) > 0 {
		return physicalWired
	}
	if len(physicalOther) > 0 {
		return physicalOther
	}
	if len(virtualAdapters) > 0 {
		return virtualAdapters
	}
	return []winInterface{{idx: "1", desc: "Default Interface", friendlyName: "Ethernet"}}
}

func captureWithWindowsTool(toolPath string, ifaces []winInterface, timeout time.Duration) ([]*SwitchNeighbor, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout+5*time.Second)
	defer cancel()

	tempPcap := filepath.Join(os.TempDir(), fmt.Sprintf("netpulse_switch_%d.pcapng", time.Now().UnixNano()))
	defer os.Remove(tempPcap)

	sec := int(timeout.Seconds())
	// BPF filter matching untagged and 802.1Q VLAN tagged LLDP and CDP frames
	bpfFilter := "ether proto 0x88cc or ether host 01:80:c2:00:00:0e or ether host 01:00:0c:cc:cc:cc or (vlan and (ether proto 0x88cc or ether host 01:80:c2:00:00:0e or ether host 01:00:0c:cc:cc:cc))"

	var args []string
	for _, iface := range ifaces {
		args = append(args, "-i", iface.idx)
	}
	args = append(args, "-s", "0", "-a", fmt.Sprintf("duration:%d", sec), "-w", tempPcap, "-f", bpfFilter)

	cmd := exec.CommandContext(ctx, toolPath, args...)

	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	fmt.Printf("\n[*] Sniffing switch frames on physical Windows interface(s):\n")
	for _, iface := range ifaces {
		fmt.Printf("    • [%s] %s\n", iface.idx, iface.desc)
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to start %s on Windows: %w (%s)", filepath.Base(toolPath), err, strings.TrimSpace(stderrBuf.String()))
	}

	// Live countdown ticker
	stopTicker := make(chan struct{})
	totalSec := sec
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
				fmt.Printf("\r\033[K  ⏳ Sniffing for switch beacons on Windows (%s)... %d/%ds elapsed", filepath.Base(toolPath), elapsed, totalSec)
			}
		}
	}()

	errWait := cmd.Wait()
	close(stopTicker)
	fmt.Printf("\r\033[K") // Clear countdown line

	// Check if capture file was written
	stat, errStat := os.Stat(tempPcap)
	if errStat != nil || stat.Size() < 24 {
		stderrMsg := strings.TrimSpace(stderrBuf.String())
		if errWait != nil && stderrMsg != "" {
			return nil, fmt.Errorf("capture failed on Windows: %s", stderrMsg)
		}
		return []*SwitchNeighbor{}, nil
	}

	// Parse captured frames using the grounded PCAP/PCAPNG engine
	report, errParse := ParsePCAPFile(tempPcap)
	if errParse != nil {
		return nil, fmt.Errorf("failed to parse captured switch frames: %w", errParse)
	}

	// Map each captured neighbor's PCAPNG interface metadata back to its exact physical Windows adapter
	if len(ifaces) > 0 {
		for _, n := range report.Neighbors {
			rawIf := strings.TrimSpace(n.Interface)
			if strings.HasPrefix(rawIf, "pcap-if:") {
				if idx, errConv := strconv.Atoi(strings.TrimPrefix(rawIf, "pcap-if:")); errConv == nil && idx >= 0 && idx < len(ifaces) {
					n.Interface = ifaces[idx].friendlyName
					continue
				}
			}
			matched := false
			for _, wi := range ifaces {
				if rawIf != "" && (strings.EqualFold(rawIf, wi.idx) ||
					strings.Contains(strings.ToLower(wi.desc), strings.ToLower(rawIf)) ||
					strings.Contains(strings.ToLower(rawIf), strings.ToLower(wi.friendlyName))) {
					n.Interface = wi.friendlyName
					matched = true
					break
				}
			}
			if !matched && (rawIf == "pcap-file" || rawIf == "" || strings.HasPrefix(rawIf, "pcap-if:")) {
				n.Interface = ifaces[0].friendlyName
			}
		}
	}

	return report.Neighbors, nil
}
