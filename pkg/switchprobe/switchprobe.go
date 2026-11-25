package switchprobe

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/gopacket/layers"
	"netpulse/internal/termui"
)

func cleanLLDPString(b []byte) string {
	return strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", ""))
}

const (
	C_RESET  = "\033[0m"
	C_BOLD   = "\033[1m"
	C_CYAN   = "\033[36m"
	C_GREEN  = "\033[32m"
	C_YELLOW = "\033[33m"
	C_DIM    = "\033[2m"
	C_RED    = "\033[31m"
)

type SwitchNeighbor struct {
	Protocol     string `json:"protocol"` // LLDP, CDP, or LLDP+CDP
	Interface    string `json:"interface"`
	ChassisID    string `json:"chassis_id"`
	PortID       string `json:"port_id"`
	PortName     string `json:"port_name"`
	PortDesc     string `json:"port_desc"`
	SysName      string `json:"sys_name"`
	SysDesc      string `json:"sys_desc"`
	Model        string `json:"model"`
	MgmtIP       string `json:"mgmt_ip"`
	Vlan         int    `json:"vlan"`
	Capabilities string `json:"capabilities"`
	Duplex       string `json:"duplex"`
	TTL          int    `json:"ttl"`
}

// IsVirtualMAC checks if a MAC address belongs to a virtual adapter or locally administered address (LAA).
func IsVirtualMAC(mac net.HardwareAddr) bool {
	if len(mac) < 3 {
		return false
	}
	// Check IEEE Locally Administered Address (LAA) bit:
	// A MAC address with the 2nd least-significant bit of byte 0 set is locally administered.
	if (mac[0] & 0x02) != 0 {
		return true
	}
	// Known Virtual Hypervisor / Software OUIs
	oui := fmt.Sprintf("%02x:%02x:%02x", mac[0], mac[1], mac[2])
	switch oui {
	case "00:15:5d", // Microsoft Hyper-V
		"00:50:56", "00:0c:29", "00:05:69", // VMware
		"08:00:27", // VirtualBox
		"52:54:00", // QEMU / KVM
		"00:1c:42", // Parallels
		"00:16:3e", // Xen
		"02:42:ac": // Docker bridge
		return true
	}
	return false
}

// ParseMACAddress parses standard (colon/dash delimited) or raw 12-char hex MAC strings into HardwareAddr.
func ParseMACAddress(s string) (net.HardwareAddr, bool) {
	clean := strings.TrimSpace(s)
	clean = strings.ReplaceAll(clean, "-", ":")
	clean = strings.ReplaceAll(clean, ".", "")
	if len(clean) == 12 && !strings.Contains(clean, ":") {
		var parts []string
		for i := 0; i < 12; i += 2 {
			parts = append(parts, clean[i:i+2])
		}
		clean = strings.Join(parts, ":")
	}
	hw, err := net.ParseMAC(clean)
	if err == nil && len(hw) == 6 {
		return hw, true
	}
	return nil, false
}

// ResolvePortFromMAC determines the physical switch port when the Port ID is a MAC address.
// On switches like Cisco SG/CBS series, port MACs are sequential offsets from the chassis base MAC.
func ResolvePortFromMAC(chassisID, portID string) string {
	portMAC, okPort := ParseMACAddress(portID)
	if !okPort {
		return FormatPort(portID)
	}

	chassisMAC, okChassis := ParseMACAddress(chassisID)
	if okChassis {
		portInt := uint64(portMAC[0])<<40 | uint64(portMAC[1])<<32 | uint64(portMAC[2])<<24 | uint64(portMAC[3])<<16 | uint64(portMAC[4])<<8 | uint64(portMAC[5])
		chassisInt := uint64(chassisMAC[0])<<40 | uint64(chassisMAC[1])<<32 | uint64(chassisMAC[2])<<24 | uint64(chassisMAC[3])<<16 | uint64(chassisMAC[4])<<8 | uint64(chassisMAC[5])

		diff := int64(portInt - chassisInt)
		if diff > 0 && diff <= 128 {
			return fmt.Sprintf("Port %d (gi%d - MAC: %s)", diff, diff, portMAC.String())
		}
	}

	return fmt.Sprintf("Port MAC: %s", portMAC.String())
}

// NormalizeDeviceID normalizes MAC and device identifiers for cross-protocol correlation.
func NormalizeDeviceID(id string) string {
	s := strings.ToLower(strings.TrimSpace(id))
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, ".", "")
	return s
}

// FormatPort formats a switch port ID into a user-friendly description.
// e.g. "gi1" -> "Port 1 (gi1 - GigabitEthernet)"
func FormatPort(portID string) string {
	p := strings.TrimSpace(portID)
	if p == "" {
		return "-"
	}
	if _, isMAC := ParseMACAddress(p); isMAC {
		return fmt.Sprintf("Port MAC: %s", p)
	}
	lower := strings.ToLower(p)
	if strings.HasPrefix(lower, "gi") && len(p) > 2 && isDigit(p[2]) {
		num := p[2:]
		return fmt.Sprintf("Port %s (%s - GigabitEthernet)", num, p)
	}
	if strings.HasPrefix(lower, "fa") && len(p) > 2 && isDigit(p[2]) {
		num := p[2:]
		return fmt.Sprintf("Port %s (%s - FastEthernet)", num, p)
	}
	if strings.HasPrefix(lower, "te") && len(p) > 2 && isDigit(p[2]) {
		num := p[2:]
		return fmt.Sprintf("Port %s (%s - 10-GigabitEthernet)", num, p)
	}
	if strings.HasPrefix(lower, "gigabitethernet") {
		num := p[len("gigabitethernet"):]
		return fmt.Sprintf("Port %s (%s)", num, p)
	}
	if strings.HasPrefix(lower, "fastethernet") {
		num := p[len("fastethernet"):]
		return fmt.Sprintf("Port %s (%s)", num, p)
	}
	if strings.HasPrefix(lower, "eth") && len(p) > 3 && isDigit(p[3]) {
		num := p[3:]
		return fmt.Sprintf("Port %s (%s)", num, p)
	}
	return p
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

// CleanModel formats model strings for clarity.
func CleanModel(model string) string {
	m := strings.TrimSpace(model)
	if idx := strings.Index(m, "-VSD"); idx != -1 {
		m = strings.TrimSpace(m[:idx])
	}
	return m
}

// MergeNeighbor merges properties from an additional discovery packet into an existing neighbor.
func MergeNeighbor(dst, src *SwitchNeighbor) {
	if (dst.Model == "" || strings.HasPrefix(dst.Model, "Cisco Switch") || strings.HasPrefix(dst.Model, "Cisco Managed") || dst.Model == "Cisco SG300 Series Switch") && src.Model != "" {
		dst.Model = src.Model
	}
	if (dst.MgmtIP == "" || dst.MgmtIP == "-") && src.MgmtIP != "" && src.MgmtIP != "-" {
		dst.MgmtIP = src.MgmtIP
	}
	_, dstIsMAC := ParseMACAddress(dst.PortName)
	dstHasPortMAC := strings.Contains(dst.PortName, "Port MAC:")
	if dst.PortName == "" || dst.PortName == dst.PortID || dstIsMAC || dstHasPortMAC {
		if src.PortName != "" {
			dst.PortName = src.PortName
		}
	}
	if dst.SysName == "" || strings.Contains(dst.SysName, ":") {
		if src.SysName != "" {
			dst.SysName = src.SysName
		}
	}
	if dst.SysDesc == "" && src.SysDesc != "" {
		dst.SysDesc = src.SysDesc
	}
	if dst.Duplex == "" && src.Duplex != "" {
		dst.Duplex = src.Duplex
	}
	if dst.Capabilities == "" && src.Capabilities != "" {
		dst.Capabilities = src.Capabilities
	}
	if dst.Vlan <= 1 && src.Vlan > 1 {
		dst.Vlan = src.Vlan
	}
	if src.Protocol != "" {
		if dst.Protocol == "" {
			dst.Protocol = src.Protocol
		} else if !strings.Contains(dst.Protocol, src.Protocol) {
			dst.Protocol = dst.Protocol + " + " + src.Protocol
		}
	}
	if (dst.Interface == "pcap-file" || dst.Interface == "") && src.Interface != "" && src.Interface != "pcap-file" {
		dst.Interface = src.Interface
	}
}

var cdpLLCSNAPHeader = []byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00}

func isCDPLLCSNAP(data []byte, offset int) bool {
	if len(data) <= offset+len(cdpLLCSNAPHeader) {
		return false
	}
	return bytes.Equal(data[offset:offset+len(cdpLLCSNAPHeader)], cdpLLCSNAPHeader)
}

// decodeSwitchFrame parses an Ethernet or Linux SLL frame carrying LLDP or CDP,
// supporting single/double 802.1Q VLAN tags and validating the Cisco CDP LLC/SNAP PID (0x2000).
func decodeSwitchFrame(data []byte, linkType layers.LinkType) (neighbor *SwitchNeighbor, proto string, srcMac string, err error) {
	var payloadOffset int
	var ethProto uint16
	var dstMac string

	switch linkType {
	case layers.LinkTypeLinuxSLL: // 113: Linux Cooked Capture (tcpdump -i any)
		if len(data) < 16 {
			return nil, "", "", nil
		}
		addrLen := binary.BigEndian.Uint16(data[4:6])
		if addrLen == 6 {
			srcMac = strings.ToLower(net.HardwareAddr(data[6:12]).String())
		}
		ethProto = binary.BigEndian.Uint16(data[14:16])
		payloadOffset = 16
		for tag := 0; tag < 2 && (ethProto == 0x8100 || ethProto == 0x88a8 || ethProto == 0x9100) && len(data) >= payloadOffset+4; tag++ {
			ethProto = binary.BigEndian.Uint16(data[payloadOffset+2 : payloadOffset+4])
			payloadOffset += 4
		}

		if ethProto == 0x88cc && len(data) > payloadOffset {
			neighbor, err = ParseLLDPFrame(data[payloadOffset:])
			if err == nil && neighbor != nil {
				return neighbor, "LLDP", srcMac, nil
			}
			return nil, "", srcMac, err
		}
		// Linux SLL omits destination MAC; identify CDP via exact Cisco LLC/SNAP OUI 00:00:0c + PID 0x2000.
		if isCDPLLCSNAP(data, payloadOffset) {
			neighbor, err = ParseCDPFrame(data[payloadOffset+len(cdpLLCSNAPHeader):])
			if err == nil && neighbor != nil {
				return neighbor, "CDP", srcMac, nil
			}
			return nil, "", srcMac, err
		}
		return nil, "", srcMac, nil

	default: // layers.LinkTypeEthernet (1) or raw Ethernet frame
		if len(data) < 14 {
			return nil, "", "", nil
		}
		dstMac = strings.ToLower(net.HardwareAddr(data[0:6]).String())
		srcMac = strings.ToLower(net.HardwareAddr(data[6:12]).String())
		ethProto = binary.BigEndian.Uint16(data[12:14])
		payloadOffset = 14

		// Unwrap single or QinQ 802.1Q VLAN tags (0x8100, 0x88A8, 0x9100)
		for tag := 0; tag < 2 && (ethProto == 0x8100 || ethProto == 0x88a8 || ethProto == 0x9100) && len(data) >= payloadOffset+4; tag++ {
			ethProto = binary.BigEndian.Uint16(data[payloadOffset+2 : payloadOffset+4])
			payloadOffset += 4
		}

		// 1. LLDP: EtherType 0x88CC or Destination MAC 01:80:C2:00:00:0E
		if ethProto == 0x88cc || dstMac == "01:80:c2:00:00:0e" {
			if len(data) > payloadOffset {
				neighbor, err = ParseLLDPFrame(data[payloadOffset:])
				if err == nil && neighbor != nil {
					return neighbor, "LLDP", srcMac, nil
				}
				return nil, "", srcMac, err
			}
			return nil, "", srcMac, nil
		}

		// 2. Cisco CDP: Destination MAC 01:00:0C:CC:CC:CC AND LLC/SNAP OUI 00:00:0C + PID 0x2000
		// Rejects non-CDP Cisco multicast protocols sharing 01:00:0c:cc:cc:cc (VTP 0x2003, DTP 0x2004, PAgP 0x0104, UDLD 0x0111).
		if dstMac == "01:00:0c:cc:cc:cc" && isCDPLLCSNAP(data, payloadOffset) {
			neighbor, err = ParseCDPFrame(data[payloadOffset+len(cdpLLCSNAPHeader):])
			if err == nil && neighbor != nil {
				return neighbor, "CDP", srcMac, nil
			}
			return nil, "", srcMac, err
		}
		return nil, "", srcMac, nil
	}
}

// mergeNeighborIntoList correlates and merges a switch neighbor record by normalized non-empty ChassisID or SysName.
func mergeNeighborIntoList(results *[]*SwitchNeighbor, neighbor *SwitchNeighbor) {
	if neighbor == nil {
		return
	}
	normChassis := NormalizeDeviceID(neighbor.ChassisID)
	for _, existing := range *results {
		exChassis := NormalizeDeviceID(existing.ChassisID)
		chassisMatch := normChassis != "" && exChassis != "" && exChassis == normChassis
		sysNameMatch := existing.SysName != "" && neighbor.SysName != "" && strings.EqualFold(existing.SysName, neighbor.SysName)
		if chassisMatch || sysNameMatch {
			MergeNeighbor(existing, neighbor)
			return
		}
	}
	*results = append(*results, neighbor)
}

// ParseLLDPFrame decodes an IEEE 802.1AB LLDP frame payload.
func ParseLLDPFrame(data []byte) (*SwitchNeighbor, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("frame data too short for LLDP")
	}

	neighbor := &SwitchNeighbor{
		Protocol: "LLDP",
		MgmtIP:   "-",
		Vlan:     1,
	}

	offset := 0
	for offset+2 <= len(data) {
		tlvHdr := binary.BigEndian.Uint16(data[offset : offset+2])
		tlvType := int((tlvHdr >> 9) & 0x7F)
		tlvLen := int(tlvHdr & 0x01FF)
		offset += 2

		if offset+tlvLen > len(data) {
			break
		}
		val := data[offset : offset+tlvLen]
		offset += tlvLen

		if tlvType == 0 { // End of LLDPDU
			break
		}

		switch tlvType {
		case 1: // Chassis ID
			if len(val) >= 2 {
				subtype := val[0]
				payload := val[1:]
				if subtype == 4 && len(payload) >= 6 { // MAC address
					neighbor.ChassisID = net.HardwareAddr(payload[:6]).String()
				} else if subtype == 5 && len(payload) >= 5 && payload[0] == 1 { // IPv4
					neighbor.ChassisID = net.IP(payload[1:5]).String()
					if neighbor.MgmtIP == "-" {
						neighbor.MgmtIP = neighbor.ChassisID
					}
				} else {
					neighbor.ChassisID = cleanLLDPString(payload)
				}
			}

		case 2: // Port ID
			if len(val) >= 2 {
				subtype := val[0]
				payload := val[1:]
				if subtype == 3 && len(payload) >= 6 { // MAC
					neighbor.PortID = net.HardwareAddr(payload[:6]).String()
				} else {
					neighbor.PortID = cleanLLDPString(payload)
				}
			}

		case 3: // TTL
			if len(val) >= 2 {
				neighbor.TTL = int(binary.BigEndian.Uint16(val[:2]))
			}

		case 4: // Port Description
			neighbor.PortDesc = cleanLLDPString(val)

		case 5: // System Name
			neighbor.SysName = cleanLLDPString(val)

		case 6: // System Description
			neighbor.SysDesc = cleanLLDPString(val)

		case 7: // System Capabilities
			if len(val) >= 4 {
				caps := binary.BigEndian.Uint16(val[2:4])
				var capList []string
				if caps&0x0002 != 0 {
					capList = append(capList, "Repeater")
				}
				if caps&0x0004 != 0 {
					capList = append(capList, "Bridge/Switch")
				}
				if caps&0x0008 != 0 {
					capList = append(capList, "WLAN-AP")
				}
				if caps&0x0010 != 0 {
					capList = append(capList, "Router")
				}
				if caps&0x0020 != 0 {
					capList = append(capList, "Telephone")
				}
				neighbor.Capabilities = strings.Join(capList, ", ")
			}

		case 8: // Management Address
			if len(val) >= 6 {
				addrLen := int(val[0])
				addrSubtype := val[1]
				if addrLen >= 5 && addrSubtype == 1 && len(val) >= 6 { // IPv4
					neighbor.MgmtIP = net.IP(val[2:6]).String()
				} else if addrLen >= 17 && addrSubtype == 2 && len(val) >= 18 { // IPv6
					neighbor.MgmtIP = net.IP(val[2:18]).String()
				}
			}

		case 127: // IEEE 802.1 / 802.3 Org Specific (VLAN / MAC-PHY Duplex)
			if len(val) >= 6 {
				oui := val[:3]
				sub := val[3]
				// 00-80-c2 is IEEE 802.1, subtype 1 is Port VLAN ID
				if oui[0] == 0x00 && oui[1] == 0x80 && oui[2] == 0xc2 && sub == 1 {
					neighbor.Vlan = int(binary.BigEndian.Uint16(val[4:6]))
				}
				// 00-12-0f is IEEE 802.3, subtype 1 is MAC/PHY Configuration/Status (includes operational MAU duplex)
				if oui[0] == 0x00 && oui[1] == 0x12 && oui[2] == 0x0f && sub == 1 {
					if duplex := decodeLLDPMACPHYDuplex(val); duplex != "" {
						neighbor.Duplex = duplex
					}
				}
			}
		}
	}

	if neighbor.PortName == "" {
		if neighbor.PortDesc != "" {
			if _, isMAC := ParseMACAddress(neighbor.PortID); isMAC {
				neighbor.PortName = fmt.Sprintf("%s (MAC: %s)", FormatPort(neighbor.PortDesc), neighbor.PortID)
			} else {
				neighbor.PortName = FormatPort(neighbor.PortDesc)
			}
		} else if neighbor.PortID != "" {
			neighbor.PortName = ResolvePortFromMAC(neighbor.ChassisID, neighbor.PortID)
		}
	}
	if neighbor.Model == "" {
		sysLower := strings.ToLower(neighbor.SysName)
		descLower := strings.ToLower(neighbor.SysDesc)
		chassisLower := strings.ToLower(neighbor.ChassisID)

		if strings.Contains(descLower, "cisco") {
			neighbor.Model = "Cisco Switch"
		} else if strings.Contains(descLower, "fortiswitch") || strings.Contains(descLower, "fortinet") {
			if idx := strings.Index(neighbor.SysDesc, " "); idx != -1 {
				neighbor.Model = "Fortinet " + neighbor.SysDesc[:idx]
			} else {
				neighbor.Model = "Fortinet FortiSwitch"
			}
		} else if strings.Contains(descLower, "meraki") {
			if idx := strings.Index(neighbor.SysDesc, " - "); idx != -1 {
				neighbor.Model = "Cisco " + neighbor.SysDesc[:idx]
			} else {
				neighbor.Model = "Cisco Meraki Cloud Switch"
			}
		} else if strings.Contains(descLower, "netgear") {
			if idx := strings.Index(neighbor.SysDesc, " FASTPATH"); idx != -1 {
				neighbor.Model = neighbor.SysDesc[:idx]
			} else {
				neighbor.Model = "Netgear Switch"
			}
		} else if strings.HasPrefix(sysLower, "switch") && (strings.HasPrefix(chassisLower, "70:6b:b9") || strings.HasPrefix(chassisLower, "706bb9") || strings.HasPrefix(chassisLower, "50:06:ab") || strings.HasPrefix(chassisLower, "5006ab") || strings.Contains(neighbor.PortID, "gi")) {
			neighbor.Model = "Cisco SG300 Series Switch"
		} else if strings.HasPrefix(sysLower, "switch") {
			neighbor.Model = "Cisco Managed Switch"
		}
	}

	return neighbor, nil
}

// ParseCDPFrame decodes a Cisco Discovery Protocol frame payload.
func ParseCDPFrame(data []byte) (*SwitchNeighbor, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("frame data too short for CDP")
	}

	neighbor := &SwitchNeighbor{
		Protocol: "CDP",
		MgmtIP:   "-",
		Vlan:     1,
	}

	neighbor.TTL = int(data[1])
	offset := 4 // Skip version, TTL, checksum

	for offset+4 <= len(data) {
		tlvType := binary.BigEndian.Uint16(data[offset : offset+2])
		tlvLen := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
		offset += 4

		if tlvLen < 4 || offset+(tlvLen-4) > len(data) {
			break
		}
		val := data[offset : offset+(tlvLen-4)]
		offset += (tlvLen - 4)

		switch tlvType {
		case 0x0001: // Device ID (e.g. switch MAC or hostname)
			deviceID := strings.TrimSpace(string(val))
			neighbor.ChassisID = deviceID
			if neighbor.SysName == "" {
				neighbor.SysName = deviceID
			}

		case 0x0002: // Address
			if len(val) >= 4 {
				numAddrs := int(binary.BigEndian.Uint32(val[0:4]))
				pos := 4
				for i := 0; i < numAddrs && pos+5 <= len(val); i++ {
					protoLen := int(val[pos+1])
					pos += 2
					if pos+protoLen+2 > len(val) {
						break
					}
					proto := val[pos : pos+protoLen]
					pos += protoLen
					addrLen := int(binary.BigEndian.Uint16(val[pos : pos+2]))
					pos += 2
					if pos+addrLen > len(val) {
						break
					}
					addrBytes := val[pos : pos+addrLen]
					pos += addrLen

					// IPv4 (0xCC)
					if protoLen == 1 && proto[0] == 0xCC && addrLen == 4 {
						neighbor.MgmtIP = net.IP(addrBytes).String()
						break
					}
				}
			}

		case 0x0003: // Port ID
			neighbor.PortID = strings.TrimSpace(string(val))
			neighbor.PortName = FormatPort(neighbor.PortID)

		case 0x0004: // Capabilities
			if len(val) >= 4 {
				caps := binary.BigEndian.Uint32(val[0:4])
				var capList []string
				if caps&0x0001 != 0 {
					capList = append(capList, "Router")
				}
				if caps&0x0002 != 0 {
					capList = append(capList, "Transparent Bridge")
				}
				if caps&0x0008 != 0 {
					capList = append(capList, "Bridge/Switch")
				}
				if caps&0x0020 != 0 {
					capList = append(capList, "IGMP Snooping")
				}
				if caps&0x0040 != 0 {
					capList = append(capList, "Repeater")
				}
				if len(capList) > 0 {
					neighbor.Capabilities = strings.Join(capList, ", ")
				}
			}

		case 0x0005: // Software Version
			neighbor.SysDesc = strings.TrimSpace(string(val))

		case 0x0006: // Platform / Hardware Model (e.g. Cisco SG300-10PP)
			neighbor.Model = CleanModel(string(val))

		case 0x000a: // Native VLAN
			if len(val) >= 2 {
				neighbor.Vlan = int(binary.BigEndian.Uint16(val[:2]))
			}

		case 0x000b: // Duplex
			if len(val) >= 1 {
				if val[0] == 1 {
					neighbor.Duplex = "Full"
				} else {
					neighbor.Duplex = "Half"
				}
			}

		case 0x0014: // System Name (actual configured switch hostname)
			name := strings.TrimSpace(string(val))
			if name != "" {
				neighbor.SysName = name
			}
		}
	}

	if neighbor.PortName == "" && neighbor.PortID != "" {
		neighbor.PortName = FormatPort(neighbor.PortID)
	}

	return neighbor, nil
}

func DisplaySwitchReport(neighbors []*SwitchNeighbor) {
	fmt.Printf("\n%s%s❖ NetPulse Physical Switch & Connected Port Discovery (LLDP / CDP)%s\n", C_BOLD, C_CYAN, C_RESET)
	fmt.Printf("%sDiscovered %d physical switch connection(s)%s\n\n", C_DIM, len(neighbors), C_RESET)

	if len(neighbors) == 0 {
		fmt.Printf("%sNo LLDP or CDP frames received. Switch may have LLDP/CDP transmission disabled, or listen timeout was too short.%s\n", C_YELLOW, C_RESET)
		fmt.Println("Tip: Switches transmit beacons every 30 to 60 seconds. Try listening for at least 35-45 seconds.")
		return
	}

	for i, n := range neighbors {
		name := n.SysName
		if name == "" {
			name = n.ChassisID
		}
		model := n.Model
		if model == "" {
			model = "Managed Switch (LLDP/CDP)"
		}

		portDisplay := n.PortName
		if portDisplay == "" {
			portDisplay = n.PortID
		}

		fmt.Printf("%s╔══════════════════════════════════════════════════════════════════════════════════════════╗%s\n", C_CYAN, C_RESET)
		fmt.Printf("%s║  Physical Link #%d: %-69s║%s\n", C_BOLD, i+1, truncate(fmt.Sprintf("%s (%s)", model, name), 69), C_RESET)
		fmt.Printf("%s╚══════════════════════════════════════════════════════════════════════════════════════════╝%s\n", C_CYAN, C_RESET)
		fmt.Printf("  • %sSwitch Model%s    : %s%s%s\n", C_BOLD, C_RESET, C_GREEN+C_BOLD, model, C_RESET)
		fmt.Printf("  • %sSwitch Hostname%s : %s%s%s\n", C_BOLD, C_RESET, C_CYAN, name, C_RESET)
		fmt.Printf("  • %sCONNECTED PORT%s  : %s%s%s\n", C_BOLD, C_RESET, C_GREEN+C_BOLD, portDisplay, C_RESET)
		fmt.Printf("  • %sLocal Interface%s : %s%s%s\n", C_BOLD, C_RESET, C_YELLOW, n.Interface, C_RESET)
		fmt.Printf("  • %sSwitch Mgmt IP%s  : %s\n", C_BOLD, C_RESET, n.MgmtIP)
		fmt.Printf("  • %sNative VLAN%s     : %d\n", C_BOLD, C_RESET, n.Vlan)
		if n.Duplex != "" {
			fmt.Printf("  • %sPort Duplex%s     : %s\n", C_BOLD, C_RESET, n.Duplex)
		}
		if n.Capabilities != "" {
			fmt.Printf("  • %sCapabilities%s    : %s\n", C_BOLD, C_RESET, n.Capabilities)
		}
		if n.SysDesc != "" {
			fmt.Printf("  • %sSoftware / OS%s   : %s\n", C_BOLD, C_RESET, n.SysDesc)
		}
		fmt.Printf("  • %sDiscovery Type%s  : %s (TTL: %ds)\n", C_BOLD, C_RESET, n.Protocol, n.TTL)
		fmt.Println()
	}
}

func ExportMarkdownReport(neighbors []*SwitchNeighbor, filePath string) error {
	lines := []string{
		"# NetPulse Switch Discovery & Connected Port Report",
		"",
		fmt.Sprintf("- **Generated:** %s", time.Now().Format("2006-01-02 15:04:05")),
		fmt.Sprintf("- **Discovered Switches Count:** %d", len(neighbors)),
		"",
		"| Switch Model | Switch Hostname | Connected Port | Mgmt IP | Local Interface | VLAN | Protocol | Capabilities |",
		"|:---|:---|:---|:---|:---|:---:|:---:|:---|",
	}

	for _, n := range neighbors {
		name := n.SysName
		if name == "" {
			name = n.ChassisID
		}
		model := n.Model
		if model == "" {
			model = "Managed Switch"
		}
		port := n.PortName
		if port == "" {
			port = n.PortID
		}
		lines = append(lines, fmt.Sprintf("| `%s` | `%s` | `%s` | `%s` | `%s` | %d | %s | %s |",
			model, name, port, n.MgmtIP, n.Interface, n.Vlan, n.Protocol, n.Capabilities))
	}

	if dir := filepath.Dir(filePath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(filePath, []byte(strings.Join(lines, "\n")), 0o644)
}

func decodeLLDPMACPHYDuplex(val []byte) string {
	// IEEE 802.3 TLV subtype 1 layout:
	// [0:3] OUI (00:12:0f), [3] subtype (1), [4] auto-neg support/status,
	// [5:7] PMD auto-neg advertised capability, [7:9] Operational MAU Type (RFC 3636)
	if len(val) < 9 {
		return ""
	}
	mauType := binary.BigEndian.Uint16(val[7:9])
	switch mauType {
	case 0:
		return ""
	case 5, 10, 15, 17, 19, 21, 23, 25, 27, 29:
		return "Half"
	case 11, 16, 18, 20, 22, 24, 26, 28, 30:
		return "Full"
	default:
		if mauType >= 31 {
			// 10GbE / 2.5GbE / 5GbE / 25GbE / 40GbE / 100GbE MAU types are all full duplex
			return "Full"
		}
		return ""
	}
}

func truncate(s string, maxLen int) string {
	return termui.Truncate(s, maxLen)
}
