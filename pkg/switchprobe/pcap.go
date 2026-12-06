package switchprobe

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// PCAPAnalysisReport holds the results of ingesting a .pcap or .pcapng file.
type PCAPAnalysisReport struct {
	FilePath     string            `json:"file_path"`
	TotalPackets int               `json:"total_packets"`
	LLDPPackets  int               `json:"lldp_packets"`
	CDPPackets   int               `json:"cdp_packets"`
	Neighbors    []*SwitchNeighbor `json:"neighbors"`
}

// ParsePCAPFile ingests and analyzes a .pcap or .pcapng packet capture file,
// decoding all LLDP and CDP switch discovery frames without requiring live network interfaces.
func ParsePCAPFile(filePath string) (*PCAPAnalysisReport, error) {
	// If the user requested the default demo sample and it doesn't exist yet, generate it
	if (filePath == "samples/switch_discovery_demo.pcap" || strings.HasSuffix(filePath, "switch_discovery_demo.pcap")) {
		if _, err := os.Stat(filePath); os.IsNotExist(err) {
			_ = GenerateSamplePCAP(filePath)
		}
	}

	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to open PCAP file: %w", err)
	}
	defer f.Close()

	// Read magic bytes to determine format
	magic := make([]byte, 4)
	if _, err := io.ReadFull(f, magic); err != nil {
		return nil, fmt.Errorf("failed to read PCAP header: %w", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("failed to rewind PCAP file: %w", err)
	}

	report := &PCAPAnalysisReport{
		FilePath: filePath,
	}

	var results []*SwitchNeighbor

	// Check for PCAPNG magic: 0x0A0D0D0A (\n\r\r\n)
	isNg := magic[0] == 0x0a && magic[1] == 0x0d && magic[2] == 0x0d && magic[3] == 0x0a

	if isNg {
		ngReader, err := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			return nil, fmt.Errorf("failed to parse PCAPNG header: %w", err)
		}
		for {
			data, ci, errRead := ngReader.ReadPacketData()
			if errRead != nil {
				if errRead == io.EOF {
					break
				}
				return report, fmt.Errorf("error reading PCAPNG packet: %w", errRead)
			}
			linkType := layers.LinkTypeEthernet
			ifaceName := fmt.Sprintf("pcap-if:%d", ci.InterfaceIndex)
			if iface, errIf := ngReader.Interface(ci.InterfaceIndex); errIf == nil {
				linkType = iface.LinkType
				if strings.TrimSpace(iface.Name) != "" {
					ifaceName = strings.TrimSpace(iface.Name)
				} else if strings.TrimSpace(iface.Description) != "" {
					ifaceName = strings.TrimSpace(iface.Description)
				}
			}
			report.TotalPackets++
			processPCAPPacket(data, linkType, ifaceName, report, &results)
		}
	} else {
		// Classic PCAP
		reader, err := pcapgo.NewReader(f)
		if err != nil {
			return nil, fmt.Errorf("failed to parse PCAP header: %w", err)
		}
		linkType := reader.LinkType()
		for {
			data, _, errRead := reader.ReadPacketData()
			if errRead != nil {
				if errRead == io.EOF {
					break
				}
				return report, fmt.Errorf("error reading PCAP packet: %w", errRead)
			}
			report.TotalPackets++
			processPCAPPacket(data, linkType, "pcap-file", report, &results)
		}
	}

	report.Neighbors = results
	return report, nil
}

func processPCAPPacket(data []byte, linkType layers.LinkType, ifaceName string, report *PCAPAnalysisReport, results *[]*SwitchNeighbor) {
	neighbor, proto, _, err := decodeSwitchFrame(data, linkType)
	if err != nil || neighbor == nil {
		return
	}

	switch proto {
	case "LLDP":
		report.LLDPPackets++
	case "CDP":
		report.CDPPackets++
	}

	if ifaceName == "" {
		ifaceName = "pcap-file"
	}
	neighbor.Interface = ifaceName
	mergeNeighborIntoList(results, neighbor)
}

// DisplayPCAPReport prints a formatted switch analysis summary for an ingested PCAP file.
func DisplayPCAPReport(report *PCAPAnalysisReport) {
	fmt.Printf("\n%s%s❖ NetPulse PCAP Switch Discovery & Port Analyzer%s\n", C_BOLD, C_CYAN, C_RESET)
	fmt.Printf("%sCapture File      : %s%s%s\n", C_BOLD, C_RESET, report.FilePath, C_RESET)
	fmt.Printf("Total Packets     : %d\n", report.TotalPackets)
	fmt.Printf("LLDP Switch Frames: %d\n", report.LLDPPackets)
	fmt.Printf("CDP Switch Frames : %d\n", report.CDPPackets)
	fmt.Printf("Switches Detected : %d\n\n", len(report.Neighbors))

	if len(report.Neighbors) == 0 {
		fmt.Printf("%sNo switch discovery beacons (LLDP or CDP) found in capture file.%s\n", C_YELLOW, C_RESET)
		fmt.Println("Tip: Ensure the capture was taken on a managed switchport or mirror port where LLDP/CDP is active.")
		return
	}

	DisplaySwitchReport(report.Neighbors)
}

// RunPCAPSwitchAnalysis loads, decodes, and displays switch discovery info from a PCAP file.
func RunPCAPSwitchAnalysis(filePath string, exportMarkdown bool) (*PCAPAnalysisReport, error) {
	report, err := ParsePCAPFile(filePath)
	if err != nil {
		return nil, err
	}

	DisplayPCAPReport(report)

	if exportMarkdown && len(report.Neighbors) > 0 {
		reportPath := fmt.Sprintf("netpulse_switch_pcap_report_%s.md", time.Now().Format("20060102_150405"))
		if errExport := ExportMarkdownReport(report.Neighbors, reportPath); errExport == nil {
			fmt.Printf("%s[+] Switch discovery report exported to: %s%s\n", C_GREEN, reportPath, C_RESET)
		}
	}

	return report, nil
}

// GenerateSamplePCAP generates a real multi-vendor PCAP capture file containing
// Cisco Catalyst 3850 (LLDP + CDP), Fortinet FortiSwitch 148F (LLDP), Cisco Meraki MS225 (LLDP + CDP),
// and Netgear ProSAFE M4300 (LLDP) switch discovery frames.
func GenerateSamplePCAP(filePath string) error {
	dir := filepath.Dir(filePath)
	if dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}

	f, err := os.Create(filePath)
	if err != nil {
		return fmt.Errorf("failed to create sample PCAP: %w", err)
	}
	defer f.Close()

	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		return fmt.Errorf("failed to write PCAP header: %w", err)
	}

	now := time.Now()

	// 1. Cisco Catalyst 3850 LLDP Frame
	ciscoLLDP := buildEthLLDPFrame(
		"01:80:c2:00:00:0e",
		"70:6b:b9:37:7e:7b",
		"70:6b:b9:37:7e:7b",
		"GigabitEthernet1/0/24",
		"SW-CORE-01.corp",
		"Cisco IOS Software, C3850 Software (CAT3K_CAA-UNIVERSALK9-M), Version 16.12.5b, RELEASE SOFTWARE (fc1)",
		"192.168.80.2",
		10,
		180,
	)

	// 2. Cisco Catalyst 3850 CDP Frame
	ciscoCDP := buildEthCDPFrame(
		"01:00:0c:cc:cc:cc",
		"70:6b:b9:37:7e:7b",
		"SW-CORE-01.corp",
		"GigabitEthernet1/0/24",
		"cisco WS-C3850-24P-VSD",
		"192.168.80.2",
		10,
		180,
	)

	// 3. Fortinet FortiSwitch 148F LLDP Frame
	fortiLLDP := buildEthLLDPFrame(
		"01:80:c2:00:00:0e",
		"70:4c:a5:e1:20:98",
		"70:4c:a5:e1:20:98",
		"port12",
		"FSW148F-IDF-FL2",
		"FortiSwitch-148F v7.2.4,build0491,230308 (GA)",
		"192.168.80.5",
		20,
		120,
	)

	// 4. Cisco Meraki MS225 LLDP Frame
	merakiLLDP := buildEthLLDPFrame(
		"01:80:c2:00:00:0e",
		"00:18:0a:33:44:55",
		"00:18:0a:33:44:55",
		"Port 48",
		"Meraki-MS225-Distribution",
		"Meraki MS225-48FP Switch - MS 15.21.1",
		"192.168.80.15",
		1,
		120,
	)

	// 5. Netgear ProSAFE M4300 LLDP Frame
	netgearLLDP := buildEthLLDPFrame(
		"01:80:c2:00:00:0e",
		"28:80:88:12:34:56",
		"28:80:88:12:34:56",
		"1/0/8",
		"NETGEAR-M4300-ServerStack",
		"Netgear ProSAFE M4300 FASTPATH Software 12.0.17.11",
		"192.168.80.3",
		100,
		120,
	)

	frames := []struct {
		offset time.Duration
		data   []byte
	}{
		{0, ciscoLLDP},
		{50 * time.Millisecond, ciscoCDP},
		{100 * time.Millisecond, fortiLLDP},
		{150 * time.Millisecond, merakiLLDP},
		{200 * time.Millisecond, netgearLLDP},
	}
	for _, fr := range frames {
		if err := w.WritePacket(gopacket.CaptureInfo{
			Timestamp:     now.Add(fr.offset),
			CaptureLength: len(fr.data),
			Length:        len(fr.data),
		}, fr.data); err != nil {
			return fmt.Errorf("failed to write sample PCAP packet: %w", err)
		}
	}

	return nil
}

func parseMAC(s string) []byte {
	hw, err := net.ParseMAC(s)
	if err != nil {
		return []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	}
	return hw
}

func buildEthLLDPFrame(dstMac, srcMac, chassisMac, portStr, sysName, sysDesc, mgmtIP string, vlan int, ttl int) []byte {
	var frame []byte
	frame = append(frame, parseMAC(dstMac)...)
	frame = append(frame, parseMAC(srcMac)...)
	frame = append(frame, 0x88, 0xcc) // EtherType 0x88cc

	hdr := make([]byte, 2)

	// TLV 1: Chassis ID (subtype 4 MAC)
	cMac := parseMAC(chassisMac)
	tlv1Len := 1 + len(cMac)
	tlv1Hdr := uint16(1<<9) | uint16(tlv1Len)
	binary.BigEndian.PutUint16(hdr, tlv1Hdr)
	frame = append(frame, hdr...)
	frame = append(frame, 0x04)
	frame = append(frame, cMac...)

	// TLV 2: Port ID (subtype 1 Interface Name)
	tlv2Len := 1 + len(portStr)
	tlv2Hdr := uint16(2<<9) | uint16(tlv2Len)
	binary.BigEndian.PutUint16(hdr, tlv2Hdr)
	frame = append(frame, hdr...)
	frame = append(frame, 0x01)
	frame = append(frame, []byte(portStr)...)

	// TLV 3: TTL
	tlv3Hdr := uint16(3<<9) | uint16(2)
	binary.BigEndian.PutUint16(hdr, tlv3Hdr)
	frame = append(frame, hdr...)
	ttlBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(ttlBytes, uint16(ttl))
	frame = append(frame, ttlBytes...)

	// TLV 5: System Name
	if sysName != "" {
		tlv5Hdr := uint16(5<<9) | uint16(len(sysName))
		binary.BigEndian.PutUint16(hdr, tlv5Hdr)
		frame = append(frame, hdr...)
		frame = append(frame, []byte(sysName)...)
	}

	// TLV 6: System Description
	if sysDesc != "" {
		tlv6Hdr := uint16(6<<9) | uint16(len(sysDesc))
		binary.BigEndian.PutUint16(hdr, tlv6Hdr)
		frame = append(frame, hdr...)
		frame = append(frame, []byte(sysDesc)...)
	}

	// TLV 7: Capabilities (Bridge/Switch = 0x0004)
	tlv7Hdr := uint16(7<<9) | uint16(4)
	binary.BigEndian.PutUint16(hdr, tlv7Hdr)
	frame = append(frame, hdr...)
	frame = append(frame, 0x00, 0x04, 0x00, 0x04)

	// TLV 8: Management Address
	if ip := net.ParseIP(mgmtIP).To4(); ip != nil {
		tlv8Hdr := uint16(8<<9) | uint16(1+1+4+1+4)
		binary.BigEndian.PutUint16(hdr, tlv8Hdr)
		frame = append(frame, hdr...)
		frame = append(frame, 0x05, 0x01) // len 5, subtype 1 IPv4
		frame = append(frame, ip...)
		frame = append(frame, 0x02, 0x00, 0x00, 0x00, 0x01) // ifNumber
	}

	// TLV 127: Port VLAN
	if vlan > 0 {
		tlv127Hdr := uint16(127<<9) | uint16(6)
		binary.BigEndian.PutUint16(hdr, tlv127Hdr)
		frame = append(frame, hdr...)
		frame = append(frame, 0x00, 0x80, 0xc2, 0x01)
		vlanBytes := make([]byte, 2)
		binary.BigEndian.PutUint16(vlanBytes, uint16(vlan))
		frame = append(frame, vlanBytes...)
	}

	// TLV 0: End
	frame = append(frame, 0x00, 0x00)

	return frame
}

func buildEthCDPFrame(dstMac, srcMac, devID, portID, platform, mgmtIP string, vlan int, ttl int) []byte {
	var frame []byte
	frame = append(frame, parseMAC(dstMac)...)
	frame = append(frame, parseMAC(srcMac)...)

	var cdpBody []byte
	// CDP Header: Version 2, TTL, Checksum 0x0000
	cdpBody = append(cdpBody, 0x02, byte(ttl), 0x00, 0x00)

	tlvHdr := make([]byte, 4)

	// TLV 1: Device ID
	binary.BigEndian.PutUint16(tlvHdr[0:2], 0x0001)
	binary.BigEndian.PutUint16(tlvHdr[2:4], uint16(4+len(devID)))
	cdpBody = append(cdpBody, tlvHdr...)
	cdpBody = append(cdpBody, []byte(devID)...)

	// TLV 2: Address
	if ip := net.ParseIP(mgmtIP).To4(); ip != nil {
		addrBody := []byte{
			0x00, 0x00, 0x00, 0x01, // 1 address
			0x01, 0x01, 0xcc, // NLPID IPv4
			0x00, 0x04, // len 4
		}
		addrBody = append(addrBody, ip...)
		binary.BigEndian.PutUint16(tlvHdr[0:2], 0x0002)
		binary.BigEndian.PutUint16(tlvHdr[2:4], uint16(4+len(addrBody)))
		cdpBody = append(cdpBody, tlvHdr...)
		cdpBody = append(cdpBody, addrBody...)
	}

	// TLV 3: Port ID
	binary.BigEndian.PutUint16(tlvHdr[0:2], 0x0003)
	binary.BigEndian.PutUint16(tlvHdr[2:4], uint16(4+len(portID)))
	cdpBody = append(cdpBody, tlvHdr...)
	cdpBody = append(cdpBody, []byte(portID)...)

	// TLV 4: Capabilities (Switch=0x08, Router=0x01)
	binary.BigEndian.PutUint16(tlvHdr[0:2], 0x0004)
	binary.BigEndian.PutUint16(tlvHdr[2:4], uint16(4+4))
	cdpBody = append(cdpBody, tlvHdr...)
	capBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(capBytes, 0x00000009)
	cdpBody = append(cdpBody, capBytes...)

	// TLV 6: Platform
	if platform != "" {
		binary.BigEndian.PutUint16(tlvHdr[0:2], 0x0006)
		binary.BigEndian.PutUint16(tlvHdr[2:4], uint16(4+len(platform)))
		cdpBody = append(cdpBody, tlvHdr...)
		cdpBody = append(cdpBody, []byte(platform)...)
	}

	// TLV 10: Native VLAN
	if vlan > 0 {
		binary.BigEndian.PutUint16(tlvHdr[0:2], 0x000a)
		binary.BigEndian.PutUint16(tlvHdr[2:4], uint16(4+2))
		cdpBody = append(cdpBody, tlvHdr...)
		vBytes := make([]byte, 2)
		binary.BigEndian.PutUint16(vBytes, uint16(vlan))
		cdpBody = append(cdpBody, vBytes...)
	}

	// LLC/SNAP header (8 bytes): DSAP=0xAA, SSAP=0xAA, Ctrl=0x03, Cisco OUI=0x00000C, CDP PID=0x2000
	llcSnap := []byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00}
	totalLen := len(llcSnap) + len(cdpBody)

	lenBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(lenBytes, uint16(totalLen))
	frame = append(frame, lenBytes...)
	frame = append(frame, llcSnap...)
	frame = append(frame, cdpBody...)

	return frame
}
