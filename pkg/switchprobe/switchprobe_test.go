package switchprobe

import (
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"
)

func TestFormatPort(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"gi1", "Port 1 (gi1 - GigabitEthernet)"},
		{"fa24", "Port 24 (fa24 - FastEthernet)"},
		{"te1", "Port 1 (te1 - 10-GigabitEthernet)"},
		{"gigabitethernet1/0/24", "Port 1/0/24 (gigabitethernet1/0/24)"},
		{"eth0", "Port 0 (eth0)"},
		{"port12", "port12"},
		{"", "-"},
		{"   ", "-"},
	}

	for _, tc := range tests {
		got := FormatPort(tc.input)
		if got != tc.expected {
			t.Errorf("FormatPort(%q) = %q; want %q", tc.input, got, tc.expected)
		}
	}
}

func TestCleanModel(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"WS-C3850-24P-VSD", "WS-C3850-24P"},
		{"SG300-10PP", "SG300-10PP"},
		{"  Meraki MS225  ", "Meraki MS225"},
	}

	for _, tc := range tests {
		got := CleanModel(tc.input)
		if got != tc.expected {
			t.Errorf("CleanModel(%q) = %q; want %q", tc.input, got, tc.expected)
		}
	}
}

func TestParseLLDPFrame(t *testing.T) {
	// Build simulated LLDPDU bytes
	var buf []byte

	// TLV 1: Chassis ID (subtype 4 = MAC: 70:6b:b9:37:7e:7b)
	macBytes := []byte{0x70, 0x6b, 0xb9, 0x37, 0x7e, 0x7b}
	tlv1Len := 1 + len(macBytes)
	tlv1Hdr := uint16(1<<9) | uint16(tlv1Len)
	hdr := make([]byte, 2)
	binary.BigEndian.PutUint16(hdr, tlv1Hdr)
	buf = append(buf, hdr...)
	buf = append(buf, 0x04) // subtype MAC
	buf = append(buf, macBytes...)

	// TLV 2: Port ID (subtype 1 = Interface Name: "gi1")
	portStr := "gi1"
	tlv2Len := 1 + len(portStr)
	tlv2Hdr := uint16(2<<9) | uint16(tlv2Len)
	binary.BigEndian.PutUint16(hdr, tlv2Hdr)
	buf = append(buf, hdr...)
	buf = append(buf, 0x01)
	buf = append(buf, []byte(portStr)...)

	// TLV 3: TTL (120 sec)
	tlv3Hdr := uint16(3<<9) | uint16(2)
	binary.BigEndian.PutUint16(hdr, tlv3Hdr)
	buf = append(buf, hdr...)
	ttlBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(ttlBytes, 120)
	buf = append(buf, ttlBytes...)

	// TLV 5: System Name ("SW-CORE-01")
	sysName := "SW-CORE-01"
	tlv5Hdr := uint16(5<<9) | uint16(len(sysName))
	binary.BigEndian.PutUint16(hdr, tlv5Hdr)
	buf = append(buf, hdr...)
	buf = append(buf, []byte(sysName)...)

	// TLV 127: IEEE 802.1 Port VLAN ID (VLAN 10)
	// OUI 00:80:c2, subtype 1, vlan uint16(10)
	tlv127Hdr := uint16(127<<9) | uint16(6)
	binary.BigEndian.PutUint16(hdr, tlv127Hdr)
	buf = append(buf, hdr...)
	buf = append(buf, 0x00, 0x80, 0xc2, 0x01)
	vlanBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(vlanBytes, 10)
	buf = append(buf, vlanBytes...)

	// TLV 0: End of LLDPDU
	buf = append(buf, 0x00, 0x00)

	neighbor, err := ParseLLDPFrame(buf)
	if err != nil {
		t.Fatalf("ParseLLDPFrame failed: %v", err)
	}

	if neighbor.ChassisID != "70:6b:b9:37:7e:7b" {
		t.Errorf("ChassisID = %q; want 70:6b:b9:37:7e:7b", neighbor.ChassisID)
	}
	if neighbor.PortID != "gi1" {
		t.Errorf("PortID = %q; want gi1", neighbor.PortID)
	}
	if neighbor.PortName != "Port 1 (gi1 - GigabitEthernet)" {
		t.Errorf("PortName = %q; want Port 1 (gi1 - GigabitEthernet)", neighbor.PortName)
	}
	if neighbor.SysName != "SW-CORE-01" {
		t.Errorf("SysName = %q; want SW-CORE-01", neighbor.SysName)
	}
	if neighbor.Vlan != 10 {
		t.Errorf("Vlan = %d; want 10", neighbor.Vlan)
	}
	if neighbor.TTL != 120 {
		t.Errorf("TTL = %d; want 120", neighbor.TTL)
	}
}

func TestParseCDPFrame(t *testing.T) {
	// Build simulated CDP frame bytes
	var buf []byte

	// Header: Version 2, TTL 180, Checksum 0x0000
	buf = append(buf, 0x02, 180, 0x00, 0x00)

	// TLV 0x0001: Device ID ("SW-CAT-3850")
	devID := "SW-CAT-3850"
	tlvDev := make([]byte, 4)
	binary.BigEndian.PutUint16(tlvDev[0:2], 0x0001)
	binary.BigEndian.PutUint16(tlvDev[2:4], uint16(4+len(devID)))
	buf = append(buf, tlvDev...)
	buf = append(buf, []byte(devID)...)

	// TLV 0x0003: Port ID ("GigabitEthernet1/0/24")
	portID := "GigabitEthernet1/0/24"
	tlvPort := make([]byte, 4)
	binary.BigEndian.PutUint16(tlvPort[0:2], 0x0003)
	binary.BigEndian.PutUint16(tlvPort[2:4], uint16(4+len(portID)))
	buf = append(buf, tlvPort...)
	buf = append(buf, []byte(portID)...)

	// TLV 0x0006: Platform ("cisco WS-C3850-24P-VSD")
	platform := "cisco WS-C3850-24P-VSD"
	tlvPlat := make([]byte, 4)
	binary.BigEndian.PutUint16(tlvPlat[0:2], 0x0006)
	binary.BigEndian.PutUint16(tlvPlat[2:4], uint16(4+len(platform)))
	buf = append(buf, tlvPlat...)
	buf = append(buf, []byte(platform)...)

	// TLV 0x000a: Native VLAN (20)
	tlvVlan := make([]byte, 4)
	binary.BigEndian.PutUint16(tlvVlan[0:2], 0x000a)
	binary.BigEndian.PutUint16(tlvVlan[2:4], uint16(4+2))
	buf = append(buf, tlvVlan...)
	vlanBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(vlanBytes, 20)
	buf = append(buf, vlanBytes...)

	neighbor, err := ParseCDPFrame(buf)
	if err != nil {
		t.Fatalf("ParseCDPFrame failed: %v", err)
	}

	if neighbor.ChassisID != devID {
		t.Errorf("ChassisID = %q; want %q", neighbor.ChassisID, devID)
	}
	if neighbor.PortID != portID {
		t.Errorf("PortID = %q; want %q", neighbor.PortID, portID)
	}
	if neighbor.Model != "cisco WS-C3850-24P" {
		t.Errorf("Model = %q; want cisco WS-C3850-24P", neighbor.Model)
	}
	if neighbor.Vlan != 20 {
		t.Errorf("Vlan = %d; want 20", neighbor.Vlan)
	}
	if neighbor.TTL != 180 {
		t.Errorf("TTL = %d; want 180", neighbor.TTL)
	}
}

func TestMergeNeighbor(t *testing.T) {
	dst := &SwitchNeighbor{
		Protocol:  "LLDP",
		ChassisID: "70:6b:b9:37:7e:7b",
		PortID:    "gi1",
		PortName:  "Port 1 (gi1 - GigabitEthernet)",
		Vlan:      1,
	}

	src := &SwitchNeighbor{
		Protocol:  "CDP",
		ChassisID: "70:6b:b9:37:7e:7b",
		SysName:   "SW-CORE-01",
		Model:     "Cisco Catalyst 3850-24P",
		MgmtIP:    "192.168.80.2",
		Vlan:      10,
		Duplex:    "Full",
	}

	MergeNeighbor(dst, src)

	if dst.Protocol != "LLDP + CDP" {
		t.Errorf("Protocol = %q; want 'LLDP + CDP'", dst.Protocol)
	}
	if dst.Model != "Cisco Catalyst 3850-24P" {
		t.Errorf("Model = %q; want 'Cisco Catalyst 3850-24P'", dst.Model)
	}
	if dst.MgmtIP != "192.168.80.2" {
		t.Errorf("MgmtIP = %q; want '192.168.80.2'", dst.MgmtIP)
	}
	if dst.Vlan != 10 {
		t.Errorf("Vlan = %d; want 10", dst.Vlan)
	}
	if dst.Duplex != "Full" {
		t.Errorf("Duplex = %q; want 'Full'", dst.Duplex)
	}
}

func TestDemoNeighbors(t *testing.T) {
	all := GetDemoNeighbors("all")
	if len(all) != 4 {
		t.Fatalf("GetDemoNeighbors('all') returned %d records; want 4", len(all))
	}

	cisco := GetDemoNeighbors("cisco")
	if len(cisco) == 0 {
		t.Errorf("GetDemoNeighbors('cisco') returned 0 records")
	}

	fortinet := GetDemoNeighbors("fortinet")
	if len(fortinet) != 1 {
		t.Errorf("GetDemoNeighbors('fortinet') returned %d records; want 1", len(fortinet))
	}

	meraki := GetDemoNeighbors("meraki")
	if len(meraki) != 1 {
		t.Errorf("GetDemoNeighbors('meraki') returned %d records; want 1", len(meraki))
	}

	netgear := GetDemoNeighbors("netgear")
	if len(netgear) != 1 {
		t.Errorf("GetDemoNeighbors('netgear') returned %d records; want 1", len(netgear))
	}
}

func TestParsePCAPFile(t *testing.T) {
	tempPcap := filepath.Join(t.TempDir(), "test_switch_capture.pcap")
	err := GenerateSamplePCAP(tempPcap)
	if err != nil {
		t.Fatalf("GenerateSamplePCAP failed: %v", err)
	}

	report, err := ParsePCAPFile(tempPcap)
	if err != nil {
		t.Fatalf("ParsePCAPFile failed: %v", err)
	}

	if report.TotalPackets != 5 {
		t.Errorf("TotalPackets = %d; want 5", report.TotalPackets)
	}
	if report.LLDPPackets != 4 {
		t.Errorf("LLDPPackets = %d; want 4", report.LLDPPackets)
	}
	if report.CDPPackets != 1 {
		t.Errorf("CDPPackets = %d; want 1", report.CDPPackets)
	}
	if len(report.Neighbors) != 4 {
		t.Fatalf("Switches detected = %d; want 4 (Cisco, Fortinet, Meraki, Netgear)", len(report.Neighbors))
	}

	// Verify Cisco merged LLDP + CDP
	var cisco *SwitchNeighbor
	for _, n := range report.Neighbors {
		if strings.Contains(strings.ToLower(n.Model), "cisco") && strings.Contains(n.SysName, "SW-CORE") {
			cisco = n
			break
		}
	}
	if cisco == nil {
		t.Fatalf("Cisco switch neighbor not found in PCAP results")
	}
	if cisco.Protocol != "LLDP + CDP" {
		t.Errorf("Cisco Protocol = %q; want 'LLDP + CDP'", cisco.Protocol)
	}
	if cisco.MgmtIP != "192.168.80.2" {
		t.Errorf("Cisco MgmtIP = %q; want '192.168.80.2'", cisco.MgmtIP)
	}
	if cisco.Vlan != 10 {
		t.Errorf("Cisco Vlan = %d; want 10", cisco.Vlan)
	}
}

func TestIsVirtualMAC(t *testing.T) {
	tests := []struct {
		mac  string
		want bool
	}{
		{"00:15:5d:90:d6:d9", true},  // Microsoft Hyper-V OUI
		{"00:50:56:11:22:33", true},  // VMware OUI
		{"08:00:27:aa:bb:cc", true},  // VirtualBox OUI
		{"82:45:dd:9b:67:f7", true},  // Locally administered bit (0x82 & 0x02 != 0)
		{"02:00:4c:4f:4f:50", true},  // Npcap loopback / LAA bit
		{"c0:25:a5:23:92:05", false}, // Intel physical hardware MAC
		{"80:45:dd:9b:67:f7", false}, // Intel Wi-Fi physical MAC
	}

	for _, tc := range tests {
		hw, err := ParseMACAddress(tc.mac)
		if !err {
			t.Fatalf("failed to parse MAC: %s", tc.mac)
		}
		got := IsVirtualMAC(hw)
		if got != tc.want {
			t.Errorf("IsVirtualMAC(%s) = %v; want %v", tc.mac, got, tc.want)
		}
	}
}

func TestResolvePortFromMAC(t *testing.T) {
	chassis := "50:06:ab:21:60:7f"
	port := "50:06:ab:21:60:82"
	got := ResolvePortFromMAC(chassis, port)
	want := "Port 3 (gi3 - MAC: 50:06:ab:21:60:82)"
	if got != want {
		t.Errorf("ResolvePortFromMAC() = %q; want %q", got, want)
	}

	// Unrelated MAC
	otherPort := "00:11:22:33:44:55"
	gotOther := ResolvePortFromMAC(chassis, otherPort)
	if !strings.HasPrefix(gotOther, "Port MAC:") {
		t.Errorf("ResolvePortFromMAC(other) = %q; want prefix 'Port MAC:'", gotOther)
	}
}

func TestNormalizeDeviceID(t *testing.T) {
	lldpID := "50:06:ab:21:60:7f"
	cdpID := "5006ab21607f"
	if NormalizeDeviceID(lldpID) != NormalizeDeviceID(cdpID) {
		t.Errorf("NormalizeDeviceID(%q) = %q != NormalizeDeviceID(%q) = %q", lldpID, NormalizeDeviceID(lldpID), cdpID, NormalizeDeviceID(cdpID))
	}
}
