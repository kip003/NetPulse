package switchprobe

import (
	"encoding/binary"
	"testing"

	"github.com/google/gopacket/layers"
)

func wrap8021QVLAN(ethFrame []byte, tpid uint16, vlanID uint16) []byte {
	// Insert 4-byte VLAN tag immediately after 12-byte Dst+Src MACs
	var out []byte
	out = append(out, ethFrame[:12]...)
	tag := make([]byte, 4)
	binary.BigEndian.PutUint16(tag[0:2], tpid)
	binary.BigEndian.PutUint16(tag[2:4], vlanID)
	out = append(out, tag...)
	out = append(out, ethFrame[12:]...)
	return out
}

func TestDecode8021QVLANAndQinQFrames(t *testing.T) {
	lldp := buildEthLLDPFrame(
		"01:80:c2:00:00:0e",
		"70:6b:b9:11:22:33",
		"70:6b:b9:11:22:33",
		"GigabitEthernet1/0/5",
		"SW-VLAN-01",
		"Cisco IOS Switch",
		"10.0.0.5",
		40,
		120,
	)

	// Single 802.1Q tag
	tagged1 := wrap8021QVLAN(lldp, 0x8100, 40)
	n1, proto1, _, err := decodeSwitchFrame(tagged1, layers.LinkTypeEthernet)
	if err != nil || n1 == nil || proto1 != "LLDP" {
		t.Fatalf("failed to decode 802.1Q tagged LLDP frame: n=%v proto=%q err=%v", n1, proto1, err)
	}
	if n1.SysName != "SW-VLAN-01" {
		t.Errorf("SysName = %q, want SW-VLAN-01", n1.SysName)
	}

	// Double QinQ tag (0x88a8 outer + 0x8100 inner) on CDP frame
	cdp := buildEthCDPFrame(
		"01:00:0c:cc:cc:cc",
		"70:6b:b9:11:22:33",
		"SW-QINQ-02",
		"GigabitEthernet1/0/10",
		"cisco WS-C3850-24P",
		"10.0.0.6",
		50,
		180,
	)
	qinq := wrap8021QVLAN(wrap8021QVLAN(cdp, 0x8100, 50), 0x88a8, 100)
	n2, proto2, _, err := decodeSwitchFrame(qinq, layers.LinkTypeEthernet)
	if err != nil || n2 == nil || proto2 != "CDP" {
		t.Fatalf("failed to decode QinQ CDP frame: n=%v proto=%q err=%v", n2, proto2, err)
	}
	if n2.SysName != "SW-QINQ-02" {
		t.Errorf("SysName = %q, want SW-QINQ-02", n2.SysName)
	}
}

func TestRejectNonCDPCiscoMulticastFrames(t *testing.T) {
	// Cisco VTP (0x2003), DTP (0x2004), PAgP (0x0104), UDLD (0x0111) share MAC 01:00:0c:cc:cc:cc
	nonCDPPIDs := [][2]byte{
		{0x20, 0x03}, // VTP
		{0x20, 0x04}, // DTP
		{0x01, 0x04}, // PAgP
		{0x01, 0x11}, // UDLD
	}

	for _, pid := range nonCDPPIDs {
		var frame []byte
		frame = append(frame, parseMAC("01:00:0c:cc:cc:cc")...)
		frame = append(frame, parseMAC("70:6b:b9:aa:bb:cc")...)
		frame = append(frame, 0x00, 0x18) // length
		frame = append(frame, 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, pid[0], pid[1])
		frame = append(frame, make([]byte, 16)...)

		n, proto, _, _ := decodeSwitchFrame(frame, layers.LinkTypeEthernet)
		if n != nil || proto != "" {
			t.Errorf("non-CDP Cisco PID 0x%02x%02x should be rejected, got proto=%q neighbor=%+v", pid[0], pid[1], proto, n)
		}
	}
}

func TestDecodeLinuxSLLCDPFrame(t *testing.T) {
	ethCDP := buildEthCDPFrame(
		"01:00:0c:cc:cc:cc",
		"70:6b:b9:11:22:33",
		"SW-SLL-CDP",
		"GigabitEthernet1/0/1",
		"cisco WS-C2960X",
		"10.1.1.2",
		10,
		180,
	)
	// Strip 14-byte Ethernet header and prepend 16-byte Linux SLL header
	sll := make([]byte, 16)
	binary.BigEndian.PutUint16(sll[4:6], 6) // addrlen = 6
	copy(sll[6:12], parseMAC("70:6b:b9:11:22:33"))
	binary.BigEndian.PutUint16(sll[14:16], 0x0004) // ETH_P_802_2
	sll = append(sll, ethCDP[14:]...)

	n, proto, srcMac, err := decodeSwitchFrame(sll, layers.LinkTypeLinuxSLL)
	if err != nil || n == nil || proto != "CDP" {
		t.Fatalf("failed to decode Linux SLL CDP frame: n=%v proto=%q err=%v", n, proto, err)
	}
	if n.SysName != "SW-SLL-CDP" || srcMac != "70:6b:b9:11:22:33" {
		t.Errorf("unexpected SLL CDP decode: sys=%q src=%q", n.SysName, srcMac)
	}
}

func TestParseLLDP8023DuplexTLV(t *testing.T) {
	buildLLDPWithMAU := func(mauType uint16) []byte {
		var p []byte
		// Chassis ID
		p = append(p, 0x02, 0x07, 0x04, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55)
		// Port ID
		p = append(p, 0x04, 0x04, 0x05, 'g', 'i', '1')
		// TTL
		p = append(p, 0x06, 0x02, 0x00, 0x78)
		// TLV 127 (0xfe, len 9): IEEE 802.3 OUI 00:12:0f, subtype 1, autoneg=0x03, pmd=0x6c00, mauType
		p = append(p, 0xfe, 0x09, 0x00, 0x12, 0x0f, 0x01, 0x03, 0x6c, 0x00, byte(mauType>>8), byte(mauType))
		// End
		p = append(p, 0x00, 0x00)
		return p
	}

	nFull, err := ParseLLDPFrame(buildLLDPWithMAU(30)) // 1000BaseT Full Duplex
	if err != nil || nFull.Duplex != "Full" {
		t.Errorf("MAU 30 duplex = %q (err=%v), want Full", nFull.Duplex, err)
	}

	nHalf, err := ParseLLDPFrame(buildLLDPWithMAU(15)) // 100BaseTX Half Duplex
	if err != nil || nHalf.Duplex != "Half" {
		t.Errorf("MAU 15 duplex = %q (err=%v), want Half", nHalf.Duplex, err)
	}
}

func TestMergeNeighborEmptyChassisIDDoesNotMerge(t *testing.T) {
	var list []*SwitchNeighbor
	mergeNeighborIntoList(&list, &SwitchNeighbor{Protocol: "LLDP", SysName: "Switch-A"})
	mergeNeighborIntoList(&list, &SwitchNeighbor{Protocol: "LLDP", SysName: "Switch-B"})
	if len(list) != 2 {
		t.Fatalf("distinct neighbors with empty ChassisID falsely merged into %d item(s)", len(list))
	}
}
