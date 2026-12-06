package switchprobe

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseLLDPFrameStripsNULPadding(t *testing.T) {
	var payload []byte
	appendTLV := func(tlvType int, val []byte) {
		hdr := uint16((tlvType&0x7F)<<9 | (len(val) & 0x01FF))
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], hdr)
		payload = append(payload, b[:]...)
		payload = append(payload, val...)
	}

	// Chassis ID (subtype 4 MAC)
	appendTLV(1, []byte{4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	// Port ID (subtype 5 interface name with trailing NULs)
	appendTLV(2, append([]byte{5}, []byte("Gi1/0/12\x00\x00")...))
	// TTL
	appendTLV(3, []byte{0x00, 0x78})
	// Port Desc with NUL padding
	appendTLV(4, []byte("Uplink-Core\x00"))
	// SysName with NUL padding
	appendTLV(5, []byte("HP-ARUBA-2930F\x00\x00"))
	// SysDesc with NUL padding
	appendTLV(6, []byte("ArubaOS-Switch WC.16.10\x00"))
	// End TLV
	appendTLV(0, nil)

	n, err := ParseLLDPFrame(payload)
	if err != nil {
		t.Fatalf("ParseLLDPFrame failed: %v", err)
	}
	for name, val := range map[string]string{
		"PortID":   n.PortID,
		"PortDesc": n.PortDesc,
		"SysName":  n.SysName,
		"SysDesc":  n.SysDesc,
	} {
		if strings.ContainsRune(val, '\x00') {
			t.Errorf("%s still contains NUL byte: %q", name, val)
		}
	}
	if n.SysName != "HP-ARUBA-2930F" || n.PortID != "Gi1/0/12" {
		t.Errorf("unexpected decoded LLDP strings: SysName=%q PortID=%q", n.SysName, n.PortID)
	}
}

func TestSwitchExportCreatesParentDirsAndSamplePCAP(t *testing.T) {
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "captures", "sample.pcap")
	if err := GenerateSamplePCAP(pcapPath); err != nil {
		t.Fatalf("GenerateSamplePCAP failed: %v", err)
	}
	rep, err := ParsePCAPFile(pcapPath)
	if err != nil {
		t.Fatalf("ParsePCAPFile failed: %v", err)
	}
	if len(rep.Neighbors) < 4 {
		t.Fatalf("expected >=4 neighbors from sample PCAP, got %d", len(rep.Neighbors))
	}

	mdPath := filepath.Join(dir, "reports", "nested", "switch.md")
	if err := ExportMarkdownReport(rep.Neighbors, mdPath); err != nil {
		t.Fatalf("ExportMarkdownReport failed for nested dir: %v", err)
	}
	if _, err := os.Stat(mdPath); err != nil {
		t.Fatalf("expected markdown report at %s: %v", mdPath, err)
	}
}
