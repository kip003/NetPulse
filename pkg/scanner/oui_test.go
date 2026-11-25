package scanner

import (
	"strings"
	"testing"
)

func TestLookupOUI(t *testing.T) {
	tests := []struct {
		mac          string
		wantVendor   string
		wantCategory string
	}{
		{"24:a4:3c:11:22:33", "Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		{"dc-a6-32-aa-bb-cc", "Raspberry Pi Trading", "SBC / Embedded Linux Host"},
		{"00:50:56:12:34:56", "VMware", "Virtual Machine (VMware)"},
		{"00:09:0f:aa:bb:cc", "Fortinet", "Firewall / Security Appliance"},
		{"64:d1:54:11:22:33", "MikroTik", "Gateway / RouterOS Appliance"},
		{"48:a9:8a:aa:bb:cc", "MikroTik", "Gateway / RouterOS Appliance"},
		{"78:9a:18:11:22:33", "MikroTik", "Gateway / RouterOS Appliance"},
		{"d4:01:c3:44:55:66", "MikroTik", "Gateway / RouterOS Appliance"},
		{"f4:1e:57:77:88:99", "MikroTik", "Gateway / RouterOS Appliance"},
		{"00:1b:17:10:20:30", "Palo Alto Networks", "Firewall / Security Appliance"},
		{"00:17:c5:10:20:30", "SonicWall", "Firewall / Security Appliance"},
		{"00:90:7f:10:20:30", "WatchGuard Technologies", "Firewall / Security Appliance"},
		{"00:1a:8c:10:20:30", "Sophos Ltd", "Firewall / Security Appliance"},
		{"00:1c:7f:10:20:30", "Check Point Software", "Firewall / Security Appliance"},
		{"00:1c:73:10:20:30", "Arista Networks", "Data Center Switch"},
		{"00:23:8a:10:20:30", "Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		{"00:01:4f:10:20:30", "Adtran Inc.", "Network / Access Router"},
		{"00:06:31:10:20:30", "Calix Inc.", "Broadband ONT / Access Router"},
		{"00:30:44:10:20:30", "Cradlepoint", "Cellular WAN Router"},
		{"00:11:6e:10:20:30", "Peplink / Pepwave", "Multi-WAN / SD-WAN Router"},
		{"00:04:56:10:20:30", "Cambium Networks", "Fixed Wireless / AP Infrastructure"},
		{"00:1d:aa:10:20:30", "DrayTek Corp.", "VPN / Broadband Router"},
		{"00:01:d7:10:20:30", "F5 Networks", "ADC / Load Balancer Appliance"},
		{"f4:87:71:10:20:30", "Infoblox", "DDI / DNS-DHCP Appliance"},
		{"00:04:f2:99:88:77", "Polycom", "VoIP Phone / Endpoint"},
		{"da:a1:19:12:34:56", "Randomized / Private MAC", "Client (Privacy MAC)"},
	}

	for _, tc := range tests {
		vendor, cat := LookupOUI(tc.mac)
		if vendor != tc.wantVendor {
			t.Errorf("LookupOUI(%q) vendor = %q, want %q", tc.mac, vendor, tc.wantVendor)
		}
		if cat != tc.wantCategory {
			t.Errorf("LookupOUI(%q) category = %q, want %q", tc.mac, cat, tc.wantCategory)
		}
	}

	if norm := NormalizeVendorName("Routerboard.com"); norm != "MikroTik" {
		t.Errorf("NormalizeVendorName(\"Routerboard.com\") = %q, want \"MikroTik\"", norm)
	}
}

func TestFormatOUIFallbackHostname(t *testing.T) {
	vendor, _ := LookupOUI("dc:a6:32:32:a1:b2")
	fb := FormatOUIFallbackHostname("dc:a6:32:32:a1:b2", vendor)
	if !strings.Contains(fb, "Raspberry-Pi") || !strings.Contains(fb, "32a1b2") || !strings.Contains(fb, "[OUI]") {
		t.Errorf("unexpected fallback hostname for Raspberry Pi MAC: %q", fb)
	}

	privVendor, _ := LookupOUI("da:a1:19:44:55:66")
	privFb := FormatOUIFallbackHostname("da:a1:19:44:55:66", privVendor)
	if privFb != "private-mac-445566" {
		t.Errorf("expected private-mac-445566 for randomized MAC, got %q", privFb)
	}
}

func TestParseNetBIOSResponse(t *testing.T) {
	// Construct a valid 57-byte header + 2 * 18-byte name entries + 6-byte Unit ID MAC
	pkt := make([]byte, 57+36+6)
	pkt[56] = 2 // 2 names

	// Entry 1: "ACCOUNTING-PC  " + 0x00 (Workstation, unique: flags 0x0400)
	copy(pkt[57:72], []byte("ACCOUNTING-PC  "))
	pkt[72] = 0x00
	pkt[73] = 0x04
	pkt[74] = 0x00

	// Entry 2: "WORKGROUP      " + 0x00 (Workgroup, group bit 0x80 set: flags 0x8400)
	copy(pkt[75:90], []byte("WORKGROUP      "))
	pkt[90] = 0x00
	pkt[91] = 0x84
	pkt[92] = 0x00

	// Unit ID (MAC): 00:50:56:AA:BB:CC
	copy(pkt[93:99], []byte{0x00, 0x50, 0x56, 0xAA, 0xBB, 0xCC})

	comp, wg, mac := ParseNetBIOSResponse(pkt)
	if comp != "ACCOUNTING-PC" {
		t.Errorf("expected computerName ACCOUNTING-PC, got %q", comp)
	}
	if wg != "WORKGROUP" {
		t.Errorf("expected workgroup WORKGROUP, got %q", wg)
	}
	if mac != "00:50:56:AA:BB:CC" {
		t.Errorf("expected MAC 00:50:56:AA:BB:CC, got %q", mac)
	}
}

func TestDetermineDeviceRoleFromOUI(t *testing.T) {
	// 1. Fortinet appliance on non-.1 IP with only HTTPS open
	_, cat := LookupOUI("00:09:0F:11:22:33")
	role := determineDeviceRole("192.168.80.25", []Service{{Port: 443, Proto: "TCP"}}, cat, "Fortinet", "")
	if role != "Firewall / Security Appliance" {
		t.Errorf("expected Firewall / Security Appliance, got %q", role)
	}

	// 2. VMware Linux host with SSH open
	_, vmCat := LookupOUI("00:50:56:11:22:33")
	vmRole := determineDeviceRole("192.168.80.50", []Service{{Port: 22, Proto: "TCP"}}, vmCat, "VMware", "SSH-2.0-OpenSSH_8.9p1 Ubuntu")
	if !strings.Contains(vmRole, "VM") || !strings.Contains(vmRole, "VMware") {
		t.Errorf("expected VMware Linux VM role, got %q", vmRole)
	}

	// 3. Brother Printer discovered via ARP only (no open ports from common list)
	_, prnCat := LookupOUI("00:80:77:AA:BB:CC")
	prnRole := determineDeviceRole("192.168.80.120", nil, prnCat, "Brother Industries", "")
	if prnRole != "Network Printer / MFP" {
		t.Errorf("expected Network Printer / MFP, got %q", prnRole)
	}
}
