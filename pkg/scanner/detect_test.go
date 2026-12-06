package scanner

import (
	"net"
	"testing"
)

func TestDetectActiveAdapter(t *testing.T) {
	adapter := DetectActiveAdapter()
	t.Logf("Detected Active Adapter: %+v", adapter)

	if adapter.Name == "" {
		t.Error("expected non-empty adapter Name")
	}
	if adapter.IP == "" {
		t.Error("expected non-empty adapter IP")
	}
	if adapter.SubnetCIDR == "" {
		t.Error("expected non-empty adapter SubnetCIDR")
	}

	ip, ipNet, err := net.ParseCIDR(adapter.SubnetCIDR)
	if err != nil {
		t.Fatalf("SubnetCIDR is invalid '%s': %v", adapter.SubnetCIDR, err)
	}
	if ip.To4() == nil {
		t.Fatalf("expected IPv4 subnet, got %v", ip)
	}
	ones, bits := ipNet.Mask.Size()
	if ones == 0 || bits != 32 {
		t.Fatalf("expected valid IPv4 mask size, got %d/%d", ones, bits)
	}
}

func TestDetectLocalSubnetCIDR(t *testing.T) {
	cidr := DetectLocalSubnetCIDR()
	if cidr == "" {
		t.Fatal("expected non-empty CIDR")
	}

	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatalf("DetectLocalSubnetCIDR returned invalid CIDR '%s': %v", cidr, err)
	}

	if ip.To4() == nil {
		t.Fatalf("expected IPv4 subnet, got %v", ip)
	}

	ones, bits := ipNet.Mask.Size()
	if ones == 0 || bits != 32 {
		t.Fatalf("expected valid IPv4 mask, got %d/%d", ones, bits)
	}

	t.Logf("Detected local subnet: %s", cidr)
}

func TestParseLinuxRouteGet(t *testing.T) {
	sample := "1.1.1.1 via 192.168.80.1 dev eno1 src 192.168.80.3 uid 1000 \n    cache \n"
	info := parseLinuxRouteGet(sample)
	if info.Name != "eno1" {
		t.Errorf("expected dev eno1, got '%s'", info.Name)
	}
	if info.Gateway != "192.168.80.1" {
		t.Errorf("expected via 192.168.80.1, got '%s'", info.Gateway)
	}
	if info.IP != "192.168.80.3" {
		t.Errorf("expected src 192.168.80.3, got '%s'", info.IP)
	}
}

func TestParseIfconfigFormats(t *testing.T) {
	// 1. Modern Linux ifconfig
	modernLinux := `eno1: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
        inet 192.168.80.3  netmask 255.255.254.0  broadcast 192.168.81.255
        inet6 fe80::d0d0:8bff:fea4:c0de  prefixlen 64  scopeid 0x20<link>
        ether a4:bb:6d:cf:d5:58  txqueuelen 1000  (Ethernet)
`
	info1 := parseIfconfigAdapter(modernLinux)
	if info1.Name != "eno1" || info1.IP != "192.168.80.3" || info1.SubnetCIDR != "192.168.80.0/23" {
		t.Errorf("modernLinux failed: %+v", info1)
	}

	// 2. Legacy net-tools ifconfig (Debian/Ubuntu/CentOS)
	legacyLinux := `eth0      Link encap:Ethernet  HWaddr 00:0c:29:28:fd:4c  
          inet addr:192.168.80.3  Bcast:192.168.81.255  Mask:255.255.254.0
          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1
`
	info2 := parseIfconfigAdapter(legacyLinux)
	if info2.Name != "eth0" || info2.IP != "192.168.80.3" || info2.SubnetCIDR != "192.168.80.0/23" {
		t.Errorf("legacyLinux failed: %+v", info2)
	}

	// 3. macOS BSD hex netmask
	macOS := `en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.80.3 netmask 0xfffffe00 broadcast 192.168.81.255
`
	info3 := parseIfconfigAdapter(macOS)
	if info3.Name != "en0" || info3.IP != "192.168.80.3" || info3.SubnetCIDR != "192.168.80.0/23" {
		t.Errorf("macOS failed: %+v", info3)
	}
}
