package dhcp

import (
	"testing"
)

func TestParseISCDHCPLeases(t *testing.T) {
	sample := `
lease {
  interface "eth0";
  fixed-address 192.168.10.42;
  option subnet-mask 255.255.255.0;
  option routers 192.168.10.1;
  option dhcp-lease-time 86400;
  option dhcp-server-identifier 192.168.10.2;
  option domain-name-servers 192.168.10.2, 1.1.1.1;
  option domain-name "corp.example.local";
  option host-name "workstation01";
}
`
	leases := ParseISCDHCPLeases(sample, "/var/lib/dhcp/dhclient.leases")
	if len(leases) != 1 {
		t.Fatalf("expected 1 lease, got %d", len(leases))
	}
	l := leases[0]
	if l.ServerIP != "192.168.10.2" || l.IP != "192.168.10.42" || l.Gateway != "192.168.10.1" {
		t.Errorf("unexpected lease IPs: %+v", l)
	}
	if l.LeaseTime != 86400 || l.DomainName != "corp.example.local" || l.Hostname != "workstation01" {
		t.Errorf("unexpected lease metadata: %+v", l)
	}
	if len(l.DNSServers) != 2 || l.DNSServers[0] != "192.168.10.2" || l.DNSServers[1] != "1.1.1.1" {
		t.Errorf("unexpected DNS servers: %v", l.DNSServers)
	}
}

func TestParseSystemdDHCPLease(t *testing.T) {
	sample := `
# systemd-networkd lease
ADDRESS=10.20.0.50
NETMASK=255.255.255.0
ROUTER=10.20.0.1
SERVER_ADDRESS=10.20.0.2
DNS=10.20.0.2 8.8.8.8
DOMAINNAME=lab.internal
LIFETIME=3600
`
	rec := ParseSystemdDHCPLease(sample, "/run/systemd/netif/leases/2")
	if rec == nil {
		t.Fatal("expected parsed systemd lease, got nil")
	}
	if rec.IP != "10.20.0.50" || rec.ServerIP != "10.20.0.2" || rec.Gateway != "10.20.0.1" || rec.LeaseTime != 3600 {
		t.Errorf("unexpected systemd lease: %+v", rec)
	}
	if len(rec.DNSServers) != 2 || rec.DNSServers[1] != "8.8.8.8" {
		t.Errorf("unexpected DNS servers: %v", rec.DNSServers)
	}
}

func TestParseDarwinIPConfigPacket(t *testing.T) {
	sample := `
op = BOOTREPLY
yiaddr = 192.168.1.55
server_identifier (ip): 192.168.1.1
lease_time (uint32): 0x15180
subnet_mask (ip): 255.255.255.0
router (ip_mult): {192.168.1.1}
domain_name_server (ip_mult): {192.168.1.1, 1.1.1.1}
domain_name (string): home.arpa
`
	rec := parseDarwinIPConfigPacket(sample, "ipconfig:en0")
	if rec == nil {
		t.Fatal("expected parsed darwin packet, got nil")
	}
	if rec.ServerIP != "192.168.1.1" || rec.IP != "192.168.1.55" || rec.LeaseTime != 86400 || rec.DomainName != "home.arpa" {
		t.Errorf("unexpected darwin packet: %+v", rec)
	}
	if len(rec.DNSServers) != 2 || rec.DNSServers[1] != "1.1.1.1" {
		t.Errorf("unexpected darwin DNS servers: %v", rec.DNSServers)
	}
}

func TestContainsDCRecordDeduplication(t *testing.T) {
	// Regression test: AD SRV records have empty ServerIP and distinct Hostname/IP.
	// Previously contains() compared item.ServerIP == element.ServerIP ("" == ""), dropping all DCs after the first!
	dcs := []Record{
		{Hostname: "dc01.corp.local", IP: "10.0.0.10", Port: 389},
	}
	dc2 := Record{Hostname: "dc02.corp.local", IP: "10.0.0.11", Port: 389}
	if containsDCRecord(dcs, dc2) {
		t.Fatalf("second distinct DC should NOT be considered a duplicate of dc01")
	}
	dcs = append(dcs, dc2)

	dc1Dup := Record{Hostname: "DC01.CORP.LOCAL", IP: "10.0.0.10", Port: 88}
	if !containsDCRecord(dcs, dc1Dup) {
		t.Errorf("case-insensitive duplicate DC should be detected")
	}
}
