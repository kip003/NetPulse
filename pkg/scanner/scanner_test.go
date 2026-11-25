package scanner

import "testing"

func TestScanSubnetCIDRSafetyCaps(t *testing.T) {
	sc := NewSubnetScanner(8)

	rejected := []string{
		"10.0.0.0/8",
		"172.16.0.0/16",
		"2001:db8::/64",
		"invalid-cidr",
	}
	for _, cidr := range rejected {
		if _, err := sc.ScanSubnet(cidr); err == nil {
			t.Errorf("ScanSubnet(%q) should have returned an error", cidr)
		}
	}
}

func TestNormalizeMACUnpaddedDarwin(t *testing.T) {
	// macOS `arp -an` strips leading zeroes from MAC octets (e.g. a:1b:2:3c:4d:5).
	formatted, oui, nic, ok := NormalizeMAC("a:1b:2:3c:4d:5")
	if !ok {
		t.Fatal("expected unpadded macOS MAC to normalize cleanly")
	}
	if formatted != "0A:1B:02:3C:4D:05" {
		t.Errorf("formatted = %q, want 0A:1B:02:3C:4D:05", formatted)
	}
	if oui != "0A1B02" || nic != "3C4D05" {
		t.Errorf("oui=%q nic=%q, want 0A1B02 / 3C4D05", oui, nic)
	}
}
