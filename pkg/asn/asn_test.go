package asn

import "testing"

func TestLookupIPPrivateAndSpecialRanges(t *testing.T) {
	cases := []struct {
		ip      string
		wantASN string
	}{
		{"192.168.1.1", "RFC1918"},
		{"10.20.30.40", "RFC1918"},
		{"172.16.0.1", "RFC1918"},
		{"100.64.0.1", "RFC6598"},
		{"127.0.0.1", "LOOPBACK"},
		{"169.254.10.20", "RFC3927"},
		{"fe80::1%en0", "RFC4291"},
		{"fd12:3456:789a::1", "RFC4193"},
		{"::1", "LOOPBACK"},
	}

	for _, tc := range cases {
		rec, err := LookupIP(tc.ip)
		if err != nil {
			t.Fatalf("LookupIP(%q) returned unexpected error: %v", tc.ip, err)
		}
		if rec.ASN != tc.wantASN {
			t.Errorf("LookupIP(%q).ASN = %q, want %q", tc.ip, rec.ASN, tc.wantASN)
		}
	}

	if _, err := LookupIP("not-an-ip"); err == nil {
		t.Errorf("expected error for invalid IP")
	}
	if _, err := IPToASN(""); err == nil {
		t.Errorf("expected error for empty IP")
	}
}

func TestParseCymruOriginTXT(t *testing.T) {
	asnStr, primary, prefix, cc, ok := parseCymruOriginTXT("13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11")
	if !ok {
		t.Fatal("expected parsed Cymru TXT, got ok=false")
	}
	if asnStr != "AS13335" || primary != "13335" {
		t.Errorf("ASN = %q / %q, want AS13335 / 13335", asnStr, primary)
	}
	if prefix != "1.1.1.0/24" {
		t.Errorf("Prefix = %q, want 1.1.1.0/24", prefix)
	}
	if cc != "AU" {
		t.Errorf("CC = %q, want AU", cc)
	}

	if _, _, _, _, ok := parseCymruOriginTXT("NA | 1.1.1.0/24 | AU"); ok {
		t.Errorf("expected ok=false for NA origin")
	}
	if _, _, _, _, ok := parseCymruOriginTXT(""); ok {
		t.Errorf("expected ok=false for empty origin")
	}
}
