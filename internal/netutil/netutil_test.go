package netutil

import "testing"

func TestValidateTarget(t *testing.T) {
	valid := []string{
		"1.1.1.1",
		"8.8.8.8",
		"google.com",
		"sub-1.example.co.uk",
		"2606:4700:4700::1111",
		"::1",
	}
	for _, v := range valid {
		if err := ValidateTarget(v); err != nil {
			t.Errorf("ValidateTarget(%q) unexpectedly failed: %v", v, err)
		}
	}

	invalid := []string{
		"",
		"   ",
		"-c",
		"--help",
		"1.1.1.1; rm -rf /",
		"1.1.1.1 | cat /etc/passwd",
		"host name",
		"$(whoami)",
		"bad/path",
	}
	for _, inv := range invalid {
		if err := ValidateTarget(inv); err == nil {
			t.Errorf("ValidateTarget(%q) should have failed, got nil", inv)
		}
	}
}

func TestSanitizeFilename(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"192.168.1.0/24", "192.168.1.0_24"},
		{"2001:db8::1", "2001_db8__1"},
		{"../../../etc/passwd", "etc_passwd"},
		{"bad*name?<>|", "bad_name"},
		{"", "unknown"},
	}
	for _, tc := range cases {
		if got := SanitizeFilename(tc.in); got != tc.want {
			t.Errorf("SanitizeFilename(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestIPClassifications(t *testing.T) {
	if !IsCGNAT("100.64.0.1") || !IsCGNAT("100.127.255.254") {
		t.Errorf("expected CGNAT range to return true")
	}
	if IsCGNAT("100.63.255.255") || IsCGNAT("100.128.0.1") || IsCGNAT("8.8.8.8") {
		t.Errorf("expected non-CGNAT IPs to return false")
	}

	if !IsRFC1918("10.0.0.1") || !IsRFC1918("172.16.5.1") || !IsRFC1918("192.168.1.1") {
		t.Errorf("expected RFC1918 IPs to return true")
	}
	if IsRFC1918("172.32.0.1") || IsRFC1918("1.1.1.1") {
		t.Errorf("expected public IPs to return false")
	}

	if !IsRFCPrePublic("10.1.1.1") || !IsRFCPrePublic("100.64.1.1") || !IsRFCPrePublic("169.254.1.1") {
		t.Errorf("expected pre-public IPs to return true")
	}
	if IsRFCPrePublic("1.1.1.1") {
		t.Errorf("expected 1.1.1.1 not to be pre-public")
	}
}
