package termui

import (
	"testing"
	"unicode/utf8"
)

func TestStripANSIAndVisibleLen(t *testing.T) {
	styled := Bold + Cyan + "NetPulse" + Reset + " " + Green + "OK" + Reset
	plain := StripANSI(styled)
	if plain != "NetPulse OK" {
		t.Fatalf("StripANSI = %q, want %q", plain, "NetPulse OK")
	}
	if got := VisibleLen(styled); got != 11 {
		t.Errorf("VisibleLen(%q) = %d, want 11", styled, got)
	}
}

func TestTruncateRuneSafe(t *testing.T) {
	// Multi-byte UTF-8 glyphs must never be sliced mid-rune
	input := "❖ NetPulse — 日本語テスト"
	out := Truncate(input, 12)
	if !utf8.ValidString(out) {
		t.Fatalf("Truncate produced invalid UTF-8: %q", out)
	}
	if len([]rune(out)) != 12 {
		t.Errorf("Truncate rune len = %d, want 12 (%q)", len([]rune(out)), out)
	}

	if got := Truncate("short", 10); got != "short" {
		t.Errorf("Truncate short string = %q, want %q", got, "short")
	}
	if got := Truncate("abcdef", 3); got != "abc" {
		t.Errorf("Truncate max<=3 = %q, want %q", got, "abc")
	}
}

func TestPadVisible(t *testing.T) {
	styled := Green + "OK" + Reset
	padded := PadVisible(styled, 6)
	if VisibleLen(padded) != 6 {
		t.Errorf("PadVisible visible len = %d, want 6 (%q)", VisibleLen(padded), padded)
	}
	if StripANSI(padded) != "OK    " {
		t.Errorf("StripANSI(PadVisible) = %q, want %q", StripANSI(padded), "OK    ")
	}
}
