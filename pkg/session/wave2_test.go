package session

import (
	"testing"
	"unicode/utf8"
)

func TestTruncateStrRuneSafe(t *testing.T) {
	input := "SSH: Core-Switch — 日本語サーバー"
	out := truncateStr(input, 20)
	if !utf8.ValidString(out) {
		t.Fatalf("truncateStr produced invalid UTF-8: %q", out)
	}
	if len([]rune(out)) != 20 {
		t.Errorf("truncateStr rune len = %d, want 20 (%q)", len([]rune(out)), out)
	}
}
