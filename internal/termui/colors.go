package termui

import (
	"os"
	"regexp"
	"strings"
	"sync/atomic"
)

const (
	Reset   = "\033[0m"
	Bold    = "\033[1m"
	Dim     = "\033[2m"
	Red     = "\033[31m"
	Green   = "\033[32m"
	Yellow  = "\033[33m"
	Blue    = "\033[34m"
	Magenta = "\033[35m"
	Cyan    = "\033[36m"
)

var (
	ansiEscapeRE   = regexp.MustCompile(`\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])`)
	noColorOverride atomic.Bool
)

// SetNoColor explicitly disables (or re-enables) ANSI color styling, e.g. from --no-color or non-TTY detection.
func SetNoColor(disabled bool) {
	noColorOverride.Store(disabled)
}

// NoColor reports whether ANSI colors should be disabled via the NO_COLOR convention or SetNoColor.
func NoColor() bool {
	if noColorOverride.Load() {
		return true
	}
	if val, set := os.LookupEnv("NO_COLOR"); set && val != "0" {
		return true
	}
	return false
}

// Style returns code when ANSI colors are enabled, or "" when NoColor() is active.
func Style(code string) string {
	if NoColor() {
		return ""
	}
	return code
}

// StripANSI removes all ANSI/VT100 escape sequences from s.
func StripANSI(s string) string {
	if !strings.ContainsRune(s, '\x1b') {
		return s
	}
	return ansiEscapeRE.ReplaceAllString(s, "")
}

// VisibleLen returns the number of visible runes in s, ignoring ANSI escape sequences.
func VisibleLen(s string) int {
	return len([]rune(StripANSI(s)))
}

// Truncate shortens s to at most maxLen runes, appending "..." when truncated.
func Truncate(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return string(runes[:maxLen])
	}
	return string(runes[:maxLen-3]) + "..."
}

// PadVisible right-pads s with spaces so its visible width (ignoring ANSI codes) is at least width runes.
func PadVisible(s string, width int) string {
	vis := VisibleLen(s)
	if vis >= width {
		return s
	}
	return s + strings.Repeat(" ", width-vis)
}
