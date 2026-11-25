//go:build !windows

package mtr

import (
	"time"

	"netpulse/internal/termui"
)

// EnableWindowsANSIAndUTF8 is a no-op on Unix/macOS platforms.
func EnableWindowsANSIAndUTF8() {
	termui.EnableVirtualTerminal()
}

// MeasureWindowsTTLRTT is a no-op fallback on Unix/macOS platforms.
func MeasureWindowsTTLRTT(targetIP string, ttl int, timeout time.Duration, fallbackRTT float64) float64 {
	return fallbackRTT
}

// PollStdinKey checks if a key is available to read on os.Stdin without blocking.
func PollStdinKey() (rune, bool) {
	return termui.PollKey()
}

// DrainStdin discards any pending/unconsumed keystrokes from the terminal input buffer.
func DrainStdin() {
	termui.DrainStdin()
}
