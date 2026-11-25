//go:build !windows

package ssh

import "netpulse/internal/termui"

func waitForStdinReady(timeoutMs int) bool {
	return termui.WaitStdinReady(timeoutMs)
}

func drainStdin() {
	termui.DrainStdin()
}
