//go:build !windows

package termui

import (
	"os"

	"golang.org/x/sys/unix"
)

// EnableVirtualTerminal is a no-op on Unix/macOS terminals.
func EnableVirtualTerminal() {}

// EnableVTInput is a no-op on Unix/macOS terminals where raw mode already delivers VT escape sequences.
func EnableVTInput() func() { return func() {} }

// WaitStdinReady polls os.Stdin for up to timeoutMs milliseconds and reports whether bytes are ready to read.
func WaitStdinReady(timeoutMs int) bool {
	if timeoutMs < 0 {
		timeoutMs = 0
	}
	pfd := []unix.PollFd{{Fd: int32(os.Stdin.Fd()), Events: unix.POLLIN}}
	n, err := unix.Poll(pfd, timeoutMs)
	return err == nil && n > 0 && (pfd[0].Revents&unix.POLLIN != 0)
}

// PollKey checks if a single byte is immediately available on os.Stdin without blocking.
func PollKey() (rune, bool) {
	pfd := []unix.PollFd{{Fd: int32(os.Stdin.Fd()), Events: unix.POLLIN}}
	n, err := unix.Poll(pfd, 0)
	if err == nil && n > 0 && (pfd[0].Revents&unix.POLLIN != 0) {
		var buf [1]byte
		nr, rerr := os.Stdin.Read(buf[:])
		if rerr == nil && nr > 0 {
			return rune(buf[0]), true
		}
	}
	return 0, false
}

// DrainStdin discards any pending unconsumed bytes from os.Stdin without blocking.
func DrainStdin() {
	for {
		pfd := []unix.PollFd{{Fd: int32(os.Stdin.Fd()), Events: unix.POLLIN}}
		n, err := unix.Poll(pfd, 0)
		if err != nil || n <= 0 || (pfd[0].Revents&unix.POLLIN == 0) {
			break
		}
		var buf [64]byte
		nr, rerr := os.Stdin.Read(buf[:])
		if rerr != nil || nr == 0 {
			break
		}
	}
}
