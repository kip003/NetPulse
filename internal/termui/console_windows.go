//go:build windows

package termui

import (
	"encoding/binary"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winKeyEventType uint16 = 0x0001
)

// inputRecord mirrors Win32 INPUT_RECORD (20 bytes on both 32-bit and 64-bit Windows).
type inputRecord struct {
	EventType uint16
	_         uint16
	Event     [16]byte
}

var (
	vtOnce                         sync.Once
	msvcrt                         = syscall.NewLazyDLL("msvcrt.dll")
	procKbhit                      = msvcrt.NewProc("_kbhit")
	procGetch                      = msvcrt.NewProc("_getch")
	kernel32                       = syscall.NewLazyDLL("kernel32.dll")
	procSetConsoleOutCP            = kernel32.NewProc("SetConsoleOutputCP")
	procSetConsoleInCP             = kernel32.NewProc("SetConsoleCP")
	procGetNumberOfConsoleInEvents = kernel32.NewProc("GetNumberOfConsoleInputEvents")
	procPeekConsoleInputW          = kernel32.NewProc("PeekConsoleInputW")
	procReadConsoleInputW          = kernel32.NewProc("ReadConsoleInputW")
	procFlushConsoleInputBuffer    = kernel32.NewProc("FlushConsoleInputBuffer")
	procPeekNamedPipe              = kernel32.NewProc("PeekNamedPipe")
)

// EnableVirtualTerminal enables UTF-8 codepage (65001) and Virtual Terminal Processing on Windows consoles.
func EnableVirtualTerminal() {
	vtOnce.Do(func() {
		_, _, _ = procSetConsoleOutCP.Call(uintptr(65001))
		_, _, _ = procSetConsoleInCP.Call(uintptr(65001))
		for _, fd := range []uintptr{os.Stdout.Fd(), os.Stderr.Fd()} {
			handle := windows.Handle(fd)
			var mode uint32
			if err := windows.GetConsoleMode(handle, &mode); err == nil {
				_ = windows.SetConsoleMode(handle, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
			}
		}
	})
}

// EnableVTInput enables ENABLE_VIRTUAL_TERMINAL_INPUT on Windows stdin console handles so
// Arrow, Home/End, Delete, and Function keys translate to standard VT escape sequences.
// Returns a restore function that resets the console input mode when the raw session ends.
func EnableVTInput() func() {
	h := windows.Handle(os.Stdin.Fd())
	var oldMode uint32
	if err := windows.GetConsoleMode(h, &oldMode); err != nil {
		return func() {}
	}
	const enableVTInput uint32 = 0x0200 // ENABLE_VIRTUAL_TERMINAL_INPUT
	if err := windows.SetConsoleMode(h, oldMode|enableVTInput); err != nil {
		return func() {}
	}
	return func() {
		_ = windows.SetConsoleMode(h, oldMode)
	}
}

func isConsoleHandle(h windows.Handle) bool {
	var mode uint32
	return windows.GetConsoleMode(h, &mode) == nil
}

func isModifierOnlyVK(vk uint16) bool {
	switch vk {
	case 0x10, 0x11, 0x12, 0x14, 0x5B, 0x5C, 0x90, 0x91, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5:
		// Shift, Ctrl, Alt, CapsLock, LWin, RWin, NumLock, ScrollLock, L/R Shift/Ctrl/Alt
		return true
	default:
		return false
	}
}

// inspectConsoleKey inspects queued console input records, discarding non-key events
// (mouse movement, window resize, focus, key-up) so callers never block on os.Stdin.Read.
// When allowNonUnicode is true (interactive SSH), non-modifier virtual keys (Arrows, Home/End,
// Delete, PageUp/Down, F1-F12) are preserved in the console buffer rather than discarded.
// If consume is true, a matching key-down event is removed from the input buffer and returned.
func inspectConsoleKey(h windows.Handle, consume bool, allowNonUnicode bool) (rune, bool) {
	for {
		var count uint32
		ret, _, _ := procGetNumberOfConsoleInEvents.Call(uintptr(h), uintptr(unsafe.Pointer(&count)))
		if ret == 0 || count == 0 {
			return 0, false
		}

		var rec inputRecord
		var read uint32
		ret, _, _ = procPeekConsoleInputW.Call(uintptr(h), uintptr(unsafe.Pointer(&rec)), 1, uintptr(unsafe.Pointer(&read)))
		if ret == 0 || read == 0 {
			return 0, false
		}

		if rec.EventType == winKeyEventType {
			keyDown := binary.LittleEndian.Uint32(rec.Event[0:4])
			virtualKey := binary.LittleEndian.Uint16(rec.Event[6:8])
			unicodeChar := binary.LittleEndian.Uint16(rec.Event[10:12])
			if keyDown != 0 {
				if unicodeChar != 0 {
					if consume {
						_, _, _ = procReadConsoleInputW.Call(uintptr(h), uintptr(unsafe.Pointer(&rec)), 1, uintptr(unsafe.Pointer(&read)))
					}
					return rune(unicodeChar), true
				}
				if allowNonUnicode && !isModifierOnlyVK(virtualKey) {
					if consume {
						_, _, _ = procReadConsoleInputW.Call(uintptr(h), uintptr(unsafe.Pointer(&rec)), 1, uintptr(unsafe.Pointer(&read)))
					}
					return 0, true
				}
			}
		}

		// Discard non-key or modifier-only event (mouse, resize, focus, key-up)
		_, _, _ = procReadConsoleInputW.Call(uintptr(h), uintptr(unsafe.Pointer(&rec)), 1, uintptr(unsafe.Pointer(&read)))
	}
}

func hasPipeData(h windows.Handle) bool {
	var avail uint32
	ret, _, _ := procPeekNamedPipe.Call(uintptr(h), 0, 0, 0, uintptr(unsafe.Pointer(&avail)), 0)
	return ret != 0 && avail > 0
}

// WaitStdinReady polls Windows console or pipe input up to timeoutMs without false wakeups from mouse/resize events,
// while preserving non-Unicode navigation and function keys for interactive SSH sessions.
func WaitStdinReady(timeoutMs int) bool {
	if timeoutMs < 0 {
		timeoutMs = 0
	}
	h := windows.Handle(os.Stdin.Fd())
	deadline := time.Now().Add(time.Duration(timeoutMs) * time.Millisecond)

	if isConsoleHandle(h) {
		for {
			if _, ok := inspectConsoleKey(h, false, true); ok {
				return true
			}
			rem := time.Until(deadline)
			if rem <= 0 {
				return false
			}
			waitMs := uint32(rem.Milliseconds())
			if waitMs > 25 {
				waitMs = 25
			}
			if waitMs == 0 {
				waitMs = 1
			}
			_, _ = windows.WaitForSingleObject(h, waitMs)
		}
	}

	for {
		if hasPipeData(h) {
			return true
		}
		ret, _, _ := procKbhit.Call()
		if ret != 0 {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// PollKey checks if a key is immediately available on Windows without blocking on mouse/resize events.
func PollKey() (rune, bool) {
	h := windows.Handle(os.Stdin.Fd())
	if isConsoleHandle(h) {
		return inspectConsoleKey(h, true, false)
	}
	if hasPipeData(h) {
		var buf [1]byte
		nr, err := os.Stdin.Read(buf[:])
		if err == nil && nr > 0 {
			return rune(buf[0]), true
		}
	}
	ret, _, _ := procKbhit.Call()
	if ret == 0 {
		return 0, false
	}
	ch, _, _ := procGetch.Call()
	if ch == 0 || ch == 0xE0 {
		ret2, _, _ := procKbhit.Call()
		if ret2 != 0 {
			_, _, _ = procGetch.Call()
		}
		return 0, false
	}
	return rune(ch), true
}

// DrainStdin discards all queued console input events or buffered keystrokes without blocking.
func DrainStdin() {
	h := windows.Handle(os.Stdin.Fd())
	if isConsoleHandle(h) {
		_, _, _ = procFlushConsoleInputBuffer.Call(uintptr(h))
	} else {
		for hasPipeData(h) {
			var buf [64]byte
			nr, err := os.Stdin.Read(buf[:])
			if err != nil || nr == 0 {
				break
			}
		}
	}
	for {
		ret, _, _ := procKbhit.Call()
		if ret == 0 {
			break
		}
		_, _, _ = procGetch.Call()
	}
}
