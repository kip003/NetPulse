//go:build windows

package mtr

import (
	"encoding/binary"
	"net"
	"syscall"
	"time"
	"unsafe"

	"netpulse/internal/termui"
)

var (
	iphlpapi            = syscall.NewLazyDLL("iphlpapi.dll")
	procIcmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho")
)

type ipOptionInformation struct {
	Ttl         uint8
	Tos         uint8
	Flags       uint8
	OptionsSize uint8
	OptionsData uintptr
}

// EnableWindowsANSIAndUTF8 enables UTF-8 codepage (65001) and Virtual Terminal Processing on Windows consoles.
func EnableWindowsANSIAndUTF8() {
	termui.EnableVirtualTerminal()
}

// MeasureWindowsTTLRTT obtains the kernel-measured RTT in milliseconds for a TTL-limited ICMP probe
// when ping.exe -i <TTL> reports "TTL expired in transit" without printing a numeric time=Xms field.
func MeasureWindowsTTLRTT(targetIP string, ttl int, timeout time.Duration, fallbackRTT float64) float64 {
	if fallbackRTT <= 0 {
		fallbackRTT = 1.0
	}
	parsed := net.ParseIP(targetIP)
	if parsed == nil {
		return fallbackRTT
	}
	ip4 := parsed.To4()
	if ip4 == nil || ttl <= 0 || ttl > 255 {
		return fallbackRTT
	}

	handle, _, _ := procIcmpCreateFile.Call()
	if handle == 0 || handle == uintptr(syscall.InvalidHandle) {
		return fallbackRTT
	}
	defer procIcmpCloseHandle.Call(handle)

	destAddr := uint32(ip4[0]) | uint32(ip4[1])<<8 | uint32(ip4[2])<<16 | uint32(ip4[3])<<24
	opts := ipOptionInformation{Ttl: uint8(ttl)}
	sendData := []byte("NetPulseMTR")
	replyBuf := make([]byte, 256)

	timeoutMs := int(timeout.Milliseconds())
	if timeoutMs < 100 {
		timeoutMs = 100
	}

	ret, _, _ := procIcmpSendEcho.Call(
		handle,
		uintptr(destAddr),
		uintptr(unsafe.Pointer(&sendData[0])),
		uintptr(len(sendData)),
		uintptr(unsafe.Pointer(&opts)),
		uintptr(unsafe.Pointer(&replyBuf[0])),
		uintptr(len(replyBuf)),
		uintptr(timeoutMs),
	)
	if ret > 0 && len(replyBuf) >= 12 {
		status := binary.LittleEndian.Uint32(replyBuf[4:8])
		rttMs := binary.LittleEndian.Uint32(replyBuf[8:12])
		// 0 = IP_SUCCESS, 11013 = IP_TTL_EXPIRED_TRANSIT
		if status == 0 || status == 11013 {
			if rttMs == 0 {
				return 0.5
			}
			return float64(rttMs)
		}
	}
	return fallbackRTT
}

// PollStdinKey checks if a key is available to read on the Windows console without blocking.
func PollStdinKey() (rune, bool) {
	return termui.PollKey()
}

// DrainStdin discards any pending/unconsumed keystrokes from the terminal input buffer.
func DrainStdin() {
	termui.DrainStdin()
}
