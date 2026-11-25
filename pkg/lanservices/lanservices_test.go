package lanservices

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestParseNTPResponse(t *testing.T) {
	// Stratum 1 primary reference clock ("GPS\x00")
	pkt1 := make([]byte, 48)
	pkt1[0] = (0 << 6) | (3 << 3) | 4 // LI=0, VN=3, Mode=4 (Server)
	pkt1[1] = 1                       // Stratum 1
	binary.BigEndian.PutUint32(pkt1[4:8], 655)
	copy(pkt1[12:16], []byte("GPS\x00"))

	rec1, err := ParseNTPResponse(pkt1)
	if err != nil {
		t.Fatalf("ParseNTPResponse stratum 1 failed: %v", err)
	}
	if rec1.Stratum != 1 || rec1.Version != 3 || rec1.Mode != 4 || !rec1.Synchronized {
		t.Errorf("unexpected stratum 1 NTP record: %+v", rec1)
	}
	if rec1.RefID != "GPS" {
		t.Errorf("stratum 1 RefID = %q, want %q", rec1.RefID, "GPS")
	}

	// Stratum 2 secondary server referencing IPv4 129.6.15.28
	pkt2 := make([]byte, 48)
	pkt2[0] = (0 << 6) | (4 << 3) | 4
	pkt2[1] = 2
	copy(pkt2[12:16], []byte{129, 6, 15, 28})
	rec2, err := ParseNTPResponse(pkt2)
	if err != nil {
		t.Fatalf("ParseNTPResponse stratum 2 failed: %v", err)
	}
	if rec2.RefID != "129.6.15.28" {
		t.Errorf("stratum 2 RefID = %q, want %q", rec2.RefID, "129.6.15.28")
	}

	if _, err := ParseNTPResponse(make([]byte, 16)); err == nil {
		t.Errorf("expected error for short NTP packet")
	}
}

func TestQueryNTPServerLoopback(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to bind local UDP socket: %v", err)
	}
	defer pc.Close()

	reqLenCh := make(chan int, 1)
	reqByte0Ch := make(chan byte, 1)

	go func() {
		buf := make([]byte, 128)
		_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		reqLenCh <- n
		reqByte0Ch <- buf[0]

		resp := make([]byte, 48)
		resp[0] = 0x1c // LI=0, VN=3, Mode=4 (Server)
		resp[1] = 2    // Stratum 2
		copy(resp[12:16], []byte{1, 1, 1, 1})
		_, _ = pc.WriteTo(resp, addr)
	}()

	udpAddr := pc.LocalAddr().(*net.UDPAddr)
	rec, err := QueryNTPServer("127.0.0.1", udpAddr.Port, 1*time.Second)
	if err != nil {
		t.Fatalf("QueryNTPServer loopback failed: %v", err)
	}
	if gotLen := <-reqLenCh; gotLen != 48 {
		t.Errorf("NTP client request length = %d, want 48 (RFC 5905)", gotLen)
	}
	if gotB0 := <-reqByte0Ch; gotB0 != 0x1b {
		t.Errorf("NTP request header byte = 0x%02x, want 0x1b", gotB0)
	}
	if rec.Stratum != 2 || rec.RefID != "1.1.1.1" || !rec.Synchronized {
		t.Errorf("unexpected loopback NTP response: %+v", rec)
	}
	if rec.RttMs < 0 || rec.RttMs > 1000 {
		t.Errorf("unexpected RTT: %f ms (must be real local wall-clock RTT)", rec.RttMs)
	}
}

func TestParseNetBIOSStatusResponse(t *testing.T) {
	// 56-byte header + 1-byte name count (2) + 2*18-byte name entries + 6-byte MAC
	buf := make([]byte, 57+36+6)
	buf[56] = 2

	// Entry 1: Computer Name "WORKSTATION01  " (suffix 0x00, unique flag 0x00)
	copy(buf[57:72], []byte("WORKSTATION01  "))
	buf[72] = 0x00
	buf[73] = 0x00

	// Entry 2: Workgroup "CORP           " (suffix 0x00, group flag 0x80)
	copy(buf[75:90], []byte("CORP           "))
	buf[90] = 0x00
	buf[91] = 0x80

	// MAC address: 00:11:22:AA:BB:CC
	copy(buf[93:99], []byte{0x00, 0x11, 0x22, 0xaa, 0xbb, 0xcc})

	rec, err := ParseNetBIOSStatusResponse("192.168.1.50", buf)
	if err != nil {
		t.Fatalf("ParseNetBIOSStatusResponse failed: %v", err)
	}
	if rec.ComputerName != "WORKSTATION01" {
		t.Errorf("ComputerName = %q, want WORKSTATION01", rec.ComputerName)
	}
	if rec.Workgroup != "CORP" {
		t.Errorf("Workgroup = %q, want CORP", rec.Workgroup)
	}
	if rec.MacAddress != "00:11:22:AA:BB:CC" {
		t.Errorf("MacAddress = %q, want 00:11:22:AA:BB:CC", rec.MacAddress)
	}
}
