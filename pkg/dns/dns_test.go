package dns

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

func TestWriteDNSNameValidation(t *testing.T) {
	var buf bytes.Buffer
	if err := writeDNSName(&buf, "example.com."); err != nil {
		t.Fatalf("writeDNSName trailing dot failed: %v", err)
	}
	want := []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("encoded wire name = %x, want %x", buf.Bytes(), want)
	}

	var badBuf bytes.Buffer
	tooLongLabel := strings.Repeat("a", 64) + ".com"
	if err := writeDNSName(&badBuf, tooLongLabel); err == nil {
		t.Errorf("expected error for DNS label > 63 bytes")
	}
	if err := writeDNSName(&badBuf, ""); err == nil {
		t.Errorf("expected error for empty domain")
	}
}

func TestParseDNSAnswersMultiRecordTypes(t *testing.T) {
	// Helper to build a minimal DNS reply containing 1 question ("example.com") + 1 answer RR.
	buildReply := func(rrType uint16, rdata []byte) []byte {
		var pkt bytes.Buffer
		// Header: TXID 0x1234, Flags 0x8180, QDCOUNT 1, ANCOUNT 1, NSCOUNT 0, ARCOUNT 0
		pkt.Write([]byte{0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00})
		_ = writeDNSName(&pkt, "example.com")
		_ = binary.Write(&pkt, binary.BigEndian, rrType)
		_ = binary.Write(&pkt, binary.BigEndian, uint16(1))
		// Answer: pointer 0xC00C to question name
		pkt.Write([]byte{0xc0, 0x0c})
		_ = binary.Write(&pkt, binary.BigEndian, rrType)
		_ = binary.Write(&pkt, binary.BigEndian, uint16(1))
		_ = binary.Write(&pkt, binary.BigEndian, uint32(60))
		_ = binary.Write(&pkt, binary.BigEndian, uint16(len(rdata)))
		pkt.Write(rdata)
		return pkt.Bytes()
	}

	// 1. A record
	aPkt := buildReply(1, []byte{93, 184, 216, 34})
	if got := parseDNSAnswers(aPkt, len(aPkt)); len(got) != 1 || got[0] != "93.184.216.34" {
		t.Errorf("A record parse = %v, want [93.184.216.34]", got)
	}

	// 2. AAAA record
	ipv6 := net.ParseIP("2606:2800:220:1:248:1893:25c8:1946").To16()
	aaaaPkt := buildReply(28, ipv6)
	if got := parseDNSAnswers(aaaaPkt, len(aaaaPkt)); len(got) != 1 || got[0] != "2606:2800:220:1:248:1893:25c8:1946" {
		t.Errorf("AAAA record parse = %v", got)
	}

	// 3. CNAME record
	var cnameBuf bytes.Buffer
	_ = writeDNSName(&cnameBuf, "cdn.example.net")
	cnamePkt := buildReply(5, cnameBuf.Bytes())
	if got := parseDNSAnswers(cnamePkt, len(cnamePkt)); len(got) != 1 || got[0] != "cdn.example.net" {
		t.Errorf("CNAME record parse = %v, want [cdn.example.net]", got)
	}

	// 4. MX record (preference 10 + mail.example.com)
	var mxBuf bytes.Buffer
	_ = binary.Write(&mxBuf, binary.BigEndian, uint16(10))
	_ = writeDNSName(&mxBuf, "mail.example.com")
	mxPkt := buildReply(15, mxBuf.Bytes())
	if got := parseDNSAnswers(mxPkt, len(mxPkt)); len(got) != 1 || got[0] != "10 mail.example.com" {
		t.Errorf("MX record parse = %v, want [10 mail.example.com]", got)
	}

	// 5. TXT record ("v=spf1 -all")
	txtStr := "v=spf1 -all"
	txtData := append([]byte{byte(len(txtStr))}, []byte(txtStr)...)
	txtPkt := buildReply(16, txtData)
	if got := parseDNSAnswers(txtPkt, len(txtPkt)); len(got) != 1 || got[0] != txtStr {
		t.Errorf("TXT record parse = %v, want [%s]", got, txtStr)
	}
}
