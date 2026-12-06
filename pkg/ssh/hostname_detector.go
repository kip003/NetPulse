package ssh

import (
	"context"
	"net"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

var (
	ansiEscapeRE = regexp.MustCompile(`\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])`)

	// Status command patterns
	fortiosGetStatusRE  = regexp.MustCompile(`(?i)Hostname\s*:\s*([A-Za-z0-9_\-\.]+)`)
	ciscoRunHostnameRE  = regexp.MustCompile(`(?im)^\s*hostname\s+([A-Za-z0-9_\-\.]+)`)
	mikrotikIdentityRE  = regexp.MustCompile(`(?i)name:\s*([A-Za-z0-9_\-\.]+)`)

	// CLI prompt patterns
	promptFortiOS   = regexp.MustCompile(`(?m)^\s*([A-Za-z0-9_\-\.]+)(?:\s*\([^\)]+\))?\s*[#\$]\s*$`)
	promptMikroTik  = regexp.MustCompile(`(?m)^\s*\[[^@\]]+@([A-Za-z0-9_\-\.]+)\](?:\s+[^>]+)?\s*>\s*$`)
	promptJunosUnix = regexp.MustCompile(`(?m)^\s*[a-zA-Z0-9_\-\.]+@([a-zA-Z0-9_\-\.]+)(?::[^#\$>]+)?\s*[#\$>]\s*$`)
	promptCisco     = regexp.MustCompile(`(?m)^\s*([A-Za-z0-9_\-\.]+)(?:\([^\)]+\))?\s*[#>]\s*$`)
	validHostnameRE = regexp.MustCompile(`^[A-Za-z0-9_\-\.]+$`)
)

type HostnameDetector struct{}

func (d *HostnameDetector) ExtractFromStream(stream string) string {
	if strings.TrimSpace(stream) == "" {
		return ""
	}

	clean := ansiEscapeRE.ReplaceAllString(stream, "")

	if m := fortiosGetStatusRE.FindStringSubmatch(clean); len(m) > 1 {
		val := strings.TrimSpace(m[1])
		if d.IsValidHostname(val) {
			return val
		}
	}

	if m := ciscoRunHostnameRE.FindStringSubmatch(clean); len(m) > 1 {
		val := strings.TrimSpace(m[1])
		if d.IsValidHostname(val) {
			return val
		}
	}

	if m := mikrotikIdentityRE.FindStringSubmatch(clean); len(m) > 1 {
		val := strings.TrimSpace(m[1])
		if d.IsValidHostname(val) {
			return val
		}
	}

	lines := strings.Split(clean, "\n")
	promptPatterns := []*regexp.Regexp{promptFortiOS, promptMikroTik, promptJunosUnix, promptCisco}

	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		for _, pat := range promptPatterns {
			if m := pat.FindStringSubmatch(line); len(m) > 1 {
				candidate := strings.TrimSpace(m[1])
				if d.IsValidHostname(candidate) {
					return candidate
				}
			}
		}
	}

	return ""
}

func (d *HostnameDetector) IsValidHostname(candidate string) bool {
	if len(candidate) < 2 || len(candidate) > 64 {
		return false
	}

	invalid := map[string]bool{
		"exit": true, "quit": true, "end": true, "config": true, "system": true,
		"show": true, "get": true, "status": true, "admin": true, "root": true,
		"password": true, "login": true, "username": true, "localhost": true,
		"prompt": true, "unknown": true, "none": true, "switch": true, "router": true,
	}

	if invalid[strings.ToLower(candidate)] {
		return false
	}

	return validHostnameRE.MatchString(candidate)
}

func waitSessionWithTimeout(sess *ssh.Session, d time.Duration) {
	done := make(chan struct{})
	go func() {
		_ = sess.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(d):
		_ = sess.Close()
	}
}

func (d *HostnameDetector) ReverseDNSLookup(ip string) string {
	if ip == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	name := strings.TrimSuffix(names[0], ".")
	if name != "" && name != ip {
		parts := strings.Split(name, ".")
		return parts[0]
	}
	return ""
}

func (d *HostnameDetector) ProbeDeviceHostname(client *ssh.Client, deviceType string) string {
	dtype := strings.ToLower(deviceType)

	switch dtype {
	case "fortigate", "fortios", "fortinet":
		session, err := client.NewSession()
		if err != nil {
			return ""
		}
		defer session.Close()

		buf := &syncBuffer{}
		session.Stdout = buf
		in, err := session.StdinPipe()
		if err == nil {
			_ = session.Shell()
			_, _ = in.Write([]byte("\nget system status | grep Hostname\n"))
			time.Sleep(500 * time.Millisecond)
			_ = in.Close()
			waitSessionWithTimeout(session, 3*time.Second)
			return d.ExtractFromStream(buf.String())
		}

	case "mikrotik", "routeros":
		session, err := client.NewSession()
		if err != nil {
			return ""
		}
		defer session.Close()

		buf := &syncBuffer{}
		session.Stdout = buf
		in, err := session.StdinPipe()
		if err == nil {
			_ = session.Shell()
			_, _ = in.Write([]byte("\n/system identity print\n"))
			time.Sleep(500 * time.Millisecond)
			_ = in.Close()
			waitSessionWithTimeout(session, 3*time.Second)
			return d.ExtractFromStream(buf.String())
		}

	case "linux", "generic", "other":
		session, err := client.NewSession()
		if err != nil {
			return ""
		}
		defer session.Close()

		outCh := make(chan []byte, 1)
		go func() {
			out, err := session.Output("hostname -s || hostname")
			if err == nil {
				outCh <- out
			} else {
				outCh <- nil
			}
		}()
		select {
		case out := <-outCh:
			val := strings.TrimSpace(string(out))
			if d.IsValidHostname(val) {
				return val
			}
		case <-time.After(3 * time.Second):
			_ = session.Close()
		}

	case "cisco_ios", "cisco", "junos":
		session, err := client.NewSession()
		if err != nil {
			return ""
		}
		defer session.Close()

		buf := &syncBuffer{}
		session.Stdout = buf
		in, err := session.StdinPipe()
		if err == nil {
			_ = session.Shell()
			_, _ = in.Write([]byte("\n\n"))
			time.Sleep(400 * time.Millisecond)
			_ = in.Close()
			waitSessionWithTimeout(session, 3*time.Second)
			return d.ExtractFromStream(buf.String())
		}
	}

	return ""
}
