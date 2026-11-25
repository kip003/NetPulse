package ssh

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"time"

	"netpulse/pkg/models"

	"golang.org/x/crypto/ssh"
)

var (
	CommonLegacyCiphers = []string{
		"aes128-cbc", "3des-cbc", "blowfish-cbc", "cast128-cbc",
		"arcfour", "aes192-cbc", "aes256-cbc",
	}

	CommonLegacyKEX = []string{
		"diffie-hellman-group1-sha1",
		"diffie-hellman-group14-sha1",
	}

	CommonLegacyHostKeys = []string{
		"ssh-rsa", "ssh-dss",
	}
)

type NegotiationResult struct {
	Success          bool
	DiagnosisMessage string
	Cipher           string
	KEX              string
	HostKeyType      string
	RemoteBanner     string
	Error            string
}

type SSHProtocolDetector struct{}

func (d *SSHProtocolDetector) GetServerBanner(host string, port int, timeout time.Duration) string {
	if port <= 0 {
		port = 22
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, timeout)

	if err != nil {
		return ""
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	reader := bufio.NewReader(conn)
	banner, err := reader.ReadString('\n')
	if err != nil {
		return ""
	}
	return strings.TrimSpace(banner)
}

func (d *SSHProtocolDetector) TestNegotiation(
	host string,
	port int,
	legacyConfig *models.LegacySSHConfig,
	timeout time.Duration,
) NegotiationResult {
	if port <= 0 {
		port = 22
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	var negotiatedHostKey string
	cipherProfile := "modern (AEAD/CTR)"
	kexProfile := "modern (curve25519/ecdh/dh-sha256)"
	cfg := &ssh.ClientConfig{
		User: "netpulse-probe",
		// Empty Auth list completes full KEX/cipher/host-key negotiation without submitting bogus passwords
		// that could trigger SIEM/IDS alerts or account lockouts.
		Auth: []ssh.AuthMethod{},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if key != nil {
				negotiatedHostKey = key.Type()
			}
			return nil
		},
		Timeout: timeout,
	}

	if legacyConfig != nil && legacyConfig.Enabled {
		cipherProfile = "legacy-compatible (AEAD/CTR + CBC)"
		kexProfile = "legacy-compatible (modern + dh-group1/14-sha1)"
		if len(legacyConfig.Ciphers) > 0 {
			cfg.Config.Ciphers = legacyConfig.Ciphers
			cipherProfile = strings.Join(legacyConfig.Ciphers, ",")
		} else {
			cfg.Config.SetDefaults()
			cfg.Config.Ciphers = append(cfg.Config.Ciphers, CommonLegacyCiphers...)
		}
		if len(legacyConfig.KexAlgorithms) > 0 {
			cfg.Config.KeyExchanges = legacyConfig.KexAlgorithms
			kexProfile = strings.Join(legacyConfig.KexAlgorithms, ",")
		} else {
			if len(cfg.Config.KeyExchanges) == 0 {
				cfg.Config.SetDefaults()
			}
			cfg.Config.KeyExchanges = append(cfg.Config.KeyExchanges, CommonLegacyKEX...)
		}
		if len(legacyConfig.ServerHostKeyAlgorithms) > 0 {
			cfg.HostKeyAlgorithms = legacyConfig.ServerHostKeyAlgorithms
		} else {
			cfg.HostKeyAlgorithms = append([]string{
				ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
				ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
			}, CommonLegacyHostKeys...)
		}
	}

	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return NegotiationResult{
			Success:          false,
			DiagnosisMessage: fmt.Sprintf("Network connection failed to %s: %v", addr, err),
			Error:            err.Error(),
		}
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	clientConn, _, _, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		// Fetch server banner only when NewClientConn didn't return a clientConn
		banner := d.GetServerBanner(host, port, timeout)
		errStr := err.Error()
		if strings.Contains(errStr, "no common algorithm") || strings.Contains(errStr, "handshake failed") {
			diagnosis := fmt.Sprintf(
				"Negotiation Failed: Algorithm incompatibility detected (%s).\n"+
					"The remote target requires legacy ciphers (e.g. CBC ciphers), older Key Exchange "+
					"(e.g. diffie-hellman-group1-sha1), or deprecated host keys (e.g. ssh-rsa).",
				errStr,
			)
			// Auto-verify whether enabling legacy mode resolves the handshake
			if legacyConfig == nil || !legacyConfig.Enabled {
				legacyTest := d.TestNegotiation(host, port, &models.LegacySSHConfig{Enabled: true}, timeout)
				if legacyTest.Success {
					diagnosis += fmt.Sprintf("\n[+] Verified: Enabling legacy_ssh=true succeeds (Server Host Key: %s).", legacyTest.HostKeyType)
					negotiatedHostKey = legacyTest.HostKeyType
					cipherProfile = legacyTest.Cipher
					kexProfile = legacyTest.KEX
				}
			}
			return NegotiationResult{
				Success:          false,
				DiagnosisMessage: diagnosis,
				Cipher:           cipherProfile,
				KEX:              kexProfile,
				HostKeyType:      negotiatedHostKey,
				RemoteBanner:     banner,
				Error:            errStr,
			}
		}

		// If error is authentication failed (no auth methods), the transport KEX/cipher handshake SUCCEEDED.
		if strings.Contains(errStr, "unable to authenticate") || strings.Contains(errStr, "no supported methods remain") {
			msg := "Negotiation succeeded! SSH transport handshake and key exchange completed."
			if negotiatedHostKey != "" {
				msg = fmt.Sprintf("Negotiation succeeded! SSH transport handshake completed (Host Key: %s).", negotiatedHostKey)
			}
			return NegotiationResult{
				Success:          true,
				DiagnosisMessage: msg,
				Cipher:           cipherProfile,
				KEX:              kexProfile,
				HostKeyType:      negotiatedHostKey,
				RemoteBanner:     banner,
			}
		}

		return NegotiationResult{
			Success:          false,
			DiagnosisMessage: fmt.Sprintf("SSH protocol error: %s", errStr),
			Cipher:           cipherProfile,
			KEX:              kexProfile,
			HostKeyType:      negotiatedHostKey,
			RemoteBanner:     banner,
			Error:            errStr,
		}
	}
	defer clientConn.Close()
	banner := strings.TrimSpace(string(clientConn.ServerVersion()))

	return NegotiationResult{
		Success:          true,
		DiagnosisMessage: "Negotiation succeeded! SSH transport handshake completed successfully.",
		Cipher:           cipherProfile,
		KEX:              kexProfile,
		HostKeyType:      negotiatedHostKey,
		RemoteBanner:     banner,
	}
}
