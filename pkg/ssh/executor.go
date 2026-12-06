package ssh

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"netpulse/pkg/models"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

const maxFleetOutputBytes = 16 * 1024 * 1024

type syncBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	truncated bool
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() >= maxFleetOutputBytes {
		if !b.truncated {
			b.truncated = true
			_, _ = b.buf.WriteString("\n...[output truncated at 16 MiB]...\n")
		}
		return len(p), nil
	}
	remain := maxFleetOutputBytes - b.buf.Len()
	if len(p) > remain {
		_, _ = b.buf.Write(p[:remain])
		b.truncated = true
		_, _ = b.buf.WriteString("\n...[output truncated at 16 MiB]...\n")
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

var (
	knownHostsMu   sync.Mutex
	consolePrintMu sync.Mutex
)

// TrustedHostEntry represents one parsed entry from NetPulse's known_hosts file.
type TrustedHostEntry struct {
	LineNum     int
	Hosts       []string
	KeyType     string
	Fingerprint string
	RawLine     string
}

func getDefaultKnownHostsPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = os.Getenv("HOME")
	}
	if home == "" {
		home = os.Getenv("USERPROFILE")
	}
	return filepath.Join(home, ".netpulse-ssh", "known_hosts")
}

// NetPulseHostKeyPolicy enforces Trust-On-First-Use (TOFU) SSH host key verification
// persisted to ~/.netpulse-ssh/known_hosts (or a custom path for testing).
type NetPulseHostKeyPolicy struct {
	knownHostsPath string
	QuietTOFU      bool
}

// NewNetPulseHostKeyPolicy creates a TOFU host key policy backed by the given known_hosts path.
func NewNetPulseHostKeyPolicy(path string) *NetPulseHostKeyPolicy {
	if path == "" {
		path = getDefaultKnownHostsPath()
	}
	return &NetPulseHostKeyPolicy{knownHostsPath: path}
}

// Path returns the filesystem path of the backing known_hosts file.
func (p *NetPulseHostKeyPolicy) Path() string {
	return p.knownHostsPath
}

// ListTrustedHosts reads and parses all entries in known_hosts.
func (p *NetPulseHostKeyPolicy) ListTrustedHosts() ([]TrustedHostEntry, error) {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()

	f, err := os.Open(p.knownHostsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var entries []TrustedHostEntry
	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		raw := scanner.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		_, hosts, pubKey, _, _, parseErr := ssh.ParseKnownHosts([]byte(trimmed))
		if parseErr != nil || pubKey == nil {
			continue
		}
		entries = append(entries, TrustedHostEntry{
			LineNum:     lineNum,
			Hosts:       hosts,
			KeyType:     pubKey.Type(),
			Fingerprint: ssh.FingerprintSHA256(pubKey),
			RawLine:     raw,
		})
	}
	return entries, scanner.Err()
}

// RemoveTrustedHost removes all entries matching hostOrPattern (or exact host:port) from known_hosts.
// Returns the number of entries removed.
func (p *NetPulseHostKeyPolicy) RemoveTrustedHost(hostOrPattern string) (int, error) {
	target := strings.TrimSpace(hostOrPattern)
	if target == "" {
		return 0, nil
	}
	normTarget := knownhosts.Normalize(target)

	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()

	rawBytes, err := os.ReadFile(p.knownHostsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}

	lines := strings.Split(string(rawBytes), "\n")
	kept := make([]string, 0, len(lines))
	removed := 0

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if trimmed != "" {
				kept = append(kept, line)
			}
			continue
		}
		_, hosts, _, _, _, parseErr := ssh.ParseKnownHosts([]byte(trimmed))
		if parseErr != nil {
			kept = append(kept, line)
			continue
		}
		matched := false
		for _, h := range hosts {
			if strings.EqualFold(h, target) || strings.EqualFold(h, normTarget) ||
				strings.EqualFold(strings.Trim(h, "[]"), target) ||
				strings.HasPrefix(strings.ToLower(h), "["+strings.ToLower(target)+"]:") {
				matched = true
				break
			}
		}
		if matched {
			removed++
		} else {
			kept = append(kept, line)
		}
	}

	if removed == 0 {
		return 0, nil
	}

	out := ""
	if len(kept) > 0 {
		out = strings.Join(kept, "\n") + "\n"
	}
	tmpPath := p.knownHostsPath + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(out), 0o600); err != nil {
		return 0, err
	}
	if err := os.Rename(tmpPath, p.knownHostsPath); err != nil {
		_ = os.Remove(tmpPath)
		return 0, err
	}
	return removed, nil
}

func (p *NetPulseHostKeyPolicy) ensureKnownHostsFile() error {
	dir := filepath.Dir(p.knownHostsPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o700)
	if _, err := os.Stat(p.knownHostsPath); os.IsNotExist(err) {
		f, createErr := os.OpenFile(p.knownHostsPath, os.O_CREATE|os.O_WRONLY, 0o600)
		if createErr != nil {
			return createErr
		}
		return f.Close()
	}
	return nil
}

func (p *NetPulseHostKeyPolicy) recordHostKey(hostname string, key ssh.PublicKey) error {
	if err := p.ensureKnownHostsFile(); err != nil {
		return err
	}
	f, err := os.OpenFile(p.knownHostsPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	line := knownhosts.Line([]string{knownhosts.Normalize(hostname)}, key)
	_, err = f.WriteString(line + "\n")
	return err
}

// Callback returns an ssh.HostKeyCallback enforcing TOFU with strict mismatch rejection.
func (p *NetPulseHostKeyPolicy) Callback() ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		knownHostsMu.Lock()
		defer knownHostsMu.Unlock()

		if err := p.ensureKnownHostsFile(); err != nil {
			return fmt.Errorf("failed to initialize known_hosts (%s): %w", p.knownHostsPath, err)
		}

		cb, err := knownhosts.New(p.knownHostsPath)
		if err != nil {
			return fmt.Errorf("failed to load known_hosts (%s): %w", p.knownHostsPath, err)
		}

		err = cb(hostname, remote, key)
		if err == nil {
			return nil
		}

		var keyErr *knownhosts.KeyError
		if errors.As(err, &keyErr) {
			if len(keyErr.Want) == 0 {
				// First time seeing this host: Trust-On-First-Use (TOFU)
				if recErr := p.recordHostKey(hostname, key); recErr != nil {
					return fmt.Errorf("failed to save host key for %s: %w", hostname, recErr)
				}
				if !p.QuietTOFU {
					consolePrintMu.Lock()
					fmt.Printf("[+] Trusted new SSH host key for %s (%s, fingerprint %s)\n",
						knownhosts.Normalize(hostname), key.Type(), ssh.FingerprintSHA256(key))
					consolePrintMu.Unlock()
				}
				return nil
			}
			// Host key changed — potential MITM attack
			return fmt.Errorf("SSH HOST KEY VERIFICATION FAILED for %s (received %s %s); "+
				"key does not match %s — possible MITM or device reprovision. "+
				"Remove the old entry from %s to re-trust",
				hostname, key.Type(), ssh.FingerprintSHA256(key),
				p.knownHostsPath, p.knownHostsPath)
		}

		return err
	}
}

type ExecutionResult struct {
	DeviceID           string
	DeviceName         string
	Host               string
	Success            bool
	ExitStatus         int
	Stdout             string
	Stderr             string
	DurationSeconds    float64
	ErrorMessage       string
	DiscoveredHostname string
}

type SSHSessionManager struct {
	HostKeyPolicy *NetPulseHostKeyPolicy
}

func (m *SSHSessionManager) createClient(device models.Device, timeout float64) (*ssh.Client, error) {
	port := device.Port
	if port <= 0 {
		port = 22
	}
	authMethods := []ssh.AuthMethod{}

	// 1. Password & Keyboard-Interactive authentication
	if pwd := device.GetPassword(); pwd != "" {
		authMethods = append(authMethods, ssh.Password(pwd))
		authMethods = append(authMethods, ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range questions {
				answers[i] = pwd
			}
			return answers, nil
		}))
	}

	// 1b. SSH Agent authentication (SSH_AUTH_SOCK) when not explicitly password-only
	var agentConn net.Conn
	if !strings.EqualFold(device.AuthType, "password") {
		if sock := strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK")); sock != "" {
			if conn, err := net.DialTimeout("unix", sock, 2*time.Second); err == nil {
				agentConn = conn
				authMethods = append(authMethods, ssh.PublicKeysCallback(agent.NewClient(conn).Signers))
			}
		}
	}
	if agentConn != nil {
		defer agentConn.Close()
	}

	// 2. Private key authentication (skip default key probing if AuthType explicitly requests password-only)
	keyPath := device.GetKeyPath()
	if keyPath == "" && !strings.EqualFold(device.AuthType, "password") {
		home, _ := os.UserHomeDir()
		if home != "" {
			for _, candidate := range []string{filepath.Join(home, ".ssh", "id_ed25519"), filepath.Join(home, ".ssh", "id_rsa")} {
				if _, err := os.Stat(candidate); err == nil {
					keyPath = candidate
					break
				}
			}
		}
	}

	if keyPath != "" {
		if strings.HasPrefix(keyPath, "~/") {
			if home, err := os.UserHomeDir(); err == nil {
				keyPath = filepath.Join(home, keyPath[2:])
			}
		}
		if keyBytes, err := os.ReadFile(keyPath); err == nil {
			signer, parseErr := ssh.ParsePrivateKey(keyBytes)
			if parseErr != nil {
				var passErr *ssh.PassphraseMissingError
				if errors.As(parseErr, &passErr) {
					if pwd := device.GetPassword(); pwd != "" {
						signer, parseErr = ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(pwd))
					}
				}
			}
			if parseErr == nil && signer != nil {
				authMethods = append(authMethods, ssh.PublicKeys(signer))
			}
		}
	}

	policy := m.HostKeyPolicy
	if policy == nil {
		policy = NewNetPulseHostKeyPolicy("")
	}

	config := &ssh.ClientConfig{
		User:            device.GetUsername(),
		Auth:            authMethods,
		HostKeyCallback: policy.Callback(),
		Timeout:         time.Duration(timeout * float64(time.Second)),
	}

	if device.LegacySSH.Enabled {
		if len(device.LegacySSH.Ciphers) > 0 {
			config.Config.Ciphers = device.LegacySSH.Ciphers
		} else {
			config.Config.SetDefaults()
			config.Config.Ciphers = append(config.Config.Ciphers, CommonLegacyCiphers...)
		}
		if len(device.LegacySSH.KexAlgorithms) > 0 {
			config.Config.KeyExchanges = device.LegacySSH.KexAlgorithms
		} else {
			if len(config.Config.KeyExchanges) == 0 {
				config.Config.SetDefaults()
			}
			config.Config.KeyExchanges = append(config.Config.KeyExchanges, CommonLegacyKEX...)
		}
		if len(device.LegacySSH.ServerHostKeyAlgorithms) > 0 {
			config.HostKeyAlgorithms = device.LegacySSH.ServerHostKeyAlgorithms
		} else {
			config.HostKeyAlgorithms = append([]string{
				ssh.KeyAlgoED25519,
				ssh.KeyAlgoECDSA256,
				ssh.KeyAlgoECDSA384,
				ssh.KeyAlgoECDSA521,
				ssh.KeyAlgoRSASHA512,
				ssh.KeyAlgoRSASHA256,
			}, CommonLegacyHostKeys...)
		}
	}

	return ssh.Dial("tcp", net.JoinHostPort(device.Host, fmt.Sprintf("%d", port)), config)
}

func requiresInteractiveShell(deviceType string) bool {
	dtype := strings.ToLower(strings.TrimSpace(deviceType))
	if strings.HasPrefix(dtype, "cisco") || strings.HasPrefix(dtype, "forti") ||
		strings.HasPrefix(dtype, "mikrotik") || strings.HasPrefix(dtype, "routeros") ||
		strings.HasPrefix(dtype, "juno") || strings.HasPrefix(dtype, "juniper") ||
		strings.HasPrefix(dtype, "arista") || strings.HasPrefix(dtype, "paloalto") {
		return true
	}
	return false
}

func vendorPaginationDisableCmd(deviceType string) string {
	dtype := strings.ToLower(strings.TrimSpace(deviceType))
	switch {
	case strings.HasPrefix(dtype, "cisco"), strings.HasPrefix(dtype, "arista"), strings.HasPrefix(dtype, "nxos"):
		return "terminal length 0"
	case strings.HasPrefix(dtype, "juniper"), strings.HasPrefix(dtype, "juno"):
		return "set cli screen-length 0"
	case strings.HasPrefix(dtype, "paloalto"):
		return "set cli pager off"
	default:
		return ""
	}
}

func vendorExitCmd(deviceType string) string {
	dtype := strings.ToLower(strings.TrimSpace(deviceType))
	if strings.HasPrefix(dtype, "mikrotik") || strings.HasPrefix(dtype, "routeros") {
		return "quit"
	}
	return "exit"
}

func hasTrailingExitCmd(commands []string) bool {
	for i := len(commands) - 1; i >= 0; i-- {
		c := strings.ToLower(strings.TrimSpace(commands[i]))
		if c == "" {
			continue
		}
		return c == "exit" || c == "quit" || c == "logout"
	}
	return false
}

// waitForOutputQuiescence waits briefly for a network CLI command to produce output and settle,
// avoiding premature truncation of slower commands while finishing fast commands quickly.
func waitForOutputQuiescence(buf *syncBuffer, minWait, idleWait, maxWait time.Duration, deadline time.Time) {
	start := time.Now()
	lastLen := buf.Len()
	lastChange := start

	for {
		now := time.Now()
		if !deadline.IsZero() && now.After(deadline) {
			return
		}
		elapsed := now.Sub(start)
		if elapsed >= maxWait {
			return
		}
		curLen := buf.Len()
		if curLen != lastLen {
			lastLen = curLen
			lastChange = now
		} else if elapsed >= minWait && now.Sub(lastChange) >= idleWait {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func prepareInteractiveShellCommands(deviceType string, commands []string) []string {
	out := make([]string, 0, len(commands)+2)
	if pagerCmd := vendorPaginationDisableCmd(deviceType); pagerCmd != "" {
		alreadyPresent := false
		for _, c := range commands {
			if strings.EqualFold(strings.TrimSpace(c), pagerCmd) {
				alreadyPresent = true
				break
			}
		}
		if !alreadyPresent {
			out = append(out, pagerCmd)
		}
	}
	out = append(out, commands...)
	if !hasTrailingExitCmd(commands) {
		out = append(out, vendorExitCmd(deviceType))
	}
	return out
}

type FleetExecutor struct {
	maxWorkers     int
	defaultTimeout float64
	manager        SSHSessionManager
}

func (f *FleetExecutor) executeOnDevice(device models.Device, commands []string, timeout *float64, useShellChannel bool) (ExecutionResult, error) {
	cmdTimeout := f.defaultTimeout
	if cmdTimeout <= 0 {
		cmdTimeout = 15.0
	}
	if timeout != nil && *timeout > 0 {
		cmdTimeout = *timeout
	}
	timeoutDur := time.Duration(cmdTimeout * float64(time.Second))
	startTime := time.Now()
	stdoutAcc := &syncBuffer{}
	stderrAcc := &syncBuffer{}
	exitCode := 0
	var execErrMsg string

	client, err := f.manager.createClient(device, cmdTimeout)
	if err != nil {
		return ExecutionResult{}, err
	}
	defer client.Close()

	if useShellChannel || requiresInteractiveShell(device.DeviceType) {
		session, err := client.NewSession()
		if err != nil {
			return ExecutionResult{}, err
		}
		defer session.Close()

		session.Stdout = stdoutAcc
		session.Stderr = stderrAcc

		stdinPipe, err := session.StdinPipe()
		if err != nil {
			return ExecutionResult{}, err
		}
		_ = session.RequestPty("xterm", 200, 160, ssh.TerminalModes{})
		if err := session.Shell(); err != nil {
			return ExecutionResult{}, err
		}

		deadline := time.Now().Add(timeoutDur)
		// Brief wait for initial login banner / CLI prompt before sending first command
		waitForOutputQuiescence(stdoutAcc, 150*time.Millisecond, 200*time.Millisecond, 1500*time.Millisecond, deadline)

		shellCmds := prepareInteractiveShellCommands(device.DeviceType, commands)
		for idx, cmd := range shellCmds {
			_, _ = fmt.Fprintln(stdinPipe, cmd)
			if idx < len(shellCmds)-1 {
				waitForOutputQuiescence(stdoutAcc, 200*time.Millisecond, 300*time.Millisecond, 3*time.Second, deadline)
			}
		}
		_ = stdinPipe.Close()
		waitDone := make(chan error, 1)
		go func() {
			waitDone <- session.Wait()
		}()
		remaining := time.Until(deadline)
		if remaining < 500*time.Millisecond {
			remaining = 500 * time.Millisecond
		}
		select {
		case wErr := <-waitDone:
			if wErr != nil {
				var exitErr *ssh.ExitError
				if errors.As(wErr, &exitErr) {
					exitCode = exitErr.ExitStatus()
				}
			}
		case <-time.After(remaining):
			_ = session.Close()
			exitCode = 124
			execErrMsg = fmt.Sprintf("interactive shell session timed out after %.1fs", cmdTimeout)
		}
	} else {
		for _, cmd := range commands {
			session, err := client.NewSession()
			if err != nil {
				return ExecutionResult{}, err
			}
			session.Stdout = stdoutAcc
			session.Stderr = stderrAcc

			runDone := make(chan error, 1)
			go func(c string) {
				runDone <- session.Run(c)
			}(cmd)

			select {
			case runErr := <-runDone:
				_ = session.Close()
				if runErr != nil {
					var exitErr *ssh.ExitError
					if errors.As(runErr, &exitErr) {
						exitCode = exitErr.ExitStatus()
					} else {
						exitCode = 1
						execErrMsg = runErr.Error()
					}
				}
			case <-time.After(timeoutDur):
				_ = session.Close()
				exitCode = 124
				execErrMsg = fmt.Sprintf("command %q timed out after %.1fs", cmd, cmdTimeout)
			}
			if execErrMsg != "" {
				break
			}
		}
	}

	duration := time.Since(startTime).Seconds()
	stdoutStr := stdoutAcc.String()
	stderrStr := stderrAcc.String()

	detector := &HostnameDetector{}
	discoveredHost := detector.ExtractFromStream(stdoutStr)
	if discoveredHost == "" {
		discoveredHost = detector.ReverseDNSLookup(device.Host)
	}

	return ExecutionResult{
		DeviceID:           device.ID,
		DeviceName:         device.Name,
		Host:               device.Host,
		Success:            exitCode == 0 && execErrMsg == "",
		ExitStatus:         exitCode,
		Stdout:             stdoutStr,
		Stderr:             stderrStr,
		DurationSeconds:    duration,
		ErrorMessage:       execErrMsg,
		DiscoveredHostname: discoveredHost,
	}, nil
}

// RunFleet executes commands concurrently across the given devices and returns one ExecutionResult per device.
func (f *FleetExecutor) RunFleet(devices []models.Device, commands []string, progressCallback func(ExecutionResult)) []ExecutionResult {
	return f.runFleet(devices, commands, progressCallback)
}

func (f *FleetExecutor) runFleet(devices []models.Device, commands []string, progressCallback func(ExecutionResult)) []ExecutionResult {
	results := make([]ExecutionResult, len(devices))
	workers := f.maxWorkers
	if workers <= 0 {
		workers = 10
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	wg.Add(len(devices))

	for i, device := range devices {
		go func(i int, device models.Device) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			start := time.Now()
			result, err := f.executeOnDevice(device, commands, nil, false)
			if err != nil {
				result.DeviceID = device.ID
				result.DeviceName = device.Name
				result.Host = device.Host
				result.Success = false
				result.DurationSeconds = time.Since(start).Seconds()
				result.ErrorMessage = err.Error()
			}
			results[i] = result
			if progressCallback != nil {
				progressCallback(result)
			}
		}(i, device)
	}

	wg.Wait()
	return results
}
