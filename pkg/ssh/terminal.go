package ssh

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"netpulse/internal/termui"
	"netpulse/pkg/models"
	"netpulse/pkg/session"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

const defaultMaxSessionBufferBytes = 16 * 1024 * 1024 // 16 MiB cap prevents unbounded RAM growth on long sessions

// sessionOutputRouter serializes concurrent Stdout/Stderr writes from x/crypto/ssh,
// safely buffers bounded session history for logging, and suppresses os.Stdout writes while pinned.
type sessionOutputRouter struct {
	mu           sync.Mutex
	out          io.Writer
	attached     bool
	buf          bytes.Buffer
	maxBytes     int
	truncated    bool
	droppedBytes int
}

func newSessionOutputRouter(out io.Writer) *sessionOutputRouter {
	return newSessionOutputRouterWithLimit(out, defaultMaxSessionBufferBytes)
}

func newSessionOutputRouterWithLimit(out io.Writer, maxBytes int) *sessionOutputRouter {
	if maxBytes <= 0 {
		maxBytes = defaultMaxSessionBufferBytes
	}
	return &sessionOutputRouter{
		out:      out,
		attached: true,
		maxBytes: maxBytes,
	}
}

func (r *sessionOutputRouter) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.maxBytes > 0 {
		remaining := r.maxBytes - r.buf.Len()
		if remaining > 0 {
			if len(p) <= remaining {
				_, _ = r.buf.Write(p)
			} else {
				_, _ = r.buf.Write(p[:remaining])
				r.truncated = true
				r.droppedBytes += len(p) - remaining
			}
		} else {
			r.truncated = true
			r.droppedBytes += len(p)
		}
	} else {
		_, _ = r.buf.Write(p)
	}
	if r.attached && r.out != nil {
		_, _ = r.out.Write(p)
	}
	return len(p), nil
}

func (r *sessionOutputRouter) SetAttached(attached bool) {
	r.mu.Lock()
	r.attached = attached
	r.mu.Unlock()
}

func (r *sessionOutputRouter) Snapshot() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.truncated {
		return r.buf.String()
	}
	return r.buf.String() + fmt.Sprintf("\n[... NetPulse session log buffer cap (%d bytes) reached; %d additional bytes omitted ...]\n",
		r.maxBytes, r.droppedBytes)
}

// SSHSession represents an active SSH session that can be pinned, backgrounded, or resumed.
type SSHSession struct {
	id           string
	device       models.Device
	client       *ssh.Client
	session      *ssh.Session
	inPipe       io.WriteCloser
	outputRouter *sessionOutputRouter
	logger       *SessionLogger
	startTime    time.Time
	running      bool
	pinned       bool
	attached     bool
	savedLogPath string
	doneCh       chan struct{}
	closeOnce    sync.Once
	logOnce      sync.Once
	mu           sync.Mutex
}

func (s *SSHSession) ID() string                { return s.id }
func (s *SSHSession) Type() session.SessionType { return session.SessionTypeSSH }
func (s *SSHSession) Title() string             { return fmt.Sprintf("SSH: %s (%s)", s.device.Name, s.device.Host) }
func (s *SSHSession) Target() string            { return s.device.Host }
func (s *SSHSession) StartTime() time.Time      { return s.startTime }
func (s *SSHSession) IsRunning() bool           { s.mu.Lock(); defer s.mu.Unlock(); return s.running }

func (s *SSHSession) StatusSummary() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	uptime := 0
	if !s.startTime.IsZero() {
		uptime = int(time.Since(s.startTime).Seconds())
		if uptime < 0 {
			uptime = 0
		}
	}
	uptimeStr := fmt.Sprintf("%02d:%02d:%02d", uptime/3600, (uptime/60)%60, uptime%60)
	if s.running {
		return fmt.Sprintf("%s (%s) | Connected | Shell Active | Up: %s", s.device.Name, s.device.Host, uptimeStr)
	}
	if s.savedLogPath != "" {
		return fmt.Sprintf("%s (%s) | Closed | Shell Closed (Log Saved) | Up: %s", s.device.Name, s.device.Host, uptimeStr)
	}
	return fmt.Sprintf("%s (%s) | Closed | Shell Closed | Up: %s", s.device.Name, s.device.Host, uptimeStr)
}

// finalize transitions the session to closed, releases network resources once, and persists the session log once.
func (s *SSHSession) finalize(printNotice bool) {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.running = false
		s.attached = false
		if s.outputRouter != nil {
			s.outputRouter.SetAttached(false)
		}
		inPipe := s.inPipe
		sshSess := s.session
		client := s.client
		s.mu.Unlock()

		if inPipe != nil {
			_ = inPipe.Close()
		}
		if sshSess != nil {
			_ = sshSess.Close()
		}
		if client != nil {
			_ = client.Close()
		}
	})
	s.saveLog(printNotice)
}

func (s *SSHSession) Stop() error {
	s.finalize(true)
	session.Unregister(s.id)
	return nil
}

func (s *SSHSession) saveLog(printNotice bool) {
	s.logOnce.Do(func() {
		if s.logger == nil || s.outputRouter == nil {
			return
		}
		captured := s.outputRouter.Snapshot()
		duration := 0.0
		if !s.startTime.IsZero() {
			duration = time.Since(s.startTime).Seconds()
		}
		detector := HostnameDetector{}
		discovered := detector.ExtractFromStream(captured)
		if discovered == "" {
			discovered = detector.ReverseDNSLookup(s.device.Host)
		}
		if discovered == "" {
			discovered = s.device.Host
		}

		p, logErr := s.logger.LogSessionOutput(
			discovered,
			captured,
			s.device.Name,
			s.device.GetUsername(),
			&duration,
			nil,
		)
		if logErr == nil {
			s.mu.Lock()
			s.savedLogPath = p
			s.mu.Unlock()
			if printNotice {
				fmt.Printf("\r\n[+] Session log saved to: %s\r\n", p)
			}
		}
	})
}

func (s *SSHSession) Resume() error {
	s.mu.Lock()
	if !s.running {
		saved := s.savedLogPath
		s.mu.Unlock()
		if saved != "" {
			return fmt.Errorf("ssh session to %s closed while pinned (log saved: %s)", s.device.Host, saved)
		}
		return fmt.Errorf("ssh session to %s is closed", s.device.Host)
	}
	s.pinned = false
	s.mu.Unlock()

	return s.attachLoop(false)
}

func (s *SSHSession) attachLoop(isInitial bool) error {
	fd := int(os.Stdin.Fd())
	oldState, err := term.MakeRaw(fd)
	if err != nil {
		return fmt.Errorf("failed to enter terminal raw mode: %w", err)
	}
	restoreVTInput := termui.EnableVTInput()

	s.mu.Lock()
	s.attached = true
	s.mu.Unlock()
	if s.outputRouter != nil {
		s.outputRouter.SetAttached(true)
	}

	stopResize := startTerminalResizeWatcher(fd, s.session)
	defer stopResize()

	restoreTerm := func() {
		stopResize()
		restoreVTInput()
		_ = term.Restore(fd, oldState)
		fmt.Print("\r\n")
	}

	if isInitial {
		fmt.Printf("\r\n\033[2m[Tip: Press Ctrl+] anytime to pin this SSH session to background and return to menu]\033[0m\r\n")
	} else {
		fmt.Printf("\r\n\033[1m\033[36m[+] Resumed SSH session to %s (%s). Press Ctrl+] to pin, 'exit' to close.\033[0m\r\n", s.device.Name, s.device.Host)
	}

	detachCh := make(chan struct{})
	inputDone := make(chan struct{})

	go func() {
		defer close(inputDone)
		buf := make([]byte, 1024)
		for {
			select {
			case <-detachCh:
				return
			default:
			}

			if !waitForStdinReady(50) {
				continue
			}

			n, errRead := os.Stdin.Read(buf)
			if n > 0 {
				// Detach on Ctrl+] (0x1D); keep Ctrl+P free for remote shell/router command history.
				if idx := bytes.IndexByte(buf[:n], 0x1D); idx >= 0 {
					if idx > 0 {
						s.mu.Lock()
						pipe := s.inPipe
						s.mu.Unlock()
						if pipe != nil {
							_, _ = pipe.Write(buf[:idx])
						}
					}
					if s.outputRouter != nil {
						s.outputRouter.SetAttached(false)
					}
					s.mu.Lock()
					s.pinned = true
					s.attached = false
					s.mu.Unlock()
					restoreTerm()
					fmt.Printf("\r\n\033[1m\033[35m📌 SSH session to %s (%s) pinned to background.\033[0m\r\n", s.device.Name, s.device.Host)
					fmt.Printf("\033[2mConnection active in background. Press 'p' or select [0] in any menu to resume.\033[0m\r\n\r\n")
					session.Register(s)
					return
				}

				s.mu.Lock()
				pipe := s.inPipe
				s.mu.Unlock()
				if pipe != nil {
					if _, errWrite := pipe.Write(buf[:n]); errWrite != nil {
						return
					}
				}
			}
			if errRead != nil {
				return
			}
		}
	}()

	select {
	case <-inputDone:
		s.mu.Lock()
		pinned := s.pinned
		if !pinned {
			s.attached = false
		}
		s.mu.Unlock()
		if pinned {
			return nil
		}
		restoreTerm()
		_ = s.Stop()
		return nil

	case <-s.doneCh:
		close(detachCh)
		select {
		case <-inputDone:
		case <-time.After(200 * time.Millisecond):
		}
		s.mu.Lock()
		s.attached = false
		s.mu.Unlock()
		restoreTerm()
		_ = s.Stop()
		drainStdin()
		return nil
	}
}

type InteractiveTerminalSession struct{}

func (s *InteractiveTerminalSession) RunInteractive(device models.Device, logger *SessionLogger) (string, error) {
	fmt.Printf("\n[+] Connecting interactive session to %s (%s:%d)...\n", device.Name, device.Host, device.Port)

	manager := SSHSessionManager{}
	client, err := manager.createClient(device, 12.0)
	if err != nil {
		return "", fmt.Errorf("SSH connection failed: %w", err)
	}

	sshSession, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return "", fmt.Errorf("failed to open session: %w", err)
	}

	fd := int(os.Stdin.Fd())
	width, height, err := term.GetSize(fd)
	if err != nil || width <= 0 || height <= 0 {
		width = 120
		height = 35
	}

	termType := os.Getenv("TERM")
	if termType == "" || termType == "dumb" || termType == "unknown" {
		termType = "xterm-256color"
	}

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}

	if err := sshSession.RequestPty(termType, height, width, modes); err != nil {
		_ = sshSession.Close()
		_ = client.Close()
		return "", fmt.Errorf("request for pseudo terminal failed: %w", err)
	}

	router := newSessionOutputRouter(os.Stdout)
	sshSession.Stdout = router
	sshSession.Stderr = router

	inPipe, err := sshSession.StdinPipe()
	if err != nil {
		_ = sshSession.Close()
		_ = client.Close()
		return "", fmt.Errorf("failed to get stdin pipe: %w", err)
	}

	if err := sshSession.Shell(); err != nil {
		_ = sshSession.Close()
		_ = client.Close()
		return "", fmt.Errorf("failed to start interactive shell: %w", err)
	}

	sessObj := &SSHSession{
		id:           fmt.Sprintf("ssh-%s-%d-%d", device.Host, device.Port, time.Now().UnixNano()),
		device:       device,
		client:       client,
		session:      sshSession,
		inPipe:       inPipe,
		outputRouter: router,
		logger:       logger,
		startTime:    time.Now(),
		running:      true,
		attached:     true,
		doneCh:       make(chan struct{}),
	}

	go func() {
		_ = sshSession.Wait()
		close(sessObj.doneCh)
		// If remote host closed while session was pinned in background, immediately release
		// resources, flip state to Closed, and flush the captured session log silently.
		sessObj.mu.Lock()
		stillAttached := sessObj.attached
		sessObj.mu.Unlock()
		if !stillAttached {
			sessObj.finalize(false)
		}
	}()

	err = sessObj.attachLoop(true)
	sessObj.mu.Lock()
	logPath := sessObj.savedLogPath
	sessObj.mu.Unlock()
	return logPath, err
}
