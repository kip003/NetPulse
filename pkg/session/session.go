package session

import (
	"bufio"
	"fmt"
	"strings"
	"sync"
	"time"

	"netpulse/internal/termui"
)

// SessionType represents the type of background / pinned session.
type SessionType string

const (
	SessionTypeMTR SessionType = "MTR"
	SessionTypeSSH SessionType = "SSH"
)

// Session interface defines operations on a pinned background task.
type Session interface {
	ID() string
	Type() SessionType
	Title() string
	Target() string
	StartTime() time.Time
	StatusSummary() string
	Resume() error
	Stop() error
	IsRunning() bool
}

// Manager manages pinned background sessions with thread-safe operations.
type Manager struct {
	sync.RWMutex
	sessions map[string]Session
	order    []string
}

// NewManager creates a new Manager instance.
func NewManager() *Manager {
	return &Manager{
		sessions: make(map[string]Session),
		order:    make([]string, 0),
	}
}

// Register adds or updates a session in the manager.
func (m *Manager) Register(s Session) {
	m.Lock()
	defer m.Unlock()
	id := s.ID()
	if _, exists := m.sessions[id]; !exists {
		m.order = append(m.order, id)
	}
	m.sessions[id] = s
}

// Unregister removes a session from the manager.
func (m *Manager) Unregister(id string) {
	m.Lock()
	defer m.Unlock()
	if _, exists := m.sessions[id]; exists {
		delete(m.sessions, id)
		for i, oid := range m.order {
			if oid == id {
				m.order = append(m.order[:i], m.order[i+1:]...)
				break
			}
		}
	}
}

// Get retrieves a session by its unique ID.
func (m *Manager) Get(id string) Session {
	m.RLock()
	defer m.RUnlock()
	return m.sessions[id]
}

// GetByIndex retrieves a session by 1-based or 0-based index.
func (m *Manager) GetByIndex(idx int) Session {
	m.RLock()
	defer m.RUnlock()
	if idx >= 0 && idx < len(m.order) {
		return m.sessions[m.order[idx]]
	}
	return nil
}

// Count returns the number of active sessions.
func (m *Manager) Count() int {
	m.RLock()
	defer m.RUnlock()
	return len(m.sessions)
}

// List returns all registered sessions in registration order.
func (m *Manager) List() []Session {
	m.RLock()
	defer m.RUnlock()
	var result []Session
	for _, id := range m.order {
		if s, ok := m.sessions[id]; ok {
			result = append(result, s)
		}
	}
	return result
}

// StopAll terminates all active sessions without holding the manager lock during Stop(),
// preventing deadlocks when implementations call Unregister() inside Stop().
func (m *Manager) StopAll() error {
	m.Lock()
	toStop := make([]Session, 0, len(m.order))
	for _, id := range m.order {
		if s, ok := m.sessions[id]; ok && s.IsRunning() {
			toStop = append(toStop, s)
		}
	}
	m.sessions = make(map[string]Session)
	m.order = m.order[:0]
	m.Unlock()

	var firstErr error
	for _, s := range toStop {
		if err := s.Stop(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// RenderStatusBar returns a high-visibility, 1-2 line ANSI colored ticker
// displaying all pinned sessions, or an empty string if none are pinned.
func (m *Manager) RenderStatusBar() string {
	m.RLock()
	defer m.RUnlock()

	if len(m.order) == 0 {
		return ""
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("%s%s📌 PINNED SESSIONS [Press 'p' or select 0 to switch]:%s\n",
		termui.Style(termui.Bold), termui.Style(termui.Magenta), termui.Style(termui.Reset)))
	for i, id := range m.order {
		s, ok := m.sessions[id]
		if !ok {
			continue
		}
		statusCol := termui.Style(termui.Green)
		if !s.IsRunning() {
			statusCol = termui.Style(termui.Dim)
		}
		b.WriteString(fmt.Sprintf("  %s[%d]%s %s%-3s%s %s%s%s\n",
			termui.Style(termui.Bold), i+1, termui.Style(termui.Reset),
			termui.Style(termui.Cyan), s.Type(), termui.Style(termui.Reset),
			statusCol, s.StatusSummary(), termui.Style(termui.Reset)))
	}
	b.WriteString(strings.Repeat("─", 80) + "\n")
	return b.String()
}

// InteractiveMenu displays an interactive task management dashboard.
func (m *Manager) InteractiveMenu(reader *bufio.Reader) {
	for {
		sessions := m.List()
		if len(sessions) == 0 {
			fmt.Printf("\n%s[i] No active pinned sessions.%s\n", termui.Style(termui.Dim), termui.Style(termui.Reset))
			fmt.Print("Press Enter to return...")
			_, _ = reader.ReadString('\n')
			return
		}

		fmt.Printf("\n%s%s=== NetPulse Pinned Session & Background Task Manager ===%s\n",
			termui.Style(termui.Bold), termui.Style(termui.Cyan), termui.Style(termui.Reset))
		fmt.Printf("%-4s %-6s %-25s %-40s %s\n", "#", "TYPE", "TARGET / TITLE", "LIVE STATUS TICKER", "UPTIME")
		fmt.Println(strings.Repeat("─", 95))

		now := time.Now()
		for i, s := range sessions {
			uptime := 0
			if st := s.StartTime(); !st.IsZero() {
				uptime = int(now.Sub(st).Seconds())
				if uptime < 0 {
					uptime = 0
				}
			}
			uptimeStr := fmt.Sprintf("%02d:%02d:%02d", uptime/3600, (uptime/60)%60, uptime%60)
			fmt.Printf("%-4d %-6s %-25s %-40s %s\n",
				i+1,
				s.Type(),
				truncateStr(s.Title(), 25),
				truncateStr(s.StatusSummary(), 40),
				uptimeStr,
			)
		}
		fmt.Println(strings.Repeat("─", 95))
		fmt.Printf("%sOptions:%s [1-%d] Resume Session | [k <num>] Kill Session | [q] Back to Menu\n",
			termui.Style(termui.Bold), termui.Style(termui.Reset), len(sessions))
		fmt.Print("Select an option: ")

		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		choice := strings.TrimSpace(line)
		if choice == "" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "back") {
			return
		}

		// Handle kill option: e.g. "k 1"
		if strings.HasPrefix(strings.ToLower(choice), "k") {
			parts := strings.Fields(choice)
			if len(parts) >= 2 {
				var idx int
				if _, err := fmt.Sscanf(parts[1], "%d", &idx); err == nil && idx >= 1 && idx <= len(sessions) {
					targetSession := sessions[idx-1]
					_ = targetSession.Stop()
					m.Unregister(targetSession.ID())
					fmt.Printf("%s[+] Stopped and unpinned session #%d (%s)%s\n",
						termui.Style(termui.Green), idx, targetSession.Title(), termui.Style(termui.Reset))
					continue
				}
			}
			fmt.Printf("%s[!] Invalid kill syntax. Use 'k 1' to kill session 1.%s\n",
				termui.Style(termui.Yellow), termui.Style(termui.Reset))
			continue
		}

		// Resume selected session number
		var num int
		if _, err := fmt.Sscanf(choice, "%d", &num); err == nil && num >= 1 && num <= len(sessions) {
			targetSession := sessions[num-1]
			fmt.Printf("\n[*] Resuming session #%d (%s)...\n", num, targetSession.Title())
			time.Sleep(300 * time.Millisecond)
			if err := targetSession.Resume(); err != nil {
				fmt.Printf("%s[!] Resume failed: %v%s\n",
					termui.Style(termui.Red), err, termui.Style(termui.Reset))
			}
			// If session stopped after resume, unregister it
			if !targetSession.IsRunning() {
				m.Unregister(targetSession.ID())
			}
			return
		}

		fmt.Println("Invalid selection. Please try again.")
	}
}

func truncateStr(s string, maxLen int) string {
	return termui.Truncate(s, maxLen)
}

// Global Manager instance.
var DefaultManager = NewManager()

// Helper functions for the global manager.
func Register(s Session) {
	DefaultManager.Register(s)
}

func Unregister(id string) {
	DefaultManager.Unregister(id)
}

func Get(id string) Session {
	return DefaultManager.Get(id)
}

func GetByIndex(idx int) Session {
	return DefaultManager.GetByIndex(idx)
}

func List() []Session {
	return DefaultManager.List()
}

func Count() int {
	return DefaultManager.Count()
}

func RenderStatusBar() string {
	return DefaultManager.RenderStatusBar()
}

func InteractiveMenu(reader *bufio.Reader) {
	DefaultManager.InteractiveMenu(reader)
}
