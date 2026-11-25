package session

import (
	"bufio"
	"strings"
	"testing"
	"time"
)

type MockSession struct {
	id        string
	sType     SessionType
	title     string
	target    string
	startTime time.Time
	summary   string
	running   bool
	stopped   bool
	resumed   bool
}

func (m *MockSession) ID() string             { return m.id }
func (m *MockSession) Type() SessionType      { return m.sType }
func (m *MockSession) Title() string          { return m.title }
func (m *MockSession) Target() string         { return m.target }
func (m *MockSession) StartTime() time.Time   { return m.startTime }
func (m *MockSession) StatusSummary() string  { return m.summary }
func (m *MockSession) IsRunning() bool        { return m.running }
func (m *MockSession) Stop() error {
	m.running = false
	m.stopped = true
	return nil
}
func (m *MockSession) Resume() error {
	m.resumed = true
	return nil
}

func TestManagerRegisterAndGet(t *testing.T) {
	mgr := NewManager()

	s1 := &MockSession{id: "mtr-1", sType: SessionTypeMTR, title: "MTR: 1.1.1.1", target: "1.1.1.1", startTime: time.Now(), summary: "Loss: 0%", running: true}
	s2 := &MockSession{id: "ssh-1", sType: SessionTypeSSH, title: "SSH: 192.168.80.3", target: "192.168.80.3", startTime: time.Now(), summary: "Connected", running: true}

	mgr.Register(s1)
	mgr.Register(s2)

	if mgr.Count() != 2 {
		t.Fatalf("expected 2 sessions, got %d", mgr.Count())
	}

	if mgr.Get("mtr-1") != s1 {
		t.Errorf("expected to get s1 by id 'mtr-1'")
	}
	if mgr.Get("ssh-1") != s2 {
		t.Errorf("expected to get s2 by id 'ssh-1'")
	}
	if mgr.Get("invalid") != nil {
		t.Errorf("expected nil for non-existent session")
	}

	if mgr.GetByIndex(0) != s1 {
		t.Errorf("expected s1 at index 0")
	}
	if mgr.GetByIndex(1) != s2 {
		t.Errorf("expected s2 at index 1")
	}
	if mgr.GetByIndex(2) != nil {
		t.Errorf("expected nil for out-of-bounds index")
	}

	list := mgr.List()
	if len(list) != 2 || list[0] != s1 || list[1] != s2 {
		t.Errorf("list mismatch: got %v", list)
	}
}

func TestManagerUnregister(t *testing.T) {
	mgr := NewManager()

	s1 := &MockSession{id: "s1", sType: SessionTypeMTR, title: "S1"}
	s2 := &MockSession{id: "s2", sType: SessionTypeSSH, title: "S2"}
	s3 := &MockSession{id: "s3", sType: SessionTypeMTR, title: "S3"}

	mgr.Register(s1)
	mgr.Register(s2)
	mgr.Register(s3)

	mgr.Unregister("s2")

	if mgr.Count() != 2 {
		t.Fatalf("expected count 2 after unregister, got %d", mgr.Count())
	}
	if mgr.Get("s2") != nil {
		t.Errorf("expected s2 to be deleted")
	}

	list := mgr.List()
	if len(list) != 2 || list[0].ID() != "s1" || list[1].ID() != "s3" {
		t.Errorf("expected remaining order [s1, s3], got %v", list)
	}

	// Unregister non-existent ID should be a no-op
	mgr.Unregister("s999")
	if mgr.Count() != 2 {
		t.Errorf("expected count to remain 2")
	}
}

func TestRenderStatusBar(t *testing.T) {
	mgr := NewManager()

	// Empty manager should produce empty string
	if out := mgr.RenderStatusBar(); out != "" {
		t.Errorf("expected empty status bar for 0 sessions, got: %q", out)
	}

	s1 := &MockSession{
		id:        "mtr-test",
		sType:     SessionTypeMTR,
		title:     "MTR: 8.8.8.8",
		target:    "8.8.8.8",
		startTime: time.Now(),
		summary:   "8.8.8.8 | Loss: 0.0% | Cur: 12.5ms",
		running:   true,
	}
	mgr.Register(s1)

	out := mgr.RenderStatusBar()
	if out == "" {
		t.Fatalf("expected non-empty status bar")
	}
	if !strings.Contains(out, "PINNED SESSIONS") {
		t.Errorf("expected status bar to contain 'PINNED SESSIONS', got: %s", out)
	}
	if !strings.Contains(out, "8.8.8.8 | Loss: 0.0% | Cur: 12.5ms") {
		t.Errorf("expected status bar to contain session summary, got: %s", out)
	}
}

func TestStopAll(t *testing.T) {
	mgr := NewManager()

	s1 := &MockSession{id: "s1", running: true}
	s2 := &MockSession{id: "s2", running: true}
	s3 := &MockSession{id: "s3", running: false} // already stopped

	mgr.Register(s1)
	mgr.Register(s2)
	mgr.Register(s3)

	err := mgr.StopAll()
	if err != nil {
		t.Fatalf("unexpected error stopping all: %v", err)
	}

	if !s1.stopped || s1.running {
		t.Errorf("s1 should be stopped")
	}
	if !s2.stopped || s2.running {
		t.Errorf("s2 should be stopped")
	}
	if s3.stopped {
		t.Errorf("s3 was already not running, should not be stopped again")
	}
}

func TestInteractiveMenuEmpty(t *testing.T) {
	mgr := NewManager()
	// An empty menu should read Enter and return immediately
	reader := bufio.NewReader(strings.NewReader("\n"))
	mgr.InteractiveMenu(reader)
}

func TestInteractiveMenuResumeAndKill(t *testing.T) {
	mgr := NewManager()
	s1 := &MockSession{
		id:        "s1",
		sType:     SessionTypeMTR,
		title:     "Target 1",
		startTime: time.Now().Add(-1 * time.Minute),
		summary:   "Active",
		running:   true,
	}
	s2 := &MockSession{
		id:        "s2",
		sType:     SessionTypeSSH,
		title:     "Server 2",
		startTime: time.Now().Add(-2 * time.Minute),
		summary:   "Open",
		running:   true,
	}
	mgr.Register(s1)
	mgr.Register(s2)

	// Test killing s2 via "k 2", then resuming s1 via "1"
	input := "k 2\n1\n"
	reader := bufio.NewReader(strings.NewReader(input))
	mgr.InteractiveMenu(reader)

	if !s2.stopped {
		t.Errorf("s2 should have been stopped via kill command")
	}
	if mgr.Get("s2") != nil {
		t.Errorf("s2 should have been unregistered")
	}
	if !s1.resumed {
		t.Errorf("s1 should have been resumed")
	}
}

type reEntrantMockSession struct {
	MockSession
	mgr *Manager
}

func (r *reEntrantMockSession) Stop() error {
	r.running = false
	r.stopped = true
	// Mirrors real MTRSession.Stop() / SSHSession.Stop() calling Unregister while StopAll runs.
	r.mgr.Unregister(r.id)
	return nil
}

func TestStopAllNoDeadlockOnReEntrantUnregister(t *testing.T) {
	mgr := NewManager()
	s1 := &reEntrantMockSession{MockSession: MockSession{id: "mtr-reentrant", running: true}, mgr: mgr}
	s2 := &reEntrantMockSession{MockSession: MockSession{id: "ssh-reentrant", running: true}, mgr: mgr}
	mgr.Register(s1)
	mgr.Register(s2)

	done := make(chan error, 1)
	go func() {
		done <- mgr.StopAll()
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("StopAll returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("StopAll deadlocked on re-entrant Unregister()")
	}

	if !s1.stopped || !s2.stopped {
		t.Errorf("expected both sessions to be stopped")
	}
	if mgr.Count() != 0 {
		t.Errorf("expected manager count 0 after StopAll, got %d", mgr.Count())
	}
}
