package mtr

import (
	"strings"
	"testing"

	"netpulse/pkg/session"
)

func TestMTRSessionAdapter(t *testing.T) {
	mon := NewContinuousMTRMonitor("1.1.1.1", 1.0, false)
	sess := mon.AsSession()

	if sess.Type() != session.SessionTypeMTR {
		t.Errorf("expected session type MTR, got %s", sess.Type())
	}
	if !strings.Contains(sess.Title(), "1.1.1.1") {
		t.Errorf("expected title to contain 1.1.1.1, got %s", sess.Title())
	}
	if sess.Target() != "1.1.1.1" {
		t.Errorf("expected target 1.1.1.1, got %s", sess.Target())
	}

	// Pin session
	mon.Pin()
	if !mon.IsPinned() {
		t.Errorf("expected mon to be pinned")
	}

	found := session.Get(sess.ID())
	if found == nil {
		t.Fatalf("expected session %s to be registered in session manager", sess.ID())
	}

	summary := sess.StatusSummary()
	if !strings.Contains(summary, "1.1.1.1") {
		t.Errorf("expected summary to contain target, got: %s", summary)
	}

	statusBar := session.RenderStatusBar()
	if !strings.Contains(statusBar, "1.1.1.1") {
		t.Errorf("expected status bar to contain 1.1.1.1, got: %s", statusBar)
	}

	// Stop session
	_ = mon.Stop()
	if mon.IsRunning() {
		t.Errorf("expected monitor to not be running after stop")
	}

	if session.Get(sess.ID()) != nil {
		t.Errorf("expected session to be unregistered after stop")
	}
}

func TestWindowsMTRPinningLifecycle(t *testing.T) {
	mon := NewContinuousMTRMonitor("8.8.8.8", 1.0, false)
	sess := mon.AsSession()

	cancelCalled := false
	mon.mu.Lock()
	mon.winCancel = func() {
		cancelCalled = true
	}
	mon.Running = true
	mon.mu.Unlock()

	// Verify pin registers properly
	mon.Pin()
	if !mon.IsPinned() {
		t.Fatalf("expected monitor to be marked pinned")
	}

	found := session.Get(sess.ID())
	if found == nil {
		t.Fatalf("expected Windows MTR session %s to be registered in session manager", sess.ID())
	}

	// Verify status summary includes target
	status := sess.StatusSummary()
	if !strings.Contains(status, "8.8.8.8") {
		t.Errorf("expected status to contain 8.8.8.8, got: %s", status)
	}

	// Stop session and verify winCancel is invoked
	if err := sess.Stop(); err != nil {
		t.Errorf("sess.Stop() error: %v", err)
	}
	if !cancelCalled {
		t.Errorf("expected winCancel to be invoked when stopping Windows MTR session")
	}
	if mon.IsRunning() {
		t.Errorf("expected monitor to not be running after stop")
	}
	if session.Get(sess.ID()) != nil {
		t.Errorf("expected session to be unregistered from session manager")
	}
}
