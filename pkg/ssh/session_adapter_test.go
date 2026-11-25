package ssh

import (
	"strings"
	"testing"
	"time"

	"netpulse/pkg/models"
	"netpulse/pkg/session"
)

func TestSSHSessionAdapter(t *testing.T) {
	dev := models.Device{
		ID:   "dev-1",
		Name: "Core-Switch-01",
		Host: "192.168.80.1",
		Port: 22,
	}

	sess := &SSHSession{
		id:        "ssh-test-1",
		device:    dev,
		startTime: time.Now().Add(-120 * time.Second),
		running:   true,
	}

	if sess.Type() != session.SessionTypeSSH {
		t.Errorf("expected session type SSH, got %s", sess.Type())
	}
	if !strings.Contains(sess.Title(), "Core-Switch-01") {
		t.Errorf("expected title to contain Core-Switch-01, got: %s", sess.Title())
	}
	if sess.Target() != "192.168.80.1" {
		t.Errorf("expected target 192.168.80.1, got: %s", sess.Target())
	}

	summary := sess.StatusSummary()
	if !strings.Contains(summary, "Core-Switch-01") || !strings.Contains(summary, "Connected") {
		t.Errorf("expected summary to contain device name and status, got: %s", summary)
	}

	// Register in global manager
	session.Register(sess)
	found := session.Get(sess.ID())
	if found == nil {
		t.Fatalf("expected session to be registered in session manager")
	}

	bar := session.RenderStatusBar()
	if !strings.Contains(bar, "Core-Switch-01") || !strings.Contains(bar, "SSH") {
		t.Errorf("expected status bar to contain SSH session, got: %s", bar)
	}

	// Stop session
	_ = sess.Stop()
	if sess.IsRunning() {
		t.Errorf("expected session to be stopped")
	}

	if session.Get(sess.ID()) != nil {
		t.Errorf("expected session to be unregistered after stop")
	}
}
