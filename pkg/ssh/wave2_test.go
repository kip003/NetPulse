package ssh

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netpulse/pkg/models"
)

func TestSessionOutputRouterBoundedCap(t *testing.T) {
	var fg bytes.Buffer
	router := newSessionOutputRouterWithLimit(&fg, 64)

	chunk := bytes.Repeat([]byte("A"), 50)
	_, _ = router.Write(chunk)
	_, _ = router.Write(chunk) // Exceeds 64-byte buffer limit by 36 bytes

	// Attached foreground terminal must still receive all 100 bytes live
	if fg.Len() != 100 {
		t.Errorf("foreground writer got %d bytes, want 100", fg.Len())
	}

	snap := router.Snapshot()
	if !strings.Contains(snap, "buffer cap (64 bytes) reached") {
		t.Errorf("expected truncation marker in Snapshot, got: %q", snap)
	}
	if !strings.Contains(snap, "36 additional bytes omitted") {
		t.Errorf("expected exact omitted byte count (36) in Snapshot, got: %q", snap)
	}
}

func TestSSHSessionFinalizeOnceAndStatusSummary(t *testing.T) {
	logDir := t.TempDir()
	logger, err := NewSessionLogger(logDir)
	if err != nil {
		t.Fatalf("NewSessionLogger failed: %v", err)
	}

	router := newSessionOutputRouter(nil)
	_, _ = router.Write([]byte("SW-CORE-01# show version\nCisco IOS\n"))

	sess := &SSHSession{
		id:           "ssh-finalize-test",
		device:       models.Device{ID: "dev-1", Name: "CoreSwitch", Host: "192.0.2.50", Port: 22},
		outputRouter: router,
		logger:       logger,
		running:      true,
		pinned:       true,
	}

	// Zero startTime must render 00:00:00, never bogus huge uptime
	if summary := sess.StatusSummary(); !strings.Contains(summary, "Up: 00:00:00") {
		t.Errorf("expected zero startTime uptime 00:00:00, got: %s", summary)
	}

	sess.startTime = time.Now().Add(-5 * time.Second)
	// Finalize silently as on background remote disconnect
	sess.finalize(false)
	// Second finalize must be a no-op (logOnce prevents duplicate log files)
	sess.finalize(false)

	if sess.IsRunning() {
		t.Errorf("expected session running=false after finalize")
	}
	closedSummary := sess.StatusSummary()
	if !strings.Contains(closedSummary, "Closed | Shell Closed (Log Saved)") {
		t.Errorf("expected 'Closed | Shell Closed (Log Saved)' in status summary, got: %s", closedSummary)
	}

	entries, err := os.ReadDir(logDir)
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}
	if len(entries) != 1 {
		t.Errorf("expected exactly 1 saved log file (sync.Once), got %d", len(entries))
	}
}

func TestKnownHostsListAndRemove(t *testing.T) {
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	policy := NewNetPulseHostKeyPolicy(khPath)
	policy.QuietTOFU = true
	cb := policy.Callback()

	k1 := genTestSSHPubKey(t)
	k2 := genTestSSHPubKey(t)
	if err := cb("192.0.2.10:22", &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 22}, k1); err != nil {
		t.Fatalf("TOFU host1 failed: %v", err)
	}
	if err := cb("192.0.2.20:2222", &net.TCPAddr{IP: net.ParseIP("192.0.2.20"), Port: 2222}, k2); err != nil {
		t.Fatalf("TOFU host2 failed: %v", err)
	}

	entries, err := policy.ListTrustedHosts()
	if err != nil {
		t.Fatalf("ListTrustedHosts failed: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 known_hosts entries, got %d", len(entries))
	}

	removed, err := policy.RemoveTrustedHost("192.0.2.10")
	if err != nil || removed != 1 {
		t.Fatalf("RemoveTrustedHost(192.0.2.10) = (%d, %v), want (1, nil)", removed, err)
	}

	after, err := policy.ListTrustedHosts()
	if err != nil {
		t.Fatalf("ListTrustedHosts after remove failed: %v", err)
	}
	if len(after) != 1 || !strings.Contains(strings.Join(after[0].Hosts, ","), "192.0.2.20") {
		t.Fatalf("unexpected remaining known_hosts entries: %+v", after)
	}
}

func TestPrepareInteractiveShellCommands(t *testing.T) {
	ciscoCmds := prepareInteractiveShellCommands("cisco_ios", []string{"show version"})
	if len(ciscoCmds) != 3 || ciscoCmds[0] != "terminal length 0" || ciscoCmds[1] != "show version" || ciscoCmds[2] != "exit" {
		t.Errorf("unexpected Cisco shell commands: %v", ciscoCmds)
	}

	mtCmds := prepareInteractiveShellCommands("mikrotik", []string{"/system identity print"})
	if len(mtCmds) != 2 || mtCmds[1] != "quit" {
		t.Errorf("unexpected MikroTik shell commands: %v", mtCmds)
	}

	// Should not append duplicate exit if user already ended with exit
	alreadyExit := prepareInteractiveShellCommands("juniper", []string{"show version", "exit"})
	if len(alreadyExit) != 3 || alreadyExit[0] != "set cli screen-length 0" || alreadyExit[2] != "exit" {
		t.Errorf("unexpected JunOS shell commands: %v", alreadyExit)
	}
}

func TestSessionLoggerCollisionSafeAndEnvOverride(t *testing.T) {
	overrideDir := filepath.Join(t.TempDir(), "custom_logs")
	t.Setenv("NETPULSE_LOG_DIR", overrideDir)

	logger, err := NewSessionLogger("")
	if err != nil {
		t.Fatalf("NewSessionLogger with NETPULSE_LOG_DIR failed: %v", err)
	}
	if logger.BaseDir != overrideDir {
		t.Errorf("BaseDir = %q, want %q", logger.BaseDir, overrideDir)
	}

	// Two rapid writes within the same second must NOT overwrite each other
	p1, err := logger.LogSessionOutput("sw-core", "run-1", "Core", "admin", nil, nil)
	if err != nil {
		t.Fatalf("first LogSessionOutput failed: %v", err)
	}
	p2, err := logger.LogSessionOutput("sw-core", "run-2", "Core", "admin", nil, nil)
	if err != nil {
		t.Fatalf("second LogSessionOutput failed: %v", err)
	}
	if p1 == p2 {
		t.Fatalf("expected distinct collision-safe log paths, both got %q", p1)
	}
	b1, _ := os.ReadFile(p1)
	b2, _ := os.ReadFile(p2)
	if !strings.Contains(string(b1), "run-1") || !strings.Contains(string(b2), "run-2") {
		t.Errorf("log contents corrupted or overwritten across collision-safe files")
	}
}

func TestInventoryBatchNoSaveAndRemove(t *testing.T) {
	invPath := filepath.Join(t.TempDir(), "inventory.yaml")
	inv, err := NewInventoryManager(invPath)
	if err != nil {
		t.Fatalf("NewInventoryManager failed: %v", err)
	}

	inv.AddOrUpdateDeviceNoSave(&models.Device{ID: "d1", Name: "Dev1", Host: "10.0.0.1", Port: 22})
	inv.AddOrUpdateDeviceNoSave(&models.Device{ID: "d2", Name: "Dev2", Host: "10.0.0.2", Port: 22})
	if err := inv.Save(); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	reloaded, err := NewInventoryManager(invPath)
	if err != nil {
		t.Fatalf("reload inventory failed: %v", err)
	}
	if got := len(reloaded.Query(nil, nil, nil, nil, "name", true)); got != 2 {
		t.Fatalf("expected 2 saved devices, got %d", got)
	}
	if !reloaded.RemoveDevice("d1") {
		t.Errorf("expected RemoveDevice(d1) to return true")
	}
	if got := len(reloaded.Query(nil, nil, nil, nil, "name", true)); got != 1 {
		t.Fatalf("expected 1 device after remove, got %d", got)
	}
}
