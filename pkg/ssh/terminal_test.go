package ssh

import (
	"testing"
	"time"
)

func TestWaitForStdinReadyTimeout(t *testing.T) {
	// In an automated test environment without keyboard input,
	// waitForStdinReady(10) must return false within reasonable timeout and not hang.
	start := time.Now()
	ready := waitForStdinReady(10)
	elapsed := time.Since(start)

	if ready {
		t.Logf("Note: stdin reported ready in test environment")
	}

	if elapsed > 500*time.Millisecond {
		t.Errorf("waitForStdinReady(10) took too long: %v (expected ~10ms)", elapsed)
	}
}

func TestDrainStdinNoBlock(t *testing.T) {
	// drainStdin must execute without blocking or hanging even when no input is pending
	done := make(chan struct{})
	go func() {
		drainStdin()
		close(done)
	}()

	select {
	case <-done:
		// Success
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("drainStdin hung or took too long to return")
	}
}
