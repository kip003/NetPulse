package mtr

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"netpulse/pkg/session"
)

func TestExportMarkdownReportStripsANSI(t *testing.T) {
	res := &MTRResult{}
	res.Report.Hubs = []Hub{
		{
			Count:   1,
			Host:    "192.168.1.1",
			LossPct: 0.0,
			Sent:    3,
			Last:    1.2,
			Avg:     1.5,
			Best:    1.0,
			Wrst:    2.1,
			StDev:   0.3,
		},
		{
			Count:   2,
			Host:    "1.1.1.1",
			LossPct: 25.0,
			Sent:    4,
			Last:    42.0,
			Avg:     40.0,
			Best:    35.0,
			Wrst:    50.0,
			StDev:   4.2,
		},
	}

	outPath := filepath.Join(t.TempDir(), "mtr_report.md")
	if err := ExportMarkdownReport(res, "1.1.1.1", outPath); err != nil {
		t.Fatalf("ExportMarkdownReport failed: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read exported report: %v", err)
	}
	if strings.Contains(string(raw), "\x1b[") {
		t.Errorf("exported Markdown report must not contain raw ANSI escape sequences:\n%s", string(raw))
	}
}

func TestExportContinuousMarkdownZeroReplyMinMs(t *testing.T) {
	mon := NewContinuousMTRMonitor("1.1.1.1", 1.0, false)
	hop := NewHopTelemetry(0)
	hop.UpdateIP("192.168.1.1", "12:00:00")
	hop.RecordProbeSent()
	mon.Hops[0] = hop

	outPath := filepath.Join(t.TempDir(), "continuous_zero_reply.md")
	if err := mon.ExportContinuousMarkdown(outPath); err != nil {
		t.Fatalf("ExportContinuousMarkdown failed: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read exported report: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "e+308") || strings.Contains(text, "179769") {
		t.Errorf("MinMs leaked math.MaxFloat64 into Markdown export:\n%s", text)
	}
	if !strings.Contains(text, "N/A") {
		t.Errorf("expected N/A for zero-reply hop MinMs in Markdown export:\n%s", text)
	}
}

func TestContinuousMTRConcurrentAccessRace(t *testing.T) {
	mon := NewContinuousMTRMonitor("1.1.1.1", 0.5, false)
	hop := NewHopTelemetry(0)
	mon.mu.Lock()
	mon.Hops[0] = hop
	mon.mu.Unlock()

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			hop.UpdateIP("192.168.1.1", "12:00:00")
			hop.RecordProbeSent()
			hop.RecordProbeReply(12.5+float64(i%5), "12:00:01", 25.0, 2.0, 3)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_ = mon.RenderDashboard()
			_ = mon.ID()
		}
	}()
	go func() {
		defer wg.Done()
		sess := mon.AsSession()
		for i := 0; i < 100; i++ {
			_ = sess.StatusSummary()
			_ = sess.IsRunning()
		}
	}()
	wg.Wait()
}

func TestStopAllWithRealMTRSessionNoDeadlock(t *testing.T) {
	mon := NewContinuousMTRMonitor("1.1.1.1", 0.05, false)
	mon.NonInteractive = true
	mon.mu.Lock()
	mon.Running = true
	mon.mu.Unlock()

	// Pin into DefaultManager — mon.Stop() calls session.Unregister(m.ID()), exercising the exact exit deadlock path
	mon.Pin()

	done := make(chan error, 1)
	go func() {
		done <- session.DefaultManager.StopAll()
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("DefaultManager.StopAll returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DefaultManager.StopAll deadlocked with real pinned MTRSession")
	}

	if mon.IsRunning() {
		t.Errorf("expected monitor to be stopped after StopAll")
	}
}
