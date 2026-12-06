package mtr

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMTRSessionZeroStartTimeAndRace(t *testing.T) {
	mon := NewContinuousMTRMonitor("1.1.1.1", 4.0, false)
	sess := mon.AsSession()

	// Before Run(), StartTime is zero; StatusSummary must NOT emit bogus 2562047:47:16 uptime
	summary := sess.StatusSummary()
	if !strings.Contains(summary, "Up: 00:00:00") {
		t.Errorf("expected Up: 00:00:00 for zero StartTime, got: %s", summary)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			mon.mu.Lock()
			mon.StartTime = time.Now()
			mon.mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = sess.StartTime()
			_ = sess.StatusSummary()
		}
	}()
	wg.Wait()
}

func TestFindFirstMileHopIndicesRaceSafe(t *testing.T) {
	h0 := NewHopTelemetry(0)
	h0.UpdateIP("192.168.1.1", "12:00:00")
	h1 := NewHopTelemetry(1)
	h1.UpdateIP("96.34.7.1", "12:00:00")
	hops := map[int]*HopTelemetry{0: h0, 1: h1}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			h0.UpdateIP("192.168.1.1", "12:00:01")
			h1.UpdateDNS("gw.isp.example")
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			fast, _ := FindFirstMileHopIndices(hops, "1.1.1.1")
			if !fast[0] || !fast[1] {
				t.Errorf("expected hops 0 and 1 in first-mile fast set, got: %v", fast)
			}
		}
	}()
	wg.Wait()
}

func TestMTRExportersCreateMissingParentDirs(t *testing.T) {
	nestedSnapshot := filepath.Join(t.TempDir(), "nested", "dir", "snapshot.md")
	res := &MTRResult{}
	res.Report.Hubs = []Hub{{Count: 1, Host: "1.1.1.1", Sent: 1, Last: 5.0, Avg: 5.0, Best: 5.0, Wrst: 5.0}}
	if err := ExportMarkdownReport(res, "1.1.1.1", nestedSnapshot); err != nil {
		t.Fatalf("ExportMarkdownReport failed to create nested dirs: %v", err)
	}
	if _, err := os.Stat(nestedSnapshot); err != nil {
		t.Fatalf("snapshot file missing: %v", err)
	}

	nestedCont := filepath.Join(t.TempDir(), "nested2", "dir2", "continuous.md")
	mon := NewContinuousMTRMonitor("1.1.1.1", 4.0, false)
	if err := mon.ExportContinuousMarkdown(nestedCont); err != nil {
		t.Fatalf("ExportContinuousMarkdown failed to create nested dirs: %v", err)
	}
	if _, err := os.Stat(nestedCont); err != nil {
		t.Fatalf("continuous report missing: %v", err)
	}
}
