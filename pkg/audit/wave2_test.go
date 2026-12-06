package audit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunSiteAuditDefaultsEmptyTargetAndExportCreatesParentDirs(t *testing.T) {
	res, err := RunSiteAudit("", "", true)
	if err != nil {
		t.Fatalf("RunSiteAudit demo failed: %v", err)
	}
	if res.Target != "1.1.1.1" {
		t.Errorf("AuditResult.Target = %q, want 1.1.1.1", res.Target)
	}

	outPath := filepath.Join(t.TempDir(), "nested", "audit", "report.md")
	if err := ExportSiteAuditMarkdown(res, outPath); err != nil {
		t.Fatalf("ExportSiteAuditMarkdown failed for nested dir: %v", err)
	}
	if _, err := os.Stat(outPath); err != nil {
		t.Fatalf("expected audit report at %s: %v", outPath, err)
	}
}
