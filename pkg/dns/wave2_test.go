package dns

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStripIPZone(t *testing.T) {
	if got := stripIPZone("fe80::1%en0"); got != "fe80::1" {
		t.Errorf("stripIPZone(fe80::1%%en0) = %q, want fe80::1", got)
	}
	if got := stripIPZone(" 1.1.1.1 "); got != "1.1.1.1" {
		t.Errorf("stripIPZone(1.1.1.1) = %q, want 1.1.1.1", got)
	}
}

func TestParseNetplanYAMLRespectsIndentation(t *testing.T) {
	yamlContent := `network:
  version: 2
  ethernets:
    eth0:
      addresses:
        - 192.168.10.50/24
      nameservers:
        search: [corp.local, branch.local]
        addresses:
          - 1.1.1.1
          - 9.9.9.9
      routes:
        - to: default
          via: 192.168.10.1
      extra_ips:
        - 10.99.99.99
`
	servers, search := parseNetplanYAML(yamlContent)
	if len(servers) != 2 || servers[0] != "1.1.1.1" || servers[1] != "9.9.9.9" {
		t.Fatalf("parseNetplanYAML misparsed servers (leaked sibling YAML section?): %v", servers)
	}
	if len(search) != 2 || search[0] != "corp.local" || search[1] != "branch.local" {
		t.Fatalf("parseNetplanYAML unexpected search domains: %v", search)
	}
}

func TestDNSExportCreatesParentDirs(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "nested", "dns", "report.md")
	results := []DNSResult{
		{Name: "Cloudflare", Provider: "Cloudflare", ServerIP: "1.1.1.1", Status: "OK", LatencyMS: 8.5, Answer: "93.184.216.34"},
	}
	if err := ExportMarkdownReport("example.com", "A", results, nil, outPath); err != nil {
		t.Fatalf("ExportMarkdownReport failed for nested dir: %v", err)
	}
	if _, err := os.Stat(outPath); err != nil {
		t.Fatalf("expected report at %s: %v", outPath, err)
	}
}
