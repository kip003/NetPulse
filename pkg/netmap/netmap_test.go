package netmap

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderAndExportNetworkMap(t *testing.T) {
	devices := []Device{
		{
			IP:         "192.168.1.1",
			Hostname:   "gw.lan",
			Vendor:     "MikroTik",
			Role:       "Gateway / Router",
			RiskRating: "LOW",
			Services: []Service{
				{Port: 443, Proto: "TCP", Service: "HTTPS", Risk: "LOW"},
			},
		},
		{
			IP:         "192.168.1.50",
			Hostname:   "ws-01.lan",
			Vendor:     "Dell Inc.",
			Role:       "Windows Host",
			RiskRating: "HIGH",
			Services: []Service{
				{Port: 3389, Proto: "TCP", Service: "RDP", Risk: "HIGH"},
			},
		},
	}

	md := RenderNetworkMap(devices, "192.168.1.1", "192.168.1.0/24")
	if !strings.Contains(md, "192.168.1.0/24") || !strings.Contains(md, "3389/TCP (RDP)") || !strings.Contains(md, "High Risk:** 1") {
		t.Errorf("unexpected rendered markdown:\n%s", md)
	}

	tmpDir := t.TempDir()
	mdPath := filepath.Join(tmpDir, "sub", "netmap.md")
	if err := ExportMarkdown(devices, "192.168.1.1", "192.168.1.0/24", mdPath); err != nil {
		t.Fatalf("ExportMarkdown failed: %v", err)
	}
	if data, err := os.ReadFile(mdPath); err != nil || !strings.Contains(string(data), "gw.lan") {
		t.Errorf("exported markdown missing expected content: err=%v", err)
	}

	jsonPath := filepath.Join(tmpDir, "sub", "netmap.json")
	if err := ExportJSON(devices, "192.168.1.1", "192.168.1.0/24", jsonPath); err != nil {
		t.Fatalf("ExportJSON failed: %v", err)
	}
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("failed to read exported JSON: %v", err)
	}
	var parsed NetworkMap
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid JSON exported: %v", err)
	}
	if parsed.TotalDevices != 2 || parsed.Gateway != "192.168.1.1" || parsed.Subnet != "192.168.1.0/24" {
		t.Errorf("unexpected parsed JSON network map: %+v", parsed)
	}
}
