package ssh

import (
	"os"
	"path/filepath"
	"testing"

	"netpulse/pkg/models"
)

func TestParseAndReadScriptCommands(t *testing.T) {
	raw := "  /system identity print \r\n\r\n  /ip address print\n  \n  /interface print  \r\n"
	cmds := ParseScriptCommands(raw)
	if len(cmds) != 3 {
		t.Fatalf("expected 3 commands, got %d: %v", len(cmds), cmds)
	}
	if cmds[0] != "/system identity print" || cmds[1] != "/ip address print" || cmds[2] != "/interface print" {
		t.Fatalf("unexpected parsed commands: %v", cmds)
	}

	tmpDir := t.TempDir()
	scriptFile := filepath.Join(tmpDir, "audit.txt")
	if err := os.WriteFile(scriptFile, []byte("show version\r\n\r\nshow ip int brief\n"), 0o600); err != nil {
		t.Fatalf("failed to write temp script: %v", err)
	}

	loaded, err := ReadScriptFromFile(scriptFile)
	if err != nil {
		t.Fatalf("ReadScriptFromFile failed: %v", err)
	}
	if len(loaded) != 2 || loaded[0] != "show version" || loaded[1] != "show ip int brief" {
		t.Fatalf("unexpected loaded commands: %v", loaded)
	}

	if _, err := ReadScriptFromFile(tmpDir); err == nil {
		t.Fatal("expected error when reading a directory")
	}
}

func makeTestFleet() []*models.Device {
	return []*models.Device{
		{ID: "dev-1", Name: "MT-Edge-01", Host: "10.0.0.1", Port: 22, DeviceType: "mikrotik", Groups: []string{"Core"}, Tags: map[string]string{"site": "HQ"}},
		{ID: "dev-2", Name: "FG-HQ-01", Host: "10.0.0.2", Port: 22, DeviceType: "fortigate", Groups: []string{"Firewall"}, Tags: map[string]string{"site": "HQ"}},
		{ID: "dev-3", Name: "FG-NAAS-01", Host: "10.0.0.3", Port: 22, DeviceType: "fortigate", Groups: []string{"NAAS"}, Tags: map[string]string{"service": "NAAS"}},
		{ID: "dev-4", Name: "Cisco-SW-01", Host: "10.0.0.4", Port: 22, DeviceType: "cisco", Groups: []string{"NAAS"}, Tags: map[string]string{"role": "access"}},
		{ID: "dev-5", Name: "MT-Branch-02", Host: "10.0.0.5", Port: 22, DeviceType: "mikrotik", Groups: []string{"Branch"}, Tags: map[string]string{"site": "West"}},
		{ID: "dev-6", Name: "Linux-Mon-01", Host: "10.0.0.6", Port: 22, DeviceType: "linux", Groups: []string{"Monitoring"}, Tags: map[string]string{"env": "prod"}},
		{ID: "dev-7", Name: "Cisco-SW-02", Host: "10.0.0.7", Port: 22, DeviceType: "cisco", Groups: []string{"Access"}, Tags: map[string]string{"role": "access"}},
		{ID: "dev-8", Name: "Ubiquiti-AP-01", Host: "10.0.0.8", Port: 22, DeviceType: "ubiquiti", Groups: []string{"Wireless"}, Tags: map[string]string{"site": "HQ"}},
		{ID: "dev-9", Name: "FG-NAAS-02", Host: "10.0.0.9", Port: 22, DeviceType: "fortigate", Groups: []string{"Branch"}, Tags: map[string]string{"customer": "NAAS"}},
		{ID: "dev-10", Name: "Linux-Jump-01", Host: "10.0.0.10", Port: 22, DeviceType: "linux", Groups: []string{"Infra"}, Tags: map[string]string{"role": "bastion"}},
	}
}

func TestSelectDevicesByExpression_NumbersAndRanges(t *testing.T) {
	fleet := makeTestFleet()

	sel, err := SelectDevicesByExpression(fleet, "1, 3, 4, 7, 10")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(sel) != 5 {
		t.Fatalf("expected 5 devices, got %d", len(sel))
	}
	wantIDs := []string{"dev-1", "dev-3", "dev-4", "dev-7", "dev-10"}
	for i, w := range wantIDs {
		if sel[i].ID != w {
			t.Fatalf("index %d: expected %s, got %s", i, w, sel[i].ID)
		}
	}

	selRange, err := SelectDevicesByExpression(fleet, "2-4, 4, 9")
	if err != nil {
		t.Fatalf("unexpected range error: %v", err)
	}
	if len(selRange) != 4 || selRange[0].ID != "dev-2" || selRange[3].ID != "dev-9" {
		t.Fatalf("unexpected range result: %v", selRange)
	}

	if _, err := SelectDevicesByExpression(fleet, "1, 99"); err == nil {
		t.Fatal("expected out-of-bounds error for index 99")
	}
}

func TestSelectDevicesByExpression_TypeAndTagFilters(t *testing.T) {
	fleet := makeTestFleet()

	// 1. All matching MikroTik
	mt, err := SelectDevicesByExpression(fleet, "mikrotik")
	if err != nil || len(mt) != 2 {
		t.Fatalf("expected 2 mikrotik devices, got %d (err=%v)", len(mt), err)
	}

	// 2. Containing both NAAS and FortiGate (excludes dev-2 HQ FortiGate and dev-4 NAAS Cisco)
	naasFG, err := SelectDevicesByExpression(fleet, "NAAS AND FortiGate")
	if err != nil || len(naasFG) != 2 {
		t.Fatalf("expected 2 NAAS+FortiGate devices, got %d (err=%v)", len(naasFG), err)
	}
	if naasFG[0].ID != "dev-3" || naasFG[1].ID != "dev-9" {
		t.Fatalf("unexpected NAAS+FortiGate devices: %s, %s", naasFG[0].ID, naasFG[1].ID)
	}

	// 3. Combined: MikroTik OR (NAAS AND FortiGate)
	combined, err := SelectDevicesByExpression(fleet, "Mikrotik, NAAS AND FortiGate")
	if err != nil || len(combined) != 4 {
		t.Fatalf("expected 4 devices (2 MT + 2 NAAS FG), got %d (err=%v)", len(combined), err)
	}

	// 4. All matching Mikrotik, or FortiGate, or containing both NAAS and FortiGate
	allThree, err := SelectDevicesByExpression(fleet, "Mikrotik OR FortiGate OR NAAS AND FortiGate")
	if err != nil || len(allThree) != 5 {
		t.Fatalf("expected 5 devices (2 MT + 3 FG), got %d (err=%v)", len(allThree), err)
	}

	// 5. Explicit tag=value and type:
	tagged, err := SelectDevicesByExpression(fleet, "tag:role=bastion")
	if err != nil || len(tagged) != 1 || tagged[0].ID != "dev-10" {
		t.Fatalf("expected dev-10 for tag:role=bastion, got %v (err=%v)", tagged, err)
	}

	// 6. All
	allDevs, err := SelectDevicesByExpression(fleet, "all")
	if err != nil || len(allDevs) != len(fleet) {
		t.Fatalf("expected %d devices for 'all', got %d (err=%v)", len(fleet), len(allDevs), err)
	}
}
