package ssh

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"netpulse/pkg/models"

	"gopkg.in/yaml.v3"
)

func TestValidateMasterPassword(t *testing.T) {
	invalidCases := []struct {
		name string
		pwd  string
	}{
		{"too short (7 chars)", "Ab1!xyz"},
		{"no number", "MySecureVault!@#"},
		{"no symbol", "MySecureVault123"},
		{"no letter", "1234567890!@#"},
		{"repeating chars", "aaaaaaa1!"},
		{"dictionary word password", "Password123!"},
		{"dictionary word admin", "admin2026!"},
		{"dictionary word leet", "p@ssw0rd!9"},
		{"dictionary word cisco", "Cisco123!"},
		{"dictionary word netpulse", "Netpulse1!"},
		{"dictionary word qwerty", "qwerty123!"},
	}

	for _, tc := range invalidCases {
		t.Run("Reject_"+tc.name, func(t *testing.T) {
			err := ValidateMasterPassword(tc.pwd)
			if err == nil {
				t.Errorf("Expected ValidateMasterPassword(%q) to fail, but it succeeded", tc.pwd)
			}
			if !errors.Is(err, ErrWeakMasterPassword) {
				t.Errorf("Expected ErrWeakMasterPassword, got: %v", err)
			}
		})
	}

	validCases := []struct {
		name         string
		pwd          string
		expectedTier string
	}{
		{"8 chars valid", "K9#mP2$v", "Acceptable"},
		{"12 chars strong", "K9#mP2$vL8@x", "Strong"},
		{"16 chars excellent", "K9#mP2$vL8@xQ4!z", "Excellent"},
		{"passphrase with number and symbol", "Blue$Falcon42Sky", "Excellent"},
	}

	for _, tc := range validCases {
		t.Run("Accept_"+tc.name, func(t *testing.T) {
			if err := ValidateMasterPassword(tc.pwd); err != nil {
				t.Errorf("Expected ValidateMasterPassword(%q) to succeed, got error: %v", tc.pwd, err)
			}
			label := PasswordStrengthLabel(tc.pwd)
			if !strings.Contains(label, tc.expectedTier) {
				t.Errorf("PasswordStrengthLabel(%q) = %q; want substring %q", tc.pwd, label, tc.expectedTier)
			}
		})
	}
}

func TestPasswordVaultLifecycleAndErase(t *testing.T) {
	tmpDir := t.TempDir()
	vaultFile := filepath.Join(tmpDir, "vault.enc")
	vault := NewPasswordVault(vaultFile)

	if vault.HasVault() {
		t.Fatalf("Expected HasVault() to be false before initialization")
	}

	masterPass := "Vlt#92Kx!mP4"
	initialCreds := map[string]string{
		"dev-192-168-1-1": "FortiGate#Secret99",
		"admin@10.0.0.1":  "Cisco$Core88",
	}

	// 1. Save vault
	if err := vault.SaveVault(masterPass, initialCreds); err != nil {
		t.Fatalf("SaveVault failed: %v", err)
	}
	if !vault.HasVault() {
		t.Fatalf("Expected HasVault() to be true after SaveVault")
	}
	if !vault.IsUnlocked() {
		t.Fatalf("Expected vault to be unlocked in memory after SaveVault")
	}

	// 2. Lock and verify credentials are cleared from memory
	vault.Lock()
	if vault.IsUnlocked() {
		t.Fatalf("Expected IsUnlocked() to be false after Lock()")
	}
	if _, ok := vault.GetCredential("dev-192-168-1-1", "192.168.1.1", "admin"); ok {
		t.Fatalf("Expected GetCredential to return false while vault is locked")
	}

	// 3. Wrong master password must fail
	if _, err := vault.Unlock("Wrong#Pass999!"); err == nil {
		t.Fatalf("Expected Unlock with wrong master password to fail")
	} else if !errors.Is(err, ErrInvalidMasterPass) {
		t.Fatalf("Expected ErrInvalidMasterPass, got: %v", err)
	}

	// 4. Correct master password unlocks and decrypts
	decrypted, err := vault.Unlock(masterPass)
	if err != nil {
		t.Fatalf("Unlock with valid master password failed: %v", err)
	}
	if decrypted["dev-192-168-1-1"] != "FortiGate#Secret99" {
		t.Errorf("Unexpected decrypted credential: %q", decrypted["dev-192-168-1-1"])
	}

	// 5. Add, list, and delete credentials while unlocked
	if err := vault.SetCredential("dev-172-16-0-1", "Sw!tchPass77"); err != nil {
		t.Fatalf("SetCredential failed: %v", err)
	}
	if got, ok := vault.GetCredential("dev-172-16-0-1", "172.16.0.1", "admin"); !ok || got != "Sw!tchPass77" {
		t.Errorf("GetCredential returned (%q, %v); want (\"Sw!tchPass77\", true)", got, ok)
	}

	removed, err := vault.DeleteCredential("admin@10.0.0.1")
	if err != nil || !removed {
		t.Fatalf("DeleteCredential failed: removed=%v, err=%v", removed, err)
	}

	// 6. Change master password
	newMaster := "N3w$VltKey#884"
	if err := vault.ChangeMasterPassword(masterPass, newMaster); err != nil {
		t.Fatalf("ChangeMasterPassword failed: %v", err)
	}
	vault.Lock()
	if _, err := vault.Unlock(masterPass); err == nil {
		t.Fatalf("Old master password should no longer unlock vault after password change")
	}
	if _, err := vault.Unlock(newMaster); err != nil {
		t.Fatalf("New master password failed to unlock vault: %v", err)
	}

	// 7. Lost master password recovery: EraseVault wipes saved credentials
	if err := vault.EraseVault(); err != nil {
		t.Fatalf("EraseVault failed: %v", err)
	}
	if vault.HasVault() || vault.IsUnlocked() {
		t.Fatalf("Expected vault file and unlocked state to be completely erased")
	}
}

func TestDevicePasswordNeverSerializedToYAML(t *testing.T) {
	user := "admin"
	secret := "PlaintextSecret123!"
	dev := models.Device{
		ID:       "dev-192-168-1-1",
		Name:     "Core-Switch",
		Host:     "192.168.1.1",
		Port:     22,
		Username: &user,
		Password: &secret,
	}

	out, err := yaml.Marshal(&dev)
	if err != nil {
		t.Fatalf("yaml.Marshal failed: %v", err)
	}
	if strings.Contains(string(out), secret) {
		t.Fatalf("SECURITY BUG: Device password was serialized into YAML output:\n%s", string(out))
	}
	if _, hasPwd := dev.ToDict()["password"]; hasPwd {
		t.Fatalf("SECURITY BUG: Device.ToDict() exposed plaintext password field")
	}
}

func TestExportAndImportCSVSessions(t *testing.T) {
	tmpDir := t.TempDir()
	user1 := "netadmin"
	user2 := "secops"
	secret := "NeverExportMe!99"

	devices := []*models.Device{
		{
			ID:         "dev-10-0-0-1",
			Name:       "Core-FortiGate",
			Host:       "10.0.0.1",
			Port:       2222,
			Username:   &user1,
			Password:   &secret,
			DeviceType: "fortigate",
			Groups:     []string{"firewalls", "core"},
			Tags:       map[string]string{"region": "us-central", "password": "ShouldBeStripped"},
			LegacySSH:  models.LegacySSHConfig{Enabled: false},
		},
		{
			ID:         "dev-172-16-1-10",
			Name:       "Legacy-Switch",
			Host:       "172.16.1.10",
			Port:       22,
			Username:   &user2,
			Password:   &secret,
			DeviceType: "cisco_ios",
			Groups:     []string{"switches"},
			Tags:       map[string]string{"site": "branch-01"},
			LegacySSH:  models.LegacySSHConfig{Enabled: true},
		},
	}

	imp := Importer{}

	// 1. Export WITHOUT login credentials (includeCredentials = false)
	noCredPath := filepath.Join(tmpDir, "export_no_creds.csv")
	count, err := imp.ExportCSVDevices(devices, noCredPath, false)
	if err != nil {
		t.Fatalf("ExportCSVDevices(includeCredentials=false) failed: %v", err)
	}
	if count != 2 {
		t.Errorf("expected 2 exported devices, got %d", count)
	}

	rawNoCred, err := os.ReadFile(noCredPath)
	if err != nil {
		t.Fatalf("failed reading exported CSV: %v", err)
	}
	csvNoCredStr := string(rawNoCred)
	if strings.Contains(csvNoCredStr, secret) || strings.Contains(csvNoCredStr, "ShouldBeStripped") {
		t.Fatalf("SECURITY BUG: exported CSV contained password data:\n%s", csvNoCredStr)
	}
	if strings.Contains(csvNoCredStr, "netadmin") || strings.Contains(csvNoCredStr, "secops") {
		t.Errorf("expected usernames to be stripped when includeCredentials=false, got:\n%s", csvNoCredStr)
	}

	// 2. Export WITH login credentials (includeCredentials = true, still NEVER exports passwords)
	withCredPath := filepath.Join(tmpDir, "export_with_creds.csv")
	count2, err := imp.ExportCSVDevices(devices, withCredPath, true)
	if err != nil {
		t.Fatalf("ExportCSVDevices(includeCredentials=true) failed: %v", err)
	}
	if count2 != 2 {
		t.Errorf("expected 2 exported devices, got %d", count2)
	}

	rawWithCred, err := os.ReadFile(withCredPath)
	if err != nil {
		t.Fatalf("failed reading exported CSV: %v", err)
	}
	csvWithCredStr := string(rawWithCred)
	if strings.Contains(csvWithCredStr, secret) || strings.Contains(csvWithCredStr, "ShouldBeStripped") {
		t.Fatalf("SECURITY BUG: exported CSV contained password data:\n%s", csvWithCredStr)
	}
	if !strings.Contains(csvWithCredStr, "netadmin") || !strings.Contains(csvWithCredStr, "secops") {
		t.Errorf("expected usernames 'netadmin' and 'secops' to be preserved when includeCredentials=true, got:\n%s", csvWithCredStr)
	}

	// 3. Round-trip re-import test
	reimported, warnings, err := imp.ParseCSVDevices(withCredPath, "defaultuser", "generic", 22)
	if err != nil {
		t.Fatalf("ParseCSVDevices round-trip failed: %v (warnings: %v)", err, warnings)
	}
	if len(reimported) != 2 {
		t.Fatalf("expected 2 re-imported devices, got %d", len(reimported))
	}
	if reimported[0].GetUsername() != "netadmin" || reimported[0].Port != 2222 {
		t.Errorf("unexpected re-imported device[0]: user=%q port=%d", reimported[0].GetUsername(), reimported[0].Port)
	}
	if !reimported[1].LegacySSH.Enabled || reimported[1].GetUsername() != "secops" {
		t.Errorf("unexpected re-imported device[1]: legacy=%v user=%q", reimported[1].LegacySSH.Enabled, reimported[1].GetUsername())
	}
}

func TestInteractiveImportCSVKeepOrOverwrite(t *testing.T) {
	tmpDir := t.TempDir()
	invPath := filepath.Join(tmpDir, "inventory.yaml")
	inv, err := NewInventoryManager(invPath)
	if err != nil {
		t.Fatalf("NewInventoryManager failed: %v", err)
	}

	origUser := "admin"
	origDev := &models.Device{
		ID:         "dev-192-168-1-1",
		Name:       "Original-Gateway",
		Host:       "192.168.1.1",
		Port:       22,
		Username:   &origUser,
		DeviceType: "mikrotik",
	}
	if err := inv.AddOrUpdateDevice(origDev); err != nil {
		t.Fatalf("AddOrUpdateDevice failed: %v", err)
	}

	csvPath := filepath.Join(tmpDir, "incoming.csv")
	csvContent := "id,name,ip,port,username,device_type\n" +
		"custom-id-1,New-Gateway-Name,192.168.1.1,2222,netadmin,fortigate\n" +
		"dev-192-168-1-2,Branch-Switch,192.168.1.2,22,switchadmin,cisco\n"
	if err := os.WriteFile(csvPath, []byte(csvContent), 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	// 1. Test default Keep (pressing Enter on conflict prompt)
	inputKeep := bufio.NewReader(strings.NewReader(csvPath + "\n\n"))
	InteractiveImportCSV(inv, inputKeep)

	gotOrig := inv.FindDeviceByHost("192.168.1.1")
	if gotOrig == nil || gotOrig.Name != "Original-Gateway" || gotOrig.GetUsername() != "admin" {
		t.Fatalf("expected original device for 192.168.1.1 to be kept on default Enter, got: %+v", gotOrig)
	}
	gotNew := inv.FindDeviceByHost("192.168.1.2")
	if gotNew == nil || gotNew.Name != "Branch-Switch" {
		t.Fatalf("expected new device 192.168.1.2 to be added, got: %+v", gotNew)
	}

	// 2. Test explicit 'K' (Keep) for 192.168.1.2 and 'O' (Overwrite) for 192.168.1.1
	inputOverwrite := bufio.NewReader(strings.NewReader(csvPath + "\no\nk\n"))
	InteractiveImportCSV(inv, inputOverwrite)

	gotUpdated := inv.FindDeviceByHost("192.168.1.1")
	if gotUpdated == nil || gotUpdated.Name != "New-Gateway-Name" || gotUpdated.GetUsername() != "netadmin" || gotUpdated.Port != 2222 {
		t.Fatalf("expected 192.168.1.1 to be overwritten with New-Gateway-Name, got: %+v", gotUpdated)
	}

	allDevs := inv.Query(nil, nil, nil, nil, "host", true)
	if len(allDevs) != 2 {
		t.Errorf("expected exactly 2 unique hosts in inventory after overwrite, got %d", len(allDevs))
	}
}
