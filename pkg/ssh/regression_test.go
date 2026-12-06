package ssh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"netpulse/pkg/models"

	gossh "golang.org/x/crypto/ssh"
)

func genTestSSHPubKey(t *testing.T) gossh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ed25519 key: %v", err)
	}
	sshPub, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("failed to convert ssh pub key: %v", err)
	}
	return sshPub
}

func TestTOFUHostKeyPolicyAcceptAndRejectMismatch(t *testing.T) {
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	policy := NewNetPulseHostKeyPolicy(khPath)
	cb := policy.Callback()

	key1 := genTestSSHPubKey(t)
	key2 := genTestSSHPubKey(t)
	remote := &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 22}

	// 1. First connection: TOFU records host key and accepts
	if err := cb("192.0.2.10:22", remote, key1); err != nil {
		t.Fatalf("first TOFU connection should succeed, got: %v", err)
	}
	info, err := os.Stat(khPath)
	if err != nil {
		t.Fatalf("known_hosts not created: %v", err)
	}
	if info.Size() == 0 {
		t.Fatalf("known_hosts file is empty after TOFU")
	}

	// 2. Subsequent connection with same key: succeeds
	if err := cb("192.0.2.10:22", remote, key1); err != nil {
		t.Fatalf("repeat connection with matching key should succeed, got: %v", err)
	}

	// 3. Connection with changed key (MITM): MUST fail with clear mismatch error
	err = cb("192.0.2.10:22", remote, key2)
	if err == nil {
		t.Fatal("expected MITM host key mismatch error, got nil")
	}
	if !strings.Contains(strings.ToUpper(err.Error()), "HOST KEY") {
		t.Errorf("expected descriptive host key mismatch error, got: %v", err)
	}
}

func TestRequiresInteractiveShellVendorCoverage(t *testing.T) {
	interactive := []string{"cisco_ios", "cisco", "fortigate", "fortiswitch", "mikrotik", "routeros", "juniper", "junos", "arista", "paloalto"}
	for _, dt := range interactive {
		if !requiresInteractiveShell(dt) {
			t.Errorf("requiresInteractiveShell(%q) = false, want true", dt)
		}
	}
	nonInteractive := []string{"linux", "generic", "ubuntu", ""}
	for _, dt := range nonInteractive {
		if requiresInteractiveShell(dt) {
			t.Errorf("requiresInteractiveShell(%q) = true, want false", dt)
		}
	}
}

func TestCSVImportWithUTF8BOM(t *testing.T) {
	csvPath := filepath.Join(t.TempDir(), "bom_devices.csv")
	// Prepend UTF-8 BOM EF BB BF directly before first header column "host"
	raw := append([]byte{0xef, 0xbb, 0xbf}, []byte("host,name,port,username,device_type\r\n10.1.2.3,CoreSwitch,22,admin,cisco_ios\r\n")...)
	if err := os.WriteFile(csvPath, raw, 0o600); err != nil {
		t.Fatalf("failed to write test CSV: %v", err)
	}

	imp := &Importer{}
	items, _, err := imp.ParseCSV(csvPath, "root", "linux", 22, false)
	if err != nil {
		t.Fatalf("ParseCSV failed on UTF-8 BOM CSV: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("expected 1 imported device, got %d", len(items))
	}
	dev, ok := items[0].(*models.Device)
	if !ok {
		t.Fatalf("expected *models.Device, got %T", items[0])
	}
	if dev.Host != "10.1.2.3" || dev.Name != "CoreSwitch" || dev.DeviceType != "cisco_ios" {
		t.Errorf("unexpected imported device: %+v", dev)
	}
}

func TestInventoryLoadCorruptYAMLReturnsErrorAndPreservesFile(t *testing.T) {
	invPath := filepath.Join(t.TempDir(), "inventory.yaml")
	corruptContent := "devices:\n  - id: broken\n    host: [unclosed_yaml\n"
	if err := os.WriteFile(invPath, []byte(corruptContent), 0o600); err != nil {
		t.Fatalf("write corrupt yaml: %v", err)
	}

	if _, err := NewInventoryManager(invPath); err == nil {
		t.Fatal("expected NewInventoryManager to return YAML parse error on corrupt file")
	}

	// Original corrupt file must NOT be wiped or overwritten
	after, err := os.ReadFile(invPath)
	if err != nil {
		t.Fatalf("failed to re-read corrupt yaml: %v", err)
	}
	if string(after) != corruptContent {
		t.Errorf("corrupt inventory file was unexpectedly altered")
	}
}

func TestSessionOutputRouterRaceAndDetachSuppression(t *testing.T) {
	var fg bytes.Buffer
	router := newSessionOutputRouter(&fg)

	var wg sync.WaitGroup
	wg.Add(3)

	// Writer 1 (simulates SSH stdout)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_, _ = router.Write([]byte("stdout-line\n"))
		}
	}()
	// Writer 2 (simulates SSH stderr)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_, _ = router.Write([]byte("stderr-line\n"))
		}
	}()
	// Toggler (simulates rapid pin/resume)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			router.SetAttached(i%2 == 0)
			_ = router.Snapshot()
		}
	}()
	wg.Wait()

	// Now explicitly detach and confirm foreground writer receives ZERO new bytes while buffer captures them
	router.SetAttached(false)
	fgLenBefore := fg.Len()
	_, _ = router.Write([]byte("DETACHED_SECRET_OUTPUT"))
	if fg.Len() != fgLenBefore {
		t.Errorf("foreground writer received bytes while detached: before=%d after=%d", fgLenBefore, fg.Len())
	}
	if !strings.Contains(router.Snapshot(), "DETACHED_SECRET_OUTPUT") {
		t.Errorf("router log buffer missed detached output")
	}
}

func TestSessionLoggerRedactsExpandedSecrets(t *testing.T) {
	logger, err := NewSessionLogger(t.TempDir())
	if err != nil {
		t.Fatalf("NewSessionLogger failed: %v", err)
	}

	raw := strings.Join([]string{
		"username netadmin privilege 15 secret 5 $1$abc$XYZ123456",
		"enable secret 9 $9$SuperSecretHash",
		"tacacs-server host 10.0.0.5 key 7 0822455D0A16",
		"ip ospf message-digest-key 1 md5 7 045802150C2E",
		"neighbor 192.0.2.1 password bgp-secret-pass",
		"/user add name=ops password=mikrotik-clear-pass group=full",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA12345\n-----END RSA PRIVATE KEY-----",
	}, "\n")

	cleaned := logger.CleanPrintableText(raw)
	leakedTokens := []string{
		"$1$abc$XYZ123456",
		"$9$SuperSecretHash",
		"0822455D0A16",
		"045802150C2E",
		"bgp-secret-pass",
		"mikrotik-clear-pass",
		"MIIEpAIBAAKCAQEA12345",
	}
	for _, secret := range leakedTokens {
		if strings.Contains(cleaned, secret) {
			t.Errorf("secret %q leaked into cleaned session log:\n%s", secret, cleaned)
		}
	}
}

func TestDeviceMatchesTermPrefixes(t *testing.T) {
	dev := models.Device{
		ID:         "sw-core-01",
		Name:       "MDF Core Switch",
		Host:       "10.10.0.2",
		DeviceType: "cisco_ios",
		Groups:     []string{"switches"},
		Tags:       map[string]string{"site": "hq"},
	}

	matchCases := []string{
		"host:10.10.0.2",
		"name:mdf core",
		"id:sw-core-01",
		"group:switches",
		"type:cisco_ios",
		"tag:site=hq",
	}
	for _, term := range matchCases {
		if !deviceMatchesTerm(&dev, term) {
			t.Errorf("deviceMatchesTerm(dev, %q) = false, want true", term)
		}
	}
	if deviceMatchesTerm(&dev, "host:192.168.1.1") {
		t.Errorf("non-matching host: prefix should return false")
	}
}

func TestVaultChangeMasterPasswordUnlocked(t *testing.T) {
	vaultPath := filepath.Join(t.TempDir(), "vault.enc")
	vm := NewPasswordVault(vaultPath)

	if err := vm.SaveVault("InitialPass!123", map[string]string{"dev-1": "switch-secret"}); err != nil {
		t.Fatalf("SaveVault failed: %v", err)
	}
	if err := vm.ChangeMasterPasswordUnlocked("RotatedPass!456"); err != nil {
		t.Fatalf("ChangeMasterPasswordUnlocked failed: %v", err)
	}
	vm.Lock()

	if _, err := vm.Unlock("InitialPass!123"); err == nil {
		t.Fatal("old password should fail after master password rotation")
	}
	if _, err := vm.Unlock("RotatedPass!456"); err != nil {
		t.Fatalf("new password should unlock rotated vault: %v", err)
	}
	got, ok := vm.GetCredential("dev-1", "", "")
	if !ok || got != "switch-secret" {
		t.Errorf("credential mismatch after rotation: ok=%v got=%q", ok, got)
	}
	vm.Lock()
}
