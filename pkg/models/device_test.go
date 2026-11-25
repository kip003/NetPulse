package models

import (
	"reflect"
	"testing"
)

func TestLegacySSHConfigDictAndOpenSSHOptions(t *testing.T) {
	cfg := &LegacySSHConfig{}
	err := cfg.FromDict(map[string]interface{}{
		"enabled":                    true,
		"ciphers":                    []interface{}{"aes128-cbc", "3des-cbc"},
		"kex_algorithms":             []interface{}{"diffie-hellman-group14-sha1"},
		"server_host_key_algorithms": []interface{}{"ssh-rsa"},
	})
	if err != nil {
		t.Fatalf("FromDict failed: %v", err)
	}
	if !cfg.Enabled || len(cfg.Ciphers) != 2 {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	opts := cfg.GetOpenSSHOptions()
	want := []string{
		"-o", "Ciphers=aes128-cbc,3des-cbc",
		"-o", "KexAlgorithms=diffie-hellman-group14-sha1",
		"-o", "HostKeyAlgorithms=ssh-rsa",
		"-o", "PubkeyAcceptedKeyTypes=ssh-rsa",
	}
	if !reflect.DeepEqual(opts, want) {
		t.Errorf("GetOpenSSHOptions = %v, want %v", opts, want)
	}

	d := cfg.ToDict()
	if d["enabled"] != true {
		t.Errorf("ToDict enabled mismatch: %v", d["enabled"])
	}
}

func TestDeviceFromDictToDictAndMatchesFilter(t *testing.T) {
	dev := &Device{}
	err := dev.FromDict(map[string]interface{}{
		"id":          "sw-core-01",
		"name":        "Core Switch",
		"host":        "10.0.0.2",
		"port":        float64(22),
		"username":    "netadmin",
		"auth_type":   "password",
		"password":    "secret",
		"key_path":    "/tmp/id_ed25519",
		"device_type": "cisco_ios",
		"groups":      []interface{}{"switches", "core"},
		"tags":        map[string]interface{}{"site": "HQ", "tier": "access"},
		"description": "Main MDF switch",
	})
	if err != nil {
		t.Fatalf("Device.FromDict failed: %v", err)
	}
	if dev.GetUsername() != "netadmin" || dev.GetPassword() != "secret" || dev.GetKeyPath() != "/tmp/id_ed25519" {
		t.Errorf("accessor mismatch: user=%q pass=%q key=%q", dev.GetUsername(), dev.GetPassword(), dev.GetKeyPath())
	}

	dict := dev.ToDict()
	if _, hasPassword := dict["password"]; hasPassword {
		t.Errorf("Device.ToDict must never serialize plaintext password")
	}

	grp := "CORE"
	typ := "cisco_ios"
	query := "10.0.0.2"
	if !dev.MatchesFilter(&grp, map[string]string{"site": "hq"}, &typ, &query) {
		t.Errorf("expected MatchesFilter to return true")
	}

	badGrp := "firewalls"
	if dev.MatchesFilter(&badGrp, nil, nil, nil) {
		t.Errorf("expected MatchesFilter to return false for non-matching group")
	}
}

func TestSavedSessionDictAndToDevice(t *testing.T) {
	s := &SavedSession{}
	err := s.FromDict(map[string]interface{}{
		"id":          "fw-01",
		"name":        "Edge FortiGate",
		"host":        "192.168.1.1",
		"port":        22,
		"username":    "admin",
		"auth_type":   "password",
		"device_type": "fortigate",
		"groups":      []string{"firewalls"},
		"tags":        map[string]string{"env": "prod"},
	})
	if err != nil {
		t.Fatalf("SavedSession.FromDict failed: %v", err)
	}
	pw := "vault-pass"
	dev := s.ToDevice(&pw)
	if dev.Host != "192.168.1.1" || dev.GetUsername() != "admin" || dev.GetPassword() != "vault-pass" {
		t.Errorf("ToDevice mismatch: %+v", dev)
	}
	d := s.ToDict()
	if d["username"] != "admin" || d["port"] != 22 {
		t.Errorf("SavedSession.ToDict mismatch: %v", d)
	}
}
