package ssh

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"unicode"

	"golang.org/x/crypto/pbkdf2"
)

const (
	defaultIterations = 600000
	saltSize          = 16
	vaultVersion      = 1
)

var (
	ErrVaultNotFound      = errors.New("password vault does not exist")
	ErrInvalidMasterPass  = errors.New("invalid master password: authentication hash mismatch")
	ErrVaultLocked        = errors.New("password vault is currently locked")
	ErrWeakMasterPassword = errors.New("master password does not meet security policy")
)

var commonDictionaryWords = []string{
	"password", "passw0rd", "p@ssword", "p@ssw0rd",
	"admin", "administrator", "root", "netadmin", "sysadmin",
	"qwerty", "qwertyuiop", "asdfgh", "asdfghjkl", "zxcvbn",
	"welcome", "netpulse", "letmein", "monkey", "dragon",
	"master", "secret", "cisco", "fortigate", "fortinet",
	"juniper", "mikrotik", "arista", "switch", "router",
	"firewall", "network", "security", "baseball", "football",
	"shadow", "superman", "trustno1", "iloveyou", "sunshine",
	"princess", "charlie", "donald", "whatever", "freedom",
	"123456", "1234567", "12345678", "123456789", "1234567890",
	"87654321", "abcdef", "abcdefgh",
}

func getDefaultVaultPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = os.Getenv("HOME")
	}
	if home == "" {
		home = os.Getenv("USERPROFILE")
	}
	return filepath.Join(home, ".netpulse-ssh", "vault.enc")
}

// ValidateMasterPassword enforces the NetPulse SSH Vault password policy:
// - Minimum 8 characters (runes); 12+ characters encouraged
// - At least one letter
// - At least one number / digit
// - At least one symbol / special character
// - Rejects common dictionary words (even with simple appended digits/symbols) and trivial character repetition
func ValidateMasterPassword(password string) error {
	runes := []rune(password)
	if len(runes) < 8 {
		return fmt.Errorf("%w: must be at least 8 characters long (12+ characters strongly encouraged)", ErrWeakMasterPassword)
	}

	hasLetter := false
	hasNumber := false
	hasSymbol := false
	uniqueRunes := make(map[rune]bool)

	for _, r := range runes {
		uniqueRunes[unicode.ToLower(r)] = true
		switch {
		case unicode.IsDigit(r):
			hasNumber = true
		case unicode.IsLetter(r):
			hasLetter = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			hasSymbol = true
		}
	}

	if !hasLetter {
		return fmt.Errorf("%w: must contain at least one letter", ErrWeakMasterPassword)
	}
	if !hasNumber {
		return fmt.Errorf("%w: must contain at least one number (0-9)", ErrWeakMasterPassword)
	}
	if !hasSymbol {
		return fmt.Errorf("%w: must contain at least one symbol or special character (e.g. !@#$%%^&*)", ErrWeakMasterPassword)
	}
	if len(uniqueRunes) < 4 {
		return fmt.Errorf("%w: password contains too many repeating characters", ErrWeakMasterPassword)
	}

	// Extract alphabetic/alphanumeric core to detect dictionary words with simple number/symbol suffixes
	var alphaOnly strings.Builder
	var leetNormalized strings.Builder
	for _, r := range runes {
		lr := unicode.ToLower(r)
		if unicode.IsLetter(lr) {
			alphaOnly.WriteRune(lr)
			leetNormalized.WriteRune(lr)
		} else {
			switch lr {
			case '@', '4':
				leetNormalized.WriteRune('a')
			case '0':
				leetNormalized.WriteRune('o')
			case '1', '!':
				leetNormalized.WriteRune('i')
			case '3':
				leetNormalized.WriteRune('e')
			case '$', '5':
				leetNormalized.WriteRune('s')
			case '7':
				leetNormalized.WriteRune('t')
			}
		}
	}

	alphaCore := alphaOnly.String()
	leetCore := leetNormalized.String()
	lowerFull := strings.ToLower(password)

	for _, word := range commonDictionaryWords {
		if alphaCore == word || leetCore == word || strings.Trim(lowerFull, "0123456789!@#$%^&*()-_=+[]{}|;:'\",.<>?/~`") == word {
			return fmt.Errorf("%w: password is based on a common dictionary word (%q); use an unpredictable phrase or combination", ErrWeakMasterPassword, word)
		}
	}

	return nil
}

// PasswordStrengthLabel returns a human-readable strength assessment for a candidate master password.
func PasswordStrengthLabel(password string) string {
	if err := ValidateMasterPassword(password); err != nil {
		return "Weak / Policy Violation"
	}
	n := len([]rune(password))
	switch {
	case n >= 16:
		return "Excellent (16+ chars, high entropy)"
	case n >= 12:
		return "Strong (12-15 chars)"
	default:
		return "Acceptable (8-11 chars — 12+ chars encouraged for stronger protection)"
	}
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

type VaultData struct {
	Version    int    `json:"version"`
	KDF        string `json:"kdf"`
	Salt       string `json:"salt"`
	Iterations int    `json:"iterations"`
	KeyHash    string `json:"key_hash,omitempty"`
	Payload    string `json:"payload"`
}

type PasswordVault struct {
	mu             sync.RWMutex
	vaultPath      string
	unlocked       bool
	gen            uint64
	masterPassword []byte
	creds          map[string]string
}

func NewPasswordVault(vaultPath ...string) *PasswordVault {
	p := getDefaultVaultPath()
	if len(vaultPath) > 0 && vaultPath[0] != "" {
		p = vaultPath[0]
	}
	return &PasswordVault{
		vaultPath: p,
		creds:     make(map[string]string),
	}
}

func (v *PasswordVault) VaultPath() string {
	return v.vaultPath
}

func (v *PasswordVault) HasVault() bool {
	_, err := os.Stat(v.vaultPath)
	return err == nil
}

func (v *PasswordVault) IsUnlocked() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.unlocked
}

// Lock wipes the in-memory master password bytes and decrypted credentials from memory.
func (v *PasswordVault) Lock() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.gen++
	v.unlocked = false
	zeroBytes(v.masterPassword)
	v.masterPassword = nil
	for k := range v.creds {
		delete(v.creds, k)
	}
	v.creds = make(map[string]string)
}

// EraseVault permanently deletes the encrypted vault file and clears all saved credentials.
// This is required when the user has lost/forgotten the master password and wishes to reset.
func (v *PasswordVault) EraseVault() error {
	v.Lock()
	v.mu.Lock()
	defer v.mu.Unlock()

	if _, err := os.Stat(v.vaultPath); os.IsNotExist(err) {
		return nil
	}
	return os.Remove(v.vaultPath)
}

// deriveKeys derives a 32-byte AES-256 encryption key and a 32-byte verification hash
// using PBKDF2-HMAC-SHA256. Note that the first 32 bytes of PBKDF2(64) are identical
// to PBKDF2(32), preserving full backward compatibility.
func (v *PasswordVault) deriveKeys(password string, salt []byte, iterations int) (encKey []byte, verifyHash []byte) {
	dk := pbkdf2.Key([]byte(password), salt, iterations, 64, sha256.New)
	encKey = make([]byte, 32)
	copy(encKey, dk[:32])
	sum := sha256.Sum256(dk[32:64])
	verifyHash = sum[:]
	zeroBytes(dk)
	return encKey, verifyHash
}

// Unlock verifies the master password against the PBKDF2 key verification hash and decrypts
// the AES-256-GCM vault payload, caching the unlocked credentials in session memory.
func (v *PasswordVault) Unlock(masterPassword string) (map[string]string, error) {
	if !v.HasVault() {
		return nil, ErrVaultNotFound
	}

	v.mu.RLock()
	startGen := v.gen
	v.mu.RUnlock()

	data, err := os.ReadFile(v.vaultPath)
	if err != nil {
		return nil, err
	}

	var vault VaultData
	if err := json.Unmarshal(data, &vault); err != nil {
		return nil, fmt.Errorf("corrupted vault file: %w", err)
	}
	if vault.Version != 0 && vault.Version != vaultVersion {
		return nil, fmt.Errorf("unsupported vault version: %d", vault.Version)
	}
	if vault.KDF != "" && vault.KDF != "PBKDF2-HMAC-SHA256" {
		return nil, fmt.Errorf("unsupported vault KDF: %q", vault.KDF)
	}

	salt, err := base64.StdEncoding.DecodeString(vault.Salt)
	if err != nil || len(salt) == 0 {
		return nil, errors.New("corrupted vault salt")
	}

	rawCipher, err := base64.StdEncoding.DecodeString(vault.Payload)
	if err != nil {
		return nil, errors.New("corrupted vault payload")
	}

	iters := vault.Iterations
	if iters <= 0 {
		iters = defaultIterations
	}

	encKey, verifyHash := v.deriveKeys(masterPassword, salt, iters)
	defer zeroBytes(encKey)

	// If the vault stores an explicit key verification hash, verify it in constant time
	if vault.KeyHash != "" {
		expectedHash, errDec := base64.StdEncoding.DecodeString(vault.KeyHash)
		if errDec != nil || subtle.ConstantTimeCompare(verifyHash, expectedHash) != 1 {
			return nil, ErrInvalidMasterPass
		}
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(rawCipher) < nonceSize {
		return nil, errors.New("malformed vault ciphertext")
	}

	nonce, ciphertext := rawCipher[:nonceSize], rawCipher[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, ErrInvalidMasterPass
	}
	defer zeroBytes(plaintext)

	var creds map[string]string
	if err := json.Unmarshal(plaintext, &creds); err != nil {
		return nil, err
	}
	if creds == nil {
		creds = make(map[string]string)
	}

	// Cache unlocked state in memory for current session unless Lock/EraseVault raced during KDF
	v.mu.Lock()
	if v.gen != startGen {
		v.mu.Unlock()
		return nil, errors.New("vault state changed during unlock; please retry")
	}
	v.unlocked = true
	zeroBytes(v.masterPassword)
	v.masterPassword = append([]byte(nil), []byte(masterPassword)...)
	v.creds = make(map[string]string, len(creds))
	for k, val := range creds {
		v.creds[k] = val
	}
	v.mu.Unlock()

	return creds, nil
}

// SaveVault validates the master password policy, derives fresh keys with a new random 16-byte salt,
// encrypts the credentials with AES-256-GCM using a new 12-byte random nonce, and writes atomically with 0600 permissions.
func (v *PasswordVault) SaveVault(masterPassword string, creds map[string]string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.saveVaultLocked(masterPassword, creds)
}

func (v *PasswordVault) saveVaultLocked(masterPassword string, creds map[string]string) error {
	if err := ValidateMasterPassword(masterPassword); err != nil {
		return err
	}

	if creds == nil {
		creds = make(map[string]string)
	}

	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}

	plaintext, err := json.Marshal(creds)
	if err != nil {
		return err
	}
	defer zeroBytes(plaintext)

	encKey, verifyHash := v.deriveKeys(masterPassword, salt, defaultIterations)
	defer zeroBytes(encKey)

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}

	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)

	vault := VaultData{
		Version:    vaultVersion,
		KDF:        "PBKDF2-HMAC-SHA256",
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Iterations: defaultIterations,
		KeyHash:    base64.StdEncoding.EncodeToString(verifyHash),
		Payload:    base64.StdEncoding.EncodeToString(ciphertext),
	}

	outBytes, err := json.MarshalIndent(vault, "", "  ")
	if err != nil {
		return err
	}

	dir := filepath.Dir(v.vaultPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o700)

	tmpFile, err := os.CreateTemp(dir, ".vault.tmp.*")
	if err != nil {
		return err
	}
	tempPath := tmpFile.Name()
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tempPath)
		return err
	}
	if _, err := tmpFile.Write(outBytes); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tempPath)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	if err := os.Rename(tempPath, v.vaultPath); err != nil {
		_ = os.Remove(tempPath)
		return err
	}

	// Update in-memory session cache
	v.unlocked = true
	zeroBytes(v.masterPassword)
	v.masterPassword = append([]byte(nil), []byte(masterPassword)...)
	v.creds = make(map[string]string, len(creds))
	for k, val := range creds {
		v.creds[k] = val
	}

	return nil
}

// GetCredential retrieves a saved password from the unlocked vault by device ID, user@host, or host.
func (v *PasswordVault) GetCredential(deviceID, host, username string) (string, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if !v.unlocked {
		return "", false
	}

	candidates := []string{}
	if deviceID != "" {
		candidates = append(candidates, deviceID)
	}
	if username != "" && host != "" {
		candidates = append(candidates, fmt.Sprintf("%s@%s", username, host))
	}
	if host != "" {
		candidates = append(candidates, host)
	}

	for _, key := range candidates {
		if pwd, ok := v.creds[key]; ok && pwd != "" {
			return pwd, true
		}
	}
	return "", false
}

// SetCredential stores or updates a credential in the unlocked vault and persists it atomically.
func (v *PasswordVault) SetCredential(key, password string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.unlocked || len(v.masterPassword) == 0 {
		return ErrVaultLocked
	}
	updated := make(map[string]string, len(v.creds)+1)
	for k, val := range v.creds {
		updated[k] = val
	}
	updated[key] = password
	return v.saveVaultLocked(string(v.masterPassword), updated)
}

// DeleteCredential removes a credential key from the unlocked vault and persists the change atomically.
func (v *PasswordVault) DeleteCredential(key string) (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.unlocked || len(v.masterPassword) == 0 {
		return false, ErrVaultLocked
	}
	if _, exists := v.creds[key]; !exists {
		return false, nil
	}
	updated := make(map[string]string, len(v.creds))
	for k, val := range v.creds {
		if k != key {
			updated[k] = val
		}
	}
	if err := v.saveVaultLocked(string(v.masterPassword), updated); err != nil {
		return false, err
	}
	return true, nil
}

// ListCredentialKeys returns a sorted list of all credential identifiers stored in the unlocked vault.
func (v *PasswordVault) ListCredentialKeys() []string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if !v.unlocked {
		return nil
	}
	keys := make([]string, 0, len(v.creds))
	for k := range v.creds {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ChangeMasterPasswordUnlocked re-encrypts an already-unlocked vault with a new master password,
// avoiding redundant PBKDF2 unlock derivations when the current password was already verified.
func (v *PasswordVault) ChangeMasterPasswordUnlocked(newPassword string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.unlocked {
		return ErrVaultLocked
	}
	credsCopy := make(map[string]string, len(v.creds))
	for k, val := range v.creds {
		credsCopy[k] = val
	}
	return v.saveVaultLocked(newPassword, credsCopy)
}

// ChangeMasterPassword verifies the current master password, validates the new master password policy,
// and re-encrypts the vault with a fresh random salt and nonce.
func (v *PasswordVault) ChangeMasterPassword(currentPassword, newPassword string) error {
	if err := ValidateMasterPassword(newPassword); err != nil {
		return err
	}
	creds, err := v.Unlock(currentPassword)
	if err != nil {
		return err
	}
	return v.SaveVault(newPassword, creds)
}
