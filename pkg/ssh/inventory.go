package ssh

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"netpulse/pkg/models"

	"gopkg.in/yaml.v3"
)

func getDefaultCanonicalPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = os.Getenv("HOME")
	}
	if home == "" {
		home = os.Getenv("USERPROFILE")
	}
	return filepath.Join(home, ".netpulse-ssh", "inventory.yaml")
}

type inventoryFilePayload struct {
	Version         string                 `yaml:"version"`
	DefaultUsername string                 `yaml:"default_username"`
	SharedUsernames []string               `yaml:"shared_usernames"`
	Sessions        []*models.SavedSession `yaml:"sessions"`
	Devices         []*models.Device       `yaml:"devices"`
}

type InventoryManager struct {
	mu              sync.RWMutex
	filePath        string
	defaultUsername string
	knownUsernames  []string
	devices         []*models.Device
	sessions        []*models.SavedSession
}

func NewInventoryManager(filePath string) (*InventoryManager, error) {
	inv := &InventoryManager{
		defaultUsername: "admin",
		knownUsernames:  []string{"admin", "root", "netadmin"},
		devices:         make([]*models.Device, 0),
		sessions:        make([]*models.SavedSession, 0),
	}
	if filePath != "" {
		inv.filePath = filePath
	} else {
		inv.filePath = inv.discoverFilePath()
	}
	if err := inv.Load(); err != nil {
		return nil, err
	}
	return inv, nil
}

func (inv *InventoryManager) discoverFilePath() string {
	// 1. Environment variable override
	if envPath := os.Getenv("NETPULSE_INVENTORY"); envPath != "" {
		return envPath
	}

	canonicalPath := getDefaultCanonicalPath()

	// 2. Canonical user profile directory: ~/.netpulse-ssh/inventory.yaml
	if _, err := os.Stat(canonicalPath); err == nil {
		return canonicalPath
	}

	// 3. Fallback to local files only if they exist in working directory
	for _, p := range []string{"inventory.yaml", "devices.yaml"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}

	// 4. Default to canonical path and ensure directory exists with 0700
	defaultDir := filepath.Dir(canonicalPath)
	_ = os.MkdirAll(defaultDir, 0o700)
	_ = os.Chmod(defaultDir, 0o700)
	return canonicalPath
}

func (inv *InventoryManager) Load() error {
	inv.mu.Lock()
	defer inv.mu.Unlock()

	if _, err := os.Stat(inv.filePath); os.IsNotExist(err) {
		inv.devices = make([]*models.Device, 0)
		inv.sessions = make([]*models.SavedSession, 0)
		inv.knownUsernames = []string{"admin", "root", "netadmin"}
		inv.defaultUsername = "admin"
		return nil
	}

	data, err := os.ReadFile(inv.filePath)
	if err != nil {
		return err
	}

	var payload inventoryFilePayload
	if err := yaml.Unmarshal(data, &payload); err != nil {
		return fmt.Errorf("failed to parse inventory YAML %q (file preserved, refusing to overwrite): %w", inv.filePath, err)
	}

	if payload.DefaultUsername != "" {
		inv.defaultUsername = payload.DefaultUsername
	}
	if len(payload.SharedUsernames) > 0 {
		inv.knownUsernames = payload.SharedUsernames
	}
	if payload.Devices != nil {
		inv.devices = payload.Devices
	} else {
		inv.devices = make([]*models.Device, 0)
	}
	if payload.Sessions != nil {
		inv.sessions = payload.Sessions
	} else {
		inv.sessions = make([]*models.SavedSession, 0)
	}

	// Sync any usernames found in devices/sessions into knownUsernames
	knownSet := make(map[string]bool)
	for _, u := range inv.knownUsernames {
		knownSet[u] = true
	}
	for _, d := range inv.devices {
		if u := d.GetUsername(); u != "" && !knownSet[u] {
			inv.knownUsernames = append(inv.knownUsernames, u)
			knownSet[u] = true
		}
	}
	for _, s := range inv.sessions {
		if s.Username != "" && !knownSet[s.Username] {
			inv.knownUsernames = append(inv.knownUsernames, s.Username)
			knownSet[s.Username] = true
		}
	}

	return nil
}

func (inv *InventoryManager) Save() error {
	inv.mu.Lock()
	defer inv.mu.Unlock()

	dir := filepath.Dir(inv.filePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o700)

	// Deduplicate and sort shared usernames
	userMap := make(map[string]bool)
	for _, u := range inv.knownUsernames {
		if u != "" {
			userMap[u] = true
		}
	}
	sortedUsers := make([]string, 0, len(userMap))
	for u := range userMap {
		sortedUsers = append(sortedUsers, u)
	}
	sort.Strings(sortedUsers)

	payload := inventoryFilePayload{
		Version:         "1.0",
		DefaultUsername: inv.defaultUsername,
		SharedUsernames: sortedUsers,
		Sessions:        inv.sessions,
		Devices:         inv.devices,
	}

	outData, err := yaml.Marshal(&payload)
	if err != nil {
		return err
	}

	// Preserve a backup copy of the existing non-empty inventory before atomic replacement
	if existing, readErr := os.ReadFile(inv.filePath); readErr == nil && len(existing) > 0 {
		_ = os.WriteFile(inv.filePath+".bak", existing, 0o600)
	}

	tmpFile, err := os.CreateTemp(dir, ".inventory.tmp.*")
	if err != nil {
		return err
	}
	tempPath := tmpFile.Name()
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tempPath)
		return err
	}
	if _, err := tmpFile.Write(outData); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tempPath)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tempPath)
		return err
	}

	if err := os.Rename(tempPath, inv.filePath); err != nil {
		_ = os.Remove(tempPath)
		return err
	}

	return nil
}

func (inv *InventoryManager) addSharedUsernameLocked(username string) {
	if username == "" {
		return
	}
	for _, u := range inv.knownUsernames {
		if u == username {
			return
		}
	}
	inv.knownUsernames = append(inv.knownUsernames, username)
}

func (inv *InventoryManager) AddSharedUsername(username string) error {
	if username == "" {
		return nil
	}
	inv.mu.Lock()
	for _, u := range inv.knownUsernames {
		if u == username {
			inv.mu.Unlock()
			return nil
		}
	}
	inv.knownUsernames = append(inv.knownUsernames, username)
	inv.mu.Unlock()
	return inv.Save()
}

func (inv *InventoryManager) GetDevice(identifier string) *models.Device {
	inv.mu.RLock()
	defer inv.mu.RUnlock()

	cleanInput := strings.TrimSpace(identifier)
	if cleanInput == "" {
		return nil
	}

	normInputDashes := strings.ReplaceAll(strings.ToLower(cleanInput), ".", "-")
	normInputDots := strings.ReplaceAll(strings.ToLower(cleanInput), "-", ".")

	// 1. Direct match on ID, Name, Host IP, or Host:Port
	for _, d := range inv.devices {
		if strings.EqualFold(d.ID, cleanInput) ||
			strings.EqualFold(d.Name, cleanInput) ||
			strings.EqualFold(d.Host, cleanInput) ||
			strings.EqualFold(fmt.Sprintf("%s:%d", d.Host, d.Port), cleanInput) {
			return d
		}
	}

	// 2. Flexible normalization match (e.g. dev-192.168.80.3 vs dev-192-168-80-3, or 192.168.80.3)
	for _, d := range inv.devices {
		normID := strings.ToLower(d.ID)
		normHost := strings.ToLower(d.Host)
		normName := strings.ToLower(d.Name)

		if strings.ReplaceAll(normID, ".", "-") == normInputDashes ||
			strings.ReplaceAll(normID, "-", ".") == normInputDots ||
			strings.ReplaceAll(normHost, ".", "-") == normInputDashes ||
			strings.TrimPrefix(normID, "dev-") == normInputDashes ||
			strings.TrimPrefix(normID, "dev-") == strings.ReplaceAll(normInputDots, ".", "-") ||
			strings.EqualFold(normName, cleanInput) {
			return d
		}
	}

	// 3. Check sessions as fallback
	for _, s := range inv.sessions {
		if strings.EqualFold(s.ID, cleanInput) ||
			strings.EqualFold(s.Name, cleanInput) ||
			strings.EqualFold(s.Host, cleanInput) {
			return s.ToDevice(nil)
		}
		normSID := strings.ToLower(s.ID)
		if strings.ReplaceAll(normSID, ".", "-") == normInputDashes ||
			strings.ReplaceAll(normSID, "-", ".") == normInputDots {
			return s.ToDevice(nil)
		}
	}
	return nil
}

func (inv *InventoryManager) GetSession(identifier string) *models.SavedSession {
	inv.mu.RLock()
	defer inv.mu.RUnlock()

	for _, s := range inv.sessions {
		if strings.EqualFold(s.ID, identifier) || strings.EqualFold(s.Name, identifier) {
			return s
		}
	}
	return nil
}

func (inv *InventoryManager) AddOrUpdateSession(session *models.SavedSession) error {
	if session == nil {
		return nil
	}

	inv.mu.Lock()
	if session.Username != "" {
		inv.addSharedUsernameLocked(session.Username)
	}
	found := false
	for i, s := range inv.sessions {
		if s.ID == session.ID {
			inv.sessions[i] = session
			found = true
			break
		}
	}
	if !found {
		inv.sessions = append(inv.sessions, session)
	}
	inv.mu.Unlock()

	return inv.Save()
}

func (inv *InventoryManager) RemoveSession(identifier string) bool {
	inv.mu.Lock()
	initialLen := len(inv.sessions)
	filtered := make([]*models.SavedSession, 0, initialLen)
	for _, s := range inv.sessions {
		if !strings.EqualFold(s.ID, identifier) {
			filtered = append(filtered, s)
		}
	}
	inv.sessions = filtered
	inv.mu.Unlock()

	if len(filtered) < initialLen {
		_ = inv.Save()
		return true
	}
	return false
}

// FindDeviceByHost returns the existing Device (or SavedSession converted to Device)
// matching the given host/IP address, or nil if no entry exists with that IP.
func (inv *InventoryManager) FindDeviceByHost(host string) *models.Device {
	inv.mu.RLock()
	defer inv.mu.RUnlock()

	cleanHost := strings.TrimSpace(host)
	if cleanHost == "" {
		return nil
	}

	for _, d := range inv.devices {
		if strings.EqualFold(strings.TrimSpace(d.Host), cleanHost) {
			return d
		}
	}
	for _, s := range inv.sessions {
		if strings.EqualFold(strings.TrimSpace(s.Host), cleanHost) {
			return s.ToDevice(nil)
		}
	}
	return nil
}

// AddOrUpdateDeviceNoSave updates the device in memory without flushing to disk;
// callers performing batch imports should call Save() once after the loop completes.
func (inv *InventoryManager) AddOrUpdateDeviceNoSave(device *models.Device) {
	if device == nil {
		return
	}

	cleanHost := strings.TrimSpace(device.Host)

	inv.mu.Lock()
	defer inv.mu.Unlock()
	if u := device.GetUsername(); u != "" {
		inv.addSharedUsernameLocked(u)
	}
	found := false
	for i, d := range inv.devices {
		if d.ID == device.ID || (cleanHost != "" && strings.EqualFold(strings.TrimSpace(d.Host), cleanHost)) {
			inv.devices[i] = device
			found = true
			break
		}
	}
	if !found {
		inv.devices = append(inv.devices, device)
	}
	// If a legacy SavedSession entry existed with the same host IP or ID, remove it so it doesn't shadow the updated device
	if len(inv.sessions) > 0 {
		filteredSessions := make([]*models.SavedSession, 0, len(inv.sessions))
		for _, s := range inv.sessions {
			if s.ID == device.ID || (cleanHost != "" && strings.EqualFold(strings.TrimSpace(s.Host), cleanHost)) {
				continue
			}
			filteredSessions = append(filteredSessions, s)
		}
		inv.sessions = filteredSessions
	}
}

func (inv *InventoryManager) AddOrUpdateDevice(device *models.Device) error {
	if device == nil {
		return nil
	}
	inv.AddOrUpdateDeviceNoSave(device)
	return inv.Save()
}

func (inv *InventoryManager) RemoveDevice(identifier string) bool {
	inv.mu.Lock()
	initialLen := len(inv.devices)
	filtered := make([]*models.Device, 0, initialLen)
	for _, d := range inv.devices {
		if !strings.EqualFold(d.ID, identifier) {
			filtered = append(filtered, d)
		}
	}
	inv.devices = filtered
	inv.mu.Unlock()

	if len(filtered) < initialLen {
		_ = inv.Save()
		return true
	}
	return false
}

func (inv *InventoryManager) Query(
	group *string,
	tags map[string]string,
	deviceType *string,
	search *string,
	sortBy string,
	includeSessions bool,
) []*models.Device {
	inv.mu.RLock()
	defer inv.mu.RUnlock()

	items := make([]*models.Device, 0, len(inv.devices)+len(inv.sessions))
	items = append(items, inv.devices...)

	if includeSessions {
		existingIDs := make(map[string]bool, len(items))
		for _, d := range items {
			existingIDs[d.ID] = true
		}
		for _, s := range inv.sessions {
			if !existingIDs[s.ID] {
				items = append(items, s.ToDevice(nil))
			}
		}
	}

	results := make([]*models.Device, 0, len(items))
	for _, d := range items {
		if d.MatchesFilter(group, tags, deviceType, search) {
			results = append(results, d)
		}
	}

	// Sorting logic
	switch sortBy {
	case "name":
		sort.Slice(results, func(i, j int) bool {
			return strings.ToLower(results[i].Name) < strings.ToLower(results[j].Name)
		})
	case "id":
		sort.Slice(results, func(i, j int) bool {
			return strings.ToLower(results[i].ID) < strings.ToLower(results[j].ID)
		})
	case "host":
		sort.Slice(results, func(i, j int) bool {
			return results[i].Host < results[j].Host
		})
	case "type":
		sort.Slice(results, func(i, j int) bool {
			return strings.ToLower(results[i].DeviceType) < strings.ToLower(results[j].DeviceType)
		})
	}

	return results
}

func (inv *InventoryManager) GetAllGroups() []string {
	inv.mu.RLock()
	defer inv.mu.RUnlock()

	groupSet := make(map[string]bool)
	for _, d := range inv.devices {
		for _, g := range d.Groups {
			if g != "" {
				groupSet[g] = true
			}
		}
	}
	for _, s := range inv.sessions {
		for _, g := range s.Groups {
			if g != "" {
				groupSet[g] = true
			}
		}
	}

	result := make([]string, 0, len(groupSet))
	for g := range groupSet {
		result = append(result, g)
	}
	sort.Strings(result)
	return result
}

func (inv *InventoryManager) GetAllTags() map[string][]string {
	inv.mu.RLock()
	defer inv.mu.RUnlock()

	tagDict := make(map[string]map[string]bool)
	for _, d := range inv.devices {
		for k, v := range d.Tags {
			if _, ok := tagDict[k]; !ok {
				tagDict[k] = make(map[string]bool)
			}
			tagDict[k][v] = true
		}
	}
	for _, s := range inv.sessions {
		for k, v := range s.Tags {
			if _, ok := tagDict[k]; !ok {
				tagDict[k] = make(map[string]bool)
			}
			tagDict[k][v] = true
		}
	}

	result := make(map[string][]string, len(tagDict))
	for k, v := range tagDict {
		vals := make([]string, 0, len(v))
		for val := range v {
			vals = append(vals, val)
		}
		sort.Strings(vals)
		result[k] = vals
	}
	return result
}
