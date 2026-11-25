package ssh

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"netpulse/pkg/models"
)

type Importer struct{}

// ParseCSV parses a CSV file into a list of *models.SavedSession or *models.Device.
func (i *Importer) ParseCSV(
	filePath string,
	defaultUsername string,
	defaultType string,
	defaultPort int,
	asSession bool,
) ([]any, []string, error) {
	path := filepath.Clean(filePath)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil, nil, fmt.Errorf("import file not found: %s", path)
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()

	reader := csv.NewReader(file)
	header, err := reader.Read()
	if err != nil || len(header) == 0 {
		return nil, nil, fmt.Errorf("CSV file is empty or missing header row")
	}

	// Strip UTF-8 BOM from Excel/Windows-exported CSVs if present on the first header column
	if len(header) > 0 {
		header[0] = strings.TrimPrefix(header[0], "\ufeff")
	}

	// Map normalized column name to column index
	fieldIdx := make(map[string]int)
	// Map normalized column name to original column name
	fieldOrig := make(map[string]string)
	for idx, col := range header {
		norm := strings.ToLower(strings.TrimSpace(col))
		fieldIdx[norm] = idx
		fieldOrig[norm] = strings.TrimSpace(col)
	}

	// Locate host / IP column
	ipColNorm := ""
	for _, candidate := range []string{"ip", "host", "hostname", "address", "ip_address"} {
		if _, ok := fieldIdx[candidate]; ok {
			ipColNorm = candidate
			break
		}
	}

	if ipColNorm == "" {
		return nil, nil, fmt.Errorf("CSV must contain an 'ip', 'host', or 'hostname' column; found columns: %v", header)
	}

	records, err := reader.ReadAll()
	if err != nil {
		return nil, nil, fmt.Errorf("error reading CSV records: %w", err)
	}

	items := make([]any, 0, len(records))
	warnings := make([]string, 0)

	standardCols := map[string]bool{
		"ip": true, "host": true, "hostname": true, "address": true, "ip_address": true,
		"id": true, "session_id": true, "device_id": true, "slug": true,
		"name": true, "display_name": true, "description": true,
		"port": true, "ssh_port": true,
		"username": true, "user": true, "ssh_user": true,
		"device_type": true, "type": true, "platform": true, "os": true,
		"groups": true, "categories": true, "group": true, "category": true, "lists": true,
		"tags": true, "metadata": true, "labels": true,
		"legacy_ssh": true, "legacy": true, "legacy_mode": true,
		// Security guardrail: never ingest password/secret columns into cleartext metadata tags
		"password": true, "passwd": true, "pass": true, "secret": true, "key_path": true, "auth_type": true,
	}

	getCell := func(row []string, candidateKeys []string) string {
		for _, k := range candidateKeys {
			if idx, ok := fieldIdx[k]; ok && idx < len(row) {
				val := strings.TrimSpace(row[idx])
				if val != "" {
					return val
				}
			}
		}
		return ""
	}

	for rowIdx, row := range records {
		lineNum := rowIdx + 2 // 1-based, skipping header

		hostIdx := fieldIdx[ipColNorm]
		var host string
		if hostIdx < len(row) {
			host = strings.TrimSpace(row[hostIdx])
		}
		if host == "" {
			warnings = append(warnings, fmt.Sprintf("Row %d: Skipped due to empty host/IP.", lineNum))
			continue
		}

		rawID := getCell(row, []string{"id", "session_id", "device_id", "slug"})
		if rawID == "" {
			cleanHost := strings.ReplaceAll(host, ".", "-")
			cleanHost = strings.ReplaceAll(cleanHost, ":", "-")
			if asSession {
				rawID = fmt.Sprintf("sess-%s", cleanHost)
			} else {
				rawID = fmt.Sprintf("dev-%s", cleanHost)
			}
		}

		name := getCell(row, []string{"name", "display_name", "description"})
		if name == "" {
			name = rawID
		}

		port := defaultPort
		if rawPort := getCell(row, []string{"port", "ssh_port"}); rawPort != "" {
			if p, errConv := strconv.Atoi(rawPort); errConv == nil && p > 0 {
				port = p
			}
		}

		username := defaultUsername
		if u := getCell(row, []string{"username", "user", "ssh_user"}); u != "" {
			username = u
		}

		devType := defaultType
		if t := getCell(row, []string{"device_type", "type", "platform", "os"}); t != "" {
			devType = strings.ToLower(t)
		}

		// Groups
		var groups []string
		if rawGrp := getCell(row, []string{"groups", "categories", "group", "category", "lists"}); rawGrp != "" {
			rawGrp = strings.ReplaceAll(rawGrp, ";", ",")
			rawGrp = strings.ReplaceAll(rawGrp, "|", ",")
			for _, part := range strings.Split(rawGrp, ",") {
				part = strings.TrimSpace(part)
				if part != "" {
					groups = append(groups, part)
				}
			}
		}

		// Tags
		tags := make(map[string]string)
		if rawTags := getCell(row, []string{"tags", "metadata", "labels"}); rawTags != "" {
			rawTags = strings.ReplaceAll(rawTags, ";", ",")
			rawTags = strings.ReplaceAll(rawTags, "|", ",")
			for _, item := range strings.Split(rawTags, ",") {
				item = strings.TrimSpace(item)
				if item == "" {
					continue
				}
				if strings.Contains(item, "=") {
					parts := strings.SplitN(item, "=", 2)
					if len(parts) == 2 {
						tags[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
					}
				} else if strings.Contains(item, ":") {
					parts := strings.SplitN(item, ":", 2)
					if len(parts) == 2 {
						tags[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
					}
				}
			}
		}

		// Capture unrecognized extra columns as metadata tags
		for normCol, idx := range fieldIdx {
			if !standardCols[normCol] && idx < len(row) {
				val := strings.TrimSpace(row[idx])
				if val != "" {
					origName := fieldOrig[normCol]
					tags[origName] = val
				}
			}
		}

		// Legacy SSH
		legacyEnabled := false
		if rawLeg := getCell(row, []string{"legacy_ssh", "legacy", "legacy_mode"}); rawLeg != "" {
			v := strings.ToLower(rawLeg)
			legacyEnabled = v == "true" || v == "1" || v == "yes" || v == "y" || v == "enable" || v == "enabled"
		}

		legacyCfg := models.LegacySSHConfig{Enabled: legacyEnabled}

		if asSession {
			session := &models.SavedSession{
				ID:          rawID,
				Name:        name,
				Host:        host,
				Port:        port,
				Username:    username,
				DeviceType:  devType,
				Groups:      groups,
				Tags:        tags,
				LegacySSH:   legacyCfg,
				Description: name,
			}
			items = append(items, session)
		} else {
			uCopy := username
			device := &models.Device{
				ID:          rawID,
				Name:        name,
				Host:        host,
				Port:        port,
				Username:    &uCopy,
				DeviceType:  devType,
				Groups:      groups,
				Tags:        tags,
				LegacySSH:   legacyCfg,
				Description: name,
			}
			items = append(items, device)
		}
	}

	return items, warnings, nil
}

// ParseCSVSessions is a strongly typed helper returning []*models.SavedSession.
func (i *Importer) ParseCSVSessions(filePath string, defaultUsername string, defaultType string, defaultPort int) ([]*models.SavedSession, []string, error) {
	items, warnings, err := i.ParseCSV(filePath, defaultUsername, defaultType, defaultPort, true)
	if err != nil {
		return nil, warnings, err
	}
	sessions := make([]*models.SavedSession, 0, len(items))
	for _, it := range items {
		if s, ok := it.(*models.SavedSession); ok {
			sessions = append(sessions, s)
		}
	}
	return sessions, warnings, nil
}

// ParseCSVDevices is a strongly typed helper returning []*models.Device.
func (i *Importer) ParseCSVDevices(filePath string, defaultUsername string, defaultType string, defaultPort int) ([]*models.Device, []string, error) {
	items, warnings, err := i.ParseCSV(filePath, defaultUsername, defaultType, defaultPort, false)
	if err != nil {
		return nil, warnings, err
	}
	devices := make([]*models.Device, 0, len(items))
	for _, it := range items {
		if d, ok := it.(*models.Device); ok {
			devices = append(devices, d)
		}
	}
	return devices, warnings, nil
}

// GenerateTemplateCSV returns standard CSV template format for documentation/sample creation.
func (i *Importer) GenerateTemplateCSV() string {
	return `ip,name,groups,username,device_type,customer,region,sla,legacy_ssh
192.168.10.1,FG-Core-Primary,"fortigates,production",admin,fortigate,AcmeCorp,US-East,platinum,false
10.200.1.1,FG-Branch-NAAS-01,"fortigates,naas-customers",admin,fortigate,AlphaLogistics,US-Central,gold,false
10.200.2.1,FG-Branch-NAAS-02,"fortigates,naas-customers",admin,fortigate,BetaRetail,US-West,silver,false
172.16.0.254,Legacy-Dist-Switch,"switches,legacy-dc",netadmin,cisco_ios,InternalIT,HQ,standard,true
`
}

// ExportCSVDevices exports saved SSH devices/sessions to a CSV file.
// Passwords are NEVER exported. When includeCredentials is false, login usernames
// and credential-related metadata are stripped from the exported CSV.
func (i *Importer) ExportCSVDevices(devices []*models.Device, filePath string, includeCredentials bool) (int, error) {
	path := filepath.Clean(filePath)
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return 0, fmt.Errorf("failed to create export directory: %w", err)
		}
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, fmt.Errorf("unable to create CSV export file: %w", err)
	}
	defer f.Close()

	writer := csv.NewWriter(f)
	header := []string{"id", "name", "ip", "port", "username", "device_type", "groups", "tags", "legacy_ssh"}
	if err := writer.Write(header); err != nil {
		return 0, fmt.Errorf("failed to write CSV header: %w", err)
	}

	exported := 0
	for _, d := range devices {
		if d == nil || strings.TrimSpace(d.Host) == "" {
			continue
		}

		port := d.Port
		if port <= 0 {
			port = 22
		}

		username := ""
		if includeCredentials {
			username = d.GetUsername()
		}

		groupsStr := strings.Join(d.Groups, ",")

		var tagPairs []string
		if len(d.Tags) > 0 {
			keys := make([]string, 0, len(d.Tags))
			for k := range d.Tags {
				kLow := strings.ToLower(strings.TrimSpace(k))
				// Never export password/secret tags; also strip user/key tags if credentials excluded
				if kLow == "password" || kLow == "passwd" || kLow == "pass" || kLow == "secret" {
					continue
				}
				if !includeCredentials && (kLow == "username" || kLow == "user" || kLow == "ssh_user" || kLow == "key_path") {
					continue
				}
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				tagPairs = append(tagPairs, fmt.Sprintf("%s=%s", k, d.Tags[k]))
			}
		}
		tagsStr := strings.Join(tagPairs, ",")

		row := []string{
			d.ID,
			d.Name,
			d.Host,
			strconv.Itoa(port),
			username,
			d.DeviceType,
			groupsStr,
			tagsStr,
			strconv.FormatBool(d.LegacySSH.Enabled),
		}
		if err := writer.Write(row); err != nil {
			return exported, fmt.Errorf("failed writing row for %s: %w", d.Host, err)
		}
		exported++
	}

	writer.Flush()
	if err := writer.Error(); err != nil {
		return exported, fmt.Errorf("CSV flush error: %w", err)
	}

	return exported, nil
}

