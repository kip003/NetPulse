package ssh

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"netpulse/pkg/models"
)

var (
	reOrSplit  = regexp.MustCompile(`(?i)\s+or\s+|,|\|`)
	reAndSplit = regexp.MustCompile(`(?i)\s+and\s+|\+|&`)
)

// ParseScriptCommands splits raw script text into trimmed, non-empty command lines.
func ParseScriptCommands(raw string) []string {
	var commands []string
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			commands = append(commands, line)
		}
	}
	return commands
}

// ReadScriptFromFile reads a text script file and parses its non-empty command lines.
func ReadScriptFromFile(path string) ([]string, error) {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return nil, fmt.Errorf("script file path cannot be empty")
	}
	if strings.HasPrefix(cleanPath, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			cleanPath = home + cleanPath[1:]
		}
	}
	info, err := os.Stat(cleanPath)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%q is a directory, expected a .txt script file", cleanPath)
	}
	data, err := os.ReadFile(cleanPath)
	if err != nil {
		return nil, err
	}
	cmds := ParseScriptCommands(string(data))
	if len(cmds) == 0 {
		return nil, fmt.Errorf("script file %q contains no commands", cleanPath)
	}
	return cmds, nil
}

// parseNumericSelection parses comma-separated 1-based indices and ranges (e.g., "1, 3, 4, 7, 10" or "1-3, 5").
// Returns (selected, true, nil) if the expression is purely numeric/range tokens, or (nil, false, nil) if it should be evaluated as a filter expression.
func parseNumericSelection(devices []*models.Device, expr string) ([]*models.Device, bool, error) {
	parts := strings.Split(expr, ",")
	if len(parts) == 0 {
		return nil, false, nil
	}

	indices := make([]int, 0, len(parts))
	for _, p := range parts {
		tok := strings.TrimSpace(p)
		if tok == "" {
			return nil, false, nil
		}
		if strings.Contains(tok, "-") {
			bounds := strings.SplitN(tok, "-", 2)
			start, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			end, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil {
				return nil, false, nil
			}
			if start < 1 || end > len(devices) || start > end {
				return nil, true, fmt.Errorf("index range %q is out of bounds (valid: 1-%d)", tok, len(devices))
			}
			for idx := start; idx <= end; idx++ {
				indices = append(indices, idx)
			}
			continue
		}

		num, err := strconv.Atoi(tok)
		if err != nil {
			return nil, false, nil
		}
		if num < 1 || num > len(devices) {
			return nil, true, fmt.Errorf("host number %d is out of bounds (valid: 1-%d)", num, len(devices))
		}
		indices = append(indices, num)
	}

	seen := make(map[int]bool, len(indices))
	selected := make([]*models.Device, 0, len(indices))
	for _, idx := range indices {
		if !seen[idx] {
			seen[idx] = true
			selected = append(selected, devices[idx-1])
		}
	}
	return selected, true, nil
}

func deviceMatchesTerm(d *models.Device, term string) bool {
	if d == nil {
		return false
	}
	t := strings.TrimSpace(term)
	t = strings.TrimPrefix(t, "(")
	t = strings.TrimSuffix(t, ")")
	t = strings.TrimSpace(t)
	if t == "" {
		return true
	}

	lower := strings.ToLower(t)

	// Explicit field prefixes: type:, group:, tag:, host:, name:, id:
	if strings.HasPrefix(lower, "type:") || strings.HasPrefix(lower, "type=") {
		want := strings.TrimSpace(lower[5:])
		return strings.EqualFold(d.DeviceType, want) || strings.Contains(strings.ToLower(d.DeviceType), want)
	}
	if strings.HasPrefix(lower, "group:") || strings.HasPrefix(lower, "group=") {
		want := strings.TrimSpace(lower[6:])
		for _, g := range d.Groups {
			if strings.EqualFold(g, want) || strings.Contains(strings.ToLower(g), want) {
				return true
			}
		}
		return false
	}
	if strings.HasPrefix(lower, "host:") || strings.HasPrefix(lower, "host=") {
		want := strings.TrimSpace(lower[5:])
		return strings.Contains(strings.ToLower(d.Host), want)
	}
	if strings.HasPrefix(lower, "name:") || strings.HasPrefix(lower, "name=") {
		want := strings.TrimSpace(lower[5:])
		return strings.Contains(strings.ToLower(d.Name), want)
	}
	if strings.HasPrefix(lower, "id:") || strings.HasPrefix(lower, "id=") {
		want := strings.TrimSpace(lower[3:])
		return strings.EqualFold(d.ID, want) || strings.Contains(strings.ToLower(d.ID), want)
	}
	if strings.HasPrefix(lower, "tag:") || strings.HasPrefix(lower, "tag=") {
		rest := strings.TrimSpace(lower[4:])
		if k, v, ok := strings.Cut(rest, "="); ok {
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			for dk, dv := range d.Tags {
				if strings.EqualFold(dk, k) && (strings.EqualFold(dv, v) || strings.Contains(strings.ToLower(dv), v)) {
					return true
				}
			}
			return false
		}
		for dk, dv := range d.Tags {
			if strings.Contains(strings.ToLower(dk), rest) || strings.Contains(strings.ToLower(dv), rest) {
				return true
			}
		}
		return false
	}
	if k, v, ok := strings.Cut(lower, "="); ok {
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		for dk, dv := range d.Tags {
			if strings.EqualFold(dk, k) && (strings.EqualFold(dv, v) || strings.Contains(strings.ToLower(dv), v)) {
				return true
			}
		}
		return false
	}

	// Bare keyword: match across DeviceType, Groups, Tags (keys & values), Name, ID, Host, Description
	if strings.Contains(strings.ToLower(d.DeviceType), lower) ||
		strings.Contains(strings.ToLower(d.Name), lower) ||
		strings.Contains(strings.ToLower(d.ID), lower) ||
		strings.Contains(strings.ToLower(d.Host), lower) ||
		strings.Contains(strings.ToLower(d.Description), lower) {
		return true
	}
	for _, g := range d.Groups {
		if strings.Contains(strings.ToLower(g), lower) {
			return true
		}
	}
	for k, v := range d.Tags {
		if strings.Contains(strings.ToLower(k), lower) || strings.Contains(strings.ToLower(v), lower) {
			return true
		}
	}
	return false
}

func deviceMatchesOrClause(d *models.Device, clause string) bool {
	andTerms := reAndSplit.Split(clause, -1)
	matchedAnyTerm := false
	for _, rawTerm := range andTerms {
		term := strings.TrimSpace(rawTerm)
		if term == "" {
			continue
		}
		matchedAnyTerm = true
		if !deviceMatchesTerm(d, term) {
			return false
		}
	}
	return matchedAnyTerm
}

// SelectDevicesByExpression selects devices from a presented list using either:
//   - "all" / "*"
//   - Comma-separated 1-based indices or ranges (e.g. "1, 3, 4, 7, 10" or "1-4, 7")
//   - Boolean filter expressions across type, tags, groups, name, ID, or IP
//     where OR ("," / "OR" / "|") has lower precedence than AND ("AND" / "+" / "&")
//     e.g. "mikrotik, fortigate, NAAS AND fortigate"
func SelectDevicesByExpression(devices []*models.Device, expr string) ([]*models.Device, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return nil, fmt.Errorf("selection expression cannot be empty")
	}
	if len(devices) == 0 {
		return nil, fmt.Errorf("no devices available to select from")
	}

	if strings.EqualFold(trimmed, "all") || trimmed == "*" {
		out := make([]*models.Device, len(devices))
		copy(out, devices)
		return out, nil
	}

	if numericSelection, isNumeric, err := parseNumericSelection(devices, trimmed); isNumeric {
		return numericSelection, err
	}

	orClauses := reOrSplit.Split(trimmed, -1)
	validClauses := make([]string, 0, len(orClauses))
	for _, c := range orClauses {
		if strings.TrimSpace(c) != "" {
			validClauses = append(validClauses, strings.TrimSpace(c))
		}
	}
	if len(validClauses) == 0 {
		return nil, fmt.Errorf("invalid selection expression %q", expr)
	}

	selected := make([]*models.Device, 0)
	for _, d := range devices {
		for _, clause := range validClauses {
			if deviceMatchesOrClause(d, clause) {
				selected = append(selected, d)
				break
			}
		}
	}

	if len(selected) == 0 {
		return nil, fmt.Errorf("no devices matched filter %q", trimmed)
	}
	return selected, nil
}

func formatDeviceTags(tags map[string]string) string {
	if len(tags) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(tags))
	for k := range tags {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%s", k, tags[k]))
	}
	return strings.Join(parts, ", ")
}

// DisplayDevicesWithTagsTable displays known devices with their Type, Groups, and Tags for script targeting.
func DisplayDevicesWithTagsTable(devices []*models.Device, title string) {
	if title != "" {
		fmt.Printf("\n=== %s ===\n", title)
	}
	fmt.Printf("%-4s %-22s %-20s %-11s %-12s %-18s %-24s\n",
		"#", "NAME", "HOST:PORT", "USER", "TYPE", "GROUPS", "TAGS")
	fmt.Println(strings.Repeat("-", 118))

	for i, d := range devices {
		grpStr := "-"
		if len(d.Groups) > 0 {
			grpStr = strings.Join(d.Groups, ", ")
		}
		userStr := d.GetUsername()
		if userStr == "" {
			userStr = "(prompt)"
		}
		tagStr := formatDeviceTags(d.Tags)

		fmt.Printf("%-4d %-22s %-20s %-11s %-12s %-18s %-24s\n",
			i+1,
			truncate(d.Name, 22),
			fmt.Sprintf("%s:%d", d.Host, d.Port),
			truncate(userStr, 11),
			truncate(d.DeviceType, 12),
			truncate(grpStr, 18),
			truncate(tagStr, 24),
		)
	}
	fmt.Println(strings.Repeat("-", 118))
}

// InteractiveRunScript guides the user to select target SSH sessions (by number list or type/tag filter),
// provide a script via .txt file or pasted text, resolve credentials from the encrypted vault, and execute concurrently.
func InteractiveRunScript(inv *InventoryManager, logger *SessionLogger, r ...*bufio.Reader) {
	reader := getStdinReader(r...)
	if inv == nil {
		fmt.Println("[!] Inventory manager is not initialized.")
		return
	}

	devices := inv.Query(nil, nil, nil, nil, "name", true)
	if len(devices) == 0 {
		fmt.Println("[!] No known hosts/devices found in inventory. Add or import devices first.")
		return
	}

	DisplayDevicesWithTagsTable(devices, "Known SSH Hosts & Sessions")

	fmt.Println("Target Selection Examples:")
	fmt.Println("  • By list numbers : 1, 3, 4, 7, 10   (or ranges: 1-4, 7)")
	fmt.Println("  • By type / tag   : mikrotik   |   mikrotik, fortigate   |   NAAS AND fortigate")
	fmt.Println("  • Combined filter : mikrotik OR fortigate OR NAAS AND fortigate   |   all")
	fmt.Print("\nEnter target hosts or filter expression (or 'q' to cancel): ")

	expr, err := reader.ReadString('\n')
	if err != nil && len(expr) == 0 {
		return
	}
	expr = strings.TrimSpace(expr)
	if expr == "" || strings.EqualFold(expr, "q") || strings.EqualFold(expr, "cancel") {
		fmt.Println("[*] Script execution cancelled.")
		return
	}

	selected, err := SelectDevicesByExpression(devices, expr)
	if err != nil {
		fmt.Printf("[!] Selection error: %v\n", err)
		return
	}

	DisplayDevicesWithTagsTable(selected, fmt.Sprintf("Matched Target Devices (%d)", len(selected)))
	fmt.Printf("Run script against these %d host(s)? [Y/n]: ", len(selected))
	confirm, _ := reader.ReadString('\n')
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(confirm)), "n") {
		fmt.Println("[*] Script execution cancelled.")
		return
	}

	fmt.Print("\nEnter path to script .txt file (or press Enter to paste commands): ")
	scriptPath, _ := reader.ReadString('\n')
	scriptPath = strings.TrimSpace(scriptPath)

	var commands []string
	if scriptPath != "" {
		commands, err = ReadScriptFromFile(scriptPath)
		if err != nil {
			fmt.Printf("[!] Failed to read script file: %v\n", err)
			return
		}
		fmt.Printf("[+] Loaded %d command(s) from %s\n", len(commands), scriptPath)
	} else {
		fmt.Println("Paste script commands below. Type 'EOF' or 'END' on a new line (or press Ctrl+D) when finished:")
		var buf strings.Builder
		for {
			line, readErr := reader.ReadString('\n')
			trimmedLine := strings.TrimSpace(line)
			if strings.EqualFold(trimmedLine, "EOF") || strings.EqualFold(trimmedLine, "END") {
				break
			}
			buf.WriteString(line)
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				break
			}
		}
		commands = ParseScriptCommands(buf.String())
		if len(commands) == 0 {
			fmt.Println("[!] No commands entered. Script execution cancelled.")
			return
		}
		fmt.Printf("[+] Captured %d command(s) from pasted input.\n", len(commands))
	}

	// Unlock vault once if any selected device may need stored credentials
	if DefaultVault.HasVault() && !DefaultVault.IsUnlocked() {
		fmt.Println("\n[*] Encrypted SSH Password Vault detected.")
		PromptUnlockOrEraseVault(DefaultVault, reader)
	}

	// Build isolated shallow copies so transient passwords never mutate shared inventory
	execDevices := make([]models.Device, len(selected))
	missingCredIdx := make([]int, 0)

	for i, d := range selected {
		devCopy := *d
		if devCopy.GetPassword() == "" && DefaultVault.IsUnlocked() {
			if savedPwd, ok := DefaultVault.GetCredential(devCopy.ID, devCopy.Host, devCopy.GetUsername()); ok {
				pwdVal := savedPwd
				devCopy.Password = &pwdVal
			}
		}
		if devCopy.GetPassword() == "" && devCopy.GetKeyPath() == "" {
			missingCredIdx = append(missingCredIdx, i)
		}
		execDevices[i] = devCopy
	}

	if len(missingCredIdx) > 0 {
		fmt.Printf("\n[i] %d target host(s) have no saved vault password or explicit key_path (default ~/.ssh keys will still be tried).\n", len(missingCredIdx))
		fmt.Print("Enter a shared fallback SSH password now? [y/N] (or 'p' to prompt per host): ")
		credMode, _ := reader.ReadString('\n')
		credMode = strings.ToLower(strings.TrimSpace(credMode))
		if strings.HasPrefix(credMode, "y") {
			sharedPwd, pwdErr := ReadPasswordMasked("Enter shared SSH password: ", reader)
			if pwdErr == nil && sharedPwd != "" {
				for _, idx := range missingCredIdx {
					p := sharedPwd
					execDevices[idx].Password = &p
				}
			}
		} else if strings.HasPrefix(credMode, "p") {
			for _, idx := range missingCredIdx {
				dev := &execDevices[idx]
				p, pwdErr := ReadPasswordMasked(fmt.Sprintf("Enter SSH password for %s (%s@%s) [Enter to skip]: ", dev.Name, dev.GetUsername(), dev.Host), reader)
				if pwdErr == nil && p != "" {
					pwdCopy := p
					dev.Password = &pwdCopy
				}
			}
		}
	}

	fmt.Printf("\n[*] Executing %d command(s) across %d host(s)...\n", len(commands), len(execDevices))

	var printMu sync.Mutex
	executor := FleetExecutor{
		maxWorkers:     10,
		defaultTimeout: 20.0,
		manager:        SSHSessionManager{},
	}

	results := executor.RunFleet(execDevices, commands, func(res ExecutionResult) {
		printMu.Lock()
		defer printMu.Unlock()
		if res.ErrorMessage != "" {
			fmt.Printf("  [FAIL] %-20s (%s) — %s (%.2fs)\n", res.DeviceName, res.Host, res.ErrorMessage, res.DurationSeconds)
		} else if !res.Success {
			fmt.Printf("  [WARN] %-20s (%s) — Exit %d (%.2fs)\n", res.DeviceName, res.Host, res.ExitStatus, res.DurationSeconds)
		} else {
			fmt.Printf("  [ OK ] %-20s (%s) — Completed (%.2fs)\n", res.DeviceName, res.Host, res.DurationSeconds)
		}
	})

	// Summary & optional session logging
	succeeded := 0
	failed := 0
	for i, res := range results {
		if res.ErrorMessage == "" && res.Success {
			succeeded++
		} else {
			failed++
		}
		if logger != nil && (res.Stdout != "" || res.Stderr != "" || res.ErrorMessage != "") {
			combinedOut := res.Stdout
			if res.Stderr != "" {
				combinedOut += "\n--- STDERR ---\n" + res.Stderr
			}
			if res.ErrorMessage != "" {
				combinedOut += "\n--- ERROR ---\n" + res.ErrorMessage
			}
			dur := res.DurationSeconds
			user := execDevices[i].GetUsername()
			_, _ = logger.LogSessionOutput(res.Host, combinedOut, res.DeviceName, user, &dur, commands)
		}
	}

	fmt.Printf("\n=== Script Execution Complete: %d succeeded, %d failed ===\n", succeeded, failed)
	if logger != nil {
		fmt.Printf("[+] Output logs saved to %s\n", logger.BaseDir)
	}

	fmt.Print("View detailed output per host? [y/N]: ")
	viewAns, _ := reader.ReadString('\n')
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(viewAns)), "y") {
		for _, res := range results {
			fmt.Printf("\n--- %s (%s) ---\n", res.DeviceName, res.Host)
			if res.ErrorMessage != "" {
				fmt.Printf("Error: %s\n", res.ErrorMessage)
			}
			if strings.TrimSpace(res.Stdout) != "" {
				fmt.Println(strings.TrimSpace(res.Stdout))
			}
			if strings.TrimSpace(res.Stderr) != "" {
				fmt.Printf("Stderr:\n%s\n", strings.TrimSpace(res.Stderr))
			}
		}
	}
}
