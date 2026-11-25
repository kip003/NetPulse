package ssh

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"

	"netpulse/internal/termui"
	"netpulse/pkg/models"
)

func DisplayDevicesTable(devices []*models.Device, title string) {
	fmt.Printf("\n=== %s ===\n", title)
	fmt.Printf("%-4s %-18s %-22s %-20s %-12s %-12s %-18s %-8s\n",
		"#", "ID", "NAME", "HOST:PORT", "USER", "TYPE", "GROUPS", "LEGACY")
	fmt.Println(strings.Repeat("-", 120))

	for i, d := range devices {
		grpStr := "-"
		if len(d.Groups) > 0 {
			grpStr = strings.Join(d.Groups, ", ")
		}
		legacyStr := "No"
		if d.LegacySSH.Enabled {
			legacyStr = "YES"
		}
		userStr := d.GetUsername()
		if userStr == "" {
			userStr = "(prompt)"
		}

		fmt.Printf("%-4d %-18s %-22s %-20s %-12s %-12s %-18s %-8s\n",
			i+1,
			truncate(d.ID, 18),
			truncate(d.Name, 22),
			fmt.Sprintf("%s:%d", d.Host, d.Port),
			truncate(userStr, 12),
			truncate(d.DeviceType, 12),
			truncate(grpStr, 18),
			legacyStr,
		)
	}
	fmt.Println(strings.Repeat("-", 120))
}

func truncate(s string, maxLen int) string {
	return termui.Truncate(s, maxLen)
}

func getStdinReader(r ...*bufio.Reader) *bufio.Reader {
	if len(r) > 0 && r[0] != nil {
		return r[0]
	}
	return bufio.NewReader(os.Stdin)
}

// ReadPasswordMasked reads password input from the terminal while masking typed characters with '*'.
// Supports Backspace/Delete, Ctrl+U (line erase), Ctrl+C (cancel), and Ctrl+D (EOF) across macOS, Linux, and Windows.
func ReadPasswordMasked(prompt string, r ...*bufio.Reader) (string, error) {
	fmt.Print(prompt)
	fd := int(os.Stdin.Fd())

	// Non-interactive / pipe fallback (e.g., unit test mocks or automated input)
	if !term.IsTerminal(fd) {
		reader := getStdinReader(r...)
		line, err := reader.ReadString('\n')
		return strings.TrimRight(line, "\r\n"), err
	}

	oldState, err := term.MakeRaw(fd)
	if err != nil {
		// Fallback to line read if raw mode cannot be set
		reader := getStdinReader(r...)
		line, err := reader.ReadString('\n')
		return strings.TrimRight(line, "\r\n"), err
	}
	defer func() {
		_ = term.Restore(fd, oldState)
	}()

	var passRunes []rune
	var utf8Pending []byte
	buf := make([]byte, 1)

	for {
		n, err := os.Stdin.Read(buf)
		if n == 0 || err != nil {
			break
		}

		b := buf[0]

		// Enter key (CR: 13 or LF: 10)
		if b == '\r' || b == '\n' {
			fmt.Print("\r\n")
			break
		}

		// Ctrl+C (Interrupt: 0x03)
		if b == 3 {
			fmt.Print("\r\n")
			return "", fmt.Errorf("password input cancelled")
		}

		// Ctrl+D (EOF: 0x04)
		if b == 4 {
			fmt.Print("\r\n")
			break
		}

		// Escape sequences (arrow keys, Home/End/Delete, Function keys): consume without polluting password
		if b == 0x1B {
			utf8Pending = utf8Pending[:0]
			if waitForStdinReady(25) {
				var seq [1]byte
				if nr, rerr := os.Stdin.Read(seq[:]); rerr == nil && nr == 1 {
					if seq[0] == '[' {
						// CSI sequence ends at final byte 0x40..0x7E
						for i := 0; i < 16 && waitForStdinReady(15); i++ {
							if nr2, rerr2 := os.Stdin.Read(seq[:]); rerr2 != nil || nr2 == 0 {
								break
							}
							if seq[0] >= 0x40 && seq[0] <= 0x7E {
								break
							}
						}
					} else if seq[0] == 'O' && waitForStdinReady(15) {
						// SS3 sequence (e.g. F1-F4) has one trailing byte
						_, _ = os.Stdin.Read(seq[:])
					}
				}
			}
			continue
		}

		// Backspace / Delete (127 on macOS/Linux, 8 on Windows)
		if b == 127 || b == 8 {
			utf8Pending = utf8Pending[:0]
			if len(passRunes) > 0 {
				passRunes = passRunes[:len(passRunes)-1]
				fmt.Print("\b \b")
			}
			continue
		}

		// Ctrl+U (0x15): Erase line
		if b == 21 {
			utf8Pending = utf8Pending[:0]
			for len(passRunes) > 0 {
				fmt.Print("\b \b")
				passRunes = passRunes[:len(passRunes)-1]
			}
			continue
		}

		// Printable ASCII or multi-byte UTF-8 rune
		if b >= 32 {
			utf8Pending = append(utf8Pending, b)
			if utf8.FullRune(utf8Pending) {
				r, _ := utf8.DecodeRune(utf8Pending)
				utf8Pending = utf8Pending[:0]
				if r != utf8.RuneError {
					passRunes = append(passRunes, r)
					fmt.Print("*")
				}
			} else if len(utf8Pending) >= 4 {
				utf8Pending = utf8Pending[:0]
			}
		}
	}

	return string(passRunes), nil
}

// DefaultVault is the default session-scoped password vault instance.
var DefaultVault = NewPasswordVault()

// PromptCreateMasterPassword guides the user through initializing a new encrypted password vault
// enforcing the master password security policy.
func PromptCreateMasterPassword(vault *PasswordVault, r ...*bufio.Reader) bool {
	if vault == nil {
		vault = DefaultVault
	}
	fmt.Println("\n=== Initialize Encrypted SSH Password Vault (AES-256-GCM) ===")
	fmt.Println("Security Policy:")
	fmt.Println("  • Minimum 8 characters (12+ characters strongly encouraged)")
	fmt.Println("  • Must include at least 1 letter, 1 number (0-9), and 1 symbol/special character")
	fmt.Println("  • Must avoid common dictionary words")
	fmt.Println("  • IMPORTANT: Your Master Password is never stored. If lost, saved credentials must be erased to continue.")

	for attempt := 1; attempt <= 3; attempt++ {
		pwd, err := ReadPasswordMasked("\nEnter New Vault Master Password (or press Enter to cancel): ", r...)
		if err != nil || pwd == "" {
			fmt.Println("[*] Vault initialization cancelled.")
			return false
		}

		if err := ValidateMasterPassword(pwd); err != nil {
			fmt.Printf("[!] %v (Attempt %d/3)\n", err, attempt)
			continue
		}

		fmt.Printf("[*] Password Strength: %s\n", PasswordStrengthLabel(pwd))
		confirm, err := ReadPasswordMasked("Confirm Vault Master Password: ", r...)
		if err != nil {
			fmt.Println("[*] Vault initialization cancelled.")
			return false
		}
		if pwd != confirm {
			fmt.Printf("[!] Passwords do not match. Please try again. (Attempt %d/3)\n", attempt)
			continue
		}

		if err := vault.SaveVault(pwd, make(map[string]string)); err != nil {
			fmt.Printf("[!] Failed to initialize vault: %v\n", err)
			return false
		}
		fmt.Printf("[+] Encrypted password vault initialized and unlocked (%s)\n", vault.VaultPath())
		return true
	}

	fmt.Println("[!] Maximum attempts reached. Vault was not initialized.")
	return false
}

// PromptEraseVault asks for explicit confirmation before permanently deleting the encrypted vault.
func PromptEraseVault(vault *PasswordVault, r ...*bufio.Reader) bool {
	if vault == nil {
		vault = DefaultVault
	}
	reader := getStdinReader(r...)
	fmt.Println("\n[!] WARNING: Erasing the password vault will PERMANENTLY DELETE all saved SSH passwords.")
	fmt.Println("    (Device host/IP entries in inventory.yaml will NOT be deleted.)")
	fmt.Print("Type 'ERASE' to confirm permanent deletion (or press Enter to cancel): ")
	confirm, _ := reader.ReadString('\n')
	if strings.TrimSpace(confirm) != "ERASE" {
		fmt.Println("[*] Vault erase cancelled.")
		return false
	}
	if err := vault.EraseVault(); err != nil {
		fmt.Printf("[!] Failed to erase vault: %v\n", err)
		return false
	}
	fmt.Println("[+] Encrypted password vault has been permanently erased.")
	return true
}

// PromptUnlockOrEraseVault prompts the user to unlock an existing vault, with an option to erase
// the vault if the master password was lost.
func PromptUnlockOrEraseVault(vault *PasswordVault, r ...*bufio.Reader) bool {
	if vault == nil {
		vault = DefaultVault
	}
	if vault.IsUnlocked() {
		return true
	}
	if !vault.HasVault() {
		return false
	}

	reader := getStdinReader(r...)
	for attempt := 1; attempt <= 3; attempt++ {
		pwd, err := ReadPasswordMasked(fmt.Sprintf("Enter Vault Master Password to unlock saved credentials (Enter to skip, Attempt %d/3): ", attempt), r...)
		if err != nil || pwd == "" {
			return false
		}

		if _, err := vault.Unlock(pwd); err == nil {
			fmt.Println("[+] Password vault unlocked for this session.")
			return true
		}

		fmt.Println("[!] Invalid Master Password — decryption hash verification failed.")
		fmt.Print("Action: [R]etry (default), [S]kip vault, or [E]rase vault (if Master Password is lost)? [R/s/e]: ")
		act, _ := reader.ReadString('\n')
		act = strings.ToLower(strings.TrimSpace(act))
		switch act {
		case "s", "skip":
			return false
		case "e", "erase":
			if PromptEraseVault(vault, reader) {
				fmt.Print("Initialize a new encrypted vault now? (y/N): ")
				initChoice, _ := reader.ReadString('\n')
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(initChoice)), "y") {
					return PromptCreateMasterPassword(vault, reader)
				}
			}
			return false
		}
	}

	fmt.Println("[!] 3 failed unlock attempts. If you lost the Master Password, you can erase the vault to continue.")
	fmt.Print("Erase saved credentials in vault now? (y/N): ")
	eraseChoice, _ := reader.ReadString('\n')
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(eraseChoice)), "y") {
		if PromptEraseVault(vault, reader) {
			return PromptCreateMasterPassword(vault, reader)
		}
	}
	return false
}

func promptSaveDevicePasswordToVault(vault *PasswordVault, dev models.Device, pwd string, r ...*bufio.Reader) {
	if pwd == "" {
		return
	}
	if vault == nil {
		vault = DefaultVault
	}
	reader := getStdinReader(r...)
	fmt.Printf("Save password for %s@%s in encrypted vault? (y/N): ", dev.GetUsername(), dev.Host)
	saveAns, _ := reader.ReadString('\n')
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(saveAns)), "y") {
		return
	}

	if !vault.HasVault() {
		if !PromptCreateMasterPassword(vault, reader) {
			return
		}
	} else if !vault.IsUnlocked() {
		if !PromptUnlockOrEraseVault(vault, reader) {
			return
		}
	}

	if vault.IsUnlocked() {
		key := dev.ID
		if key == "" {
			key = fmt.Sprintf("%s@%s", dev.GetUsername(), dev.Host)
		}
		if err := vault.SetCredential(key, pwd); err != nil {
			fmt.Printf("[!] Failed to save credential to vault: %v\n", err)
		} else {
			fmt.Printf("[+] Credential for '%s' (%s@%s) encrypted and saved to vault.\n", dev.Name, dev.GetUsername(), dev.Host)
		}
	}
}

func InteractiveSelectAndConnect(inv *InventoryManager, logger *SessionLogger, r ...*bufio.Reader) {
	if inv == nil {
		fmt.Println("[!] Inventory manager is not initialized.")
		return
	}
	devices := inv.Query(nil, nil, nil, nil, "name", true)
	if len(devices) == 0 {
		fmt.Println("[!] No devices found in inventory. Please add or import devices first.")
		return
	}

	DisplayDevicesTable(devices, "Configured Devices & Sessions")

	reader := getStdinReader(r...)
	fmt.Print("\nEnter Device #, ID, Name, or IP to connect (or 'q' to cancel): ")
	choice, _ := reader.ReadString('\n')
	choice = strings.TrimSpace(choice)
	if choice == "" || strings.EqualFold(choice, "q") {
		return
	}

	var target *models.Device
	// 1. Check if user entered a number corresponding to the displayed list (#1, #2, etc.)
	if num, err := strconv.Atoi(choice); err == nil && num >= 1 && num <= len(devices) {
		target = devices[num-1]
	} else {
		// 2. Otherwise query by ID, Name, Host IP, or normalized pattern
		target = inv.GetDevice(choice)
	}

	if target == nil {
		fmt.Printf("[!] Device '%s' not found.\n", choice)
		return
	}

	// Operate on a shallow copy so transient session passwords never mutate shared inventory state
	sessionDev := *target

	// Attempt to load credential from encrypted vault if available
	if sessionDev.GetPassword() == "" && DefaultVault.HasVault() {
		if !DefaultVault.IsUnlocked() {
			PromptUnlockOrEraseVault(DefaultVault, reader)
		}
		if DefaultVault.IsUnlocked() {
			if savedPwd, ok := DefaultVault.GetCredential(sessionDev.ID, sessionDev.Host, sessionDev.GetUsername()); ok {
				fmt.Printf("[+] Using saved credential from encrypted vault for %s@%s\n", sessionDev.GetUsername(), sessionDev.Host)
				sessionDev.Password = &savedPwd
			}
		}
	}

	// Prompt for password if still not set (masked with *s)
	if sessionDev.GetPassword() == "" {
		pwd, err := ReadPasswordMasked(fmt.Sprintf("Enter SSH password for %s@%s: ", sessionDev.GetUsername(), sessionDev.Host), reader)
		if err != nil {
			fmt.Printf("[!] %v\n", err)
			return
		}
		if pwd != "" {
			sessionDev.Password = &pwd
			promptSaveDevicePasswordToVault(DefaultVault, sessionDev, pwd, reader)
		}
	}

	terminal := InteractiveTerminalSession{}
	_, err := terminal.RunInteractive(sessionDev, logger)
	if err != nil {
		fmt.Printf("[!] Session error: %v\n", err)
	}
}

func InteractiveAddDevice(inv *InventoryManager, r ...*bufio.Reader) {
	reader := getStdinReader(r...)

	fmt.Print("Device IP / Host: ")
	host, _ := reader.ReadString('\n')
	host = strings.TrimSpace(host)
	if host == "" {
		fmt.Println("[!] Host cannot be empty.")
		return
	}

	fmt.Print("Display Name: ")
	name, _ := reader.ReadString('\n')
	name = strings.TrimSpace(name)
	if name == "" {
		name = host
	}

	fmt.Print("Port [default 22]: ")
	portStr, _ := reader.ReadString('\n')
	port := 22
	if p, err := strconv.Atoi(strings.TrimSpace(portStr)); err == nil && p >= 1 && p <= 65535 {
		port = p
	}

	fmt.Print("Username [default admin]: ")
	user, _ := reader.ReadString('\n')
	user = strings.TrimSpace(user)
	if user == "" {
		user = "admin"
	}

	fmt.Print("Device Type [fortigate/cisco/linux/generic, default fortigate]: ")
	devType, _ := reader.ReadString('\n')
	devType = strings.TrimSpace(devType)
	if devType == "" {
		devType = "fortigate"
	}

	fmt.Print("Groups (comma separated): ")
	groupsStr, _ := reader.ReadString('\n')
	var groups []string
	for _, g := range strings.Split(groupsStr, ",") {
		if tr := strings.TrimSpace(g); tr != "" {
			groups = append(groups, tr)
		}
	}

	cleanHost := strings.ReplaceAll(strings.ReplaceAll(host, ".", "-"), ":", "-")
	id := fmt.Sprintf("dev-%s", cleanHost)

	dev := &models.Device{
		ID:         id,
		Name:       name,
		Host:       host,
		Port:       port,
		Username:   &user,
		DeviceType: devType,
		Groups:     groups,
		Tags:       make(map[string]string),
	}

	if err := inv.AddOrUpdateDevice(dev); err != nil {
		fmt.Printf("[!] Failed to save device: %v\n", err)
		return
	}
	fmt.Printf("[+] Device '%s' (%s) successfully added to inventory!\n", name, host)

	fmt.Print("Store SSH password for this device in encrypted vault now? (y/N): ")
	storeAns, _ := reader.ReadString('\n')
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(storeAns)), "y") {
		pwd, err := ReadPasswordMasked(fmt.Sprintf("Enter SSH password for %s@%s: ", user, host), reader)
		if err == nil && pwd != "" {
			if !DefaultVault.HasVault() {
				if !PromptCreateMasterPassword(DefaultVault, reader) {
					return
				}
			} else if !DefaultVault.IsUnlocked() {
				if !PromptUnlockOrEraseVault(DefaultVault, reader) {
					return
				}
			}
			if DefaultVault.IsUnlocked() {
				if err := DefaultVault.SetCredential(dev.ID, pwd); err != nil {
					fmt.Printf("[!] Failed to store credential in vault: %v\n", err)
				} else {
					fmt.Printf("[+] Credential for '%s' encrypted and saved to vault!\n", dev.Name)
				}
			}
		}
	}
}

func InteractiveImportCSV(inv *InventoryManager, r ...*bufio.Reader) {
	reader := getStdinReader(r...)
	fmt.Print("Path to CSV file to import: ")
	csvPath, _ := reader.ReadString('\n')
	csvPath = strings.TrimSpace(csvPath)
	if csvPath == "" {
		return
	}

	importer := Importer{}
	devices, warnings, err := importer.ParseCSVDevices(csvPath, "admin", "fortigate", 22)
	if err != nil {
		fmt.Printf("[!] Import failed: %v\n", err)
		return
	}

	for _, w := range warnings {
		fmt.Printf("[-] Warning: %s\n", w)
	}

	added := 0
	overwritten := 0
	kept := 0

	for _, d := range devices {
		if existing := inv.FindDeviceByHost(d.Host); existing != nil {
			fmt.Printf("\n[!] Host with IP '%s' already exists in inventory:\n", d.Host)
			fmt.Printf("    • Original : %s (ID: %s, User: %s, Type: %s)\n",
				existing.Name, existing.ID, existing.GetUsername(), existing.DeviceType)
			fmt.Printf("    • Incoming : %s (ID: %s, User: %s, Type: %s)\n",
				d.Name, d.ID, d.GetUsername(), d.DeviceType)
			fmt.Printf("Action for %s — [K]eep original or [O]verwrite? [K/o, default K]: ", d.Host)

			ans, _ := reader.ReadString('\n')
			ans = strings.ToLower(strings.TrimSpace(ans))
			if strings.HasPrefix(ans, "o") {
				inv.AddOrUpdateDeviceNoSave(d)
				overwritten++
				fmt.Printf("[+] Overwrote '%s' (%s) with incoming CSV entry.\n", d.Name, d.Host)
			} else {
				kept++
				fmt.Printf("[*] Kept original entry '%s' for IP %s.\n", existing.Name, d.Host)
			}
			continue
		}

		inv.AddOrUpdateDeviceNoSave(d)
		added++
	}
	if added > 0 || overwritten > 0 {
		if err := inv.Save(); err != nil {
			fmt.Printf("[!] Failed to persist imported devices to inventory: %v\n", err)
			return
		}
	}
	fmt.Printf("\n[+] CSV Import Complete (%s): %d added, %d overwritten, %d kept original.\n",
		csvPath, added, overwritten, kept)
}

func InteractiveExportCSV(inv *InventoryManager, r ...*bufio.Reader) {
	reader := getStdinReader(r...)
	if inv == nil {
		fmt.Println("[!] Inventory manager is not initialized.")
		return
	}

	devices := inv.Query(nil, nil, nil, nil, "name", true)
	if len(devices) == 0 {
		fmt.Println("[!] No saved sessions or devices found in inventory to export.")
		return
	}

	fmt.Printf("\n=== Export Saved SSH Sessions to CSV (%d devices/sessions) ===\n", len(devices))
	fmt.Println("[i] Security Policy: Saved passwords are NEVER exported under any circumstance.")
	fmt.Print("Keep login credentials (usernames) in exported CSV? [y/N, default No]: ")
	credAns, _ := reader.ReadString('\n')
	credAns = strings.ToLower(strings.TrimSpace(credAns))
	includeCredentials := strings.HasPrefix(credAns, "y")

	if includeCredentials {
		fmt.Println("[*] Login usernames will be included in the exported CSV (passwords excluded).")
	} else {
		fmt.Println("[*] Login credentials (usernames & passwords) will be stripped from the exported CSV.")
	}

	defaultFilename := "netpulse_ssh_sessions.csv"
	fmt.Printf("Enter export CSV filename [default: %s]: ", defaultFilename)
	outPath, _ := reader.ReadString('\n')
	outPath = strings.TrimSpace(outPath)
	if outPath == "" {
		outPath = defaultFilename
	}
	if !strings.HasSuffix(strings.ToLower(outPath), ".csv") {
		outPath += ".csv"
	}

	if _, err := os.Stat(outPath); err == nil {
		fmt.Printf("[!] Alert: '%s' already exists in this directory. Overwrite? [Y/n]: ", outPath)
		ovAns, _ := reader.ReadString('\n')
		ovAns = strings.ToLower(strings.TrimSpace(ovAns))
		if strings.HasPrefix(ovAns, "n") {
			fmt.Println("[*] CSV export cancelled.")
			return
		}
	}

	importer := Importer{}
	count, err := importer.ExportCSVDevices(devices, outPath, includeCredentials)
	if err != nil {
		fmt.Printf("[!] Export failed: %v\n", err)
		return
	}

	credMode := "without login credentials"
	if includeCredentials {
		credMode = "with login usernames (no passwords)"
	}
	fmt.Printf("[+] Successfully exported %d saved session(s) %s to %s\n", count, credMode, outPath)
}

func InteractiveImportExportCSV(inv *InventoryManager, r ...*bufio.Reader) {
	reader := getStdinReader(r...)
	fmt.Println("\n=== SSH Equipment & Saved Sessions CSV Import / Export ===")
	fmt.Println("1) Import Equipment / Saved Sessions from CSV")
	fmt.Println("2) Export Saved Equipment / Sessions to CSV")
	fmt.Println("3) Back to SSH Menu")
	fmt.Print("Choose option [1-3, default 1]: ")

	choice, err := reader.ReadString('\n')
	if err != nil {
		return
	}
	choice = strings.ToLower(strings.TrimSpace(choice))
	if choice == "" {
		choice = "1"
	}

	switch choice {
	case "1", "i", "import":
		InteractiveImportCSV(inv, reader)
	case "2", "e", "export":
		InteractiveExportCSV(inv, reader)
	default:
		return
	}
}

func InteractiveProtocolDiagnostics(detector *SSHProtocolDetector, r ...*bufio.Reader) {
	reader := getStdinReader(r...)
	fmt.Print("Target IP / Host: ")
	host, _ := reader.ReadString('\n')
	host = strings.TrimSpace(host)
	if host == "" {
		return
	}

	fmt.Print("Port [default 22]: ")
	portStr, _ := reader.ReadString('\n')
	port := 22
	if p, err := strconv.Atoi(strings.TrimSpace(portStr)); err == nil && p >= 1 && p <= 65535 {
		port = p
	}

	fmt.Printf("\n[*] Probing SSH protocol on %s:%d...\n", host, port)
	res := detector.TestNegotiation(host, port, nil, 5*time.Second)

	fmt.Printf("Remote Banner: %s\n", res.RemoteBanner)
	fmt.Printf("Result: %s\n", res.DiagnosisMessage)
}

func InteractiveListLogs(logger *SessionLogger) {
	if logger == nil {
		return
	}
	entries, err := os.ReadDir(logger.BaseDir)
	if err != nil {
		fmt.Printf("[!] Unable to read log dir %s: %v\n", logger.BaseDir, err)
		return
	}

	fmt.Printf("\n=== Captured Session Logs (%s) ===\n", logger.BaseDir)
	count := 0
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".txt") {
			info, _ := entry.Info()
			fmt.Printf("  • %-45s (%d bytes)\n", entry.Name(), info.Size())
			count++
		}
	}
	if count == 0 {
		fmt.Println("  (No session logs recorded yet)")
	}
	fmt.Println()
}

// InteractiveManageVault provides an interactive console menu for managing the AES-256-GCM SSH password vault.
func InteractiveManageVault(inv *InventoryManager, r ...*bufio.Reader) {
	reader := getStdinReader(r...)
	vault := DefaultVault

	for {
		fmt.Println("\n=== NetPulse Encrypted SSH Password Vault (AES-256-GCM + PBKDF2-HMAC-SHA256) ===")
		fmt.Printf("Vault File : %s\n", vault.VaultPath())
		if !vault.HasVault() {
			fmt.Println("Status     : Not Initialized (No vault file on disk)")
		} else if vault.IsUnlocked() {
			keys := vault.ListCredentialKeys()
			fmt.Printf("Status     : UNLOCKED (In-Memory Session) | %d Saved Credential(s)\n", len(keys))
		} else {
			fmt.Println("Status     : LOCKED (Encrypted at rest — Master Password required)")
		}
		fmt.Println(strings.Repeat("-", 80))

		if !vault.HasVault() {
			fmt.Println("1) Initialize New Encrypted Password Vault")
		} else if vault.IsUnlocked() {
			fmt.Println("1) Lock Password Vault Now (Clear In-Memory Key & Credentials)")
		} else {
			fmt.Println("1) Unlock Password Vault")
		}
		fmt.Println("2) Save or Update Device SSH Password in Vault")
		fmt.Println("3) List or Remove Saved Credentials in Vault")
		fmt.Println("4) Change Vault Master Password")
		fmt.Println("5) Erase / Reset Vault (Use if Master Password is Lost)")
		fmt.Println("6) Back to SSH Menu")

		fmt.Print("Choose Vault option [1-6]: ")
		choice, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		choice = strings.TrimSpace(choice)
		if choice == "" || choice == "6" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "back") {
			return
		}

		switch choice {
		case "1":
			if !vault.HasVault() {
				PromptCreateMasterPassword(vault, reader)
			} else if vault.IsUnlocked() {
				vault.Lock()
				fmt.Println("[+] Password vault locked and cleared from session memory.")
			} else {
				PromptUnlockOrEraseVault(vault, reader)
			}

		case "2":
			if !vault.HasVault() {
				if !PromptCreateMasterPassword(vault, reader) {
					continue
				}
			} else if !vault.IsUnlocked() {
				if !PromptUnlockOrEraseVault(vault, reader) {
					continue
				}
			}

			var key string
			if inv != nil {
				devices := inv.Query(nil, nil, nil, nil, "name", true)
				if len(devices) > 0 {
					DisplayDevicesTable(devices, "Select Device for Credential Storage")
					fmt.Print("Enter Device #, ID, Name, or custom user@host key: ")
					inp, _ := reader.ReadString('\n')
					inp = strings.TrimSpace(inp)
					if inp == "" {
						continue
					}
					if num, err := strconv.Atoi(inp); err == nil && num >= 1 && num <= len(devices) {
						key = devices[num-1].ID
					} else if dev := inv.GetDevice(inp); dev != nil {
						key = dev.ID
					} else {
						key = inp
					}
				}
			}
			if key == "" {
				fmt.Print("Enter Credential Identifier (e.g. dev-192-168-1-1 or admin@192.168.1.1): ")
				inp, _ := reader.ReadString('\n')
				key = strings.TrimSpace(inp)
			}
			if key == "" {
				continue
			}

			pwd, err := ReadPasswordMasked(fmt.Sprintf("Enter SSH password to store for '%s': ", key), reader)
			if err != nil || pwd == "" {
				fmt.Println("[*] Credential update cancelled.")
				continue
			}
			if err := vault.SetCredential(key, pwd); err != nil {
				fmt.Printf("[!] Failed to save credential: %v\n", err)
			} else {
				fmt.Printf("[+] Credential for '%s' encrypted and saved to vault!\n", key)
			}

		case "3":
			if !vault.HasVault() {
				fmt.Println("[!] Vault is not initialized yet.")
				continue
			}
			if !vault.IsUnlocked() {
				if !PromptUnlockOrEraseVault(vault, reader) {
					continue
				}
			}
			keys := vault.ListCredentialKeys()
			if len(keys) == 0 {
				fmt.Println("[i] Vault is unlocked, but no credentials are saved yet.")
				continue
			}
			fmt.Println("\nSaved Credential Identifiers in Vault:")
			for idx, k := range keys {
				fmt.Printf("  %d) %s (********)\n", idx+1, k)
			}
			fmt.Print("\nEnter # or ID to remove from vault (or press Enter to keep all): ")
			rem, _ := reader.ReadString('\n')
			rem = strings.TrimSpace(rem)
			if rem == "" {
				continue
			}
			targetKey := rem
			if num, err := strconv.Atoi(rem); err == nil && num >= 1 && num <= len(keys) {
				targetKey = keys[num-1]
			}
			removed, err := vault.DeleteCredential(targetKey)
			if err != nil {
				fmt.Printf("[!] Error removing credential: %v\n", err)
			} else if removed {
				fmt.Printf("[+] Removed '%s' from encrypted vault.\n", targetKey)
			} else {
				fmt.Printf("[!] Credential '%s' not found in vault.\n", targetKey)
			}

		case "4":
			if !vault.HasVault() {
				fmt.Println("[!] No vault exists yet. Select option 1 to initialize.")
				continue
			}
			curPwd, err := ReadPasswordMasked("Enter Current Vault Master Password: ", reader)
			if err != nil || curPwd == "" {
				continue
			}
			if _, err := vault.Unlock(curPwd); err != nil {
				fmt.Println("[!] Current Master Password is incorrect. If lost, use option 5 to erase and reset.")
				continue
			}
			newPwd, err := ReadPasswordMasked("Enter New Vault Master Password: ", reader)
			if err != nil || newPwd == "" {
				continue
			}
			if err := ValidateMasterPassword(newPwd); err != nil {
				fmt.Printf("[!] %v\n", err)
				continue
			}
			fmt.Printf("[*] Password Strength: %s\n", PasswordStrengthLabel(newPwd))
			confirm, err := ReadPasswordMasked("Confirm New Vault Master Password: ", reader)
			if err != nil || newPwd != confirm {
				fmt.Println("[!] Passwords do not match. Master Password was not changed.")
				continue
			}
			if err := vault.ChangeMasterPasswordUnlocked(newPwd); err != nil {
				fmt.Printf("[!] Failed to change Master Password: %v\n", err)
			} else {
				fmt.Println("[+] Master Password updated and vault re-encrypted with a fresh salt and nonce!")
			}

		case "5":
			if !vault.HasVault() {
				fmt.Println("[i] No vault file exists on disk.")
				continue
			}
			if PromptEraseVault(vault, reader) {
				fmt.Print("Would you like to initialize a new Master Password now? (y/N): ")
				ans, _ := reader.ReadString('\n')
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ans)), "y") {
					PromptCreateMasterPassword(vault, reader)
				}
			}

		default:
			fmt.Println("Invalid selection. Please try again.")
		}
	}
}

// InteractiveEditOrDeleteDevice lets the user edit properties of or remove a saved inventory device.
func InteractiveEditOrDeleteDevice(inv *InventoryManager, r ...*bufio.Reader) {
	if inv == nil {
		fmt.Println("[!] Inventory manager is not initialized.")
		return
	}
	reader := getStdinReader(r...)
	devices := inv.Query(nil, nil, nil, nil, "name", true)
	if len(devices) == 0 {
		fmt.Println("[!] No devices in inventory to edit or remove.")
		return
	}

	DisplayDevicesTable(devices, "Edit / Delete Inventory Device")
	fmt.Print("\nEnter Device #, ID, Name, or IP (or 'q' to cancel): ")
	choice, _ := reader.ReadString('\n')
	choice = strings.TrimSpace(choice)
	if choice == "" || strings.EqualFold(choice, "q") {
		return
	}

	var target *models.Device
	if num, err := strconv.Atoi(choice); err == nil && num >= 1 && num <= len(devices) {
		target = devices[num-1]
	} else {
		target = inv.GetDevice(choice)
	}
	if target == nil {
		fmt.Printf("[!] Device '%s' not found.\n", choice)
		return
	}

	fmt.Printf("\nSelected: %s (%s:%d, user=%s, type=%s, legacy=%v)\n",
		target.Name, target.Host, target.Port, target.GetUsername(), target.DeviceType, target.LegacySSH.Enabled)
	fmt.Print("Action — [E]dit device | [D]elete device | [Q] Cancel [e/d/q]: ")
	act, _ := reader.ReadString('\n')
	act = strings.ToLower(strings.TrimSpace(act))

	switch act {
	case "d", "delete", "rm":
		fmt.Printf("Confirm permanent removal of '%s' (%s)? (y/N): ", target.Name, target.Host)
		conf, _ := reader.ReadString('\n')
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(conf)), "y") {
			fmt.Println("[*] Delete cancelled.")
			return
		}
		removed := inv.RemoveDevice(target.ID)
		if !removed {
			removed = inv.RemoveSession(target.ID)
		}
		if removed {
			fmt.Printf("[+] Removed '%s' (%s) from inventory.\n", target.Name, target.Host)
		} else {
			fmt.Printf("[!] Could not remove '%s' (ID: %s).\n", target.Name, target.ID)
		}

	case "e", "edit":
		updated := *target
		fmt.Println("Press Enter to keep current value:")

		fmt.Printf("Display Name [%s]: ", updated.Name)
		if line, _ := reader.ReadString('\n'); strings.TrimSpace(line) != "" {
			updated.Name = strings.TrimSpace(line)
		}

		fmt.Printf("Host / IP [%s]: ", updated.Host)
		if line, _ := reader.ReadString('\n'); strings.TrimSpace(line) != "" {
			updated.Host = strings.TrimSpace(line)
		}

		fmt.Printf("Port [%d]: ", updated.Port)
		if line, _ := reader.ReadString('\n'); strings.TrimSpace(line) != "" {
			if p, err := strconv.Atoi(strings.TrimSpace(line)); err == nil && p >= 1 && p <= 65535 {
				updated.Port = p
			} else {
				fmt.Println("[!] Invalid port (must be 1-65535); keeping current port.")
			}
		}

		fmt.Printf("Username [%s]: ", updated.GetUsername())
		if line, _ := reader.ReadString('\n'); strings.TrimSpace(line) != "" {
			u := strings.TrimSpace(line)
			updated.Username = &u
		}

		fmt.Printf("Device Type [%s]: ", updated.DeviceType)
		if line, _ := reader.ReadString('\n'); strings.TrimSpace(line) != "" {
			updated.DeviceType = strings.TrimSpace(line)
		}

		fmt.Printf("Groups [%s] (comma-separated, '-' to clear): ", strings.Join(updated.Groups, ", "))
		if line, _ := reader.ReadString('\n'); strings.TrimSpace(line) != "" {
			trimmed := strings.TrimSpace(line)
			if trimmed == "-" {
				updated.Groups = nil
			} else {
				var grps []string
				for _, g := range strings.Split(trimmed, ",") {
					if tg := strings.TrimSpace(g); tg != "" {
						grps = append(grps, tg)
					}
				}
				updated.Groups = grps
			}
		}

		fmt.Printf("Enable Legacy SSH Ciphers/KEX? [%v] (y/n/Enter to keep): ", updated.LegacySSH.Enabled)
		if line, _ := reader.ReadString('\n'); strings.TrimSpace(line) != "" {
			ans := strings.ToLower(strings.TrimSpace(line))
			if strings.HasPrefix(ans, "y") {
				updated.LegacySSH.Enabled = true
			} else if strings.HasPrefix(ans, "n") {
				updated.LegacySSH.Enabled = false
			}
		}

		if err := inv.AddOrUpdateDevice(&updated); err != nil {
			fmt.Printf("[!] Failed to update device: %v\n", err)
		} else {
			fmt.Printf("[+] Updated device '%s' (%s:%d) in inventory.\n", updated.Name, updated.Host, updated.Port)
		}

	default:
		fmt.Println("[*] Cancelled.")
	}
}

// InteractiveManageKnownHosts provides an interactive UI to inspect and remove trusted TOFU SSH host keys.
func InteractiveManageKnownHosts(policy *NetPulseHostKeyPolicy, r ...*bufio.Reader) {
	if policy == nil {
		policy = NewNetPulseHostKeyPolicy("")
	}
	reader := getStdinReader(r...)

	for {
		entries, err := policy.ListTrustedHosts()
		if err != nil {
			fmt.Printf("[!] Unable to read known_hosts (%s): %v\n", policy.Path(), err)
			return
		}

		fmt.Printf("\n=== Trusted SSH Host Keys (%s) ===\n", policy.Path())
		if len(entries) == 0 {
			fmt.Println("  (No trusted SSH host keys recorded yet)")
			fmt.Print("\nPress Enter to return...")
			_, _ = reader.ReadString('\n')
			return
		}

		fmt.Printf("%-4s %-28s %-20s %s\n", "#", "HOST / IP", "KEY TYPE", "SHA-256 FINGERPRINT")
		fmt.Println(strings.Repeat("-", 96))
		for i, e := range entries {
			fmt.Printf("%-4d %-28s %-20s %s\n",
				i+1,
				termui.Truncate(strings.Join(e.Hosts, ","), 28),
				termui.Truncate(e.KeyType, 20),
				e.Fingerprint,
			)
		}
		fmt.Println(strings.Repeat("-", 96))
		fmt.Print("Enter # or Host/IP to remove (for reprovisioned devices), or 'q' to return: ")
		choice, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		choice = strings.TrimSpace(choice)
		if choice == "" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "back") {
			return
		}

		targetHost := choice
		if num, err := strconv.Atoi(choice); err == nil && num >= 1 && num <= len(entries) {
			if len(entries[num-1].Hosts) > 0 {
				targetHost = entries[num-1].Hosts[0]
			}
		}

		removed, remErr := policy.RemoveTrustedHost(targetHost)
		if remErr != nil {
			fmt.Printf("[!] Failed to remove host key for '%s': %v\n", targetHost, remErr)
		} else if removed == 0 {
			fmt.Printf("[!] No known_hosts entry matched '%s'.\n", targetHost)
		} else {
			fmt.Printf("[+] Removed %d trusted host key entry(s) for '%s'. Next connection will re-trust via TOFU.\n", removed, targetHost)
		}
	}
}

// resolveOrAdhocDevice resolves an inventory device by ID/Name/Host or constructs an ad-hoc device from user@host[:port].
func resolveOrAdhocDevice(inv *InventoryManager, identifier string) models.Device {
	if inv != nil {
		if dev := inv.GetDevice(identifier); dev != nil {
			return *dev
		}
	}
	user := "admin"
	hostPart := strings.TrimSpace(identifier)
	if idx := strings.Index(hostPart, "@"); idx > 0 {
		user = hostPart[:idx]
		hostPart = hostPart[idx+1:]
	}
	port := 22
	if colonIdx := strings.LastIndex(hostPart, ":"); colonIdx > 0 && !strings.Contains(hostPart, "]") {
		if p, err := strconv.Atoi(hostPart[colonIdx+1:]); err == nil && p >= 1 && p <= 65535 {
			port = p
			hostPart = hostPart[:colonIdx]
		}
	}
	u := user
	return models.Device{
		ID:         "adhoc-" + hostPart,
		Name:       hostPart,
		Host:       hostPart,
		Port:       port,
		Username:   &u,
		DeviceType: "generic",
	}
}

// ConnectByIdentifier directly connects an interactive SSH session to an inventory or ad-hoc target.
func ConnectByIdentifier(inv *InventoryManager, logger *SessionLogger, identifier string, r ...*bufio.Reader) error {
	reader := getStdinReader(r...)
	sessionDev := resolveOrAdhocDevice(inv, identifier)

	if sessionDev.GetPassword() == "" && DefaultVault.HasVault() {
		if !DefaultVault.IsUnlocked() {
			PromptUnlockOrEraseVault(DefaultVault, reader)
		}
		if DefaultVault.IsUnlocked() {
			if savedPwd, ok := DefaultVault.GetCredential(sessionDev.ID, sessionDev.Host, sessionDev.GetUsername()); ok {
				fmt.Printf("[+] Using saved credential from encrypted vault for %s@%s\n", sessionDev.GetUsername(), sessionDev.Host)
				sessionDev.Password = &savedPwd
			}
		}
	}

	if sessionDev.GetPassword() == "" && strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK")) == "" && sessionDev.GetKeyPath() == "" {
		pwd, err := ReadPasswordMasked(fmt.Sprintf("Enter SSH password for %s@%s: ", sessionDev.GetUsername(), sessionDev.Host), reader)
		if err != nil {
			return err
		}
		if pwd != "" {
			sessionDev.Password = &pwd
		}
	}

	terminal := InteractiveTerminalSession{}
	_, err := terminal.RunInteractive(sessionDev, logger)
	return err
}

// ExecCLI executes one or more commands against a target expression (all, inventory match, or ad-hoc host) from the CLI.
func ExecCLI(inv *InventoryManager, logger *SessionLogger, targetExpr string, commands []string, timeoutSec float64, jsonOut bool, r ...*bufio.Reader) error {
	if len(commands) == 0 {
		return fmt.Errorf("at least one command is required")
	}
	reader := getStdinReader(r...)

	var targets []models.Device
	if strings.EqualFold(strings.TrimSpace(targetExpr), "all") {
		if inv != nil {
			for _, d := range inv.Query(nil, nil, nil, nil, "name", true) {
				targets = append(targets, *d)
			}
		}
	} else {
		if inv != nil {
			all := inv.Query(nil, nil, nil, nil, "name", true)
			for _, termExpr := range strings.Split(targetExpr, ",") {
				tClean := strings.TrimSpace(termExpr)
				if tClean == "" {
					continue
				}
				matched := false
				for _, d := range all {
					if deviceMatchesTerm(d, tClean) {
						targets = append(targets, *d)
						matched = true
					}
				}
				if !matched {
					targets = append(targets, resolveOrAdhocDevice(nil, tClean))
				}
			}
		} else {
			targets = append(targets, resolveOrAdhocDevice(nil, targetExpr))
		}
	}

	if len(targets) == 0 {
		return fmt.Errorf("no matching SSH target devices found for %q", targetExpr)
	}

	// Hydrate credentials from vault if unlocked (or prompt to unlock when not in non-interactive JSON mode)
	if DefaultVault.HasVault() && !DefaultVault.IsUnlocked() && !jsonOut {
		PromptUnlockOrEraseVault(DefaultVault, reader)
	}
	if DefaultVault.IsUnlocked() {
		for i := range targets {
			if targets[i].GetPassword() == "" {
				if savedPwd, ok := DefaultVault.GetCredential(targets[i].ID, targets[i].Host, targets[i].GetUsername()); ok {
					pwdCopy := savedPwd
					targets[i].Password = &pwdCopy
				}
			}
		}
	}

	policy := NewNetPulseHostKeyPolicy("")
	policy.QuietTOFU = jsonOut
	executor := &FleetExecutor{
		maxWorkers:     10,
		defaultTimeout: timeoutSec,
		manager:        SSHSessionManager{HostKeyPolicy: policy},
	}

	results := executor.RunFleet(targets, commands, nil)

	if logger != nil {
		for _, res := range results {
			if res.Stdout != "" || res.Stderr != "" {
				hostLabel := res.DiscoveredHostname
				if hostLabel == "" {
					hostLabel = res.Host
				}
				dur := res.DurationSeconds
				_, _ = logger.LogSessionOutput(hostLabel, res.Stdout+res.Stderr, res.DeviceName, "", &dur, commands)
			}
		}
	}

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(results)
	} else {
		for _, res := range results {
			status := "OK"
			if !res.Success {
				status = fmt.Sprintf("FAIL (exit %d: %s)", res.ExitStatus, res.ErrorMessage)
			}
			fmt.Printf("\n=== %s (%s) [%s | %.2fs] ===\n", res.DeviceName, res.Host, status, res.DurationSeconds)
			if strings.TrimSpace(res.Stdout) != "" {
				fmt.Println(strings.TrimRight(res.Stdout, "\r\n"))
			}
			if strings.TrimSpace(res.Stderr) != "" {
				fmt.Fprintf(os.Stderr, "[stderr] %s\n", strings.TrimRight(res.Stderr, "\r\n"))
			}
		}
	}

	for _, res := range results {
		if !res.Success {
			return fmt.Errorf("one or more SSH targets failed execution")
		}
	}
	return nil
}
