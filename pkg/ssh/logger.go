package ssh

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
)

var (
	sensitivePatterns = []struct {
		re   *regexp.Regexp
		repl string
	}{
		{regexp.MustCompile(`(?i)(password\s+7\s+)\S+`), "$1[REDACTED]"},
		{regexp.MustCompile(`(?i)(secret\s+[05789]\s+)\S+`), "$1[REDACTED]"},
		{regexp.MustCompile(`(?i)(enable\s+(?:secret|password)(?:\s+\d+)?\s+)\S+`), "$1[REDACTED]"},
		{regexp.MustCompile(`(?i)(username\s+\S+(?:\s+privilege\s+\d+)?\s+(?:secret|password)(?:\s+\d+)?\s+)\S+`), "$1[REDACTED]"},
		{regexp.MustCompile(`(?i)((?:tacacs|radius)-server\s+(?:host\s+\S+\s+)?key(?:\s+\d+)?\s+)\S+`), "$1[REDACTED]"},
		{regexp.MustCompile(`(?i)(ip\s+ospf\s+message-digest-key\s+\d+\s+\S+\s+(?:\d+\s+)?)\S+`), "$1[REDACTED]"},
		{regexp.MustCompile(`(?i)(neighbor\s+\S+\s+password(?:\s+\d+)?\s+)\S+`), "$1[REDACTED]"},
		{regexp.MustCompile(`(?i)(set\s+(?:password|psksecret|private-key)\s+ENC\s+)\S+`), "$1[REDACTED]"},
		{regexp.MustCompile(`(?i)(snmp-server\s+community\s+)\S+`), "$1[REDACTED]"},
		{regexp.MustCompile(`(?i)(pre-shared-key(?:\s+(?:hex|local|ascii))?\s+)\S+`), "$1[REDACTED]"},
		{regexp.MustCompile(`(?i)(\bpassword=)\S+`), "$1[REDACTED]"},
		{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`), "[REDACTED PRIVATE KEY]"},
	}

	filenameSanitizeRE = regexp.MustCompile(`[^\w\-_\.]`)
)

type SessionLogger struct {
	BaseDir string
}

func NewSessionLogger(baseLogDir string) (*SessionLogger, error) {
	dir := strings.TrimSpace(baseLogDir)
	if dir == "" {
		if envDir := strings.TrimSpace(os.Getenv("NETPULSE_LOG_DIR")); envDir != "" {
			dir = envDir
		} else {
			home, err := os.UserHomeDir()
			if err != nil || home == "" {
				home = os.Getenv("HOME")
			}
			if home == "" {
				home = os.Getenv("USERPROFILE")
			}
			if home == "" {
				home, _ = os.Getwd()
			}
			dir = filepath.Join(home, "NetPulse_Session_Logs")
		}
	}
	if strings.HasPrefix(dir, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			dir = filepath.Join(home, dir[2:])
		}
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0o700)

	return &SessionLogger{BaseDir: dir}, nil
}

func (l *SessionLogger) SanitizeFilename(name string) string {
	return filenameSanitizeRE.ReplaceAllString(name, "_")
}

func (l *SessionLogger) CleanPrintableText(rawText string) string {
	if rawText == "" {
		return ""
	}

	// 1. Remove ANSI escape sequences
	stripped := ansiEscapeRE.ReplaceAllString(rawText, "")

	// 2. Normalize carriage returns
	stripped = strings.ReplaceAll(stripped, "\r\n", "\n")
	stripped = strings.ReplaceAll(stripped, "\r", "\n")

	// 3. Filter strictly for printable characters + newline + tab
	var b strings.Builder
	for _, r := range stripped {
		if r == '\n' || r == '\t' || unicode.IsPrint(r) {
			b.WriteRune(r)
		}
	}
	cleaned := b.String()

	// 4. Redact known sensitive router/switch credentials
	for _, pat := range sensitivePatterns {
		cleaned = pat.re.ReplaceAllString(cleaned, pat.repl)
	}

	return cleaned
}

func (l *SessionLogger) GenerateLogFilepath(hostname string, t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	timeStr := t.Format("150405")
	dateStr := t.Format("01-02-2006")
	safeHost := l.SanitizeFilename(hostname)
	filename := fmt.Sprintf("%s_%s_%s.txt", safeHost, timeStr, dateStr)
	return filepath.Join(l.BaseDir, filename)
}

func (l *SessionLogger) LogSessionOutput(
	hostname string,
	content string,
	targetName string,
	user string,
	duration *float64,
	commandsRun []string,
) (string, error) {
	now := time.Now()
	logPath := l.GenerateLogFilepath(hostname, now)
	cleanBody := l.CleanPrintableText(content)

	displayName := targetName
	if displayName == "" {
		displayName = hostname
	}
	connectedUser := user
	if connectedUser == "" {
		connectedUser = "unknown"
	}

	lines := []string{
		strings.Repeat("=", 78),
		"NetPulse SSH Session Log",
		fmt.Sprintf("Target Host / IP : %s", hostname),
		fmt.Sprintf("Display Name     : %s", displayName),
		fmt.Sprintf("Connected User   : %s", connectedUser),
		fmt.Sprintf("Timestamp        : %s", now.Format("2006-01-02 15:04:05")),
	}

	if duration != nil {
		lines = append(lines, fmt.Sprintf("Execution Time   : %.2fs", *duration))
	}
	if len(commandsRun) > 0 {
		lines = append(lines, fmt.Sprintf("Commands Run     : %s", strings.Join(commandsRun, ", ")))
	}
	lines = append(lines, strings.Repeat("=", 78))
	lines = append(lines, "\n--- SESSION OUTPUT ---\n")

	fullContent := strings.Join(lines, "\n") + cleanBody + "\n\n--- END OF SESSION ---\n"

	// Create collision-safe log file (O_CREATE|O_EXCL) so concurrent fleet jobs or rapid
	// reconnects within the same second never overwrite each other's transcript.
	finalPath := logPath
	ext := filepath.Ext(logPath)
	base := strings.TrimSuffix(logPath, ext)
	var outFile *os.File
	var openErr error
	for attempt := 0; attempt < 1000; attempt++ {
		if attempt > 0 {
			finalPath = fmt.Sprintf("%s_%d%s", base, attempt, ext)
		}
		outFile, openErr = os.OpenFile(finalPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if openErr == nil {
			break
		}
		if !os.IsExist(openErr) {
			return "", openErr
		}
	}
	if openErr != nil {
		return "", openErr
	}
	_, writeErr := outFile.WriteString(fullContent)
	closeErr := outFile.Close()
	if writeErr != nil {
		return "", writeErr
	}
	if closeErr != nil {
		return "", closeErr
	}

	return finalPath, nil
}
