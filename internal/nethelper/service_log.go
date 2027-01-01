package nethelper

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	serviceLogFileName   = "nethelper.log"
	maxServiceLogBytes   = 512 * 1024
	defaultServiceTailSz = 1024
)

// ServiceLogPath returns the diagnostic log path inside the given nethelper state directory.
func ServiceLogPath(stateDir string) string {
	dir := strings.TrimSpace(stateDir)
	if dir == "" {
		dir = DefaultServiceStateDir()
	}
	return filepath.Join(dir, serviceLogFileName)
}

// OpenServiceLogFile opens (and rotates when >512 KiB) the persistent service log file.
func OpenServiceLogFile(stateDir string) (*os.File, string, error) {
	logPath := ServiceLogPath(stateDir)
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return nil, logPath, err
	}
	if info, err := os.Stat(logPath); err == nil && info.Size() >= maxServiceLogBytes {
		backup := logPath + ".1"
		_ = os.Remove(backup)
		_ = os.Rename(logPath, backup)
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, logPath, err
	}
	return f, logPath, nil
}

// ReadServiceLogTail reads the last maxBytes of nethelper.log as a single sanitized diagnostic snippet.
func ReadServiceLogTail(stateDir string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = defaultServiceTailSz
	}
	logPath := ServiceLogPath(stateDir)
	f, err := os.Open(logPath)
	if err != nil {
		return ""
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || info.Size() <= 0 {
		return ""
	}
	size := info.Size()
	offset := int64(0)
	if size > int64(maxBytes) {
		offset = size - int64(maxBytes)
	}
	buf := make([]byte, size-offset)
	n, err := f.ReadAt(buf, offset)
	if err != nil && n == 0 {
		return ""
	}
	raw := string(buf[:n])
	if offset > 0 {
		if nl := strings.IndexByte(raw, '\n'); nl >= 0 && nl+1 < len(raw) {
			raw = raw[nl+1:]
		}
	}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var kept []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		kept = append(kept, line)
	}
	if len(kept) > 6 {
		kept = kept[len(kept)-6:]
	}
	// Prioritize the most recent FATAL line so truncated single-line error outputs
	// (such as install-service-result.json) always surface the root cause first.
	for i := len(kept) - 1; i >= 0; i-- {
		if strings.Contains(kept[i], "FATAL:") {
			return strings.Join(kept[i:], " | ")
		}
	}
	return strings.Join(kept, " | ")
}

// ExtractServiceExecutablePath parses the executable path from a Windows SCM
// ImagePath command line (either `"C:\path\relay-net-helper.exe" run ...` or unquoted).
func ExtractServiceExecutablePath(binaryPath string) string {
	s := strings.TrimSpace(binaryPath)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, `"`) {
		if end := strings.IndexByte(s[1:], '"'); end >= 0 {
			return strings.TrimSpace(s[1 : 1+end])
		}
		return strings.TrimSpace(strings.Trim(s, `"`))
	}
	if idx := indexASCIIFoldString(s, ".exe"); idx >= 0 {
		return strings.TrimSpace(s[:idx+4])
	}
	if sp := strings.IndexAny(s, " \t"); sp > 0 {
		return strings.TrimSpace(s[:sp])
	}
	return s
}

func indexASCIIFoldString(haystack, lowerNeedle string) int {
	n := len(lowerNeedle)
	if n == 0 || len(haystack) < n {
		return -1
	}
	first := lowerNeedle[0]
	for i := 0; i <= len(haystack)-n; i++ {
		b := haystack[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != first {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			c := haystack[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != lowerNeedle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// IsServiceBinaryMissing reports whether an installed Windows service ImagePath
// points to an absolute executable path that no longer exists on disk (e.g. after
// moving/renaming the portable client folder).
func IsServiceBinaryMissing(binaryPath string) bool {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return false
	}
	exe := ExtractServiceExecutablePath(binaryPath)
	if exe == "" || !filepath.IsAbs(exe) {
		return false
	}
	_, err := os.Stat(exe)
	return os.IsNotExist(err)
}

func formatServiceStartError(baseErr error, stateDir string) error {
	if baseErr == nil {
		return nil
	}
	tail := ReadServiceLogTail(stateDir, defaultServiceTailSz)
	if tail == "" {
		return baseErr
	}
	low := strings.ToLower(tail)
	hint := ""
	if strings.Contains(low, "access permissions") || strings.Contains(low, "wsaeacces") || strings.Contains(low, "10013") {
		hint = "; hint: Windows excluded port range may block 127.0.0.1:19825 (check `netsh interface ipv4 show excludedportrange protocol=tcp` or reinstall with `--control`)"
	}
	return fmt.Errorf("%w (log %s: %s%s)", baseErr, ServiceLogPath(stateDir), tail, hint)
}
