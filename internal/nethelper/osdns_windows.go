//go:build windows

package nethelper

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows/registry"

	"chatgpt-relay/internal/protocol/egress"
)

const (
	nrptCommentTag   = "ChatGPTRelayNetHelper"
	nrptPolicyRegKey = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
)

var (
	modDnsapi                 = syscall.NewLazyDLL("dnsapi.dll")
	procDnsFlushResolverCache = modDnsapi.NewProc("DnsFlushResolverCache")
)

type nrptJournal struct {
	Namespaces []string  `json:"namespaces"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func flushWindowsDNSCache() {
	if err := procDnsFlushResolverCache.Find(); err == nil {
		_, _, _ = procDnsFlushResolverCache.Call()
	}
}

// listManagedNRPTRulesFromRegistry inspects Windows' local NRPT policy registry key
// directly in <1ms without spawning PowerShell.
func listManagedNRPTRulesFromRegistry() ([]string, error) {
	root, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptPolicyRegKey, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer root.Close()

	subkeys, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	var namespaces []string
	for _, sub := range subkeys {
		sk, serr := registry.OpenKey(registry.LOCAL_MACHINE, nrptPolicyRegKey+`\`+sub, registry.QUERY_VALUE)
		if serr != nil {
			continue
		}
		comment, _, cerr := sk.GetStringValue("Comment")
		if cerr == nil && strings.TrimSpace(comment) == nrptCommentTag {
			added := 0
			if names, _, nerr := sk.GetStringsValue("Name"); nerr == nil {
				for _, n := range names {
					if s := strings.TrimSpace(n); s != "" {
						namespaces = append(namespaces, s)
						added++
					}
				}
			} else if single, _, serr2 := sk.GetStringValue("Name"); serr2 == nil {
				if s := strings.TrimSpace(single); s != "" {
					namespaces = append(namespaces, s)
					added++
				}
			}
			if added == 0 {
				namespaces = append(namespaces, sub)
			}
		}
		_ = sk.Close()
	}
	return namespaces, nil
}

// EnableOSDNSCapture installs Windows NRPT rules pointing managed ChatGPT/OpenAI
// domains to dnsServerIP (127.0.0.1) and persists a crash-recovery journal.
func EnableOSDNSCapture(journalPath string, domains []string, dnsServerIP string) error {
	if dnsServerIP == "" {
		dnsServerIP = "127.0.0.1"
	}
	if net.ParseIP(dnsServerIP) == nil {
		return fmt.Errorf("nethelper: invalid dnsServerIP %q", dnsServerIP)
	}
	// First remove any stale rules from previous runs.
	_ = DisableOSDNSCapture(journalPath)

	var namespaces []string
	var scriptLines []string
	for _, d := range domains {
		d = strings.TrimSpace(strings.ToLower(strings.TrimPrefix(d, ".")))
		if !egress.IsValidHostname(d) {
			continue
		}
		ns := "." + d
		namespaces = append(namespaces, ns)
		safeNS := strings.ReplaceAll(ns, "'", "''")
		safeIP := strings.ReplaceAll(dnsServerIP, "'", "''")
		scriptLines = append(scriptLines,
			fmt.Sprintf(`Add-DnsClientNrptRule -Namespace '%s' -NameServers '%s' -Comment '%s' | Out-Null`, safeNS, safeIP, nrptCommentTag),
		)
	}
	if len(scriptLines) == 0 {
		return nil
	}

	if journalPath != "" {
		_ = os.MkdirAll(filepath.Dir(journalPath), 0o700)
		raw, _ := json.MarshalIndent(nrptJournal{Namespaces: namespaces, UpdatedAt: time.Now().UTC()}, "", "  ")
		_ = os.WriteFile(journalPath, raw, 0o600)
	}

	script := "try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch {}; $ErrorActionPreference='Stop'; " + strings.Join(scriptLines, "; ") + "; try { Clear-DnsClientCache -ErrorAction SilentlyContinue } catch {}"
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		_ = DisableOSDNSCapture(journalPath)
		return fmt.Errorf("nethelper: install Windows NRPT rules failed (run as Administrator): %w (%s)", err, strings.TrimSpace(decodeWindowsConsoleOutput(out)))
	}
	flushWindowsDNSCache()
	return nil
}

// DisableOSDNSCapture removes all NRPT rules tagged with ChatGPTRelayNetHelper and flushes DNS cache.
func DisableOSDNSCapture(journalPath string) error {
	journalExists := false
	if strings.TrimSpace(journalPath) != "" {
		if _, statErr := os.Stat(journalPath); statErr == nil {
			journalExists = true
		}
	}
	if rules, regErr := listManagedNRPTRulesFromRegistry(); regErr == nil && len(rules) == 0 && !journalExists {
		flushWindowsDNSCache()
		return nil
	}

	script := fmt.Sprintf(
		`try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch {}; $rules = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq '%s' }); foreach ($r in $rules) { Remove-DnsClientNrptRule -Name $r.Name -Force -ErrorAction SilentlyContinue }; try { Clear-DnsClientCache -ErrorAction SilentlyContinue } catch {}`,
		nrptCommentTag,
	)
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	flushWindowsDNSCache()
	if remaining, regErr := listManagedNRPTRulesFromRegistry(); regErr == nil {
		if len(remaining) > 0 {
			if err != nil {
				return fmt.Errorf("nethelper: remove Windows NRPT rules failed (%d remaining): %w (%s)", len(remaining), err, strings.TrimSpace(decodeWindowsConsoleOutput(out)))
			}
			return fmt.Errorf("nethelper: %d Windows NRPT rule(s) still active after cleanup", len(remaining))
		}
	} else if err != nil {
		return fmt.Errorf("nethelper: remove Windows NRPT rules failed: %w (%s)", err, strings.TrimSpace(decodeWindowsConsoleOutput(out)))
	}
	if strings.TrimSpace(journalPath) != "" {
		_ = os.Remove(journalPath)
	}
	return nil
}

// CheckOSDNSCaptureStatus inspects active Windows NRPT rules tagged with ChatGPTRelayNetHelper.
func CheckOSDNSCaptureStatus() (bool, []string, error) {
	if namespaces, err := listManagedNRPTRulesFromRegistry(); err == nil {
		return len(namespaces) > 0, namespaces, nil
	}
	script := fmt.Sprintf(`try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch {}; Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq '%s' } | ForEach-Object { $_.Namespace }`, nrptCommentTag)
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return false, nil, fmt.Errorf("nethelper: query Windows NRPT rules: %w", err)
	}
	var namespaces []string
	for _, line := range strings.Split(decodeWindowsConsoleOutput(out), "\n") {
		ns := strings.TrimSpace(line)
		if ns != "" {
			namespaces = append(namespaces, ns)
		}
	}
	return len(namespaces) > 0, namespaces, nil
}
