//go:build windows

package nethelper

import (
	"fmt"
	"os/exec"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	appModelPackagesSubPath = `Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages`
	appxAllUserAppsSubPath  = `SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications`
)

func collectOpenAIPFNsFromRegKey(root registry.Key, path string, seen map[string]struct{}, out *[]string) {
	key, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return
	}
	defer key.Close()
	names, err := key.ReadSubKeyNames(0)
	if err != nil {
		return
	}
	for _, fullName := range names {
		pfn := ExtractOpenAIPFNFromPackageFullName(fullName)
		if pfn == "" {
			continue
		}
		low := strings.ToLower(pfn)
		if _, dup := seen[low]; dup {
			continue
		}
		seen[low] = struct{}{}
		*out = append(*out, pfn)
	}
}

// discoverOpenAIAppPFNsFromRegistry reads installed OpenAI MSIX PackageFamilyNames
// directly from the Windows AppModel registry in <2ms without spawning PowerShell
// (so AV/360 script blocking never breaks LoopbackExempt or Desktop discovery).
func discoverOpenAIAppPFNsFromRegistry() []string {
	seen := make(map[string]struct{})
	var pfns []string
	collectOpenAIPFNsFromRegKey(registry.CURRENT_USER, appModelPackagesSubPath, seen, &pfns)
	collectOpenAIPFNsFromRegKey(registry.LOCAL_MACHINE, appxAllUserAppsSubPath, seen, &pfns)
	// When running as LocalSystem Windows Service, user-installed MSIX packages live
	// under HKEY_USERS\<SID>\Software\Classes\Local Settings\...\AppModel\Repository\Packages.
	if hku, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS); err == nil {
		if sids, serr := hku.ReadSubKeyNames(0); serr == nil {
			for _, sid := range sids {
				if strings.HasSuffix(strings.ToLower(sid), "_classes") || sid == ".DEFAULT" {
					continue
				}
				collectOpenAIPFNsFromRegKey(registry.USERS, sid+`\`+appModelPackagesSubPath, seen, &pfns)
			}
		}
		_ = hku.Close()
	}
	sortOpenAIPFNs(pfns)
	return pfns
}

// DiscoverOpenAIAppPFNs finds installed Windows MSIX PackageFamilyNames for
// unified OpenAI.Codex_* / OpenAI.CodexBeta_* (prioritized first) and
// OpenAI.ChatGPT-Desktop_* / OpenAI.ChatGPT_*.
func DiscoverOpenAIAppPFNs() ([]string, error) {
	if pfns := discoverOpenAIAppPFNsFromRegistry(); len(pfns) > 0 {
		return pfns, nil
	}

	// Fallback: PowerShell Get-AppxPackage when registry enumeration yielded nothing.
	psScript := `try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch {}; ` +
		`$pkgs = @(); ` +
		`foreach ($pat in @('OpenAI.Codex*','OpenAI.ChatGPT-Desktop*','OpenAI.ChatGPT*')) { ` +
		`  try { $a = Get-AppxPackage -AllUsers -Name $pat -ErrorAction Stop; if ($a) { $pkgs += $a } } catch {} ` +
		`  try { $u = Get-AppxPackage -Name $pat -ErrorAction Stop; if ($u) { $pkgs += $u } } catch {} ` +
		`}; ` +
		`$pkgs | Select-Object -ExpandProperty PackageFamilyName -Unique`

	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", psScript)
	cmd.SysProcAttr = &windows.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("nethelper: discover OpenAI MSIX packages failed: %w", err)
	}
	var pfns []string
	seen := make(map[string]struct{})
	for _, line := range strings.Split(string(out), "\n") {
		pfn := strings.TrimSpace(line)
		if !IsValidPFN(pfn) || !IsOpenAIAppPFN(pfn) {
			continue
		}
		low := strings.ToLower(pfn)
		if _, dup := seen[low]; !dup {
			seen[low] = struct{}{}
			pfns = append(pfns, pfn)
		}
	}
	sortOpenAIPFNs(pfns)
	return pfns, nil
}

// ListLoopbackExemptions lists all PackageFamilyNames currently exempt via CheckNetIsolation.
func ListLoopbackExemptions() ([]string, error) {
	out, err := exec.Command("CheckNetIsolation.exe", "LoopbackExempt", "-s").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("nethelper: CheckNetIsolation LoopbackExempt -s failed: %w (%s)", err, strings.TrimSpace(decodeWindowsConsoleOutput(out)))
	}
	return ParseCheckNetIsolationShow(decodeWindowsConsoleOutput(out)), nil
}

// GetLoopbackStatus checks installed OpenAI MSIX apps against current CheckNetIsolation exemptions.
func GetLoopbackStatus() (LoopbackStatus, error) {
	installed, ierr := DiscoverOpenAIAppPFNs()
	exemptAll, eerr := ListLoopbackExemptions()
	if ierr != nil && eerr != nil {
		return LoopbackStatus{}, fmt.Errorf("nethelper: loopback status failed: %v; %v", ierr, eerr)
	}
	return ComputeLoopbackStatus(installed, exemptAll), nil
}

// EnableLoopbackExemptions adds CheckNetIsolation LoopbackExempt rules for the specified
// PFNs (or auto-discovered OpenAI.Codex_* / OpenAI.ChatGPT-Desktop_* PFNs when empty).
func EnableLoopbackExemptions(pfns ...string) ([]string, error) {
	targets, err := resolveLoopbackTargets(pfns, false)
	if err != nil {
		return nil, err
	}
	var applied []string
	for _, pfn := range targets {
		if !IsValidPFN(pfn) {
			return applied, fmt.Errorf("nethelper: invalid PackageFamilyName %q", pfn)
		}
		out, err := exec.Command("CheckNetIsolation.exe", "LoopbackExempt", "-a", "-n="+pfn).CombinedOutput()
		if err != nil {
			return applied, fmt.Errorf("nethelper: CheckNetIsolation -a -n=%s failed (run as Administrator): %w (%s)", pfn, err, strings.TrimSpace(decodeWindowsConsoleOutput(out)))
		}
		applied = append(applied, pfn)
	}
	return applied, nil
}

// DisableLoopbackExemptions removes CheckNetIsolation LoopbackExempt rules for the specified
// PFNs (or auto-discovered + currently exempt OpenAI PFNs when empty).
func DisableLoopbackExemptions(pfns ...string) ([]string, error) {
	targets, err := resolveLoopbackTargets(pfns, true)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, pfn := range targets {
		if !IsValidPFN(pfn) {
			return removed, fmt.Errorf("nethelper: invalid PackageFamilyName %q", pfn)
		}
		out, err := exec.Command("CheckNetIsolation.exe", "LoopbackExempt", "-d", "-n="+pfn).CombinedOutput()
		if err != nil {
			return removed, fmt.Errorf("nethelper: CheckNetIsolation -d -n=%s failed (run as Administrator): %w (%s)", pfn, err, strings.TrimSpace(decodeWindowsConsoleOutput(out)))
		}
		removed = append(removed, pfn)
	}
	return removed, nil
}

func resolveLoopbackTargets(explicit []string, includeCurrentlyExempt bool) ([]string, error) {
	var candidates []string
	if len(explicit) > 0 {
		candidates = append(candidates, explicit...)
	} else {
		installed, err := DiscoverOpenAIAppPFNs()
		if err == nil {
			candidates = append(candidates, installed...)
		}
		if includeCurrentlyExempt {
			if exempt, eerr := ListLoopbackExemptions(); eerr == nil {
				for _, p := range exempt {
					if IsOpenAIAppPFN(p) {
						candidates = append(candidates, p)
					}
				}
			}
		}
	}
	var out []string
	seen := make(map[string]struct{})
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		low := strings.ToLower(c)
		if _, dup := seen[low]; !dup {
			seen[low] = struct{}{}
			out = append(out, c)
		}
	}
	sortOpenAIPFNs(out)
	return out, nil
}
