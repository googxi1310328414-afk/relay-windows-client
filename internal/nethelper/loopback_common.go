package nethelper

import (
	"regexp"
	"slices"
	"strings"
)

// LoopbackStatus summarizes installed OpenAI MSIX apps and their CheckNetIsolation LoopbackExempt status.
type LoopbackStatus struct {
	InstalledPFNs []string `json:"installed_pfns"`
	ExemptPFNs    []string `json:"exempt_pfns"`
	MissingPFNs   []string `json:"missing_pfns"`
}

var pfnPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$`)

// IsValidPFN validates a Windows MSIX PackageFamilyName before passing it to CheckNetIsolation.
func IsValidPFN(pfn string) bool {
	return pfnPattern.MatchString(strings.TrimSpace(pfn))
}

// IsOpenAIAppPFN reports whether pfn matches unified OpenAI.Codex_* / OpenAI.CodexBeta_*
// or OpenAI.ChatGPT-Desktop_* / OpenAI.ChatGPT_* (strictly excluding *PrimaryRuntime* helpers).
func IsOpenAIAppPFN(pfn string) bool {
	low := strings.ToLower(strings.TrimSpace(pfn))
	if low == "" || strings.Contains(low, "primaryruntime") {
		return false
	}
	return strings.HasPrefix(low, "openai.codex_") ||
		low == "openai.codex" ||
		strings.HasPrefix(low, "openai.codexbeta_") ||
		low == "openai.codexbeta" ||
		strings.HasPrefix(low, "openai.chatgpt-desktop_") ||
		low == "openai.chatgpt-desktop" ||
		strings.HasPrefix(low, "openai.chatgpt_") ||
		low == "openai.chatgpt"
}

// ExtractOpenAIPFNFromPackageFullName derives a PackageFamilyName (<Name>_<PublisherId>)
// from a Windows AppModel PackageFullName (<Name>_<Version>_<Arch>_<ResourceId>_<PublisherId>)
// and returns it only when it is a valid OpenAI desktop MSIX PFN.
func ExtractOpenAIPFNFromPackageFullName(fullName string) string {
	fullName = strings.TrimSpace(fullName)
	if fullName == "" {
		return ""
	}
	first := strings.IndexByte(fullName, '_')
	last := strings.LastIndexByte(fullName, '_')
	if first <= 0 || last <= first || last+1 >= len(fullName) {
		return ""
	}
	pfn := fullName[:first] + "_" + fullName[last+1:]
	if !IsValidPFN(pfn) || !IsOpenAIAppPFN(pfn) {
		return ""
	}
	return pfn
}

// ParseCheckNetIsolationShow extracts normalized PackageFamilyNames from
// `CheckNetIsolation.exe LoopbackExempt -s` output.
func ParseCheckNetIsolationShow(output string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		// Windows outputs lines like: "Name: openai.codex_2p2nqsd0c76g0" (or localized label followed by ": <pfn>")
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		val := strings.TrimSpace(line[idx+1:])
		if !IsValidPFN(val) {
			continue
		}
		// Skip SID lines like "S-1-15-2-..."
		if strings.HasPrefix(strings.ToUpper(val), "S-1-") {
			continue
		}
		low := strings.ToLower(val)
		if _, dup := seen[low]; !dup {
			seen[low] = struct{}{}
			out = append(out, val)
		}
	}
	return out
}

// ComputeLoopbackStatus computes OpenAI MSIX loopback exemption coverage from installed and exempt lists.
func ComputeLoopbackStatus(installedPFNs, allExemptPFNs []string) LoopbackStatus {
	exemptSet := make(map[string]string, len(allExemptPFNs))
	for _, p := range allExemptPFNs {
		p = strings.TrimSpace(p)
		if p != "" {
			exemptSet[strings.ToLower(p)] = p
		}
	}

	var installed, exempt, missing []string
	seenInst := make(map[string]struct{})
	for _, p := range installedPFNs {
		p = strings.TrimSpace(p)
		if !IsValidPFN(p) {
			continue
		}
		low := strings.ToLower(p)
		if _, dup := seenInst[low]; dup {
			continue
		}
		seenInst[low] = struct{}{}
		installed = append(installed, p)
		if _, ok := exemptSet[low]; ok {
			exempt = append(exempt, p)
		} else {
			missing = append(missing, p)
		}
	}

	// Sort with OpenAI.Codex* first, then OpenAI.ChatGPT-Desktop*.
	sortOpenAIPFNs(installed)
	sortOpenAIPFNs(exempt)
	sortOpenAIPFNs(missing)

	return LoopbackStatus{
		InstalledPFNs: installed,
		ExemptPFNs:    exempt,
		MissingPFNs:   missing,
	}
}

func openAIPFNPriority(pfn string) int {
	low := strings.ToLower(strings.TrimSpace(pfn))
	switch {
	case strings.HasPrefix(low, "openai.codex_") || low == "openai.codex":
		return 0
	case strings.HasPrefix(low, "openai.codexbeta_") || low == "openai.codexbeta":
		return 1
	case strings.HasPrefix(low, "openai.chatgpt-desktop_") || low == "openai.chatgpt-desktop":
		return 2
	case strings.HasPrefix(low, "openai.chatgpt_") || low == "openai.chatgpt":
		return 3
	default:
		return 4
	}
}

func sortOpenAIPFNs(pfns []string) {
	slices.SortFunc(pfns, func(a, b string) int {
		pa, pb := openAIPFNPriority(a), openAIPFNPriority(b)
		if pa != pb {
			if pa < pb {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(a), strings.ToLower(b))
	})
}
