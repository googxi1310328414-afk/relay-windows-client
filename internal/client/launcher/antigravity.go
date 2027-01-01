package launcher

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	_ "modernc.org/sqlite"

	"chatgpt-relay/internal/client/catrust"
	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/dummyauth"
)

// AntigravityLaunchOptions configures launching Antigravity IDE/Desktop with a strictly
// isolated Relay profile directory, dummy OAuth credentials only, local daemon proxy,
// and local/org CA trust bundles. It NEVER reads or modifies host ~/.gemini/antigravity
// or %APPDATA%\Antigravity.
type AntigravityLaunchOptions struct {
	ExplicitAppPath string
	ProxyURL        string
	Bundles         catrust.BundlePaths
	Paths           config.Paths
	Binding         *config.Binding
	ProfileDir      string // Optional isolated override (defaults to Paths.AntigravityProfileDir())
	ExtraArgs       []string
}

// AntigravityLaunch holds the prepared command and isolated profile paths.
type AntigravityLaunch struct {
	Cmd         *exec.Cmd
	Description string
	ProfileDir  string
	UserDataDir string
	AppDataDir  string
	GeminiDir   string
	StateDBPath string
	AuthPath    string
}

// DiscoverAntigravityBinary locates the locally installed Antigravity desktop binary.
func DiscoverAntigravityBinary(explicit string) (string, error) {
	if p := strings.TrimSpace(explicit); p != "" {
		if _, err := os.Stat(p); err != nil {
			return "", fmt.Errorf("configured Antigravity executable not found: %w", err)
		}
		return p, nil
	}
	var candidates []string
	switch runtime.GOOS {
	case "windows":
		localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
		pf := strings.TrimSpace(os.Getenv("ProgramFiles"))
		pf86 := strings.TrimSpace(os.Getenv("ProgramFiles(x86)"))
		if localApp != "" {
			candidates = append(candidates,
				filepath.Join(localApp, "Programs", "Antigravity", "Antigravity.exe"),
				filepath.Join(localApp, "Antigravity", "Antigravity.exe"),
			)
		}
		if pf != "" {
			candidates = append(candidates, filepath.Join(pf, "Antigravity", "Antigravity.exe"))
		}
		if pf86 != "" {
			candidates = append(candidates, filepath.Join(pf86, "Antigravity", "Antigravity.exe"))
		}
		if regExe, _ := DiscoverWindowsAntigravityInstall(); regExe != "" {
			candidates = append(candidates, regExe)
		}
	case "darwin":
		candidates = append(candidates, "/Applications/Antigravity.app")
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			candidates = append(candidates, filepath.Join(home, "Applications", "Antigravity.app"))
		}
	default:
		candidates = append(candidates,
			"/usr/bin/antigravity",
			"/usr/local/bin/antigravity",
			"/opt/Antigravity/antigravity",
			"/opt/antigravity/antigravity",
		)
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c, nil
		}
	}
	if p, err := exec.LookPath("antigravity"); err == nil && strings.TrimSpace(p) != "" {
		return p, nil
	}
	return "", errors.New("未找到 Antigravity 桌面程序，请在子应用设置中选择本地 Antigravity 可执行文件路径")
}

// PrepareAntigravityLaunch prepares an isolated profile directory seeded ONLY with
// device-scoped dummy OAuth artifacts, and returns the managed exec.Cmd wired through
// the local daemon proxy and local/org CA trust bundles.
func PrepareAntigravityLaunch(opts AntigravityLaunchOptions) (*AntigravityLaunch, error) {
	if opts.Binding == nil {
		return nil, errors.New("launcher: binding is required to launch Antigravity")
	}
	binPath, err := DiscoverAntigravityBinary(opts.ExplicitAppPath)
	if err != nil {
		return nil, err
	}

	profileDir := strings.TrimSpace(opts.ProfileDir)
	if profileDir == "" {
		if strings.TrimSpace(opts.Paths.Home) == "" {
			return nil, errors.New("launcher: relay home path is required for isolated Antigravity profile")
		}
		profileDir = opts.Paths.AntigravityProfileDir()
	}
	userDataDir := filepath.Join(profileDir, "user-data")
	appDataDir := filepath.Join(profileDir, "app-data")
	geminiDir := filepath.Join(profileDir, "gemini")
	globalStorageDir := filepath.Join(userDataDir, "User", "globalStorage")
	for _, dir := range []string{profileDir, userDataDir, appDataDir, geminiDir, globalStorageDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create isolated antigravity directory %s: %w", dir, err)
		}
	}

	id := dummyauth.Identity{
		DeviceID:       opts.Binding.DeviceID,
		DummyAccountID: opts.Binding.DummyAccountID,
		DummyUserID:    opts.Binding.DummyUserID,
		Email:          opts.Binding.EmployeeEmail,
		PlanType:       opts.Binding.AntigravityPlanType,
		HMACSecret:     opts.Binding.DummyJWTSecret,
	}
	if id.PlanType == "" {
		id.PlanType = opts.Binding.PlanType
	}

	stateDBPath := filepath.Join(globalStorageDir, "state.vscdb")
	if err := seedAntigravityIsolatedStateDB(stateDBPath, id); err != nil {
		return nil, fmt.Errorf("seed isolated antigravity state.vscdb: %w", err)
	}

	authJSON, _, err := dummyauth.BuildAntigravityAuthJSON(id)
	if err != nil {
		return nil, fmt.Errorf("build dummy antigravity auth.json: %w", err)
	}
	authPath := filepath.Join(profileDir, "auth.json")
	if err := os.WriteFile(authPath, authJSON, 0o600); err != nil {
		return nil, fmt.Errorf("write dummy antigravity auth.json: %w", err)
	}

	proxyURL := strings.TrimSpace(opts.ProxyURL)
	if proxyURL == "" {
		bCopy := *opts.Binding
		bCopy.FillDefaults()
		proxyURL = "http://" + bCopy.DaemonProxyAddr
	}

	args := []string{
		"--user-data-dir=" + userDataDir,
		"--proxy-server=" + proxyURL,
		"--proxy-bypass-list=localhost;127.0.0.1;::1",
	}
	args = append(args, opts.ExtraArgs...)

	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" && strings.HasSuffix(strings.ToLower(binPath), ".app") {
		cmd = exec.Command("/usr/bin/open", append([]string{"-a", binPath, "--args"}, args...)...)
	} else {
		cmd = exec.Command(binPath, args...)
	}
	cmd.Env = buildAntigravityEnv(nativeEnvironment(os.Environ()), proxyURL, opts.Bundles, appDataDir, geminiDir)

	return &AntigravityLaunch{
		Cmd:         cmd,
		Description: binPath,
		ProfileDir:  profileDir,
		UserDataDir: userDataDir,
		AppDataDir:  appDataDir,
		GeminiDir:   geminiDir,
		StateDBPath: stateDBPath,
		AuthPath:    authPath,
	}, nil
}

func seedAntigravityIsolatedStateDB(dbPath string, id dummyauth.Identity) error {
	authStatusBytes, _, err := dummyauth.BuildAntigravityAuthStatusJSON(id)
	if err != nil {
		return err
	}
	oauthProtoB64, _, err := dummyauth.BuildAntigravityOAuthTokenProtoB64(id)
	if err != nil {
		return err
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return err
	}
	defer db.Close()

	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)`); err != nil {
		return err
	}
	for _, kv := range []struct{ key, val string }{
		{dummyauth.AntigravityAuthStatusStateKey, string(authStatusBytes)},
		{dummyauth.AntigravityUnifiedStateKey, oauthProtoB64},
	} {
		if _, err := db.Exec(`INSERT OR REPLACE INTO ItemTable(key, value) VALUES(?, ?)`, kv.key, kv.val); err != nil {
			return err
		}
	}
	return nil
}

func buildAntigravityEnv(base []string, proxyURL string, bundles catrust.BundlePaths, appDataDir, geminiDir string) []string {
	overrides := map[string]string{
		"HTTP_PROXY":               proxyURL,
		"HTTPS_PROXY":              proxyURL,
		"ALL_PROXY":                proxyURL,
		"http_proxy":               proxyURL,
		"https_proxy":              proxyURL,
		"all_proxy":                proxyURL,
		"AGY_PROXY_URL":            proxyURL,
		"NO_PROXY":                 "localhost,127.0.0.1,::1",
		"no_proxy":                 "localhost,127.0.0.1,::1",
		"NODE_USE_ENV_PROXY":       "1",
		"ANTIGRAVITY_APP_DATA_DIR": appDataDir,
		"ANTIGRAVITY_GEMINI_DIR":   geminiDir,
	}
	if strings.TrimSpace(bundles.MergedBundlePath) != "" {
		overrides["AGY_CA_CERT"] = bundles.MergedBundlePath
		overrides["SSL_CERT_FILE"] = bundles.MergedBundlePath
		overrides["REQUESTS_CA_BUNDLE"] = bundles.MergedBundlePath
		overrides["CURL_CA_BUNDLE"] = bundles.MergedBundlePath
	} else if strings.TrimSpace(bundles.ExtraCAPath) != "" {
		overrides["AGY_CA_CERT"] = bundles.ExtraCAPath
	}
	if strings.TrimSpace(bundles.ExtraCAPath) != "" {
		overrides["NODE_EXTRA_CA_CERTS"] = bundles.ExtraCAPath
	} else if strings.TrimSpace(bundles.MergedBundlePath) != "" {
		overrides["NODE_EXTRA_CA_CERTS"] = bundles.MergedBundlePath
	}

	skip := make(map[string]struct{}, len(overrides)+10)
	for k := range overrides {
		skip[strings.ToLower(k)] = struct{}{}
	}
	for _, hostCredKey := range []string{
		"google_application_credentials",
		"google_cloud_project",
		"gcloud_project",
		"cloudsdk_core_project",
		"cloudsdk_auth_access_token",
		"google_oauth_access_token",
		"google_api_key",
		"gemini_api_key",
		"antigravity_api_key",
		"openai_base_url",
	} {
		skip[hostCredKey] = struct{}{}
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if _, drop := skip[strings.ToLower(k)]; drop {
			continue
		}
		out = append(out, entry)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}
