package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/client/launcher"
	"chatgpt-relay/internal/protocol/wire"
)

var stopGPTTransparent = launcher.TerminateLeasedTransparentDesktop

func gptLaunchTarget(target string) bool {
	switch target {
	case "desktop", "chatgpt", "codex", "web", "cli", "fingerprint-browser", "skydive":
		return true
	}
	return false
}

// Write once. An interrupted response is reconciled using signed bootstrap
// rather than replaying a seat replacement.
func (s *Server) postGPTChoice(ctx context.Context, b *config.Binding, priv ed25519.PrivateKey, cmd wire.GPTSwitchRequest) (*wire.GPTDeviceSelection, error) {
	client, _ := s.currentGateway()
	if client == nil {
		return nil, errDeviceScope
	}
	origin := strings.TrimRight(b.ServerURL, "/")
	if _, e := config.BootstrapHost(origin); e != nil {
		return nil, errDeviceScope
	}
	raw, err := json.Marshal(cmd)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+wire.GPTSwitchPath+"?body_sha256="+wire.Hash256(string(raw)), bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if err = wire.SignDeviceControl(req, b.DeviceID, b.SK, priv); err != nil {
		return nil, errDeviceScope
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, errors.New("切换结果尚未确认，正在核对服务器状态")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		var problem wire.APIError
		_ = json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&problem)
		switch problem.Error.Code {
		case "gpt_device_full":
			return nil, errors.New("目标订阅名额已满，请刷新后选择要替换的电脑")
		case "gpt_selection_changed":
			return nil, errors.New("账号或设备状态已改变，请刷新后重新选择")
		}
		return nil, errors.New("切换未获确认，请检查订阅、设备授权和服务器版本")
	}
	var info wire.GPTDeviceSelection
	if err = json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&info); err != nil || info.Required || info.CurrentID != cmd.SubscriptionID {
		return nil, errors.New("服务器未确认目标订阅")
	}
	return &info, nil
}

// A visible picker reads the gateway’s cached options. A changed assignment
// requires a fresh per-device bootstrap before launching any managed app.
func (s *Server) uiGPTOptions(ctx context.Context) (map[string]any, error) {
	s.gptSwitchMu.Lock()
	defer s.gptSwitchMu.Unlock()
	return s.gptOptionsLocked(ctx)
}

func (s *Server) gptOptionsLocked(ctx context.Context) (map[string]any, error) {
	_, key := s.currentAuth()
	if len(key) != ed25519.PrivateKeySize {
		return nil, errDeviceScope
	}
	boot, b, err := s.readUIBootstrap(ctx, "gpt_selection=1&picker_only=1")
	if err != nil {
		return nil, err
	}
	if boot.DeviceID != b.DeviceID || b.EmployeeID != "" && boot.EmployeeID != b.EmployeeID {
		return nil, errDeviceScope
	}
	old, next := b.GPTSelection, boot.GPTSelection
	if (old == nil) != (next == nil) || old != nil && (old.Revision != next.Revision || old.CurrentID != next.CurrentID || old.Required != next.Required) {
		return s.syncDeviceLocked(ctx, "")
	}
	return map[string]any{"picker_only": true, "gpt_selection": next}, nil
}

func (s *Server) uiSwitchGPT(w http.ResponseWriter, r *http.Request, original *config.Binding, cmd wire.GPTSwitchRequest) {
	if !s.gptSwitchMu.TryLock() {
		writeLocalAPIError(w, 409, "gpt_busy", "订阅同步中，请稍后再试")
		return
	}
	defer s.gptSwitchMu.Unlock()
	before, key := s.currentAuth()
	if before == nil || before.DeviceID != original.DeviceID || before.GPTSelection == nil || cmd.Revision == "" || cmd.Revision != before.GPTSelection.Revision || cmd.SubscriptionID == "" || cmd.BindingID == "" {
		writeLocalAPIError(w, 409, "gpt_selection_changed", "订阅已变化，请刷新后重新选择")
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 45*time.Second)
	defer cancel()
	submit, cancelSubmit := context.WithTimeout(ctx, 12*time.Second)
	current, sendErr := s.postGPTChoice(submit, before, key, cmd)
	cancelSubmit()
	out, syncErr := s.syncDeviceLocked(ctx, "")
	after, _ := s.currentAuth()
	if syncErr != nil || after == nil || after.DeviceID != before.DeviceID || after.ServerURL != before.ServerURL || after.GPTSelection == nil {
		writeLocalAPIError(w, 502, "gpt_sync_failed", "订阅状态尚未同步，请刷新核对。请勿重复替换电脑。")
		return
	}
	selection := after.GPTSelection
	if selection.Required || selection.CurrentID != cmd.SubscriptionID || current != nil && current.Revision != selection.Revision {
		if sendErr == nil {
			sendErr = errors.New("订阅已变化，请重新选择")
		}
		writeLocalAPIError(w, 409, "gpt_selection_changed", sendErr.Error())
		return
	}
	valid := false
	for _, v := range selection.Options {
		if v.ID == selection.CurrentID && v.BindingID == cmd.BindingID {
			valid = true
		}
	}
	if !valid {
		writeLocalAPIError(w, 409, "gpt_selection_changed", "订阅绑定已更换，请刷新后重试")
		return
	}
	if before.GPTSelection.Revision != selection.Revision && !s.cfg.Isolated {
		started, issues := s.restartGPTApps(ctx, before, after)
		out["restarted"] = started
		out["restart_issues"] = issues
	}
	writeLocalJSON(w, 200, out)
}

func (s *Server) restartGPTApps(ctx context.Context, old, next *config.Binding) ([]string, []string) {
	var done, issues []string
	paths := s.cfg.Paths
	apps, err := (config.SubAppStore{Paths: paths}).Load()
	if err != nil {
		return nil, []string{"无法读取应用设置，请在控制台重新启动应用"}
	}
	proxy := s.Addrs().ProxyAddr
	if proxy == "" {
		proxy = old.DaemonProxyAddr
	}
	if proxy == "" || paths.Home == "" {
		return nil, []string{"无法确认托管窗口归属，已保留原窗口"}
	}
	reopen := func(target, title string, n int, e error) {
		if e != nil {
			issues = append(issues, title+" 未能安全关闭，请检查窗口状态")
			return
		}
		if n <= 0 {
			return
		}
		if _, e := s.launchUIClient(ctx, next, apps, target, "", false); e != nil {
			issues = append(issues, title+" 重新启动失败，请从快捷启动重试")
		} else {
			done = append(done, title)
		}
	}
	var desktop int
	var derr error
	// Native desktop mode does not change how the managed Web app is launched.
	if apps.Mode != "native" {
		desktop, derr = daemonTerminateManagedDesktopFn(proxy)
		if desktop == 0 && derr == nil {
			desktop, derr = stopGPTTransparent(paths.CodexAuthBackupDir())
		}
	}
	profile := paths.ManagedBrowserProfileDir(old)
	web, werr := daemonTerminateManagedWebFn(profile, proxy)
	if web == 0 && werr == nil && profile != paths.BrowserProfileDir() {
		// A Web window already open when the client upgraded may still be
		// on the old, isolated profile. The exact proxy must also match.
		web, werr = daemonTerminateManagedWebFn(paths.BrowserProfileDir(), proxy)
	}
	reopen("desktop", "ChatGPT", desktop, derr)
	reopen("web", "ChatGPT Web", web, werr)
	return done, issues
}
