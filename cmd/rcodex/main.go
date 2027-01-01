// Command rcodex is a lightweight codex-style global entrypoint that launches
// managed Codex CLI via ChatGPT Relay in the current or specified directory.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"

	"chatgpt-relay/internal/protocol/wire"
)

type launcherConfig struct {
	RelayClientPath string `json:"relay_client_path"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 {
		switch args[0] {
		case "--relay-version":
			fmt.Fprintf(stdout, "rcodex %s (%s/%s)\n", wire.Version, runtime.GOOS, runtime.GOARCH)
			return 0
		case "--relay-help", "-h", "--help":
			printUsage(stdout)
			return 0
		}
	}

	clientBin, err := resolveRelayClientBinary()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	cmdArgs := make([]string, 0, len(args)+1)
	cmdArgs = append(cmdArgs, "codex")
	cmdArgs = append(cmdArgs, args...)

	cmd := exec.Command(clientBin, cmdArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		fmt.Fprintf(stderr, "error: failed to launch relay-client (%s): %v\n", clientBin, err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `rcodex %s - ChatGPT Relay Codex CLI 快捷启动器（类 codex 体验）

用法:
  rcodex                               在当前终端目录启动受管 Codex CLI
  rcodex <目录路径> [codex 参数...]     在指定目录启动（支持 . / ./app / ~/proj / 绝对路径）
  rcodex -C <目录> [codex 参数...]      指定工作目录启动（等价于 --cd / --dir / --cwd）
  rcodex exec "<任务>"                  在当前目录执行非交互式 Codex 任务
  rcodex resume --last                 恢复当前目录最近的 Codex 会话
  rcodex --provider custom -m <模型>   覆写模型提供方或模型
  rcodex -- <codex 原生参数...>         原样透传参数给官方 Codex CLI（如 rcodex -- --help）
  rcodex --relay-version               查看 rcodex 版本号

提示:
  - 在任意项目目录直接运行 rcodex，会自动沿用当前工作目录与本地控制中心保存的 CLI 偏好。
  - 若需管理设备接入、查看状态或卸载全局命令，请运行 relay-client ui / relay-client cli status。
`, wire.Version)
}

func relayClientFilename() string {
	if runtime.GOOS == "windows" {
		return "relay-client.exe"
	}
	return "relay-client"
}

func resolveRelayClientBinary() (string, error) {
	return resolveRelayClientBinaryWith(os.Getenv("CHATGPT_RELAY_CLIENT_BIN"), "", os.Getenv("CHATGPT_RELAY_HOME"))
}

func sameDirPath(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func resolveRelayClientBinaryWith(envOverride, selfExeOverride, relayHomeOverride string) (string, error) {
	if cand := strings.TrimSpace(envOverride); cand != "" {
		if isUsableFile(cand) {
			return cand, nil
		}
		return "", fmt.Errorf("CHATGPT_RELAY_CLIENT_BIN points to missing file: %s", cand)
	}

	selfExe := strings.TrimSpace(selfExeOverride)
	if selfExe == "" {
		if exe, err := os.Executable(); err == nil {
			selfExe = exe
		}
	}

	homeDir := strings.TrimSpace(relayHomeOverride)
	if homeDir == "" {
		if h, err := os.UserHomeDir(); err == nil {
			homeDir = filepath.Join(h, ".chatgpt-relay")
		}
	}
	globalBinDir := ""
	if homeDir != "" {
		globalBinDir = filepath.Join(homeDir, "bin")
	}

	inGlobalBin := selfExe != "" && globalBinDir != "" && sameDirPath(filepath.Dir(selfExe), globalBinDir)

	// When invoked directly from an unpacked bundle directory (not ~/.chatgpt-relay/bin),
	// prefer the sibling relay-client executable right next to rcodex (and follow symlinks if needed).
	if selfExe != "" && !inGlobalBin {
		for _, candidateExe := range []string{selfExe} {
			sibling := filepath.Join(filepath.Dir(candidateExe), relayClientFilename())
			if isUsableFile(sibling) {
				return sibling, nil
			}
			if resolved, err := filepath.EvalSymlinks(candidateExe); err == nil && resolved != "" && resolved != candidateExe {
				if globalBinDir == "" || !sameDirPath(filepath.Dir(resolved), globalBinDir) {
					sibResolved := filepath.Join(filepath.Dir(resolved), relayClientFilename())
					if isUsableFile(sibResolved) {
						return sibResolved, nil
					}
				}
			}
		}
	}

	// Global installed ~/.chatgpt-relay/bin/rcodex resolves the active native relay-client
	// directly via cli-launcher.json (avoiding Unix wrapper hops and stale wrapper crashes).
	if homeDir != "" {
		cfgPath := filepath.Join(homeDir, "config", "cli-launcher.json")
		if raw, err := os.ReadFile(cfgPath); err == nil {
			var cfg launcherConfig
			if json.Unmarshal(raw, &cfg) == nil {
				if cand := strings.TrimSpace(cfg.RelayClientPath); cand != "" && isUsableFile(cand) {
					return cand, nil
				}
			}
		}
	}

	if found, err := exec.LookPath(relayClientFilename()); err == nil && isUsableFile(found) {
		// Never bounce through a potentially stale ~/.chatgpt-relay/bin/relay-client wrapper.
		if globalBinDir == "" || !sameDirPath(filepath.Dir(found), globalBinDir) {
			return found, nil
		}
	}
	return "", errors.New("未找到 relay-client 可执行文件；请先在 ChatGPT Relay 解压目录运行 `relay-client cli install` 或 `relay-client setup`")
}

func isUsableFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
