// Command rclaude is a lightweight global entrypoint that launches
// managed Claude CLI (Claude Code) via ChatGPT Relay in the current or specified directory,
// using a strictly isolated CLAUDE_CONFIG_DIR without touching personal ~/.claude.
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
			fmt.Fprintf(stdout, "rclaude %s (%s/%s)\n", wire.Version, runtime.GOOS, runtime.GOARCH)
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
	cmdArgs = append(cmdArgs, "claude")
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
	fmt.Fprintf(w, `rclaude %s - ChatGPT Relay Claude CLI 快捷启动器（隔离配置目录，不污染本机 ~/.claude）

用法:
  rclaude                                在当前终端目录启动受管 Claude CLI
  rclaude <目录路径> [claude 参数...]     在指定目录启动（支持 . / ./app / ~/proj / 绝对路径）
  rclaude -C <目录> [claude 参数...]      指定工作目录启动（等价于 --cd / --dir / --cwd）
  rclaude -p "<任务>"                     在当前目录执行单次非交互式 Claude 任务
  rclaude --model <模型>                  指定模型启动
  rclaude -- <claude 原生参数...>         原样透传参数给官方 Claude CLI（如 rclaude -- --help）
  rclaude --relay-version                 查看 rclaude 版本号

提示:
  - 使用独立隔离的 ~/.chatgpt-relay/profiles/claude-cli 作为 CLAUDE_CONFIG_DIR，绝不读取或改写本机 ~/.claude 与 ~/.claude.json。
  - 若需管理设备接入、查看状态或启动 Claude Desktop，请运行 relay-client ui 或 relay-client claude-desktop。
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

	if selfExe != "" && !inGlobalBin {
		sibling := filepath.Join(filepath.Dir(selfExe), relayClientFilename())
		if isUsableFile(sibling) {
			return sibling, nil
		}
		if resolved, err := filepath.EvalSymlinks(selfExe); err == nil && resolved != "" && resolved != selfExe {
			if globalBinDir == "" || !sameDirPath(filepath.Dir(resolved), globalBinDir) {
				sibResolved := filepath.Join(filepath.Dir(resolved), relayClientFilename())
				if isUsableFile(sibResolved) {
					return sibResolved, nil
				}
			}
		}
	}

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
