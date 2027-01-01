# Relay Windows 客户端

本仓库提供 **Windows x64 · v1.6.232** 安装包中 5 个可执行文件的构建源码。你可以先审阅程序会访问哪些本地文件和系统设置，再自行编译核对。**校验过程无需登录 Relay，也不会运行这 5 个程序。**

[查看逐文件 SHA-256](SHA256SUMS) · [查看构建脚本](build.ps1) · [查看许可证](LICENSE)

## 先核对已经下载的文件

1. 在 GitHub 选择与安装包相同的版本标签，下载并解压源码。可选择 [v1.6.232](https://github.com/googxi1310328414-afk/relay-windows-client/tree/v1.6.232) 或 [v1.6.230](https://github.com/googxi1310328414-afk/relay-windows-client/tree/v1.6.230)，请以客户端版本为准。
2. 把客户端 ZIP 解压到另一个目录。先不要运行里面的程序。
3. 在源码根目录打开 PowerShell，将下方路径换成解压后包含 5 个 EXE 的目录。

```powershell
.\build.ps1 -VerifyDirectory 'D:\Downloads\Relay'
```

出现 5 行 `OK` 表示各文件与 [SHA256SUMS](SHA256SUMS) 一致。只做这一步无需安装 Go。也可以不用脚本，采用 PowerShell 自带的命令，逐项对照文件名和摘要。

```powershell
Get-ChildItem -LiteralPath 'D:\Downloads\Relay' -Filter '*.exe' -File |
    Get-FileHash -Algorithm SHA256 |
    Format-List Path, Hash
```

清单只覆盖下面 5 个文件。预配置包会额外包含网关配置和说明，ZIP 本身的哈希可能与原版包不同。遇到文件缺失或摘要不同，请先检查版本和平台，暂停运行有差异的程序。

## 从源码复现

本版使用 **Go 1.26.12**，目标为 `windows/amd64`，`GOAMD64=v1`，关闭 CGO。首次构建可能需要联网下载 Go 工具链和 [go.mod](go.mod) 列出的依赖，依赖摘要在 [go.sum](go.sum) 中。

```powershell
git clone --branch v1.6.232 --depth 1 https://github.com/googxi1310328414-afk/relay-windows-client.git
Set-Location relay-windows-client
.\build.ps1
```

脚本在新建的 `build` 目录输出程序，并对每个结果核对 SHA-256。它不安装程序或证书。若目录已存在，可用 `.\build.ps1 -VerifyDirectory .\build` 复查，或另选一个空工作目录重新构建。

希望自行检查命令或 Windows 限制脚本执行时，可在**新开的 PowerShell 窗口**中使用下面的命令。请使用原始文件和字节，尤其不要让编辑器改写嵌入的 HTML、CSS、JS 或字体。

```powershell
$env:GOTOOLCHAIN = 'go1.26.12'
$env:GOWORK = 'off'
$env:GOFLAGS = ''
$env:GOEXPERIMENT = ''
$env:GOOS = 'windows'
$env:GOARCH = 'amd64'
$env:GOAMD64 = 'v1'
$env:CGO_ENABLED = '0'
go version
New-Item -ItemType Directory -Path .\build -ErrorAction Stop
go build -mod=readonly -trimpath -buildvcs=false -ldflags '-s -w' -o .\build\relay-client.exe ./cmd/relay-client
go build -mod=readonly -trimpath -buildvcs=false -ldflags '-s -w -H=windowsgui' -o .\build\relay-tray.exe ./cmd/relay-tray
go build -mod=readonly -trimpath -buildvcs=false -ldflags '-s -w' -o .\build\relay-net-helper.exe ./cmd/relay-net-helper
go build -mod=readonly -trimpath -buildvcs=false -ldflags '-s -w' -o .\build\rcodex.exe ./cmd/rcodex
go build -mod=readonly -trimpath -buildvcs=false -ldflags '-s -w' -o .\build\rclaude.exe ./cmd/rclaude
go mod verify
Get-ChildItem .\build -Filter '*.exe' -File | Get-FileHash -Algorithm SHA256 | Format-List Path, Hash
```

## 按程序审阅源码

| 程序 | 源码入口 | 重点检查 |
| --- | --- | --- |
| `relay-client.exe` | [客户端](cmd/relay-client) · [本地控制台](internal/client/daemon/web) | 设备审批、本地 HTTP 服务、代理、应用启动、更新与退出 |
| `relay-tray.exe` | [系统托盘](cmd/relay-tray) | 托盘菜单、启动参数、停止服务和退出清理 |
| `relay-net-helper.exe` | [入口](cmd/relay-net-helper) · [网络助手](internal/nethelper) | Windows 服务、DNS 规则、流量转发及恢复 |
| `rcodex.exe` | [Codex CLI 入口](cmd/rcodex) | 目录、命令参数和子进程 |
| `rclaude.exe` | [Claude CLI 入口](cmd/rclaude) | 目录、命令参数和子进程 |

### 运行前值得检查的系统行为

- **首次配置和授权**。阅读[自动配置流程](internal/client/daemon/auto_setup.go)和[系统证书操作](internal/client/catrust/catrust_windows.go)。设备审批后，客户端可以注册唤起协议、配置 CLI 命令和开机自启。系统级证书信任、回环豁免和网络助手服务可能需要管理员权限。未获提权时，代码还包含当前用户证书存储的处理逻辑。
- **网络与信任边界**。阅读[本地代理](internal/client/daemon/proxy.go)、[请求转发](internal/client/daemon/forward.go)、[目标域名策略](internal/protocol/egress/egress.go)和 [Windows DNS 规则](internal/nethelper/osdns_windows.go)。托管模式下，匹配策略的应用流量可能在本机进行 TLS 解密并经网关转发。启用前请确认你信任所用网关，并有权在这台设备上配置代理。
- **本地文件与账号状态**。默认数据目录为 `%USERPROFILE%\.chatgpt-relay`。可从[文件路径定义](internal/client/config/config.go)、[设备密钥存储](internal/client/secretstore/secretstore_windows.go)、[应用配置与恢复](internal/client/launcher/auth_guard.go)和[应用启动器](internal/client/launcher)检查实际读写行为。托管启动可能修改本地应用配置和认证文件。处理故障时请勿公开这些文件。
- **更新与退出**。查看[下载、校验和替换程序](internal/client/config/update.go)及[本地服务生命周期](internal/client/daemon/server.go)。升级后请改用对应版本的源码和校验清单。

## 公开范围

本仓库是 Windows 客户端的独立版本快照。包含 5 个构建目标、它们实际编译所需的项目包和嵌入资源。保留了原有 Go 模块名和目录名，以便复现构建。[`internal/gateway/web/shared`](internal/gateway/web/shared) 只含编译所需的共享前端资源和 Go 嵌入声明，其中少量资源仅参与构建标识计算。本仓库不包含中央服务器、用户中心页面、数据库、生产配置、原仓库提交历史或其他平台专用实现。

可复现构建帮助核对安装包与本仓库源码的一致性。它不能代替独立安全审计，亦不能验证远端服务的行为。

## 许可

本仓库中的 Relay 自有代码采用 [GNU General Public License v3.0 only](LICENSE)（`GPL-3.0-only`）。第三方组件和字体保留各自的许可与版权声明，详见[第三方声明](THIRD_PARTY_NOTICES.md)。
