package nethelper

import (
	"errors"
	"net"
	"net/http"
	"runtime"
	"strings"
	"syscall"
)

const (
	DefaultTLSListener   = "127.0.0.1:443"
	AlternateTLSListener = "127.0.0.2:443"
)

func (s *Service) canUseAlternateTLS() bool {
	return runtime.GOOS == "windows" && s.opts.TLSListenAddr == DefaultTLSListener
}

func IsAddressInUse(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE) || (runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10048)))
}

// Only these stable codes and messages cross from the helper into the console.
type CaptureError struct{ Code string }

func (e *CaptureError) Error() string {
	switch e.Code {
	case "capture_tls_conflict":
		return "本机 HTTPS 端口 443 已被占用。请更新并重启网络助手，或检查占用端口的程序。"
	case "capture_dns_conflict":
		return "本机 DNS 端口 53 已被占用。请检查 TCP 和 UDP 监听，或使用代理模式。"
	case "capture_bind_denied":
		return "系统拒绝网络助手操作。请检查本机端口保留、服务权限和网络策略。"
	case "capture_target_unavailable":
		return "本地服务的透明入口未就绪，请先启动本地控制台并核对服务地址。"
	default:
		return "未能启用透明捕获。请运行网络自检，检查本地服务、端口和 DNS 规则。"
	}
}

func captureFailure(err error) *CaptureError {
	var op *net.OpError
	if IsAddressInUse(err) && errors.As(err, &op) {
		if strings.HasPrefix(err.Error(), "dns:") {
			return &CaptureError{"capture_dns_conflict"}
		}
		if strings.HasPrefix(err.Error(), "forwarder:") {
			return &CaptureError{"capture_tls_conflict"}
		}
	}
	if errors.Is(err, syscall.EACCES) || (runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10013))) {
		return &CaptureError{"capture_bind_denied"}
	}
	return &CaptureError{"capture_enable_failed"}
}

func controlCaptureError(status int, raw []byte) *CaptureError {
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return &CaptureError{"capture_bind_denied"}
	}
	msg := strings.ToLower(strings.TrimSpace(string(raw)))
	switch msg {
	case "capture_tls_conflict", "capture_dns_conflict", "capture_bind_denied", "capture_target_unavailable":
		return &CaptureError{msg}
	}
	// Older helpers returned a localized Windows socket error instead of a code.
	if strings.Contains(msg, "only one usage") || strings.Contains(msg, "address already in use") || strings.Contains(msg, "只允许使用一次") || strings.Contains(msg, "只允许一个") {
		switch {
		case strings.HasPrefix(msg, "forwarder: listen "):
			return &CaptureError{"capture_tls_conflict"}
		case strings.HasPrefix(msg, "dns: listen "):
			return &CaptureError{"capture_dns_conflict"}
		}
	}
	return &CaptureError{"capture_enable_failed"}
}
