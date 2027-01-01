//go:build windows

package daemon

import (
	"net"
	"net/url"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// readWindowsSystemProxyURL reads the current user's WinINET ProxyEnable / ProxyServer
// setting from the Windows registry and returns a parsed proxy URL suitable for targetScheme
// ("https" or "http"), strictly skipping selfProxyAddr to prevent loopback recursion.
func readWindowsSystemProxyURL(targetScheme, selfProxyAddr string) *url.URL {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	enabled, _, err := k.GetIntegerValue("ProxyEnable")
	if err != nil || enabled == 0 {
		return nil
	}
	raw, _, err := k.GetStringValue("ProxyServer")
	if err != nil {
		return nil
	}
	return parseWindowsProxyServer(raw, targetScheme, selfProxyAddr)
}

func parseWindowsProxyServer(raw, targetScheme, selfProxyAddr string) *url.URL {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	wantScheme := strings.ToLower(strings.TrimSpace(targetScheme))
	if wantScheme == "" {
		wantScheme = "https"
	}
	selected := ""
	if strings.Contains(raw, "=") {
		byProto := make(map[string]string)
		for _, part := range strings.Split(raw, ";") {
			part = strings.TrimSpace(part)
			k, v, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			k = strings.ToLower(strings.TrimSpace(k))
			v = strings.TrimSpace(v)
			if k != "" && v != "" {
				byProto[k] = v
			}
		}
		for _, key := range []string{wantScheme, "http", "https", "socks"} {
			if v := byProto[key]; v != "" {
				if key == "socks" && !strings.Contains(v, "://") {
					selected = "socks5://" + v
				} else {
					selected = v
				}
				break
			}
		}
	} else {
		selected = raw
	}
	if selected == "" {
		return nil
	}
	if !strings.Contains(selected, "://") {
		selected = "http://" + selected
	}
	u, err := url.Parse(selected)
	if err != nil || u.Host == "" {
		return nil
	}
	if isSameLoopbackAddr(u.Host, selfProxyAddr) {
		return nil
	}
	return u
}

func isSameLoopbackAddr(hostPort, selfAddr string) bool {
	if strings.TrimSpace(selfAddr) == "" {
		return false
	}
	h1, p1, err1 := net.SplitHostPort(hostPort)
	h2, p2, err2 := net.SplitHostPort(selfAddr)
	if err1 != nil || err2 != nil || p1 != p2 {
		return false
	}
	norm := func(h string) string {
		h = strings.Trim(strings.ToLower(strings.TrimSpace(h)), "[]")
		if h == "localhost" || h == "::1" {
			return "127.0.0.1"
		}
		return h
	}
	return norm(h1) == norm(h2)
}
