package daemon

import (
	"context"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"chatgpt-relay/internal/client/localnet"
)

var (
	networkWatchMu              sync.RWMutex
	defaultNetworkWatchInterval = 2 * time.Second
	networkFingerprintFn        = localNetworkFingerprint
	gatewayRouteLocalIPFn       = probeGatewayRouteLocalIP
)

// isVirtualHostOnlyInterface filters out local hypervisor, container, and VM bridge
// adapters whose transient up/down churn (e.g. WSL, Docker, VMware, VirtualBox)
// does not affect WAN connectivity to the central gateway.
func isVirtualHostOnlyInterface(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return false
	}
	for _, token := range []string{
		"vethernet",
		"wsl",
		"hyper-v",
		"vmware",
		"vmnet",
		"virtualbox",
		"vboxnet",
		"docker",
		"podman",
		"virbr",
		"veth",
		"cni",
		"flannel",
		"kube",
		"bridge",
		"bluetooth",
	} {
		if strings.Contains(low, token) {
			return true
		}
	}
	if strings.HasPrefix(low, "br-") || strings.HasPrefix(low, "lo") {
		return true
	}
	return false
}

// canonicalNetworkAddrKey normalizes an interface IP into a stable key:
//   - IPv4: full address (DHCP/subnet changes always register).
//   - IPv6: /64 network prefix (prefix/network changes register, while RFC 4941
//     temporary privacy suffix rotations on the same Wi-Fi LAN do not cause
//     false-positive active WebSocket disconnects).
func canonicalNetworkAddrKey(ip net.IP) string {
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	if v6 := ip.To16(); v6 != nil {
		masked := v6.Mask(net.CIDRMask(64, 128))
		if masked != nil {
			return masked.String() + "/64"
		}
		return v6.String()
	}
	return ""
}

// localNetworkFingerprint computes a deterministic, zero-traffic snapshot of active
// non-loopback, non-virtual network interfaces (IPv4 addresses + IPv6 /64 prefixes).
// Any real network transition (Wi-Fi drop/reconnect, DHCP renewal, VPN/TUN toggle,
// or uplink switch) changes the fingerprint without false triggers from WSL/VMware/
// Docker adapters or RFC 4941 temporary IPv6 address rotations.
func localNetworkFingerprint() (string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	entries := make([]string, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtualHostOnlyInterface(iface.Name) {
			continue
		}
		addrs, aerr := iface.Addrs()
		if aerr != nil {
			continue
		}
		seen := make(map[string]struct{}, len(addrs))
		ips := make([]string, 0, len(addrs))
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			key := canonicalNetworkAddrKey(ip)
			if key == "" {
				continue
			}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			ips = append(ips, key)
		}
		if len(ips) == 0 {
			continue
		}
		sort.Strings(ips)
		entries = append(entries, iface.Name+"="+strings.Join(ips, ","))
	}
	sort.Strings(entries)
	return strings.Join(entries, ";"), nil
}

// currentLocalInterfaceIPs returns the set of all non-loopback IPv4/IPv6 addresses
// currently assigned to UP interfaces (used to confirm whether an active WAN socket's
// local IP has vanished during a network transition).
func currentLocalInterfaceIPs() (map[string]struct{}, bool) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, false
	}
	out := make(map[string]struct{})
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, aerr := iface.Addrs()
		if aerr != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				continue
			}
			out[ip.String()] = struct{}{}
		}
	}
	return out, true
}

// probeGatewayRouteLocalIP queries the OS kernel routing table via a connectionless
// UDP dial to a literal IP (zero packets transmitted, zero DNS queries) to determine
// which local source IP would be chosen to reach the WAN / gateway route.
func probeGatewayRouteLocalIP(targetHostPort string) string {
	target := "1.1.1.1:443"
	if raw := strings.TrimSpace(targetHostPort); raw != "" {
		if host, port, err := net.SplitHostPort(raw); err == nil && port != "" {
			if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
				target = net.JoinHostPort(ip.String(), port)
			}
		}
	}
	for _, network := range []string{"udp4", "udp"} {
		conn, err := net.DialTimeout(network, target, 250*time.Millisecond)
		if err != nil {
			continue
		}
		var localIP string
		if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil {
			localIP = canonicalNetworkAddrKey(ua.IP)
		}
		_ = conn.Close()
		if localIP != "" {
			return localIP
		}
	}
	return ""
}

func (s *Server) gatewayRouteProbeTarget() string {
	_, _, dialer, _ := s.currentEgress()
	if dialer != nil {
		if u := dialer.RawProxyURL(); u != nil && u.Host != "" {
			if host, port, err := net.SplitHostPort(u.Host); err == nil && port != "" {
				if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
					return net.JoinHostPort(ip.String(), port)
				}
			}
		}
	}
	if gwURL, ok := s.currentGatewayURL(); ok && gwURL.Host != "" {
		dialAddr, _ := gatewayHTTP1Target(gwURL)
		if host, port, err := net.SplitHostPort(dialAddr); err == nil && port != "" {
			if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
				return net.JoinHostPort(ip.String(), port)
			}
		}
	}
	return "1.1.1.1:443"
}

func (s *Server) computeNetworkWatchState() (string, string, error) {
	networkWatchMu.RLock()
	fpFn := networkFingerprintFn
	routeFn := gatewayRouteLocalIPFn
	networkWatchMu.RUnlock()
	if fpFn == nil {
		return "", "", nil
	}
	fp, err := fpFn()
	if err != nil {
		return "", "", err
	}
	var routeIP string
	if routeFn != nil {
		routeIP = routeFn(s.gatewayRouteProbeTarget())
	}
	return fp, routeIP, nil
}

func (s *Server) runNetworkWatchLoop(ctx context.Context) {
	networkWatchMu.RLock()
	interval := defaultNetworkWatchInterval
	hasFP := networkFingerprintFn != nil
	networkWatchMu.RUnlock()
	if interval <= 0 {
		interval = 2 * time.Second
	}
	if !hasFP {
		return
	}
	prevFP, prevRoute, err := s.computeNetworkWatchState()
	initialized := err == nil

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			curFP, curRoute, ferr := s.computeNetworkWatchState()
			if ferr != nil {
				continue
			}
			if !initialized {
				prevFP, prevRoute = curFP, curRoute
				initialized = true
				continue
			}
			fpChanged := curFP != prevFP
			routeChanged := curRoute != prevRoute
			if fpChanged || routeChanged {
				prevFP, prevRoute = curFP, curRoute
				localnet.ResetGatewayPreference()
				s.recoverGatewayConnectionsForNetworkChange(curFP == "", curRoute, routeChanged)
			}
		}
	}
}
