package daemon

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"chatgpt-relay/internal/protocol/egress"
	"chatgpt-relay/internal/protocol/wire"
)

const (
	maxRealtimeSDPBodyBytes      = 512 * 1024
	maxLocalWebRTCRelaySessions  = 16
	maxLocalWebRTCRelayUDPPeers  = 8
	localWebRTCRelayMaxDatagram  = 65507
	localWebRTCRelayQueueSize    = 128
	localWebRTCRelayMaxUDPTarget = 2
	localWebRTCRelayMaxTCPTarget = 2
)

var (
	localWebRTCRelaySessionTTL        = 15 * time.Minute
	localWebRTCRelayMaxActiveTTL      = 6 * time.Hour
	localWebRTCRelayIdleTimeout       = 90 * time.Second
	localWebRTCRelayKeepaliveInterval = 25 * time.Second
	localWebRTCRelayPreDialTTL        = 15 * time.Second
)

type localWebRTCRelayManager struct {
	mu       sync.Mutex
	closed   bool
	sessions []*localWebRTCRelaySession
}

func newLocalWebRTCRelayManager() *localWebRTCRelayManager {
	return &localWebRTCRelayManager{}
}

func (m *localWebRTCRelayManager) Add(sess *localWebRTCRelaySession) bool {
	if m == nil || sess == nil {
		return false
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		sess.Close()
		return false
	}
	// Prune already-closed sessions first.
	alive := m.sessions[:0]
	for _, existing := range m.sessions {
		if existing != nil && !existing.isClosed() {
			alive = append(alive, existing)
		}
	}
	m.sessions = alive
	var evicted *localWebRTCRelaySession
	if len(m.sessions) >= maxLocalWebRTCRelaySessions {
		evictIdx := 0
		// Prefer evicting an idle session over an active in-progress call.
		for i, existing := range m.sessions {
			if existing != nil && !existing.hasActiveConns() {
				evictIdx = i
				break
			}
		}
		evicted = m.sessions[evictIdx]
		m.sessions = append(m.sessions[:evictIdx], m.sessions[evictIdx+1:]...)
	}
	m.sessions = append(m.sessions, sess)
	m.mu.Unlock()
	if evicted != nil {
		evicted.Close()
	}
	return true
}

func (m *localWebRTCRelayManager) Remove(sess *localWebRTCRelaySession) {
	if m == nil || sess == nil {
		return
	}
	m.mu.Lock()
	for i, existing := range m.sessions {
		if existing == sess {
			m.sessions = append(m.sessions[:i], m.sessions[i+1:]...)
			break
		}
	}
	m.mu.Unlock()
}

func (m *localWebRTCRelayManager) CloseAll() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.closed = true
	sessions := m.sessions
	m.sessions = nil
	m.mu.Unlock()
	for _, sess := range sessions {
		if sess != nil {
			sess.Close()
		}
	}
}

type localWebRTCRelaySession struct {
	manager        *localWebRTCRelayManager
	server         *Server
	bindIP         net.IP
	allowedPeerIPs map[string]struct{}
	ctx            context.Context
	cancel         context.CancelFunc
	closed         atomic.Bool
	closeOnce      sync.Once
	lastActive     atomic.Int64 // unix nanos

	mu           sync.Mutex
	tcpListeners []net.Listener
	udpConns     []*net.UDPConn
	activeConns  map[net.Conn]struct{}
}

func newLocalWebRTCRelaySession(parent context.Context, mgr *localWebRTCRelayManager, srv *Server, bindIP net.IP, localIPs map[string]net.IP) *localWebRTCRelaySession {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	allowed := make(map[string]struct{}, len(localIPs)+2)
	for k := range localIPs {
		allowed[k] = struct{}{}
	}
	if bindIP != nil {
		if v4 := bindIP.To4(); v4 != nil {
			allowed[v4.String()] = struct{}{}
		} else {
			allowed[bindIP.String()] = struct{}{}
		}
	}
	sess := &localWebRTCRelaySession{
		manager:        mgr,
		server:         srv,
		bindIP:         bindIP,
		allowedPeerIPs: allowed,
		ctx:            ctx,
		cancel:         cancel,
		activeConns:    make(map[net.Conn]struct{}),
	}
	sess.touch()
	return sess
}

func (s *localWebRTCRelaySession) hasActiveConns() bool {
	s.mu.Lock()
	n := len(s.activeConns)
	s.mu.Unlock()
	return n > 0
}

func (s *localWebRTCRelaySession) touch() {
	s.lastActive.Store(time.Now().UnixNano())
}

func (s *localWebRTCRelaySession) isClosed() bool {
	return s.closed.Load()
}

func (s *localWebRTCRelaySession) trackConn(c net.Conn) bool {
	if c == nil {
		return false
	}
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		_ = c.Close()
		return false
	}
	s.activeConns[c] = struct{}{}
	s.mu.Unlock()
	return true
}

func (s *localWebRTCRelaySession) untrackConn(c net.Conn) {
	if c == nil {
		return
	}
	s.mu.Lock()
	delete(s.activeConns, c)
	s.mu.Unlock()
}

func (s *localWebRTCRelaySession) startReaper() {
	ttl := localWebRTCRelaySessionTTL
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	maxActive := localWebRTCRelayMaxActiveTTL
	if maxActive < ttl {
		maxActive = 6 * time.Hour
	}
	idle := localWebRTCRelayIdleTimeout
	if idle <= 0 {
		idle = 90 * time.Second
	}
	checkEvery := idle / 3
	if checkEvery < 100*time.Millisecond {
		checkEvery = 100 * time.Millisecond
	}
	if checkEvery > 15*time.Second {
		checkEvery = 15 * time.Second
	}
	idleTTLDeadline := time.Now().Add(ttl)
	hardDeadline := time.Now().Add(maxActive)
	go func() {
		ticker := time.NewTicker(checkEvery)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				s.Close()
				return
			case now := <-ticker.C:
				if now.After(hardDeadline) {
					s.Close()
					return
				}
				last := time.Unix(0, s.lastActive.Load())
				if now.After(idleTTLDeadline) || now.Sub(last) >= idle {
					// Never terminate an active voice/screen-share call mid-session;
					// reap only once all relayed media connections have closed/idled out.
					if !s.hasActiveConns() {
						s.Close()
						return
					}
				}
			}
		}
	}()
}

func (s *localWebRTCRelaySession) Close() {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if s.cancel != nil {
			s.cancel()
		}
		s.mu.Lock()
		tcpLns := s.tcpListeners
		s.tcpListeners = nil
		udpCs := s.udpConns
		s.udpConns = nil
		conns := make([]net.Conn, 0, len(s.activeConns))
		for c := range s.activeConns {
			conns = append(conns, c)
		}
		s.activeConns = make(map[net.Conn]struct{})
		s.mu.Unlock()

		for _, ln := range tcpLns {
			_ = ln.Close()
		}
		for _, uc := range udpCs {
			_ = uc.Close()
		}
		for _, c := range conns {
			_ = c.Close()
		}
		if s.manager != nil {
			s.manager.Remove(s)
		}
	})
}

func (s *localWebRTCRelaySession) isAllowedPeerIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	if s.bindIP != nil && ip.Equal(s.bindIP) {
		return true
	}
	if len(s.allowedPeerIPs) > 0 {
		if v4 := ip.To4(); v4 != nil {
			if _, ok := s.allowedPeerIPs[v4.String()]; ok {
				return true
			}
		} else if _, ok := s.allowedPeerIPs[ip.String()]; ok {
			return true
		}
	}
	return false
}

type sdpRemoteCandidate struct {
	proto   string // "udp" or "tcp"
	ip      string
	port    int
	tcpType string // "passive", "active", "so", or ""
}

func isClashFakeOrTUNIP(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
}

func collectLocalInterfaceIPv4s() (ips map[string]net.IP, hasUpTUN bool) {
	ips = make(map[string]net.IP)
	ifaces, err := net.Interfaces()
	if err != nil {
		addrs, aerr := net.InterfaceAddrs()
		if aerr != nil {
			return ips, false
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			v4 := ip.To4()
			if v4 == nil || v4.IsUnspecified() || v4.IsLinkLocalUnicast() {
				continue
			}
			if isClashFakeOrTUNIP(v4) {
				hasUpTUN = true
			}
			ips[v4.String()] = append(net.IP(nil), v4...)
		}
		return ips, hasUpTUN
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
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
			v4 := ip.To4()
			if v4 == nil || v4.IsUnspecified() || v4.IsLinkLocalUnicast() {
				continue
			}
			if isClashFakeOrTUNIP(v4) {
				hasUpTUN = true
			}
			ips[v4.String()] = append(net.IP(nil), v4...)
		}
	}
	return ips, hasUpTUN
}

func detectDefaultRouteIPv4() net.IP {
	conn, err := net.DialTimeout("udp4", "1.1.1.1:53", 100*time.Millisecond)
	if err != nil {
		return nil
	}
	defer conn.Close()
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil {
		if v4 := ua.IP.To4(); v4 != nil && !v4.IsUnspecified() {
			return append(net.IP(nil), v4...)
		}
	}
	return nil
}

func extractOfferHostIPv4s(spooled *SpooledBody, contentEncoding string) []net.IP {
	if spooled == nil || spooled.Size() <= 0 || spooled.Size() > maxRealtimeSDPBodyBytes {
		return nil
	}
	r, err := spooled.Reader()
	if err != nil || r == nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxRealtimeSDPBodyBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxRealtimeSDPBodyBytes {
		return nil
	}
	ce := strings.ToLower(strings.TrimSpace(contentEncoding))
	if ce == "gzip" || ce == "x-gzip" {
		gr, gerr := gzip.NewReader(bytes.NewReader(raw))
		if gerr != nil {
			return nil
		}
		dec, derr := io.ReadAll(io.LimitReader(gr, maxRealtimeSDPBodyBytes+1))
		_ = gr.Close()
		if derr != nil || len(dec) > maxRealtimeSDPBodyBytes {
			return nil
		}
		raw = dec
	} else if ce == "deflate" {
		dr, derr := openLocalDeflateReader(bytes.NewReader(raw))
		if derr != nil {
			return nil
		}
		dec, rerr := io.ReadAll(io.LimitReader(dr, maxRealtimeSDPBodyBytes+1))
		_ = dr.Close()
		if rerr != nil || len(dec) > maxRealtimeSDPBodyBytes {
			return nil
		}
		raw = dec
	}

	sdp := extractLocalSDPString(raw)
	if sdp == "" {
		return nil
	}
	seen := make(map[string]struct{})
	var out []net.IP
	for _, rawLine := range strings.Split(sdp, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if !strings.HasPrefix(line, "a=candidate:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "a=candidate:"))
		if len(fields) < 8 || !strings.EqualFold(fields[6], "typ") || !strings.EqualFold(fields[7], "host") {
			continue
		}
		ip := net.ParseIP(strings.Trim(fields[4], "[]"))
		if ip == nil {
			continue
		}
		v4 := ip.To4()
		if v4 == nil || v4.IsUnspecified() || v4.IsLinkLocalUnicast() {
			continue
		}
		k := v4.String()
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, append(net.IP(nil), v4...))
	}
	return out
}

func extractLocalSDPString(raw []byte) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "v=0") {
		return trimmed
	}
	if strings.HasPrefix(trimmed, "{") {
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err == nil && doc != nil {
			if sdp, ok := doc["sdp"].(string); ok && strings.Contains(sdp, "v=0") {
				return sdp
			}
			for _, nestedKey := range []string{"transport", "answer", "offer"} {
				if sub, ok := doc[nestedKey].(map[string]any); ok {
					if sdp, ok := sub["sdp"].(string); ok && strings.Contains(sdp, "v=0") {
						return sdp
					}
				}
			}
		}
	}
	return ""
}

// selectLocalWebRTCBindIP chooses the exact local IPv4 address libwebrtc's BasicPortAllocator
// can reach from its own host sockets. On Windows, sockets bound to a LAN NIC IP (e.g. 172.16.1.146)
// cannot talk to 127.0.0.1, so we intersect the SDP offer's host candidates with active local NICs,
// avoid virtual 198.18.0.0/15 TUN adapters when a real NIC IP is available, and treat TUN as active
// only when the default route or offer actually uses a 198.18.0.0/15 TUN interface.
func selectLocalWebRTCBindIP(offerIPs []net.IP) (bindIP net.IP, hasTUN bool, localIPs map[string]net.IP) {
	localIPs, hasUpTUN := collectLocalInterfaceIPv4s()
	defaultIP := detectDefaultRouteIPv4()
	return chooseLocalWebRTCBindIP(offerIPs, localIPs, hasUpTUN, defaultIP)
}

func chooseLocalWebRTCBindIP(offerIPs []net.IP, localIPs map[string]net.IP, hasUpTUN bool, defaultIP net.IP) (bindIP net.IP, hasTUN bool, outLocalIPs map[string]net.IP) {
	outLocalIPs = localIPs
	// Only treat Clash/Mihomo TUN as actively capturing WebRTC UDP when the UP TUN
	// interface is actually the default route or appears in the offer's host candidates.
	hasTUN = hasUpTUN && defaultIP != nil && isClashFakeOrTUNIP(defaultIP)

	var matchingNonTUN []net.IP
	var matchingLoopback net.IP
	for _, ip := range offerIPs {
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		if _, ok := localIPs[v4.String()]; !ok && !v4.IsLoopback() {
			continue
		}
		if v4.IsLoopback() {
			if matchingLoopback == nil {
				matchingLoopback = v4
			}
			continue
		}
		if isClashFakeOrTUNIP(v4) {
			if hasUpTUN {
				hasTUN = true
			}
			continue
		}
		matchingNonTUN = append(matchingNonTUN, v4)
	}

	if defaultIP != nil && !defaultIP.IsLoopback() && !isClashFakeOrTUNIP(defaultIP) {
		for _, cand := range matchingNonTUN {
			if cand.Equal(defaultIP) {
				return cand, hasTUN, outLocalIPs
			}
		}
	}
	if len(matchingNonTUN) > 0 {
		return matchingNonTUN[0], hasTUN, outLocalIPs
	}
	if matchingLoopback != nil {
		return matchingLoopback, hasTUN, outLocalIPs
	}
	if defaultIP != nil && !defaultIP.IsLoopback() && !isClashFakeOrTUNIP(defaultIP) {
		if _, ok := localIPs[defaultIP.String()]; ok {
			return defaultIP, hasTUN, outLocalIPs
		}
	}
	// If the SDP offer hid local IPs (e.g. mDNS .local) while Clash TUN holds defaultIP,
	// still bind to an active non-TUN LAN IPv4 rather than unreachable 127.0.0.1.
	var nonTUNKeys []string
	for k, ip := range localIPs {
		if ip == nil || ip.IsLoopback() || isClashFakeOrTUNIP(ip) {
			continue
		}
		nonTUNKeys = append(nonTUNKeys, k)
	}
	if len(nonTUNKeys) > 0 {
		sort.Strings(nonTUNKeys)
		for _, k := range nonTUNKeys {
			if ip := localIPs[k]; ip != nil && ip.IsPrivate() {
				return append(net.IP(nil), ip...), hasTUN, outLocalIPs
			}
		}
		return append(net.IP(nil), localIPs[nonTUNKeys[0]]...), hasTUN, outLocalIPs
	}
	return net.IPv4(127, 0, 0, 1), hasTUN, outLocalIPs
}

func parseRemoteAnswerCandidates(sdp string) (udpTargets []sdpRemoteCandidate, tcpPassiveTargets []sdpRemoteCandidate) {
	seen := make(map[string]struct{})
	for _, rawLine := range strings.Split(sdp, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if !strings.HasPrefix(line, "a=candidate:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "a=candidate:"))
		if len(fields) < 8 {
			continue
		}
		if fields[1] != "1" {
			// Relay RTP/RTCP-mux component 1 candidates.
			continue
		}
		proto := strings.ToLower(fields[2])
		if proto != "udp" && proto != "tcp" {
			continue
		}
		ip := net.ParseIP(strings.Trim(fields[4], "[]"))
		if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		port, err := strconv.Atoi(fields[5])
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		tcpType := ""
		if proto == "tcp" {
			if port == 9 {
				continue
			}
			for i := 8; i+1 < len(fields); i += 2 {
				if strings.EqualFold(fields[i], "tcptype") {
					tcpType = strings.ToLower(fields[i+1])
					break
				}
			}
			if tcpType != "passive" {
				continue
			}
		}
		key := fmt.Sprintf("%s:%s:%d", proto, ip.String(), port)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		cand := sdpRemoteCandidate{
			proto:   proto,
			ip:      ip.String(),
			port:    port,
			tcpType: tcpType,
		}
		if proto == "udp" {
			udpTargets = append(udpTargets, cand)
		} else {
			tcpPassiveTargets = append(tcpPassiveTargets, cand)
		}
	}
	return udpTargets, tcpPassiveTargets
}

func selectWebRTCRelayTargets(udpCands, tcpCands []sdpRemoteCandidate, allowUDP, allowTCP bool) (selUDP, selTCP []sdpRemoteCandidate) {
	tcpIPs := make(map[string]struct{}, len(tcpCands))
	for _, tc := range tcpCands {
		tcpIPs[tc.ip] = struct{}{}
		if allowTCP && len(selTCP) < localWebRTCRelayMaxTCPTarget {
			selTCP = append(selTCP, tc)
		}
	}
	if allowUDP {
		// Prefer UDP candidates sharing an IP with passive TCP candidates (OpenAI's nearest regional SFU).
		for _, uc := range udpCands {
			if _, preferred := tcpIPs[uc.ip]; preferred {
				selUDP = append(selUDP, uc)
				if len(selUDP) >= localWebRTCRelayMaxUDPTarget {
					break
				}
			}
		}
		if len(selUDP) < localWebRTCRelayMaxUDPTarget {
			for _, uc := range udpCands {
				if _, preferred := tcpIPs[uc.ip]; preferred {
					continue
				}
				selUDP = append(selUDP, uc)
				if len(selUDP) >= localWebRTCRelayMaxUDPTarget {
					break
				}
			}
		}
	}
	return selUDP, selTCP
}

func tuneLocalTCPNoDelay(c net.Conn) {
	for c != nil {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(15 * time.Second)
			return
		}
		type netConner interface{ NetConn() net.Conn }
		nc, ok := c.(netConner)
		if !ok {
			return
		}
		next := nc.NetConn()
		if next == nil || next == c {
			return
		}
		c = next
	}
}

func (s *Server) dialWebRTCTCPTarget(ctx context.Context, targetIP string, targetPort int) (net.Conn, error) {
	portStr := strconv.Itoa(targetPort)
	if s.gwSupportsWebRTCRelay.Load() {
		conn, err := s.dialGatewayTCPRelay(ctx, targetIP, portStr)
		if err == nil {
			tuneLocalTCPNoDelay(conn)
			return conn, nil
		}
		return nil, err
	}
	return nil, errors.New("no available proxy or gateway relay for webrtc tcp target")
}

func (s *Server) dialGatewayUDPRelay(ctx context.Context, targetHost, targetPort string) (net.Conn, error) {
	gwURL, ok := s.currentGatewayURL()
	if !ok {
		return nil, errors.New("daemon not enrolled")
	}

	freshAttempts := 0
	const maxFreshRelayAttempts = 2
	for attempt := 0; attempt < maxFreshRelayAttempts+1; attempt++ {
		hdr := make(http.Header)
		if _, err := s.sealDeviceEnvelope(hdr, http.MethodGet, "/__relay/udp-relay", targetHost, "udp-relay", "", ""); err != nil {
			return nil, err
		}
		hdr.Set(wire.HeaderTargetHost, egress.NormalizeHost(targetHost))
		hdr.Set(wire.HeaderTargetPort, targetPort)

		dialCtx, dialCancel := context.WithTimeout(ctx, wsGatewayFreshHandshakeTimeout)
		conn, fromPool, err := s.acquireGatewayHTTP1Conn(dialCtx, gwURL, attempt == 0)
		dialCancel()
		if !fromPool {
			freshAttempts++
		}
		if err != nil {
			if freshAttempts < maxFreshRelayAttempts && ctx.Err() == nil && (isTransientDaemonGatewayErr(ctx, err) || isPreSendNetworkErr(ctx, err)) {
				s.recoverGatewayConnections("udp_relay_dial_retry")
				if sleepWithContext(ctx, wsGatewayRetryDelay) {
					continue
				}
			}
			return nil, err
		}
		req := &http.Request{
			Method:     http.MethodGet,
			URL:        &url.URL{Path: "/__relay/udp-relay"},
			Proto:      "HTTP/1.1",
			ProtoMajor: 1,
			ProtoMinor: 1,
			Host:       gwURL.Host,
			Header:     hdr,
		}
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		hsTimeout := wsGatewayFreshHandshakeTimeout
		if fromPool {
			hsTimeout = wsGatewayPooledHandshakeTimeout
		}
		_ = conn.SetDeadline(time.Now().Add(hsTimeout))
		stopCancel := context.AfterFunc(ctx, func() {
			_ = conn.SetDeadline(time.Now())
		})
		writeErr := req.Write(conn)
		var br *bufio.Reader
		var resp *http.Response
		var readErr error
		if writeErr == nil {
			br = bufio.NewReaderSize(conn, 64*1024)
			resp, readErr = http.ReadResponse(br, req)
		}
		stopped := stopCancel()
		if writeErr != nil {
			_ = conn.Close()
			if fromPool && s.wsPool != nil {
				s.wsPool.Reset()
			}
			if freshAttempts < maxFreshRelayAttempts && ctx.Err() == nil && (fromPool || isTransientDaemonGatewayErr(ctx, writeErr)) {
				if !fromPool {
					s.recoverGatewayConnections("udp_relay_write_retry")
				}
				if fromPool || sleepWithContext(ctx, wsGatewayRetryDelay) {
					continue
				}
			}
			return nil, writeErr
		}
		if readErr != nil {
			_ = conn.Close()
			if fromPool && s.wsPool != nil {
				s.wsPool.Reset()
			}
			if freshAttempts < maxFreshRelayAttempts && ctx.Err() == nil && (fromPool || isTransientDaemonGatewayErr(ctx, readErr)) {
				if !fromPool {
					s.recoverGatewayConnections("udp_relay_read_retry")
				}
				if fromPool || sleepWithContext(ctx, wsGatewayRetryDelay) {
					continue
				}
			}
			return nil, readErr
		}
		if !stopped && ctx.Err() != nil {
			_ = resp.Body.Close()
			_ = conn.Close()
			return nil, ctx.Err()
		}
		if freshAttempts < maxFreshRelayAttempts && ctx.Err() == nil &&
			((fromPool && resp.StatusCode == http.StatusRequestTimeout) || isEdgeGatewayRetryStatus(resp)) {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			_ = conn.Close()
			if fromPool && s.wsPool != nil {
				s.wsPool.Reset()
			} else {
				s.recoverGatewayConnections("udp_relay_edge_retry")
			}
			if fromPool || sleepWithContext(ctx, wsGatewayRetryDelay) {
				continue
			}
			return nil, ctx.Err()
		}
		if resp.StatusCode != http.StatusSwitchingProtocols {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			_ = conn.Close()
			return nil, fmt.Errorf("gateway udp-relay rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		_ = conn.SetDeadline(time.Time{})
		tuneLocalTCPNoDelay(conn)
		if !s.trackWANConn(conn) {
			return nil, net.ErrClosed
		}
		return &trackedWANConn{
			relayBufferedConn: &relayBufferedConn{Conn: conn, r: br},
			server:            s,
			raw:               conn,
		}, nil
	}
	return nil, errors.New("gateway udp-relay dial failed")
}

func (sess *localWebRTCRelaySession) startTCPRelayListener(target sdpRemoteCandidate) (int, error) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: sess.bindIP, Port: 0})
	if err != nil {
		return 0, err
	}
	localPort := ln.Addr().(*net.TCPAddr).Port
	sess.mu.Lock()
	if sess.closed.Load() {
		sess.mu.Unlock()
		_ = ln.Close()
		return 0, net.ErrClosed
	}
	sess.tcpListeners = append(sess.tcpListeners, ln)
	sess.mu.Unlock()

	go func() {
		for {
			localConn, err := ln.Accept()
			if err != nil {
				return
			}
			var peerIP net.IP
			if ta, ok := localConn.RemoteAddr().(*net.TCPAddr); ok {
				peerIP = ta.IP
			}
			if !sess.isAllowedPeerIP(peerIP) {
				_ = localConn.Close()
				continue
			}
			sess.touch()
			tuneLocalTCPNoDelay(localConn)
			if !sess.trackConn(localConn) {
				continue
			}
			go func(lc net.Conn) {
				defer func() {
					sess.untrackConn(lc)
					_ = lc.Close()
				}()
				dialCtx, cancel := context.WithTimeout(sess.ctx, 10*time.Second)
				upConn, derr := sess.server.dialWebRTCTCPTarget(dialCtx, target.ip, target.port)
				cancel()
				if derr != nil {
					return
				}
				if !sess.trackConn(upConn) {
					return
				}
				defer func() {
					sess.untrackConn(upConn)
					_ = upConn.Close()
				}()
				sess.touch()
				spliceConns(lc, upConn)
				sess.touch()
			}(localConn)
		}
	}()
	return localPort, nil
}

type localUDPRelayPeer struct {
	peerAddr *net.UDPAddr
	sendCh   chan []byte
	closeCh  chan struct{}
	once     sync.Once
}

func (p *localUDPRelayPeer) close() {
	p.once.Do(func() {
		close(p.closeCh)
	})
}

func (p *localUDPRelayPeer) enqueue(pkt []byte) {
	select {
	case <-p.closeCh:
		return
	default:
	}
	select {
	case p.sendCh <- pkt:
		return
	default:
	}
	// Bounded drop-oldest to keep WebRTC media delay below SlowConnectionDetector thresholds.
	select {
	case <-p.sendCh:
	default:
	}
	select {
	case p.sendCh <- pkt:
	default:
	}
}

type preDialedUDPTunnel struct {
	ready   chan struct{}
	claimed atomic.Bool
	mu      sync.Mutex
	conn    net.Conn
	err     error
}

func (pd *preDialedUDPTunnel) take(ctx context.Context) (net.Conn, bool) {
	if pd == nil || !pd.claimed.CompareAndSwap(false, true) {
		return nil, false
	}
	select {
	case <-pd.ready:
	case <-ctx.Done():
		return nil, false
	}
	pd.mu.Lock()
	c := pd.conn
	pd.conn = nil
	pd.mu.Unlock()
	if c == nil {
		return nil, false
	}
	return c, true
}

func (pd *preDialedUDPTunnel) closeUnused() {
	if pd == nil {
		return
	}
	pd.mu.Lock()
	c := pd.conn
	pd.conn = nil
	pd.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

func (sess *localWebRTCRelaySession) startUDPRelaySocket(target sdpRemoteCandidate) (int, error) {
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: sess.bindIP, Port: 0})
	if err != nil {
		return 0, err
	}
	_ = udpConn.SetReadBuffer(1 << 20)
	_ = udpConn.SetWriteBuffer(1 << 20)
	localPort := udpConn.LocalAddr().(*net.UDPAddr).Port

	sess.mu.Lock()
	if sess.closed.Load() {
		sess.mu.Unlock()
		_ = udpConn.Close()
		return 0, net.ErrClosed
	}
	sess.udpConns = append(sess.udpConns, udpConn)
	sess.mu.Unlock()

	// Eagerly pre-dial one /__relay/udp-relay tunnel in parallel with Skydive's
	// SetRemoteDescription + local ICE gathering so STUN Binding Request #1 does
	// not suffer a cold 1-3 RTT upgrade penalty (preventing SlowConnectionDetector
	// initial RTT spikes and ensuring relayed UDP beats lossy direct UDP).
	preDial := &preDialedUDPTunnel{ready: make(chan struct{})}
	go func() {
		dialCtx, cancel := context.WithTimeout(sess.ctx, 10*time.Second)
		c, derr := sess.server.dialGatewayUDPRelay(dialCtx, target.ip, strconv.Itoa(target.port))
		cancel()
		preDial.mu.Lock()
		preDial.conn = c
		preDial.err = derr
		preDial.mu.Unlock()
		close(preDial.ready)
		if c == nil {
			return
		}
		preTTL := localWebRTCRelayPreDialTTL
		if preTTL <= 0 {
			preTTL = 15 * time.Second
		}
		timer := time.NewTimer(preTTL)
		defer timer.Stop()
		select {
		case <-sess.ctx.Done():
			preDial.closeUnused()
		case <-timer.C:
			if preDial.claimed.CompareAndSwap(false, true) {
				preDial.closeUnused()
			}
		}
	}()

	go func() {
		var peersMu sync.Mutex
		peers := make(map[string]*localUDPRelayPeer)
		defer func() {
			preDial.closeUnused()
			peersMu.Lock()
			for _, p := range peers {
				p.close()
			}
			peers = nil
			peersMu.Unlock()
		}()

		removePeer := func(key string, p *localUDPRelayPeer) {
			peersMu.Lock()
			if cur, ok := peers[key]; ok && cur == p {
				delete(peers, key)
			}
			peersMu.Unlock()
			p.close()
		}

		runPeerTunnel := func(key string, p *localUDPRelayPeer) {
			defer removePeer(key, p)
			var gwConn net.Conn
			if c, ok := preDial.take(sess.ctx); ok {
				gwConn = c
			} else {
				dialCtx, cancel := context.WithTimeout(sess.ctx, 10*time.Second)
				c, derr := sess.server.dialGatewayUDPRelay(dialCtx, target.ip, strconv.Itoa(target.port))
				cancel()
				if derr != nil {
					return
				}
				gwConn = c
			}
			if !sess.trackConn(gwConn) {
				return
			}
			defer func() {
				sess.untrackConn(gwConn)
				_ = gwConn.Close()
			}()

			idle := localWebRTCRelayIdleTimeout
			if idle <= 0 {
				idle = 90 * time.Second
			}
			kaInterval := localWebRTCRelayKeepaliveInterval
			if kaInterval <= 0 || kaInterval >= idle {
				kaInterval = idle / 3
				if kaInterval < 100*time.Millisecond {
					kaInterval = 100 * time.Millisecond
				}
			}

			var lastRealMedia atomic.Int64
			lastRealMedia.Store(time.Now().UnixNano())

			var wg sync.WaitGroup
			wg.Add(2)

			// Writer: local UDP packets -> framed gateway stream (plus 0-length keepalive while active)
			go func() {
				defer wg.Done()
				defer func() { _ = gwConn.Close() }()
				bw := bufio.NewWriterSize(gwConn, 64*1024)
				var hdr [2]byte
				kaTicker := time.NewTicker(kaInterval)
				defer kaTicker.Stop()
				for {
					select {
					case <-sess.ctx.Done():
						return
					case <-p.closeCh:
						return
					case <-kaTicker.C:
						if time.Since(time.Unix(0, lastRealMedia.Load())) >= idle {
							return
						}
						_ = gwConn.SetWriteDeadline(time.Now().Add(15 * time.Second))
						hdr[0], hdr[1] = 0, 0
						if _, err := bw.Write(hdr[:]); err != nil {
							return
						}
						if err := bw.Flush(); err != nil {
							return
						}
					case pkt := <-p.sendCh:
						lastRealMedia.Store(time.Now().UnixNano())
						sess.touch()
						_ = gwConn.SetWriteDeadline(time.Now().Add(15 * time.Second))
						binary.BigEndian.PutUint16(hdr[:], uint16(len(pkt)))
						if _, err := bw.Write(hdr[:]); err != nil {
							return
						}
						if _, err := bw.Write(pkt); err != nil {
							return
						}
						for drained := 0; drained < 8; drained++ {
							select {
							case nextPkt := <-p.sendCh:
								binary.BigEndian.PutUint16(hdr[:], uint16(len(nextPkt)))
								if _, err := bw.Write(hdr[:]); err != nil {
									return
								}
								if _, err := bw.Write(nextPkt); err != nil {
									return
								}
							default:
								drained = 8
							}
						}
						if err := bw.Flush(); err != nil {
							return
						}
					}
				}
			}()

			// Reader: framed gateway stream -> local UDP peer
			go func() {
				defer wg.Done()
				defer p.close()
				var hdr [2]byte
				buf := make([]byte, localWebRTCRelayMaxDatagram)
				for {
					_ = gwConn.SetReadDeadline(time.Now().Add(idle))
					if _, err := io.ReadFull(gwConn, hdr[:]); err != nil {
						return
					}
					n := int(binary.BigEndian.Uint16(hdr[:]))
					if n == 0 {
						if time.Since(time.Unix(0, lastRealMedia.Load())) >= idle {
							return
						}
						continue
					}
					if n > localWebRTCRelayMaxDatagram {
						return
					}
					if _, err := io.ReadFull(gwConn, buf[:n]); err != nil {
						return
					}
					lastRealMedia.Store(time.Now().UnixNano())
					sess.touch()
					if _, err := udpConn.WriteToUDP(buf[:n], p.peerAddr); err != nil {
						return
					}
				}
			}()

			wg.Wait()
		}

		buf := make([]byte, localWebRTCRelayMaxDatagram)
		for {
			n, peerAddr, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n <= 0 || n > localWebRTCRelayMaxDatagram || peerAddr == nil {
				continue
			}
			if !sess.isAllowedPeerIP(peerAddr.IP) {
				continue
			}
			sess.touch()
			pkt := make([]byte, n)
			copy(pkt, buf[:n])

			key := peerAddr.String()
			peersMu.Lock()
			p := peers[key]
			if p == nil {
				if len(peers) >= maxLocalWebRTCRelayUDPPeers {
					peersMu.Unlock()
					continue
				}
				p = &localUDPRelayPeer{
					peerAddr: &net.UDPAddr{IP: append(net.IP(nil), peerAddr.IP...), Port: peerAddr.Port},
					sendCh:   make(chan []byte, localWebRTCRelayQueueSize),
					closeCh:  make(chan struct{}),
				}
				peers[key] = p
				go runPeerTunnel(key, p)
			}
			peersMu.Unlock()
			p.enqueue(pkt)
		}
	}()

	return localPort, nil
}

// Only expose the local media listeners. Returning even a lower-priority
// original ICE candidate would allow a network change to bypass the gateway.
func rewriteAnswerSDPWithRelayedCandidates(sdp string, injectedLines []string) (string, bool) {
	if sdp == "" || len(injectedLines) == 0 {
		return "", false
	}
	eol := "\n"
	if strings.Contains(sdp, "\r\n") {
		eol = "\r\n"
	}
	lines := strings.Split(strings.ReplaceAll(sdp, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines)+len(injectedLines))
	replaced, inserted := false, false
	for _, l := range lines {
		field := strings.ToLower(strings.TrimSpace(l))
		switch {
		case strings.HasPrefix(field, "m="):
			inserted = false
		case strings.HasPrefix(field, "a=candidate:"):
			if !inserted {
				out = append(out, injectedLines...)
				inserted, replaced = true, true
			}
			continue
		case strings.HasPrefix(field, "a=remote-candidates:"):
			continue
		case strings.HasPrefix(field, "c=in ip4 "):
			l = "c=IN IP4 0.0.0.0"
		case strings.HasPrefix(field, "c=in ip6 "):
			l = "c=IN IP6 ::"
		}
		out = append(out, l)
	}
	return strings.Join(out, eol), replaced
}

func (s *Server) maybeRewriteRealtimeSDPResponse(
	req *http.Request,
	spooledOffer *SpooledBody,
	contentType string,
	contentEncoding string,
	rawBody []byte,
	allowUDP bool,
) (rewritten []byte, changed bool) {
	if s == nil || s.webrtcRelays == nil || len(rawBody) == 0 || len(rawBody) > maxRealtimeSDPBodyBytes {
		return rawBody, false
	}
	if !s.gwSupportsWebRTCRelay.Load() {
		return rawBody, false
	}

	plainBody := rawBody
	ce := strings.ToLower(strings.TrimSpace(contentEncoding))
	switch ce {
	case "":
	case "gzip", "x-gzip":
		gr, err := gzip.NewReader(bytes.NewReader(rawBody))
		if err != nil {
			return rawBody, false
		}
		dec, derr := io.ReadAll(io.LimitReader(gr, maxRealtimeSDPBodyBytes+1))
		_ = gr.Close()
		if derr != nil || len(dec) > maxRealtimeSDPBodyBytes {
			return rawBody, false
		}
		plainBody = dec
	case "deflate":
		dr, err := openLocalDeflateReader(bytes.NewReader(rawBody))
		if err != nil {
			return rawBody, false
		}
		dec, derr := io.ReadAll(io.LimitReader(dr, maxRealtimeSDPBodyBytes+1))
		_ = dr.Close()
		if derr != nil || len(dec) > maxRealtimeSDPBodyBytes {
			return rawBody, false
		}
		plainBody = dec
	default:
		// The caller refuses a signaling answer that cannot be validated.
		return rawBody, false
	}

	// Parse either raw SDP or JSON envelope (top-level "sdp", nested "transport.sdp",
	// or nested "answer.sdp") preserving all untouched fields.
	isJSON := false
	nestedKey := ""
	var topMap map[string]json.RawMessage
	var nestedMap map[string]json.RawMessage
	var sdp string

	trimmed := bytes.TrimSpace(plainBody)
	if bytes.HasPrefix(trimmed, []byte("v=0")) {
		sdp = string(plainBody)
	} else if bytes.HasPrefix(trimmed, []byte("{")) || strings.Contains(strings.ToLower(contentType), "json") {
		if err := json.Unmarshal(plainBody, &topMap); err != nil || topMap == nil {
			return rawBody, false
		}
		if rawSDP, ok := topMap["sdp"]; ok {
			var sVal string
			if err := json.Unmarshal(rawSDP, &sVal); err == nil && strings.Contains(sVal, "v=0") {
				sdp = sVal
				isJSON = true
			}
		}
		if !isJSON {
			for _, nk := range []string{"transport", "answer"} {
				rawSub, ok := topMap[nk]
				if !ok {
					continue
				}
				var sub map[string]json.RawMessage
				if err := json.Unmarshal(rawSub, &sub); err == nil && sub != nil {
					if rawSDP, ok := sub["sdp"]; ok {
						var sVal string
						if err := json.Unmarshal(rawSDP, &sVal); err == nil && strings.Contains(sVal, "v=0") {
							sdp = sVal
							isJSON = true
							nestedKey = nk
							nestedMap = sub
							break
						}
					}
				}
			}
		}
	}
	if sdp == "" {
		return rawBody, false
	}

	udpCands, tcpCands := parseRemoteAnswerCandidates(sdp)
	selUDP, selTCP := selectWebRTCRelayTargets(udpCands, tcpCands, allowUDP, true)
	if len(selUDP) == 0 && len(selTCP) == 0 {
		return rawBody, false
	}

	offerCE := ""
	if req != nil {
		offerCE = req.Header.Get("Content-Encoding")
	}
	offerIPs := extractOfferHostIPv4s(spooledOffer, offerCE)
	bindIP, _, localIPs := selectLocalWebRTCBindIP(offerIPs)

	s.mu.RLock()
	parentCtx := s.runCtx
	s.mu.RUnlock()
	sess := newLocalWebRTCRelaySession(parentCtx, s.webrtcRelays, s, bindIP, localIPs)

	var injected []string
	udpBasePrio := uint64(2130706431)
	for i, target := range selUDP {
		localPort, err := sess.startUDPRelaySocket(target)
		if err != nil {
			continue
		}
		prio := udpBasePrio - uint64(i)
		injected = append(injected, fmt.Sprintf(
			"a=candidate:relayu%d 1 udp %d %s %d typ host generation 0",
			i+1, prio, bindIP.String(), localPort,
		))
	}

	tcpBasePrio := uint64(1671430200)
	for i, target := range selTCP {
		localPort, err := sess.startTCPRelayListener(target)
		if err != nil {
			continue
		}
		prio := tcpBasePrio - uint64(i)
		injected = append(injected, fmt.Sprintf(
			"a=candidate:relayt%d 1 tcp %d %s %d typ host tcptype passive generation 0",
			i+1, prio, bindIP.String(), localPort,
		))
	}

	if len(injected) == 0 {
		sess.Close()
		return rawBody, false
	}

	newSDP, ok := rewriteAnswerSDPWithRelayedCandidates(sdp, injected)
	if !ok {
		sess.Close()
		return rawBody, false
	}

	var outBytes []byte
	if isJSON {
		encSDP, err := json.Marshal(newSDP)
		if err != nil {
			sess.Close()
			return rawBody, false
		}
		if nestedKey != "" {
			nestedMap["sdp"] = encSDP
			encSub, err := json.Marshal(nestedMap)
			if err != nil {
				sess.Close()
				return rawBody, false
			}
			topMap[nestedKey] = encSub
		} else {
			topMap["sdp"] = encSDP
		}
		encDoc, err := json.Marshal(topMap)
		if err != nil {
			sess.Close()
			return rawBody, false
		}
		outBytes = encDoc
	} else {
		outBytes = []byte(newSDP)
	}

	if !s.webrtcRelays.Add(sess) {
		return rawBody, false
	}
	sess.startReaper()
	return outBytes, true
}
