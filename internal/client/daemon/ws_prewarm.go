package daemon

import (
	"context"
	"crypto/tls"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultWSPrewarmMaxStandby    = 3
	defaultWSPrewarmMaxIdleAge    = 12 * time.Second
	defaultWSPrewarmDialTimeout   = 15 * time.Second
	defaultWSPrewarmActiveWindow  = 3 * time.Minute
	defaultWSPrewarmRefreshPeriod = 10 * time.Second
)

type wsStandbyConn struct {
	conn      net.Conn
	targetKey string
	gen       uint64
	createdAt time.Time
}

// wsPrewarmPool maintains a small pool of pre-dialed, TLS-handshaked HTTP/1.1
// connections to the central gateway so WebSocket upgrades (notably Realtime
// Voice wss://api.openai.com/v1/live/{call_id}) and TCP relays skip cold TCP +
// mTLS handshake RTTs over high-latency international links.
type wsPrewarmPool struct {
	mu           sync.Mutex
	gen          uint64
	closed       bool
	conns        []wsStandbyConn
	warming      int
	lastActivity time.Time
	maxStandby   int
	maxIdleAge   time.Duration
	dialTimeout  time.Duration
}

func newWSPrewarmPool(maxStandby int, maxIdleAge time.Duration) *wsPrewarmPool {
	if maxStandby <= 0 {
		maxStandby = defaultWSPrewarmMaxStandby
	}
	if maxIdleAge <= 0 {
		maxIdleAge = defaultWSPrewarmMaxIdleAge
	}
	return &wsPrewarmPool{
		maxStandby:  maxStandby,
		maxIdleAge:  maxIdleAge,
		dialTimeout: defaultWSPrewarmDialTimeout,
	}
}

func (p *wsPrewarmPool) RecordActivity(now time.Time) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if now.After(p.lastActivity) {
		p.lastActivity = now
	}
	p.mu.Unlock()
}

func (p *wsPrewarmPool) RecentlyActive(window time.Duration, now time.Time) bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	last := p.lastActivity
	p.mu.Unlock()
	return !last.IsZero() && now.Sub(last) <= window
}

func (p *wsPrewarmPool) Len(now time.Time) int {
	if p == nil {
		return 0
	}
	var stale []net.Conn
	p.mu.Lock()
	stale = p.evictExpiredLocked(now)
	n := len(p.conns)
	p.mu.Unlock()
	for _, c := range stale {
		_ = c.Close()
	}
	return n
}

// Stats returns the current count of live standby connections and in-flight
// prewarm dials without leaking any connection state.
func (p *wsPrewarmPool) Stats(now time.Time) (standby, warming int) {
	if p == nil {
		return 0, 0
	}
	var stale []net.Conn
	p.mu.Lock()
	stale = p.evictExpiredLocked(now)
	standby = len(p.conns)
	warming = p.warming
	p.mu.Unlock()
	for _, c := range stale {
		_ = c.Close()
	}
	return standby, warming
}

func (p *wsPrewarmPool) evictExpiredLocked(now time.Time) []net.Conn {
	if len(p.conns) == 0 {
		return nil
	}
	var stale []net.Conn
	kept := p.conns[:0]
	for _, item := range p.conns {
		if item.gen != p.gen || now.Sub(item.createdAt) > p.maxIdleAge {
			stale = append(stale, item.conn)
			continue
		}
		kept = append(kept, item)
	}
	p.conns = kept
	return stale
}

// Take pops the freshest matching non-expired standby connection (LIFO) if available.
func (p *wsPrewarmPool) Take(targetKey string, now time.Time) (net.Conn, bool) {
	if p == nil {
		return nil, false
	}
	var stale []net.Conn
	var picked net.Conn

	p.mu.Lock()
	if !p.closed && len(p.conns) > 0 {
		stale = p.evictExpiredLocked(now)
		for i := len(p.conns) - 1; i >= 0; i-- {
			if p.conns[i].targetKey == targetKey {
				picked = p.conns[i].conn
				p.conns = append(p.conns[:i], p.conns[i+1:]...)
				break
			}
		}
	}
	p.mu.Unlock()

	for _, c := range stale {
		_ = c.Close()
	}
	return picked, picked != nil
}

// TryStartWarm reserves up to want standby slots (capped at maxStandby).
// If onReserve is non-nil and toDial > 0, it is invoked while holding p.mu
// (before Close can mark the pool closed) so callers can safely call WaitGroup.Add(toDial).
func (p *wsPrewarmPool) TryStartWarm(targetKey string, want int, now time.Time, onReserve func(int)) (gen uint64, toDial int) {
	if p == nil || want <= 0 {
		return 0, 0
	}
	var stale []net.Conn

	p.mu.Lock()
	if !p.closed {
		stale = p.evictExpiredLocked(now)
		// Drop conns belonging to a different targetKey (e.g. ServerURL changed).
		kept := p.conns[:0]
		for _, item := range p.conns {
			if item.targetKey != targetKey {
				stale = append(stale, item.conn)
				continue
			}
			kept = append(kept, item)
		}
		p.conns = kept

		if want > p.maxStandby {
			want = p.maxStandby
		}
		have := len(p.conns) + p.warming
		if have < want {
			toDial = want - have
			p.warming += toDial
			gen = p.gen
			if onReserve != nil {
				onReserve(toDial)
			}
		}
	}
	p.mu.Unlock()

	for _, c := range stale {
		_ = c.Close()
	}
	return gen, toDial
}

// Put stores a freshly pre-warmed connection or closes it if the pool was reset,
// closed, or is already full.
func (p *wsPrewarmPool) Put(item wsStandbyConn) bool {
	if p == nil {
		if item.conn != nil {
			_ = item.conn.Close()
		}
		return false
	}
	var discard net.Conn
	stored := false

	p.mu.Lock()
	if item.gen == p.gen && p.warming > 0 {
		p.warming--
	}
	if p.closed || item.gen != p.gen || len(p.conns) >= p.maxStandby {
		discard = item.conn
	} else {
		p.conns = append(p.conns, item)
		stored = true
	}
	p.mu.Unlock()

	if discard != nil {
		_ = discard.Close()
	}
	return stored
}

func (p *wsPrewarmPool) WarmFailed(gen uint64) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if gen == p.gen && p.warming > 0 {
		p.warming--
	}
	p.mu.Unlock()
}

// Reset increments the pool generation and closes all cached standby connections
// (called when binding, mTLS credentials, or upstream proxy config changes).
func (p *wsPrewarmPool) Reset() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.gen++
	p.warming = 0
	stale := p.conns
	p.conns = nil
	p.mu.Unlock()

	for _, item := range stale {
		_ = item.conn.Close()
	}
}

// Close permanently shuts down the pool and closes all cached standby connections.
func (p *wsPrewarmPool) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.closed = true
	p.gen++
	p.warming = 0
	stale := p.conns
	p.conns = nil
	p.mu.Unlock()

	for _, item := range stale {
		_ = item.conn.Close()
	}
}

func gatewayHTTP1Target(gwURL *url.URL) (dialAddr, targetKey string) {
	dialAddr = gwURL.Host
	if _, _, err := net.SplitHostPort(dialAddr); err != nil {
		if strings.EqualFold(gwURL.Scheme, "http") {
			dialAddr = net.JoinHostPort(gwURL.Hostname(), "80")
		} else {
			dialAddr = net.JoinHostPort(gwURL.Hostname(), "443")
		}
	}
	targetKey = strings.ToLower(gwURL.Scheme) + "://" + strings.ToLower(dialAddr) + "|" + strings.ToLower(gwURL.Hostname())
	return dialAddr, targetKey
}

func (s *Server) dialGatewayHTTP1Conn(ctx context.Context, gwURL *url.URL) (net.Conn, error) {
	dialAddr, _ := gatewayHTTP1Target(gwURL)
	_, gwTLS, dialer, _ := s.currentEgress()
	rawConn, err := dialer.DialGatewayContext(ctx, "tcp", dialAddr)
	if err != nil {
		return nil, err
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAliveConfig(net.KeepAliveConfig{
			Enable:   true,
			Idle:     15 * time.Second,
			Interval: 5 * time.Second,
			Count:    3,
		})
	}
	if !strings.EqualFold(gwURL.Scheme, "https") {
		return rawConn, nil
	}
	tlsCfg := gwTLS.Clone()
	if tlsCfg.ServerName == "" {
		tlsCfg.ServerName = gwURL.Hostname()
	}
	tlsCfg.NextProtos = []string{"http/1.1"}
	tconn := tls.Client(rawConn, tlsCfg)
	if err := tconn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return tconn, nil
}

func (s *Server) currentGatewayURL() (*url.URL, bool) {
	b, _ := s.currentAuth()
	if b == nil {
		return nil, false
	}
	gwBase := strings.TrimRight(strings.TrimSpace(b.ServerURL), "/")
	if gwBase == "" && b.ServerDomain != "" {
		gwBase = "https://" + b.ServerDomain
	}
	u, err := url.Parse(gwBase)
	if err != nil || u.Host == "" {
		return nil, false
	}
	return u, true
}

func (s *Server) triggerWSPrewarm(gwURL *url.URL, want int) {
	if s.wsPool == nil || gwURL == nil || gwURL.Host == "" || want <= 0 {
		return
	}
	s.mu.RLock()
	runCtx := s.runCtx
	s.mu.RUnlock()
	if runCtx == nil || runCtx.Err() != nil {
		return
	}

	_, targetKey := gatewayHTTP1Target(gwURL)
	gwCopy := *gwURL
	gen, toDial := s.wsPool.TryStartWarm(targetKey, want, time.Now(), func(n int) {
		s.warmWG.Add(n)
	})
	if toDial <= 0 {
		return
	}

	for i := 0; i < toDial; i++ {
		go func() {
			defer s.warmWG.Done()
			dialCtx, cancel := context.WithTimeout(runCtx, s.wsPool.dialTimeout)
			defer cancel()
			conn, err := s.dialGatewayHTTP1Conn(dialCtx, &gwCopy)
			if err != nil {
				s.wsPool.WarmFailed(gen)
				return
			}
			s.wsPool.Put(wsStandbyConn{
				conn:      conn,
				targetKey: targetKey,
				gen:       gen,
				createdAt: time.Now(),
			})
		}()
	}
}

func (s *Server) acquireGatewayHTTP1Conn(ctx context.Context, gwURL *url.URL, allowPool bool) (net.Conn, bool, error) {
	now := time.Now()
	s.wsPool.RecordActivity(now)
	if allowPool && s.wsPool != nil {
		_, targetKey := gatewayHTTP1Target(gwURL)
		if conn, ok := s.wsPool.Take(targetKey, now); ok {
			s.triggerWSPrewarm(gwURL, defaultWSPrewarmMaxStandby)
			return conn, true, nil
		}
	}
	conn, err := s.dialGatewayHTTP1Conn(ctx, gwURL)
	if err != nil {
		return nil, false, err
	}
	s.triggerWSPrewarm(gwURL, defaultWSPrewarmMaxStandby)
	return conn, false, nil
}
