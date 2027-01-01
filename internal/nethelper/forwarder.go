package nethelper

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// TCPForwarder listens on a privileged loopback port (e.g. 127.0.0.1:443) and splices
// raw TLS connections unchanged to the local daemon's transparent SNI listener (127.0.0.1:9443).
type TCPForwarder struct {
	listenAddr string
	targetAddr string
	ln         net.Listener
	wg         sync.WaitGroup

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

func NewTCPForwarder(listenAddr, targetAddr string) *TCPForwarder {
	return &TCPForwarder{
		listenAddr: listenAddr,
		targetAddr: targetAddr,
		conns:      make(map[net.Conn]struct{}),
	}
}

func (f *TCPForwarder) trackConn(c net.Conn) bool {
	if c == nil {
		return false
	}
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		_ = c.Close()
		return false
	}
	if f.conns == nil {
		f.conns = make(map[net.Conn]struct{})
	}
	f.conns[c] = struct{}{}
	f.mu.Unlock()
	return true
}

func (f *TCPForwarder) untrackConn(c net.Conn) {
	if c == nil {
		return
	}
	f.mu.Lock()
	delete(f.conns, c)
	f.mu.Unlock()
}

func (f *TCPForwarder) Start(ctx context.Context) (string, error) {
	ln, err := net.Listen("tcp", f.listenAddr)
	if err != nil {
		return "", fmt.Errorf("forwarder: listen %s: %w", f.listenAddr, err)
	}
	f.mu.Lock()
	f.closed = false
	f.ln = ln
	f.mu.Unlock()
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.handleConn(c)
		}
	}()
	go func() {
		<-ctx.Done()
		_ = f.Close()
	}()
	return ln.Addr().String(), nil
}

func (f *TCPForwarder) Close() error {
	f.mu.Lock()
	f.closed = true
	ln := f.ln
	active := make([]net.Conn, 0, len(f.conns))
	for c := range f.conns {
		active = append(active, c)
	}
	f.conns = make(map[net.Conn]struct{})
	f.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range active {
		_ = c.Close()
	}
	f.wg.Wait()
	return nil
}

func (f *TCPForwarder) handleConn(src net.Conn) {
	if !f.trackConn(src) {
		return
	}
	defer func() {
		f.untrackConn(src)
		_ = src.Close()
	}()
	dst, err := net.DialTimeout("tcp", f.targetAddr, 5*time.Second)
	if err != nil {
		return
	}
	if !f.trackConn(dst) {
		return
	}
	defer func() {
		f.untrackConn(dst)
		_ = dst.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(to, from net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(to, from)
		if cw, ok := to.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go cp(dst, src)
	go cp(src, dst)
	wg.Wait()
}
