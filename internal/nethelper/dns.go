package nethelper

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"chatgpt-relay/internal/protocol/egress"
)

const (
	dnsTypeA    = 1
	dnsTypeAAAA = 28
	dnsClassIN  = 1

	dnsRCodeNoError = 0
	dnsRCodeFormErr = 1
	dnsRCodeRefused = 5
)

// DNSServer is a pure-Go RFC 1035 UDP+TCP DNS responder that answers with the configured loopback IPv4 address
// and empty NOERROR for AAAA (preventing IPv6 bypass) on managed ChatGPT/OpenAI domains.
type DNSServer struct {
	addr     string
	targetIP net.IP
	policy   egress.Policy

	udpConn *net.UDPConn
	tcpLn   net.Listener
	wg      sync.WaitGroup
}

// NewDNSServer creates a DNSServer bound to listenAddr (e.g., "127.0.0.1:53" or "127.0.0.1:0").
func NewDNSServer(listenAddr string, targetIP net.IP, policy egress.Policy) *DNSServer {
	ip4 := net.IPv4(127, 0, 0, 1).To4()
	if targetIP != nil {
		if v4 := targetIP.To4(); v4 != nil {
			ip4 = v4
		}
	}
	return &DNSServer{
		addr:     listenAddr,
		targetIP: ip4,
		policy:   policy,
	}
}

// Start begins serving both UDP and TCP DNS on the configured address.
// When port 0 is requested, probes OS ephemeral ports (TCP-first and UDP-first) and
// randomized high ports so platforms with independent TCP/UDP excluded port ranges
// (such as Windows Hyper-V/WinNAT) reliably find a port free on both protocols.
func (d *DNSServer) Start(ctx context.Context) (udpAddr, tcpAddr string, err error) {
	reqHost, reqPort, splitErr := net.SplitHostPort(d.addr)
	if splitErr != nil {
		return "", "", fmt.Errorf("dns: invalid listen address %q: %w", d.addr, splitErr)
	}

	bindPair := func(addr string) (net.Listener, *net.UDPConn, error) {
		tcpLn, terr := net.Listen("tcp4", addr)
		if terr != nil {
			return nil, nil, fmt.Errorf("dns: listen tcp %s: %w", addr, terr)
		}
		boundAddr := tcpLn.Addr().String()
		uAddr, rerr := net.ResolveUDPAddr("udp4", boundAddr)
		if rerr != nil {
			_ = tcpLn.Close()
			return nil, nil, fmt.Errorf("dns: resolve udp addr: %w", rerr)
		}
		udpConn, uerr := net.ListenUDP("udp4", uAddr)
		if uerr != nil {
			_ = tcpLn.Close()
			return nil, nil, fmt.Errorf("dns: listen udp %s: %w", boundAddr, uerr)
		}
		return tcpLn, udpConn, nil
	}

	bindUDPFirst := func(addr string) (net.Listener, *net.UDPConn, error) {
		uAddr, rerr := net.ResolveUDPAddr("udp4", addr)
		if rerr != nil {
			return nil, nil, fmt.Errorf("dns: resolve udp addr: %w", rerr)
		}
		udpConn, uerr := net.ListenUDP("udp4", uAddr)
		if uerr != nil {
			return nil, nil, fmt.Errorf("dns: listen udp %s: %w", addr, uerr)
		}
		boundAddr := udpConn.LocalAddr().String()
		tcpLn, terr := net.Listen("tcp4", boundAddr)
		if terr != nil {
			_ = udpConn.Close()
			return nil, nil, fmt.Errorf("dns: listen tcp %s: %w", boundAddr, terr)
		}
		return tcpLn, udpConn, nil
	}

	var tcpLn net.Listener
	var udpConn *net.UDPConn
	if reqPort != "0" {
		tcpLn, udpConn, err = bindPair(d.addr)
		if err != nil {
			return "", "", err
		}
	} else {
		// Try OS ephemeral TCP-first, then UDP-first, then randomized high ports [10000, 65000).
		for i := 0; i < 4; i++ {
			tcpLn, udpConn, err = bindPair(d.addr)
			if err == nil {
				break
			}
			tcpLn, udpConn, err = bindUDPFirst(d.addr)
			if err == nil {
				break
			}
		}
		for i := 0; err != nil && i < 64; i++ {
			var rb [2]byte
			_, _ = rand.Read(rb[:])
			candPort := 10000 + int(binary.BigEndian.Uint16(rb[:]))%55000
			candAddr := net.JoinHostPort(reqHost, strconv.Itoa(candPort))
			tcpLn, udpConn, err = bindPair(candAddr)
		}
		if err != nil {
			return "", "", err
		}
	}

	d.udpConn = udpConn
	d.tcpLn = tcpLn

	d.wg.Add(2)
	go d.serveUDP()
	go d.serveTCP()
	go func() {
		<-ctx.Done()
		_ = d.Close()
	}()

	return udpConn.LocalAddr().String(), tcpLn.Addr().String(), nil
}

// Close stops both UDP and TCP DNS listeners.
func (d *DNSServer) Close() error {
	if d.udpConn != nil {
		_ = d.udpConn.Close()
	}
	if d.tcpLn != nil {
		_ = d.tcpLn.Close()
	}
	d.wg.Wait()
	return nil
}

func (d *DNSServer) serveUDP() {
	defer d.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, remote, err := d.udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		req := make([]byte, n)
		copy(req, buf[:n])
		if resp, err := d.HandlePacket(req); err == nil && len(resp) > 0 {
			_, _ = d.udpConn.WriteToUDP(resp, remote)
		}
	}
}

func (d *DNSServer) serveTCP() {
	defer d.wg.Done()
	for {
		conn, err := d.tcpLn.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			var lenBuf [2]byte
			if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
				return
			}
			msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
			if msgLen <= 0 || msgLen > 4096 {
				return
			}
			req := make([]byte, msgLen)
			if _, err := io.ReadFull(c, req); err != nil {
				return
			}
			resp, err := d.HandlePacket(req)
			if err != nil || len(resp) == 0 {
				return
			}
			var outLen [2]byte
			binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
			_, _ = c.Write(outLen[:])
			_, _ = c.Write(resp)
		}(conn)
	}
}

// HandlePacket parses an RFC 1035 DNS query and returns the wire-encoded DNS response.
func (d *DNSServer) HandlePacket(req []byte) ([]byte, error) {
	if len(req) < 12 {
		return nil, errors.New("dns: packet shorter than 12-byte header")
	}
	txID := binary.BigEndian.Uint16(req[0:2])
	reqFlags := binary.BigEndian.Uint16(req[2:4])
	qdCount := binary.BigEndian.Uint16(req[4:6])

	if qdCount == 0 {
		return buildHeaderOnlyResponse(txID, reqFlags, dnsRCodeFormErr), nil
	}

	qname, nextOff, err := parseDNSName(req, 12)
	if err != nil || nextOff+4 > len(req) {
		return buildHeaderOnlyResponse(txID, reqFlags, dnsRCodeFormErr), nil
	}
	qtype := binary.BigEndian.Uint16(req[nextOff : nextOff+2])
	qclass := binary.BigEndian.Uint16(req[nextOff+2 : nextOff+4])
	questionBytes := req[12 : nextOff+4]

	host := egress.NormalizeHost(qname)
	if !d.policy.IsManaged(host) {
		return buildQuestionResponse(txID, reqFlags, dnsRCodeRefused, questionBytes, nil), nil
	}

	if qclass == dnsClassIN && qtype == dnsTypeA {
		// Answer: pointer to QNAME (0xC00C), Type A, Class IN, TTL 5s, RDLength 4, IPv4 listener address
		// Keep TTL short so browser/runtime in-process DNS caches recover promptly after capture stops.
		ans := make([]byte, 16)
		ans[0] = 0xC0
		ans[1] = 0x0C
		binary.BigEndian.PutUint16(ans[2:4], dnsTypeA)
		binary.BigEndian.PutUint16(ans[4:6], dnsClassIN)
		binary.BigEndian.PutUint32(ans[6:10], 5)
		binary.BigEndian.PutUint16(ans[10:12], 4)
		copy(ans[12:16], d.targetIP)
		return buildQuestionResponse(txID, reqFlags, dnsRCodeNoError, questionBytes, ans), nil
	}

	if qclass == dnsClassIN && qtype == dnsTypeAAAA {
		// Empty NOERROR prevents dual-stack clients from falling back to real IPv6 and bypassing local 127.0.0.1 capture.
		return buildQuestionResponse(txID, reqFlags, dnsRCodeNoError, questionBytes, nil), nil
	}

	return buildQuestionResponse(txID, reqFlags, dnsRCodeNoError, questionBytes, nil), nil
}

func buildHeaderOnlyResponse(txID, reqFlags uint16, rcode uint16) []byte {
	resp := make([]byte, 12)
	binary.BigEndian.PutUint16(resp[0:2], txID)
	flags := uint16(0x8400) | (reqFlags & 0x0100) | (rcode & 0x000F) // QR=1, AA=1, preserve RD
	binary.BigEndian.PutUint16(resp[2:4], flags)
	return resp
}

func buildQuestionResponse(txID, reqFlags, rcode uint16, question, answer []byte) []byte {
	anCount := uint16(0)
	if len(answer) > 0 {
		anCount = 1
	}
	resp := make([]byte, 12+len(question)+len(answer))
	binary.BigEndian.PutUint16(resp[0:2], txID)
	flags := uint16(0x8400) | (reqFlags & 0x0100) | (rcode & 0x000F)
	binary.BigEndian.PutUint16(resp[2:4], flags)
	binary.BigEndian.PutUint16(resp[4:6], 1)       // QDCOUNT
	binary.BigEndian.PutUint16(resp[6:8], anCount) // ANCOUNT
	copy(resp[12:], question)
	if len(answer) > 0 {
		copy(resp[12+len(question):], answer)
	}
	return resp
}

func parseDNSName(msg []byte, offset int) (string, int, error) {
	var labels []string
	jumped := false
	origNext := offset
	seen := 0
	for {
		if offset >= len(msg) {
			return "", 0, errors.New("dns: truncated name")
		}
		seen++
		if seen > 128 {
			return "", 0, errors.New("dns: compression loop")
		}
		length := int(msg[offset])
		if length == 0 {
			if !jumped {
				origNext = offset + 1
			}
			break
		}
		if (length & 0xC0) == 0xC0 {
			if offset+1 >= len(msg) {
				return "", 0, errors.New("dns: truncated pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[offset:offset+2]) & 0x3FFF)
			if !jumped {
				origNext = offset + 2
				jumped = true
			}
			offset = ptr
			continue
		}
		offset++
		if offset+length > len(msg) {
			return "", 0, errors.New("dns: truncated label")
		}
		labels = append(labels, string(msg[offset:offset+length]))
		offset += length
	}
	return strings.Join(labels, "."), origNext, nil
}
