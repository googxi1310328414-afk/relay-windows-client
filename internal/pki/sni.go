package pki

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const (
	tlsRecordTypeHandshake  = 0x16
	tlsHandshakeClientHello = 0x01
	tlsExtServerName        = 0x0000
	maxClientHelloBytes     = 16384 + 5
)

// ReplayConn wraps a net.Conn so bytes already read (e.g. during SNI peeking)
// are seamlessly replayed before reading remaining bytes from the underlying conn.
type ReplayConn struct {
	net.Conn
	reader io.Reader
}

// NewReplayConn returns a net.Conn that yields prefix before reading from conn.
func NewReplayConn(conn net.Conn, prefix []byte) *ReplayConn {
	return &ReplayConn{
		Conn:   conn,
		reader: io.MultiReader(bytes.NewReader(prefix), conn),
	}
}

func (c *ReplayConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

// CloseWrite forwards half-close to the underlying connection if supported.
func (c *ReplayConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("sni: underlying conn does not support CloseWrite")
}

// PeekClientHelloSNI reads the initial TLS ClientHello record from conn, extracts
// the SNI hostname (RFC 6066), and returns a ReplayConn containing every byte read
// so downstream TLS termination or raw TCP relay receives the unmodified stream.
func PeekClientHelloSNI(conn net.Conn, timeout time.Duration) (string, *ReplayConn, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var captured bytes.Buffer
	tee := io.TeeReader(conn, &captured)

	var recHeader [5]byte
	if _, err := io.ReadFull(tee, recHeader[:]); err != nil {
		return "", NewReplayConn(conn, captured.Bytes()), fmt.Errorf("sni: read record header: %w", err)
	}
	if recHeader[0] != tlsRecordTypeHandshake {
		return "", NewReplayConn(conn, captured.Bytes()), errors.New("sni: not a TLS handshake record")
	}
	recLen := int(binary.BigEndian.Uint16(recHeader[3:5]))
	if recLen <= 0 || recLen > maxClientHelloBytes {
		return "", NewReplayConn(conn, captured.Bytes()), fmt.Errorf("sni: invalid TLS record length %d", recLen)
	}

	payload := make([]byte, recLen)
	if _, err := io.ReadFull(tee, payload); err != nil {
		return "", NewReplayConn(conn, captured.Bytes()), fmt.Errorf("sni: read handshake payload: %w", err)
	}

	// Handle fragmented ClientHello across multiple TLS handshake records,
	// including when the initial record carries fewer than 4 handshake header bytes.
	hsPayload := payload
	readNextHandshakeFragment := func() error {
		var nextHdr [5]byte
		if _, err := io.ReadFull(tee, nextHdr[:]); err != nil {
			return fmt.Errorf("sni: read continuation header: %w", err)
		}
		if nextHdr[0] != tlsRecordTypeHandshake {
			return errors.New("sni: unexpected record type during fragmented ClientHello")
		}
		nextLen := int(binary.BigEndian.Uint16(nextHdr[3:5]))
		if nextLen <= 0 || len(hsPayload)+nextLen > maxClientHelloBytes {
			return errors.New("sni: fragmented ClientHello too large")
		}
		chunk := make([]byte, nextLen)
		if _, err := io.ReadFull(tee, chunk); err != nil {
			return fmt.Errorf("sni: read continuation payload: %w", err)
		}
		hsPayload = append(hsPayload, chunk...)
		return nil
	}
	for len(hsPayload) < 4 {
		if err := readNextHandshakeFragment(); err != nil {
			return "", NewReplayConn(conn, captured.Bytes()), err
		}
	}
	if hsPayload[0] == tlsHandshakeClientHello {
		hsLen := int(hsPayload[1])<<16 | int(hsPayload[2])<<8 | int(hsPayload[3])
		totalNeeded := 4 + hsLen
		if totalNeeded > maxClientHelloBytes {
			return "", NewReplayConn(conn, captured.Bytes()), errors.New("sni: ClientHello exceeds maximum size")
		}
		for len(hsPayload) < totalNeeded {
			if err := readNextHandshakeFragment(); err != nil {
				return "", NewReplayConn(conn, captured.Bytes()), err
			}
		}
	}

	sni, err := ParseClientHelloSNI(hsPayload)
	return sni, NewReplayConn(conn, captured.Bytes()), err
}

// ParseClientHelloSNI parses a TLS Handshake message containing ClientHello and extracts the SNI.
func ParseClientHelloSNI(hs []byte) (string, error) {
	if len(hs) < 4 {
		return "", errors.New("sni: handshake message truncated")
	}
	if hs[0] != tlsHandshakeClientHello {
		return "", fmt.Errorf("sni: expected ClientHello (0x01), got 0x%02x", hs[0])
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if len(hs) < 4+hsLen {
		return "", errors.New("sni: ClientHello body truncated")
	}
	body := hs[4 : 4+hsLen]
	pos := 0

	// client_version (2) + random (32)
	if len(body) < 34 {
		return "", errors.New("sni: ClientHello too short for version+random")
	}
	pos += 34

	// session_id (1 + len)
	if pos >= len(body) {
		return "", errors.New("sni: missing session_id length")
	}
	sessLen := int(body[pos])
	pos += 1 + sessLen
	if pos+2 > len(body) {
		return "", errors.New("sni: truncated cipher_suites")
	}

	// cipher_suites (2 + len)
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(body) {
		return "", errors.New("sni: truncated compression_methods")
	}

	// compression_methods (1 + len)
	compLen := int(body[pos])
	pos += 1 + compLen
	if pos == len(body) {
		return "", errors.New("sni: no TLS extensions present")
	}
	if pos+2 > len(body) {
		return "", errors.New("sni: truncated extensions length")
	}

	extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extTotalLen > len(body) {
		return "", errors.New("sni: truncated extensions payload")
	}
	exts := body[pos : pos+extTotalLen]

	for len(exts) >= 4 {
		extType := binary.BigEndian.Uint16(exts[0:2])
		extLen := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if len(exts) < extLen {
			return "", errors.New("sni: truncated extension data")
		}
		extData := exts[:extLen]
		exts = exts[extLen:]

		if extType != tlsExtServerName {
			continue
		}
		if len(extData) < 2 {
			return "", errors.New("sni: truncated server_name_list length")
		}
		listLen := int(binary.BigEndian.Uint16(extData[0:2]))
		if len(extData) < 2+listLen {
			return "", errors.New("sni: truncated server_name_list")
		}
		list := extData[2 : 2+listLen]
		for len(list) >= 3 {
			nameType := list[0]
			nameLen := int(binary.BigEndian.Uint16(list[1:3]))
			list = list[3:]
			if len(list) < nameLen {
				return "", errors.New("sni: truncated host_name")
			}
			if nameType == 0x00 { // host_name
				sni := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(string(list[:nameLen])), "."))
				if sni == "" {
					return "", errors.New("sni: empty host_name")
				}
				return sni, nil
			}
			list = list[nameLen:]
		}
	}
	return "", errors.New("sni: server_name extension not found")
}
