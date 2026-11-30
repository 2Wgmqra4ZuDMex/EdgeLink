//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// WSEnvelope mirrors the wire JSON envelope defined in docs/DATA_MODEL.md §3.
type WSEnvelope struct {
	ProtoVersion int             `json:"proto_version,omitempty"`
	ID           string          `json:"id"`
	Type         string          `json:"type"`
	TS           int64           `json:"ts"`
	MachineID    string          `json:"machine_id,omitempty"`
	Payload      json.RawMessage `json:"payload"`
}

// WSHandshakeError is returned when the server responds to a WebSocket upgrade
// with an HTTP status other than 101 Switching Protocols.
type WSHandshakeError struct {
	StatusCode int
	Status     string
	Header     http.Header
	Body       string
}

func (e *WSHandshakeError) Error() string {
	return fmt.Sprintf("ws handshake failed: HTTP %d (%s): %s", e.StatusCode, e.Status, e.Body)
}

// WSCloseError is returned when the remote peer sends an RFC 6455 Close frame.
type WSCloseError struct {
	Code   uint16
	Reason string
}

func (e *WSCloseError) Error() string {
	return fmt.Sprintf("ws closed by peer: code=%d reason=%q", e.Code, e.Reason)
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

// WSConn is a minimal pure-stdlib RFC 6455 WebSocket client.
type WSConn struct {
	conn    net.Conn
	reader  *bufio.Reader
	writeMu sync.Mutex
	closeMu sync.Mutex
	closed  bool
}

// DialWS performs an RFC 6455 WebSocket handshake over ws:// or wss://.
func DialWS(ctx context.Context, rawURL string, extraHeaders http.Header) (*WSConn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse ws url: %w", err)
	}

	host := u.Host
	if u.Port() == "" {
		port := "80"
		if u.Scheme == "wss" {
			port = "443"
		}
		host = net.JoinHostPort(u.Hostname(), port)
	}

	var rawConn net.Conn
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	if u.Scheme == "wss" {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config:    &tls.Config{InsecureSkipVerify: true},
		}
		rawConn, err = tlsDialer.DialContext(ctx, "tcp", host)
	} else {
		rawConn, err = dialer.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", host, err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(10 * time.Second))
	}

	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)

	reqURI := u.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}

	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", reqURI)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", u.Host)
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", wsKey)
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	for k, vals := range extraHeaders {
		for _, v := range vals {
			fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, v)
		}
	}
	reqBuf.WriteString("\r\n")

	if _, err := rawConn.Write(reqBuf.Bytes()); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("write ws handshake: %w", err)
	}

	br := bufio.NewReader(rawConn)
	dummyReq := &http.Request{Method: http.MethodGet, URL: u}
	resp, err := http.ReadResponse(br, dummyReq)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("read ws handshake response: %w", err)
	}

	if resp.StatusCode != http.StatusSwitchingProtocols {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		_ = rawConn.Close()
		return nil, &WSHandshakeError{
			StatusCode: resp.StatusCode,
			Status:     resp.Status,
			Header:     resp.Header.Clone(),
			Body:       string(bodyBytes),
		}
	}
	_ = resp.Body.Close()

	expectedAccept := computeWSAccept(wsKey)
	gotAccept := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept"))
	if gotAccept != expectedAccept {
		_ = rawConn.Close()
		return nil, fmt.Errorf("invalid Sec-WebSocket-Accept: got %q want %q", gotAccept, expectedAccept)
	}

	_ = rawConn.SetDeadline(time.Time{})
	return &WSConn{
		conn:   &bufferedConn{Conn: rawConn, r: br},
		reader: br,
	}, nil
}

func computeWSAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func (c *WSConn) writeFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.closeMu.Lock()
	closed := c.closed
	c.closeMu.Unlock()
	if closed {
		return errors.New("ws connection closed")
	}

	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0F)
	n := 2
	plen := len(payload)
	switch {
	case plen <= 125:
		hdr[1] = 0x80 | byte(plen)
	case plen <= 65535:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(plen))
		n = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(plen))
		n = 10
	}

	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	copy(hdr[n:n+4], mask[:])
	n += 4

	frame := make([]byte, n+plen)
	copy(frame[:n], hdr[:n])
	for i := 0; i < plen; i++ {
		frame[n+i] = payload[i] ^ mask[i%4]
	}

	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := c.conn.Write(frame)
	_ = c.conn.SetWriteDeadline(time.Time{})
	return err
}

// SendRawText sends an arbitrary text frame (useful for negative protocol tests).
func (c *WSConn) SendRawText(text string) error {
	return c.writeFrame(0x1, []byte(text))
}

// SendEnvelope serializes a WSEnvelope and transmits it as a masked text frame.
func (c *WSConn) SendEnvelope(msgType, machineID string, payload any) error {
	var rawPayload json.RawMessage
	if payload == nil {
		rawPayload = json.RawMessage(`{}`)
	} else {
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		rawPayload = b
	}

	idBuf := make([]byte, 8)
	_, _ = rand.Read(idBuf)
	env := WSEnvelope{
		ProtoVersion: 1,
		ID:           fmt.Sprintf("e2e_%x", idBuf),
		Type:         msgType,
		TS:           time.Now().Unix(),
		MachineID:    machineID,
		Payload:      rawPayload,
	}
	data, err := json.Marshal(env)
	if err != nil {
		return err
	}
	return c.writeFrame(0x1, data)
}

func (c *WSConn) readSingleFrame() (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c.reader, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	fin = (hdr[0] & 0x80) != 0
	opcode = hdr[0] & 0x0F
	masked := (hdr[1] & 0x80) != 0
	length := uint64(hdr[1] & 0x7F)

	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.reader, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.reader, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}

	if length > 16*1024*1024 {
		return false, 0, nil, fmt.Errorf("ws frame too large: %d", length)
	}

	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(c.reader, mask[:]); err != nil {
			return false, 0, nil, err
		}
	}

	payload = make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(c.reader, payload); err != nil {
			return false, 0, nil, err
		}
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return fin, opcode, payload, nil
}

// ReadText reads the next complete text/binary message, handling fragmentation and Ping/Pong/Close.
func (c *WSConn) ReadText(timeout time.Duration) ([]byte, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = c.conn.SetReadDeadline(time.Time{}) }()

	var msgBuf bytes.Buffer
	inFragment := false
	for {
		fin, opcode, payload, err := c.readSingleFrame()
		if err != nil {
			return nil, err
		}
		switch opcode {
		case 0x8: // Close
			var code uint16
			var reason string
			if len(payload) >= 2 {
				code = binary.BigEndian.Uint16(payload[:2])
				reason = string(payload[2:])
			}
			_ = c.Close()
			return nil, &WSCloseError{Code: code, Reason: reason}
		case 0x9: // Ping
			_ = c.writeFrame(0xA, payload)
			continue
		case 0xA: // Pong
			continue
		case 0x1, 0x2: // Text or Binary
			if inFragment {
				return nil, errors.New("protocol error: interleaved data frame during fragmented ws message")
			}
			msgBuf.Write(payload)
			if fin {
				return msgBuf.Bytes(), nil
			}
			inFragment = true
		case 0x0: // Continuation
			if !inFragment {
				return nil, errors.New("unexpected continuation ws frame")
			}
			msgBuf.Write(payload)
			if fin {
				return msgBuf.Bytes(), nil
			}
		default:
			return nil, fmt.Errorf("unsupported ws opcode: 0x%x", opcode)
		}
	}
}

// ReadEnvelope reads and decodes the next WSEnvelope message.
func (c *WSConn) ReadEnvelope(timeout time.Duration) (*WSEnvelope, error) {
	raw, err := c.ReadText(timeout)
	if err != nil {
		return nil, err
	}
	var env WSEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("unmarshal ws envelope %q: %w", string(raw), err)
	}
	return &env, nil
}

// ReadUntilType reads envelopes until one matches wantType or timeout expires.
func (c *WSConn) ReadUntilType(wantType string, timeout time.Duration) (*WSEnvelope, error) {
	deadline := time.Now().Add(timeout)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, fmt.Errorf("timed out waiting for ws message type %q", wantType)
		}
		env, err := c.ReadEnvelope(rem)
		if err != nil {
			return nil, err
		}
		if env.Type == wantType {
			return env, nil
		}
	}
}

// Close sends a clean RFC 6455 close frame and closes the underlying TCP socket.
func (c *WSConn) Close() error {
	c.closeMu.Lock()
	if c.closed {
		c.closeMu.Unlock()
		return nil
	}
	c.closed = true
	c.closeMu.Unlock()

	var closePayload [2]byte
	binary.BigEndian.PutUint16(closePayload[:], 1000)
	c.writeMu.Lock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(1 * time.Second))
	// Best-effort close frame
	var hdr [6]byte
	hdr[0] = 0x88
	hdr[1] = 0x82
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	copy(hdr[2:6], mask[:])
	frame := append(hdr[:], closePayload[0]^mask[0], closePayload[1]^mask[1])
	_, _ = c.conn.Write(frame)
	c.writeMu.Unlock()

	return c.conn.Close()
}
