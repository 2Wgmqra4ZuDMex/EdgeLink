package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	StreamProtoTCP byte = 0x01
	StreamProtoUDP byte = 0x02

	HeaderTunnelProto = "X-Tunnel-Proto"
	TunnelProtoV2     = "v2"

	MaxUDPPayloadSize     = 65507
	defaultUDPIdleTimeout = 60 * time.Second
	maxUDPSessions        = 1024
	udpSessionSendQueue   = 1024
)

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// writeFramedDatagram writes a length-prefixed [uint16 len][payload] UDP frame to w.
func writeFramedDatagram(w io.Writer, payload []byte) error {
	if len(payload) > MaxUDPPayloadSize {
		return fmt.Errorf("udp payload size %d exceeds max %d", len(payload), MaxUDPPayloadSize)
	}
	frame := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(payload)))
	copy(frame[2:], payload)
	return writeFull(w, frame)
}

// readFramedDatagram reads a length-prefixed [uint16 len][payload] UDP frame from r.
func readFramedDatagram(r io.Reader, buf []byte) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n > MaxUDPPayloadSize {
		return nil, fmt.Errorf("framed udp payload size %d exceeds max %d", n, MaxUDPPayloadSize)
	}
	if cap(buf) < n {
		buf = make([]byte, n)
	} else {
		buf = buf[:n]
	}
	if n > 0 {
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
	}
	return buf, nil
}

// udpStreamOpener opens a new framed UDP stream bound to the current active peer transport session.
// The returned sessionToken identifies the underlying transport session so reconnects replace stale UDP mappings.
type udpStreamOpener func(ctx context.Context) (stream io.ReadWriteCloser, sessionToken any, err error)

type udpListenerRelay struct {
	pktConn     net.PacketConn
	openStream  udpStreamOpener
	idleTimeout time.Duration
	maxSessions int

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu       sync.Mutex
	closed   bool
	sessions map[string]*udpClientSession
}

type udpClientSession struct {
	relay        *udpListenerRelay
	key          string
	clientAddr   net.Addr
	sessionToken any
	stream       io.ReadWriteCloser
	sendCh       chan []byte
	stopCh       chan struct{}
	lastActive   atomic.Int64
	closeOnce    sync.Once
}

func newUDPListenerRelay(
	parent context.Context,
	pktConn net.PacketConn,
	idleTimeout time.Duration,
	maxSessions int,
	openStream udpStreamOpener,
) *udpListenerRelay {
	if idleTimeout <= 0 {
		idleTimeout = defaultUDPIdleTimeout
	}
	if maxSessions <= 0 {
		maxSessions = maxUDPSessions
	}
	ctx, cancel := context.WithCancel(parent)
	r := &udpListenerRelay{
		pktConn:     pktConn,
		openStream:  openStream,
		idleTimeout: idleTimeout,
		maxSessions: maxSessions,
		ctx:         ctx,
		cancel:      cancel,
		sessions:    make(map[string]*udpClientSession),
	}
	r.wg.Add(2)
	go func() {
		defer r.wg.Done()
		r.readLocalLoop()
	}()
	go func() {
		defer r.wg.Done()
		r.reapLoop()
	}()
	return r
}

func (r *udpListenerRelay) close() {
	r.cancel()
	_ = r.pktConn.Close()

	r.mu.Lock()
	r.closed = true
	toClose := make([]*udpClientSession, 0, len(r.sessions))
	for _, s := range r.sessions {
		toClose = append(toClose, s)
	}
	r.sessions = make(map[string]*udpClientSession)
	r.mu.Unlock()

	for _, s := range toClose {
		s.terminate()
	}
	r.wg.Wait()
}

func (r *udpListenerRelay) sessionCount() int {
	r.mu.Lock()
	n := len(r.sessions)
	r.mu.Unlock()
	return n
}

func (r *udpListenerRelay) readLocalLoop() {
	buf := make([]byte, MaxUDPPayloadSize+1)
	for {
		n, addr, err := r.pktConn.ReadFrom(buf)
		if err != nil {
			if r.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n > MaxUDPPayloadSize || addr == nil {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		r.dispatchPacket(addr, pkt)
	}
}

func (r *udpListenerRelay) dispatchPacket(clientAddr net.Addr, pkt []byte) {
	key := clientAddr.String()

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	sess := r.sessions[key]
	r.mu.Unlock()

	if sess != nil {
		sess.touch()
		select {
		case sess.sendCh <- pkt:
			return
		case <-sess.stopCh:
		default:
			// Backpressure drop if send queue full.
			return
		}
	}

	stream, token, err := r.openStream(r.ctx)
	if err != nil {
		return
	}

	newSess := &udpClientSession{
		relay:        r,
		key:          key,
		clientAddr:   clientAddr,
		sessionToken: token,
		stream:       stream,
		sendCh:       make(chan []byte, udpSessionSendQueue),
		stopCh:       make(chan struct{}),
	}
	newSess.touch()

	var replaced *udpClientSession
	var evicted []*udpClientSession

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_ = stream.Close()
		return
	}
	if cur, ok := r.sessions[key]; ok {
		if cur.sessionToken == token {
			// Another goroutine raced and created the session for the same peer session.
			r.mu.Unlock()
			_ = stream.Close()
			cur.touch()
			select {
			case cur.sendCh <- pkt:
			default:
			}
			return
		}
		replaced = cur
		delete(r.sessions, key)
	}

	if len(r.sessions) >= r.maxSessions {
		cutoff := time.Now().Add(-r.idleTimeout).UnixNano()
		for k, s := range r.sessions {
			if s.lastActive.Load() <= cutoff {
				evicted = append(evicted, s)
				delete(r.sessions, k)
			}
		}
		for len(r.sessions) >= r.maxSessions {
			var oldestKey string
			var oldest *udpClientSession
			for k, s := range r.sessions {
				if oldest == nil || s.lastActive.Load() < oldest.lastActive.Load() {
					oldestKey = k
					oldest = s
				}
			}
			if oldest == nil {
				break
			}
			evicted = append(evicted, oldest)
			delete(r.sessions, oldestKey)
		}
	}

	r.sessions[key] = newSess
	r.wg.Add(2)
	r.mu.Unlock()

	if replaced != nil {
		replaced.terminate()
	}
	for _, s := range evicted {
		s.terminate()
	}

	go func() {
		defer r.wg.Done()
		newSess.writeLoop()
	}()
	go func() {
		defer r.wg.Done()
		newSess.readLoop()
	}()

	select {
	case newSess.sendCh <- pkt:
	default:
	}
}

func (r *udpListenerRelay) removeSession(s *udpClientSession) {
	r.mu.Lock()
	if cur, ok := r.sessions[s.key]; ok && cur == s {
		delete(r.sessions, s.key)
	}
	r.mu.Unlock()
	s.terminate()
}

func (r *udpListenerRelay) reapLoop() {
	interval := r.idleTimeout / 2
	if interval > 5*time.Second {
		interval = 5 * time.Second
	}
	if interval < 20*time.Millisecond {
		interval = 20 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-r.idleTimeout).UnixNano()
			var expired []*udpClientSession
			r.mu.Lock()
			for k, s := range r.sessions {
				if s.lastActive.Load() <= cutoff {
					expired = append(expired, s)
					delete(r.sessions, k)
				}
			}
			r.mu.Unlock()
			for _, s := range expired {
				s.terminate()
			}
		}
	}
}

func (s *udpClientSession) touch() {
	s.lastActive.Store(time.Now().UnixNano())
}

func (s *udpClientSession) terminate() {
	s.closeOnce.Do(func() {
		close(s.stopCh)
		_ = s.stream.Close()
	})
}

func (s *udpClientSession) writeLoop() {
	defer s.relay.removeSession(s)
	for {
		select {
		case <-s.relay.ctx.Done():
			return
		case <-s.stopCh:
			return
		case pkt := <-s.sendCh:
			if err := writeFramedDatagram(s.stream, pkt); err != nil {
				return
			}
			s.touch()
		}
	}
}

func (s *udpClientSession) readLoop() {
	defer s.relay.removeSession(s)
	var buf []byte
	for {
		pkt, err := readFramedDatagram(s.stream, buf)
		if err != nil {
			return
		}
		buf = pkt
		s.touch()
		if _, wErr := s.relay.pktConn.WriteTo(pkt, s.clientAddr); wErr != nil {
			if s.relay.ctx.Err() != nil || errors.Is(wErr, net.ErrClosed) {
				return
			}
		}
	}
}

// relayTargetUDPStream bridges a framed UDP tunnel stream with a connected target UDP socket.
func relayTargetUDPStream(ctx context.Context, udpConn net.Conn, stream io.ReadWriteCloser, idleTimeout time.Duration) {
	if udpConn == nil || stream == nil {
		if udpConn != nil {
			_ = udpConn.Close()
		}
		if stream != nil {
			_ = stream.Close()
		}
		return
	}
	if idleTimeout <= 0 {
		idleTimeout = defaultUDPIdleTimeout
	}

	relayCtx, cancel := context.WithCancel(ctx)
	stopAfter := context.AfterFunc(relayCtx, func() {
		_ = udpConn.Close()
		_ = stream.Close()
	})
	defer func() {
		cancel()
		stopAfter()
		_ = udpConn.Close()
		_ = stream.Close()
	}()

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	doneCh := make(chan struct{})
	var watchWG sync.WaitGroup
	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		checkInterval := idleTimeout / 2
		if checkInterval > 5*time.Second {
			checkInterval = 5 * time.Second
		}
		if checkInterval < 20*time.Millisecond {
			checkInterval = 20 * time.Millisecond
		}
		t := time.NewTicker(checkInterval)
		defer t.Stop()
		for {
			select {
			case <-relayCtx.Done():
				return
			case <-doneCh:
				return
			case <-t.C:
				if time.Since(time.Unix(0, lastActivity.Load())) >= idleTimeout {
					cancel()
					return
				}
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	// Stream -> Target UDP
	go func() {
		defer wg.Done()
		defer cancel()
		var buf []byte
		for {
			pkt, err := readFramedDatagram(stream, buf)
			if err != nil {
				return
			}
			buf = pkt
			lastActivity.Store(time.Now().UnixNano())
			if _, wErr := udpConn.Write(pkt); wErr != nil {
				return
			}
		}
	}()

	// Target UDP -> Stream
	go func() {
		defer wg.Done()
		defer cancel()
		buf := make([]byte, MaxUDPPayloadSize+1)
		for {
			n, err := udpConn.Read(buf)
			if err != nil {
				return
			}
			if n > MaxUDPPayloadSize {
				continue
			}
			lastActivity.Store(time.Now().UnixNano())
			if wErr := writeFramedDatagram(stream, buf[:n]); wErr != nil {
				return
			}
		}
	}()

	wg.Wait()
	close(doneCh)
	watchWG.Wait()
}
