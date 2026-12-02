package tunnel

import (
	"container/list"
	"encoding/binary"
	"net"
	"reflect"
	"sync"
	"time"
)

const (
	// StreamProtoUDPFrag carries an unordered UDP fragment datagram:
	// [0x03][sid:4 BE][pktID:4 BE][fragIdx:1][fragCount:1][chunk...].
	StreamProtoUDPFrag byte = 0x03

	udpFragHeaderLen       = 11
	maxUDPFragCount        = 64
	minUDPFragChunk        = 256
	defaultUDPFragTTL      = 500 * time.Millisecond
	maxPendingFragPackets  = 512
	maxPendingFragBytes    = 4 << 20
	tunnelUDPSocketBufSize = 7 << 20
)

// splitUDPFragments splits a UDP payload into unordered RFC 9221 datagram fragments
// bounded by maxDgram. It returns nil, false if the payload fits in a single datagram,
// exceeds MaxUDPPayloadSize, cannot fit at least minUDPFragChunk bytes per fragment, or
// would require more than maxUDPFragCount fragments.
func splitUDPFragments(sid, pktID uint32, payload []byte, maxDgram int) ([][]byte, bool) {
	if len(payload) == 0 || len(payload) > MaxUDPPayloadSize {
		return nil, false
	}
	maxChunk := maxDgram - udpFragHeaderLen
	if maxChunk < minUDPFragChunk {
		return nil, false
	}
	fragCount := (len(payload) + maxChunk - 1) / maxChunk
	if fragCount < 2 || fragCount > maxUDPFragCount {
		return nil, false
	}

	frags := make([][]byte, fragCount)
	for i := 0; i < fragCount; i++ {
		start := i * maxChunk
		end := start + maxChunk
		if end > len(payload) {
			end = len(payload)
		}
		chunk := payload[start:end]
		frame := make([]byte, udpFragHeaderLen+len(chunk))
		frame[0] = StreamProtoUDPFrag
		binary.BigEndian.PutUint32(frame[1:5], sid)
		binary.BigEndian.PutUint32(frame[5:9], pktID)
		frame[9] = byte(i)
		frame[10] = byte(fragCount)
		copy(frame[udpFragHeaderLen:], chunk)
		frags[i] = frame
	}
	return frags, true
}

type udpFragKey struct {
	sid   uint32
	pktID uint32
}

type pendingFragPacket struct {
	key        udpFragKey
	elem       *list.Element
	createdAt  time.Time
	fragCount  int
	received   int
	totalBytes int
	chunks     [][]byte
}

type udpFragReassembler struct {
	mu         sync.Mutex
	ttl        time.Duration
	maxPending int
	maxBytes   int
	nowFn      func() time.Time

	pending    map[udpFragKey]*pendingFragPacket
	order      *list.List
	totalBytes int
}

func newUDPFragReassembler(
	ttl time.Duration,
	maxPending int,
	maxBytes int,
	nowFn func() time.Time,
) *udpFragReassembler {
	if ttl <= 0 {
		ttl = defaultUDPFragTTL
	}
	if maxPending <= 0 {
		maxPending = maxPendingFragPackets
	}
	if maxBytes <= 0 {
		maxBytes = maxPendingFragBytes
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &udpFragReassembler{
		ttl:        ttl,
		maxPending: maxPending,
		maxBytes:   maxBytes,
		nowFn:      nowFn,
		pending:    make(map[udpFragKey]*pendingFragPacket),
		order:      list.New(),
	}
}

func (r *udpFragReassembler) Add(frame []byte) (sid uint32, packet []byte, complete bool) {
	if len(frame) <= udpFragHeaderLen || frame[0] != StreamProtoUDPFrag {
		return 0, nil, false
	}

	sid = binary.BigEndian.Uint32(frame[1:5])
	pktID := binary.BigEndian.Uint32(frame[5:9])
	fragIdx := int(frame[9])
	fragCount := int(frame[10])
	if fragCount < 2 || fragCount > maxUDPFragCount || fragIdx >= fragCount {
		return 0, nil, false
	}

	chunk := frame[udpFragHeaderLen:]
	if len(chunk) == 0 || len(chunk) > MaxUDPPayloadSize || len(chunk) > r.maxBytes {
		return 0, nil, false
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.nowFn()
	r.sweepExpiredLocked(now)

	key := udpFragKey{sid: sid, pktID: pktID}
	entry := r.pending[key]
	if entry != nil {
		if entry.fragCount != fragCount {
			r.removeEntryLocked(entry)
			return 0, nil, false
		}
		if entry.chunks[fragIdx] != nil {
			return 0, nil, false
		}
		if entry.totalBytes+len(chunk) > MaxUDPPayloadSize {
			r.removeEntryLocked(entry)
			return 0, nil, false
		}
		for r.totalBytes+len(chunk) > r.maxBytes {
			evicted := r.evictOldestOtherLocked(entry)
			if !evicted {
				r.removeEntryLocked(entry)
				return 0, nil, false
			}
		}
	} else {
		for r.order.Len() > 0 && (len(r.pending) >= r.maxPending || r.totalBytes+len(chunk) > r.maxBytes) {
			front := r.order.Front()
			if front == nil {
				break
			}
			r.removeEntryLocked(front.Value.(*pendingFragPacket))
		}
		if len(r.pending) >= r.maxPending || r.totalBytes+len(chunk) > r.maxBytes {
			return 0, nil, false
		}
		entry = &pendingFragPacket{
			key:       key,
			createdAt: now,
			fragCount: fragCount,
			chunks:    make([][]byte, fragCount),
		}
		entry.elem = r.order.PushBack(entry)
		r.pending[key] = entry
	}

	cp := make([]byte, len(chunk))
	copy(cp, chunk)
	entry.chunks[fragIdx] = cp
	entry.received++
	entry.totalBytes += len(cp)
	r.totalBytes += len(cp)

	if entry.received < entry.fragCount {
		return 0, nil, false
	}

	total := entry.totalBytes
	chunks := entry.chunks
	r.removeEntryLocked(entry)

	out := make([]byte, total)
	offset := 0
	for _, c := range chunks {
		if len(c) == 0 {
			return 0, nil, false
		}
		copy(out[offset:], c)
		offset += len(c)
	}
	return sid, out, true
}

func (r *udpFragReassembler) SweepExpired() {
	r.mu.Lock()
	r.sweepExpiredLocked(r.nowFn())
	r.mu.Unlock()
}

func (r *udpFragReassembler) sweepExpiredLocked(now time.Time) {
	for front := r.order.Front(); front != nil; {
		entry := front.Value.(*pendingFragPacket)
		if now.Sub(entry.createdAt) < r.ttl {
			break
		}
		next := front.Next()
		r.removeEntryLocked(entry)
		front = next
	}
}

func (r *udpFragReassembler) evictOldestOtherLocked(keep *pendingFragPacket) bool {
	for e := r.order.Front(); e != nil; e = e.Next() {
		cand := e.Value.(*pendingFragPacket)
		if cand == keep {
			continue
		}
		r.removeEntryLocked(cand)
		return true
	}
	return false
}

func (r *udpFragReassembler) removeEntryLocked(entry *pendingFragPacket) {
	if entry == nil {
		return
	}
	if cur, ok := r.pending[entry.key]; ok && cur == entry {
		delete(r.pending, entry.key)
	}
	if entry.elem != nil {
		r.order.Remove(entry.elem)
		entry.elem = nil
	}
	r.totalBytes -= entry.totalBytes
	if r.totalBytes < 0 {
		r.totalBytes = 0
	}
	entry.chunks = nil
}

func (r *udpFragReassembler) stats() (pendingPackets int, pendingBytes int) {
	r.mu.Lock()
	pendingPackets = len(r.pending)
	pendingBytes = r.totalBytes
	r.mu.Unlock()
	return pendingPackets, pendingBytes
}

// setUDPSocketBuffers best-effort tunes OS read/write socket buffers for high-BDP QUIC/UDP paths.
func setUDPSocketBuffers(conn any, size int) {
	if size <= 0 {
		return
	}
	cur := conn
	for i := 0; i < 8 && cur != nil; i++ {
		if v := reflect.ValueOf(cur); v.Kind() == reflect.Ptr && v.IsNil() {
			return
		}
		applied := false
		if rb, ok := cur.(interface{ SetReadBuffer(int) error }); ok {
			_ = rb.SetReadBuffer(size)
			applied = true
		}
		if wb, ok := cur.(interface{ SetWriteBuffer(int) error }); ok {
			_ = wb.SetWriteBuffer(size)
			applied = true
		}
		if applied {
			return
		}
		switch w := cur.(type) {
		case interface{ NetConn() net.Conn }:
			cur = w.NetConn()
		case interface{ Unwrap() net.Conn }:
			cur = w.Unwrap()
		case interface{ Unwrap() net.PacketConn }:
			cur = w.Unwrap()
		default:
			return
		}
	}
}
