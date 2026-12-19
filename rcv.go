package qotp

import (
	"sync"
	"sync/atomic"
)

// =============================================================================
// Receive buffer - reorders incoming segments and delivers them in order
// =============================================================================

const rcvBufferCapacity = 16 * 1024 * 1024 // 16MB

type rcvInsertStatus int

const (
	rcvInsertOk rcvInsertStatus = iota
	rcvInsertDuplicate
	rcvInsertBufferFull
)

// =============================================================================
// Connection-level receive buffer (manages all streams)
// =============================================================================

type receiver struct {
	streams         map[uint32]*reassemblyBuffer
	finishedStreams map[uint32]bool
	capacity        int
	len             int
	ackList         []*ack
	held            *ack // see ackHoldNano
	heldDueNano     uint64
	heldStart       uint64 // offset of the first packet the held ACK answers
	heldCount       int    // packets it answers
	advertised      uint64 // free space the peer was last told about
	// Payload admitted, counted on arrival so it does not freeze behind a
	// head-of-line hole like the delivered offset does
	received   uint64
	mu         sync.Mutex
	holdWanted atomic.Bool // the peer asks for held ACKs (see flagHold)
}

func newReceiveBuffer(capacity int) *receiver {
	return &receiver{
		streams:         make(map[uint32]*reassemblyBuffer),
		finishedStreams: make(map[uint32]bool),
		capacity:        capacity,
	}
}

func (rb *receiver) getOrCreateStream(streamID uint32) *reassemblyBuffer {
	if s := rb.streams[streamID]; s != nil {
		return s
	}
	s := &reassemblyBuffer{segments: newLinkedMap[uint64, []byte]()}
	rb.streams[streamID] = s
	return s
}

// =============================================================================
// Per-stream receive buffer
// =============================================================================

type reassemblyBuffer struct {
	segments      *linkedMap[uint64, []byte] // offset -> data, sorted
	nextInOrder   uint64
	closeAtOffset *uint64

	// Unreliable streams skip head-of-line gaps after a timeout
	unreliable   bool
	gapStartNano uint64 // when the current gap was first seen, 0 = none
	latePackets  uint64 // arrived after their range was skipped
	lateBytes    uint64

	droppedPackets uint64 // dropped for lack of buffer space
	droppedBytes   uint64

	// For holding an ACK (see ackHoldNano): when the last packet came, the
	// gap before it, the end of what was received, and the end of what the
	// ACKs sent so far cover without a gap
	lastArriveNano, arriveGapNano uint64
	maxEnd, ackedEnd              uint64

	// The last run receivedBelow found: [runLow, runEnd) was received
	// without a gap. Received bytes stay received, so a later walk that
	// reaches it can stop there instead of walking every segment down to
	// the hole, which after one loss made each ACK cost the whole run
	runLow, runEnd uint64
}

// While the peer asks (flagHold, see ackPath), an in-order packet's ACK-only
// answer is held for the next packet when packets come less than
// ackHoldNano/2 apart: the next ACK's run covers it. Up to ackHoldPackets
// ACKs are held in a row, so one ACK answers up to three packets, and it goes
// out at most ackHoldNano after the first. On a path whose ACK direction is
// slow this cuts the ACKs to a third.
const ackHoldNano = uint64(1 * msNano)

// ACKs held in a row at most (see ackHoldNano)
const ackHoldPackets = 2

// countIfLate counts data below nextInOrder on an unreliable stream. The
// sender never retransmits such data, so it cannot be a duplicate of what
// was delivered: it is a reordered packet for a range already skipped.
func (s *reassemblyBuffer) countIfLate(dataLen uint64) {
	if s.unreliable {
		s.latePackets++
		s.lateBytes += dataLen
	}
}

// =============================================================================
// Insert
// =============================================================================

// insert stores a segment. Overlaps with neighbouring segments are left in
// place and resolved on delivery: overlapping bytes from an honest peer are
// identical, and the peer is authenticated.
func (rb *receiver) insert(streamID uint32, offset uint64, nowNano uint64, userData []byte) rcvInsertStatus {
	dataLen := len(userData)

	rb.mu.Lock()
	defer rb.mu.Unlock()

	stream := rb.getOrCreateStream(streamID)

	// Past the close offset: ACK so the peer stops, but drop
	if stream.closeAtOffset != nil && offset >= *stream.closeAtOffset {
		rb.ackList = append(rb.ackList, &ack{streamId: streamID, offset: offset, len: uint16(dataLen)})
		return rcvInsertDuplicate
	}

	// In-order data is accepted even when full: it is drainable at once, and
	// rejecting it would deadlock on a full buffer
	advancesDelivery := offset <= stream.nextInOrder && offset+uint64(dataLen) > stream.nextInOrder
	if !advancesDelivery && rb.len+dataLen > rb.capacity {
		stream.droppedPackets++
		stream.droppedBytes += uint64(dataLen)
		return rcvInsertBufferFull
	}

	// Always ACK: a retransmit means the first ACK was lost
	rb.ackList = append(rb.ackList, &ack{streamId: streamID, offset: offset, len: uint16(dataLen)})
	if nowNano > stream.lastArriveNano {
		if stream.lastArriveNano > 0 {
			stream.arriveGapNano = nowNano - stream.lastArriveNano
		}
		stream.lastArriveNano = nowNano
	}
	stream.maxEnd = max(stream.maxEnd, offset+uint64(dataLen))

	if offset+uint64(dataLen) <= stream.nextInOrder {
		stream.countIfLate(uint64(dataLen))
		return rcvInsertDuplicate
	}

	// Trim what was already delivered or skipped
	if offset < stream.nextInOrder {
		trim := stream.nextInOrder - offset
		stream.countIfLate(trim)
		offset += trim
		userData = userData[trim:]
		dataLen = len(userData)
	}

	// Same offset: keep the longer segment
	newBytes := dataLen
	if existing, exists := stream.segments.get(offset); exists {
		if dataLen <= len(existing) {
			return rcvInsertDuplicate
		}
		rb.len -= len(existing)
		newBytes -= len(existing)
	}

	stream.segments.putOrdered(offset, userData)
	rb.len += dataLen
	rb.received += uint64(newBytes)
	return rcvInsertOk
}

// =============================================================================
// Read
// =============================================================================

// removeOldestInOrder returns all contiguous in-order data, nil if none
func (rb *receiver) removeOldestInOrder(streamID uint32) []byte {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	stream := rb.streams[streamID]
	if stream == nil {
		return nil
	}

	var result []byte
	for {
		off, val, ok := stream.segments.first()
		if !ok || off > stream.nextInOrder {
			break
		}
		stream.segments.remove(off)
		rb.len -= len(val)
		// Skip the part an earlier segment already delivered
		if end := off + uint64(len(val)); end > stream.nextInOrder {
			result = append(result, val[stream.nextInOrder-off:]...)
			stream.nextInOrder = end
		}
	}
	return result
}

// hasInOrder reports whether removeOldestInOrder would return data
func (rb *receiver) hasInOrder(streamID uint32) bool {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	stream := rb.streams[streamID]
	if stream == nil {
		return false
	}
	off, _, ok := stream.segments.first()
	return ok && off <= stream.nextInOrder
}

// =============================================================================
// Unreliable streams - gap skipping
// =============================================================================

// markUnreliable is sticky for the stream's lifetime
func (rb *receiver) markUnreliable(streamID uint32) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	rb.getOrCreateStream(streamID).unreliable = true
}

// checkGap skips the head-of-line gap of an unreliable stream once it has
// been open longer than timeoutNano. The gap ends at the next buffered
// segment, or at the close offset when the tail of the stream was lost.
func (rb *receiver) checkGap(streamID uint32, nowNano uint64, timeoutNano uint64) {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	stream := rb.streams[streamID]
	if stream == nil || !stream.unreliable {
		return
	}

	var target uint64
	firstOff, _, ok := stream.segments.first()
	switch {
	case ok && firstOff > stream.nextInOrder:
		target = firstOff
	case !ok && stream.closeAtOffset != nil && *stream.closeAtOffset > stream.nextInOrder:
		target = *stream.closeAtOffset
	default:
		stream.gapStartNano = 0
		return
	}

	if stream.gapStartNano == 0 {
		stream.gapStartNano = nowNano
		return
	}
	if nowNano-stream.gapStartNano <= timeoutNano {
		return
	}

	stream.nextInOrder = target
	stream.gapStartNano = 0
}

func (rb *receiver) bytesReceived() uint64 {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return rb.received
}

// stats is a copy of the stream's counters, zero once it is gone
func (rb *receiver) stats(streamID uint32) reassemblyBuffer {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if s := rb.streams[streamID]; s != nil {
		return reassemblyBuffer{latePackets: s.latePackets, lateBytes: s.lateBytes, droppedPackets: s.droppedPackets, droppedBytes: s.droppedBytes}
	}
	return reassemblyBuffer{}
}

// =============================================================================
// Stream lifecycle
// =============================================================================

func (rb *receiver) close(streamID uint32, closeOffset uint64) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	s := rb.getOrCreateStream(streamID)
	if s.closeAtOffset == nil {
		s.closeAtOffset = &closeOffset
	}
}

func (rb *receiver) isReadyToClose(streamID uint32) bool {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	s := rb.streams[streamID]
	return s != nil && s.closeAtOffset != nil && s.nextInOrder >= *s.closeAtOffset
}

func (rb *receiver) removeStream(streamID uint32) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	rb.finishedStreams[streamID] = true
	delete(rb.streams, streamID)
}

func (rb *receiver) isFinished(streamID uint32) bool {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return rb.finishedStreams[streamID]
}

// =============================================================================
// ACK management
// =============================================================================

func (rb *receiver) queueAck(streamID uint32, offset uint64, length uint16) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	rb.ackList = append(rb.ackList, &ack{streamId: streamID, offset: offset, len: length})
}

func (rb *receiver) getSndAck(nowNano uint64) *ack {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if len(rb.ackList) == 0 {
		if h := rb.held; h != nil && nowNano >= rb.heldDueNano {
			rb.held = nil
			return rb.finishAck(h)
		}
		return nil
	}
	a := rb.ackList[0]
	rb.ackList = rb.ackList[1:]
	if h := rb.held; h != nil {
		rb.held = nil
		if h.streamId != a.streamId || a.offset != h.offset+uint64(h.len) {
			// Not right behind it: the held one goes first
			rb.ackList = append([]*ack{a}, rb.ackList...)
			return rb.finishAck(h)
		}
		// Its run covers the held one: held in its place, still due when
		// the first was
		if rb.heldCount < ackHoldPackets && rb.holdable(a, rb.heldStart) {
			rb.held = a
			rb.heldCount++
			return nil
		}
		return rb.finishAck(a)
	}
	if rb.holdable(a, a.offset) {
		rb.held, rb.heldDueNano, rb.heldStart, rb.heldCount = a, nowNano+ackHoldNano, a.offset, 1
		return nil
	}
	return rb.finishAck(a)
}

// holdable: a is the only ACK pending, for in-order reliable data from
// start on, the end of what came, and packets come close together; caller
// holds the lock
func (rb *receiver) holdable(a *ack, start uint64) bool {
	s := rb.streams[a.streamId]
	return rb.holdWanted.Load() && len(rb.ackList) == 0 && s != nil && !s.unreliable && a.len > 0 &&
		start == s.ackedEnd && a.offset+uint64(a.len) == s.maxEnd &&
		s.arriveGapNano > 0 && s.arriveGapNano < ackHoldNano/2 &&
		(s.closeAtOffset == nil || s.maxEnd < *s.closeAtOffset)
}

// finishAck measures the run when the ACK goes out, so it holds what came
// since it was queued; caller holds the lock
func (rb *receiver) finishAck(ack *ack) *ack {
	if s := rb.streams[ack.streamId]; s != nil && !s.unreliable {
		ack.run = s.receivedBelow(ack.offset)
		if end := ack.offset + uint64(ack.len); end > s.ackedEnd && ack.offset-min(ack.run, ack.offset) <= s.ackedEnd {
			s.ackedEnd = end
		}
	}
	return ack
}

// heldWait is how long until a held ACK is due, 0 if none is held
func (rb *receiver) heldWait(nowNano uint64) uint64 {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.held == nil {
		return 0
	}
	return max(rb.heldDueNano, nowNano+1) - nowNano
}

// receivedBelow is how many bytes right below offset were received without
// a gap: everything below nextInOrder, and the buffered segments
func (s *reassemblyBuffer) receivedBelow(offset uint64) uint64 {
	low := offset
	if offset > s.nextInOrder {
		if _, ok := s.segments.get(offset); !ok {
			return 0 // not buffered (dropped past the close): no anchor
		}
		for k := offset; low > s.nextInOrder; {
			if low > s.runLow && low <= s.runEnd {
				// Reached the last run: jump to its start and go on below it
				low = s.runLow
				if _, ok := s.segments.get(low); !ok {
					break // delivered since
				}
				k = low
				continue
			}
			pk, v, ok := s.segments.prev(k)
			if !ok || pk+uint64(len(v)) < low {
				break // a gap
			}
			low, k = min(low, pk), pk
		}
		s.runLow, s.runEnd = low, offset
		if low > s.nextInOrder {
			return offset - low
		}
	}
	return offset
}

func (rb *receiver) hasPendingAcks() bool {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return len(rb.ackList) > 0 || rb.held != nil
}

func (rb *receiver) hasPendingAckForStream(streamID uint32) bool {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	for _, ack := range rb.ackList {
		if ack.streamId == streamID {
			return true
		}
	}
	return rb.held != nil && rb.held.streamId == streamID
}

// =============================================================================
// Receive window
// =============================================================================

// free is the space left; caller holds the lock. In-order data accepted over
// the limit can push len past capacity briefly.
func (rb *receiver) free() uint64 {
	return uint64(max(rb.capacity-rb.len, 0))
}

// freeAdvertise returns the window for an outgoing packet and records it
func (rb *receiver) freeAdvertise() uint64 {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	rb.advertised = rb.free()
	return rb.advertised
}

// windowReopened reports that the buffer drained usefully since the peer was
// last told. The margin is the silly-window rule: a slowly draining buffer
// must not generate a packet per read.
func (rb *receiver) windowReopened(mtu int) bool {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return rb.free() >= rb.advertised+uint64(2*max(mtu, conservativeMTU))
}
