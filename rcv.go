package qotp

import (
	"math"
	"sync"
)

// =============================================================================
// Receive buffer - reorders incoming segments and delivers them in order
// =============================================================================

const rcvBufferCapacity = 16 * 1024 * 1024 // 16MB

// =============================================================================
// Connection-level receive buffer (manages all streams)
// =============================================================================

type receiver struct {
	streams map[uint32]*reassemblyBuffer
	// The streams that have finished, for good: a late packet, or one that an
	// attacker sends again, must not open them anew. finished has a bit for
	// each, 32 to an entry, and all below entry finishedBelow have finished:
	// IDs that count up take no memory, however many there were.
	finished      map[uint32]uint32
	finishedBelow uint32
	capacity      int
	len           int
	ackList       []*ack
	advertised    uint64 // free space the peer was last told about
	// Payload admitted, counted on arrival so it does not freeze behind a
	// head-of-line hole like the delivered offset does
	received uint64
	mu       sync.Mutex
}

func newReceiveBuffer(capacity int) *receiver {
	return &receiver{
		streams:  make(map[uint32]*reassemblyBuffer),
		finished: make(map[uint32]uint32),
		capacity: capacity,
	}
}

func (rb *receiver) getOrCreateStream(streamID uint32) *reassemblyBuffer {
	if s := rb.streams[streamID]; s != nil {
		return s
	}
	s := &reassemblyBuffer{segments: newLinkedMap[uint64, segment]()}
	rb.streams[streamID] = s
	return s
}

// =============================================================================
// Per-stream receive buffer
// =============================================================================

type segment struct {
	data []byte
	// Since when this data, or data behind it, has been here: how long a gap
	// in front of it has been open (see checkGap)
	sinceNano uint64
}

type reassemblyBuffer struct {
	segments      *linkedMap[uint64, segment] // by offset, sorted
	nextInOrder   uint64
	closeAtOffset *uint64
	closeNano     uint64 // when the close arrived

	unreliable bool // skips head-of-line gaps after a timeout

	// The last run receivedBelow found: [runLow, runEnd) was received
	// without a gap. Received bytes stay received, so a later walk that
	// reaches it can stop there instead of walking every segment down to
	// the hole, which after one loss made each ACK cost the whole run
	runLow, runEnd uint64
}

// =============================================================================
// Insert
// =============================================================================

// insert stores a segment. Overlaps with neighbouring segments are left in
// place and resolved on delivery: overlapping bytes from an honest peer are
// identical, and the peer is authenticated. It returns false for a segment
// dropped for lack of space, which is not acknowledged; a duplicate is taken.
func (rb *receiver) insert(streamID uint32, offset uint64, userData []byte, isClose bool, nowNano uint64) bool {
	dataLen := len(userData)

	rb.mu.Lock()
	defer rb.mu.Unlock()

	stream := rb.getOrCreateStream(streamID)

	ack := &ack{streamId: streamID, offset: offset, len: uint16(dataLen), isClose: isClose}

	// Past the close offset: ACK so the peer stops, but drop
	if stream.closeAtOffset != nil && offset >= *stream.closeAtOffset {
		rb.ackList = append(rb.ackList, ack)
		return true
	}

	// In-order data is accepted even when full: it is drainable at once, and
	// rejecting it would deadlock on a full buffer
	advancesDelivery := offset <= stream.nextInOrder && offset+uint64(dataLen) > stream.nextInOrder
	if !advancesDelivery && rb.len+dataLen > rb.capacity {
		return false
	}

	// Always ACK: a retransmit means the first ACK was lost
	rb.ackList = append(rb.ackList, ack)

	if offset+uint64(dataLen) <= stream.nextInOrder {
		return true
	}

	// Trim what was already delivered or skipped
	if offset < stream.nextInOrder {
		userData = userData[stream.nextInOrder-offset:]
		offset = stream.nextInOrder
		dataLen = len(userData)
	}

	// Same offset: keep the longer segment
	newBytes := dataLen
	if existing, exists := stream.segments.get(offset); exists {
		if dataLen <= len(existing.data) {
			return true
		}
		rb.len -= len(existing.data)
		newBytes -= len(existing.data)
	}

	stream.segments.putOrdered(offset, segment{userData, nowNano})
	if _, behind, ok := stream.segments.next(offset); ok {
		stream.segments.put(offset, segment{userData, behind.sinceNano})
	}
	rb.len += dataLen
	rb.received += uint64(newBytes)
	return true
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
		off, seg, ok := stream.segments.first()
		if !ok || off > stream.nextInOrder {
			break
		}
		val := seg.data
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

// checkGap skips the head-of-line gap of an unreliable stream once what is
// behind it has waited for timeoutNano. The gap ends at the next buffered
// segment, or at the close offset when the tail of the stream was lost. It
// returns how long until it is time to skip, 0 if it has just skipped one.
// Each gap is as old as the data behind it, however long the gaps before it
// took: with many losses the stream would fall further and further behind.
func (rb *receiver) checkGap(streamID uint32, nowNano uint64, timeoutNano uint64) (waitNano uint64) {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	stream := rb.streams[streamID]
	if stream == nil || !stream.unreliable {
		return minDeadline
	}

	var target, sinceNano uint64
	firstOff, first, ok := stream.segments.first()
	switch {
	case ok && firstOff > stream.nextInOrder:
		target, sinceNano = firstOff, first.sinceNano
	case !ok && stream.closeAtOffset != nil && *stream.closeAtOffset > stream.nextInOrder:
		target, sinceNano = *stream.closeAtOffset, stream.closeNano
	default:
		return minDeadline
	}

	if waited := nowNano - sinceNano; waited < timeoutNano {
		return timeoutNano - waited
	}
	stream.nextInOrder = target
	return 0
}

func (rb *receiver) bytesReceived() uint64 {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return rb.received
}

// =============================================================================
// Stream lifecycle
// =============================================================================

func (rb *receiver) close(streamID uint32, closeOffset, nowNano uint64) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	s := rb.getOrCreateStream(streamID)
	if s.closeAtOffset == nil {
		s.closeAtOffset, s.closeNano = &closeOffset, nowNano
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
	delete(rb.streams, streamID)
	rb.finished[streamID/32] |= 1 << (streamID % 32)
	for rb.finished[rb.finishedBelow] == math.MaxUint32 {
		delete(rb.finished, rb.finishedBelow)
		rb.finishedBelow++
	}
}

func (rb *receiver) isFinished(streamID uint32) bool {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return streamID/32 < rb.finishedBelow || rb.finished[streamID/32]&(1<<(streamID%32)) != 0
}

// =============================================================================
// ACK management
// =============================================================================

func (rb *receiver) queueAck(streamID uint32, offset uint64, length uint16, isClose bool) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	rb.ackList = append(rb.ackList, &ack{streamId: streamID, offset: offset, len: length, isClose: isClose})
}

// getSndAck takes the next ACK to send, nil if none. Its run is measured
// now, so it holds what came since the ACK was queued.
func (rb *receiver) getSndAck() *ack {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if len(rb.ackList) == 0 {
		return nil
	}
	a := rb.ackList[0]
	rb.ackList = rb.ackList[1:]
	if s := rb.streams[a.streamId]; s != nil && !s.unreliable {
		a.run = s.receivedBelow(a.offset)
	}
	return a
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
			pk, seg, ok := s.segments.prev(k)
			if !ok || pk+uint64(len(seg.data)) < low {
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
	return len(rb.ackList) > 0
}

// =============================================================================
// Receive window
// =============================================================================

// free is the space left; caller holds the lock. In-order data accepted over
// the limit can push len past capacity briefly.
func (rb *receiver) free() uint64 {
	return uint64(max(rb.capacity-rb.len, 0))
}

// peerBlocked reports that the window the peer was last told is too small for
// a packet
func (rb *receiver) peerBlocked() bool {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return rb.advertised < maxUDPPayload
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
