package qotp

import (
	"errors"
	"sync"
)

// =============================================================================
// Send buffer - queued data and in-flight packets, with retransmission
//
// An in-flight packet is in two lists of its stream. One is in send order,
// with a list for each retransmission generation (index = sentCount): all
// packets of a generation share the same backoff, so each list is ordered by
// expiry and only the heads need checking. A loss burst then retransmits one
// packet per loop iteration instead of stalling behind the just-retransmitted
// head. The other is in offset order, over all generations: its head is where
// the acknowledged data ends, and what an ACK covers lies together in it.
// =============================================================================

const sndBufferCapacity = 16 * 1024 * 1024

// packetKey is offset (48-bit) and length (16-bit), what an ACK carries
type packetKey uint64

func createPacketKey(offset uint64, length uint16) packetKey {
	return packetKey((offset << 16) | uint64(length))
}

func (p packetKey) offset() uint64 {
	return uint64(p) >> 16
}

type sendPacket struct {
	data         []byte
	sentTimeNano uint64   // when this packet last went out (RTT, RTO)
	ackedAtSend  ackState // ACK bookkeeping to compute a bandwidth sample
	wireLen      uint16   // encrypted size, what pacing counts
	sentCount    uint
	ackGap       uint8 // later-sent originals ACKed, capped at fastRetxThreshold
	isClose      bool
	knownLost    bool // its latest send was for a loss, not for a timeout
	needsReTx    bool
	shrunk       bool // part of a packet that was split to fit a smaller size
	mtuProbe     bool // an MTU probe or part of one: its loss is the path's size, not congestion (see conn.observeMTU)
}

type sender struct {
	streams  map[uint32]*transmitBuffer
	capacity int
	size     int // queued and in-flight bytes across all streams
	// When the peer last acknowledged a packet (see readyToRetransmit), when
	// the latest-sent acknowledged original went out, when the latest
	// original went out
	lastAckNano   uint64
	ackedSentNano uint64
	sentNano      uint64
	// When the next packet in flight is due for retransmission, 0 if none:
	// the loop must wake for it, as nothing else may come
	dueNano uint64
	mu      sync.Mutex
}

// retxCause is why readyToRetransmit sent a packet again: its RTO ran out,
// or not (the count or the time threshold found it lost). lossSentNano is
// when a first transmission found lost by timeout or by the time threshold
// had gone out, new evidence of congestion; 0 for a retransmit lost again,
// whose loss was answered already, and for a loss by the count, which
// acknowledgeRange reports.
type retxCause struct {
	timeout      bool
	lossSentNano uint64
	// An MTU probe's first loss; overtaken: packets sent after it got through
	probeLost, probeOvertaken bool
}

func newSendBuffer(capacity int) *sender {
	return &sender{
		streams:  make(map[uint32]*transmitBuffer),
		capacity: capacity,
	}
}

// caller holds sb.mu
func (sb *sender) getOrCreateStream(streamID uint32) *transmitBuffer {
	if stream := sb.streams[streamID]; stream != nil {
		return stream
	}
	stream := newStreamSendBuffer()
	sb.streams[streamID] = stream
	return stream
}

type transmitBuffer struct {
	inFlight        []*linkedMap[packetKey, *sendPacket] // in send order, per generation, index = sentCount
	byOffset        *linkedMap[packetKey, *sendPacket]   // the same packets in offset order: a key is offset, then length
	queuedData      []byte
	bytesSentOffset uint64
	pingRequested   bool
	closeAtOffset   *uint64
	closeSent       bool
}

func newStreamSendBuffer() *transmitBuffer {
	inFlight := make([]*linkedMap[packetKey, *sendPacket], maxRetry+1)
	for i := range inFlight {
		inFlight[i] = newLinkedMap[packetKey, *sendPacket]()
	}
	return &transmitBuffer{inFlight: inFlight, byOffset: newLinkedMap[packetKey, *sendPacket]()}
}

// generation is the send-order list the packet is in; it stays in the last
func (p *sendPacket) generation() int { return int(min(p.sentCount, maxRetry)) }

// inFlightAdd appends to both lists: new data has the highest offset. A
// retransmit moves a packet in the first only, as its offset stays.
func (t *transmitBuffer) inFlightAdd(key packetKey, pkt *sendPacket) {
	t.inFlight[pkt.generation()].put(key, pkt)
	t.byOffset.putOrdered(key, pkt)
}

func (t *transmitBuffer) inFlightGet(key packetKey) (*sendPacket, bool) {
	return t.byOffset.get(key)
}

func (t *transmitBuffer) inFlightRemove(key packetKey) (*sendPacket, bool) {
	pkt, ok := t.byOffset.remove(key)
	if ok {
		t.inFlight[pkt.generation()].remove(key)
	}
	return pkt, ok
}

// reserveZeroPayloadKey claims the slot for a zero-payload packet (ping or
// ACK probe) at the send offset. All zero-payload packets at one offset share
// a key, so at most one may be outstanding, and a pending close owns it.
func (t *transmitBuffer) reserveZeroPayloadKey() (packetKey, bool) {
	if t.closeAtOffset != nil {
		return 0, false
	}
	key := createPacketKey(t.bytesSentOffset, 0)
	if _, exists := t.inFlightGet(key); exists {
		return 0, false
	}
	t.inFlightAdd(key, &sendPacket{})
	return key, true
}

func (t *transmitBuffer) inFlightAny() bool { return t.byOffset.size() > 0 }

// =============================================================================
// Queueing
// =============================================================================

// queueData returns how much was taken: less than len(userData) when full
func (sb *sender) queueData(streamID uint32, userData []byte) int {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	chunk := userData[:min(len(userData), sb.capacity-sb.size)]
	if len(chunk) == 0 {
		return 0
	}
	stream := sb.getOrCreateStream(streamID)
	stream.queuedData = append(stream.queuedData, chunk...)
	sb.size += len(chunk)
	return len(chunk)
}

// trackProbe reserves the zero-payload key for an ACK probe; a pending ping
// takes precedence
func (sb *sender) trackProbe(streamID uint32) bool {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	stream := sb.getOrCreateStream(streamID)
	if stream.pingRequested {
		return false
	}
	_, ok := stream.reserveZeroPayloadKey()
	return ok
}

func (sb *sender) queuePing(streamID uint32) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	sb.getOrCreateStream(streamID).pingRequested = true
}

// =============================================================================
// Send
// =============================================================================

// readyToSend moves the next packet from queued to in flight; nil if none
func (sb *sender) readyToSend(streamID uint32, ack *ack, mtu int, reliable bool) (
	data []byte, offset uint64, isClose bool) {

	sb.mu.Lock()
	defer sb.mu.Unlock()

	stream := sb.streams[streamID]
	if stream == nil {
		return nil, 0, false
	}

	// A ping is dropped if the zero-payload key is taken by a FIN or an
	// ACK probe, whose ACK would otherwise be attributed to the ping
	if stream.pingRequested {
		stream.pingRequested = false
		if key, ok := stream.reserveZeroPayloadKey(); ok {
			return []byte{}, key.offset(), false
		}
	}

	if len(stream.queuedData) > 0 {
		return sb.sendQueuedData(stream, ack, mtu, reliable)
	}

	// Standalone FIN
	if stream.closeAtOffset != nil &&
		stream.bytesSentOffset >= *stream.closeAtOffset &&
		!stream.closeSent {

		closeKey := createPacketKey(stream.bytesSentOffset, 0)
		if _, ok := stream.inFlightGet(closeKey); ok {
			return nil, 0, false
		}

		stream.closeSent = true
		stream.inFlightAdd(closeKey, &sendPacket{data: []byte{}, isClose: true, needsReTx: true})
		return []byte{}, closeKey.offset(), true
	}

	return nil, 0, false
}

func (sb *sender) sendQueuedData(stream *transmitBuffer, ack *ack, mtu int, reliable bool) (
	data []byte, offset uint64, isClose bool) {

	overhead := calcDataOverhead(ack, stream.bytesSentOffset)
	if overhead > mtu {
		return nil, 0, false
	}
	maxData := mtu - overhead

	length := min(uint64(maxData), uint64(len(stream.queuedData)))
	data = stream.queuedData[:length]
	key := createPacketKey(stream.bytesSentOffset, uint16(length))

	if stream.closeAtOffset != nil {
		packetEnd := stream.bytesSentOffset + length
		if packetEnd >= *stream.closeAtOffset {
			isClose = true
			stream.closeSent = true
		}
	}

	// Close always retransmits
	needsReTx := isClose || (len(data) > 0 && reliable)
	stream.inFlightAdd(key, &sendPacket{data: data, isClose: isClose, needsReTx: needsReTx})
	stream.queuedData = stream.queuedData[length:]
	stream.bytesSentOffset += length

	return data, key.offset(), isClose
}

// =============================================================================
// Retransmit
// =============================================================================

// readyToRetransmit returns the oldest expired reliable packet, split if the
// MTU shrank. A packet close to giving up goes out at probeMtu (see
// mtuProbeLastAttempts). rtoBackoff is the connection's: a packet waits at least
// that many doublings, however often it has been sent itself. lossDelayNano
// is the time threshold, 0 before an RTT sample.
//
// While the peer's window is closed (closedBudget >= 0; -1 when open) the
// lowest in-flight offset is always eligible: the peer accepts in-order data
// even when full, and it is either that or a duplicate whose ACK was lost.
// Anything above it is out of order there and fits only in the peer's free
// space: it is eligible while it fits in closedBudget, what the peer last
// reported free less what was retransmitted into it since (see Conn); the
// rest is held with its expiry and attempt count intact until the window
// opens. A full peer can therefore never exhaust the retries, and the gap
// filler always goes out. Lowest-only alone repairs one hole per round trip,
// which after a burst of thousands of losses stalls the connection.
func (sb *sender) readyToRetransmit(
	streamID uint32, ack *ack, mtu, probeMtu int,
	baseRTO uint64, rtoBackoff uint, lossDelayNano, nowNano uint64, closedBudget int) (
	data []byte, offset uint64, isClose bool, cause retxCause, err error) {

	sb.mu.Lock()
	defer sb.mu.Unlock()

	stream := sb.streams[streamID]
	if stream == nil {
		return nil, 0, false, cause, nil
	}

	lowest := stream.lowestInFlightOffset()

	// Oldest expired head across the generations; a non-expired head clears
	// its whole generation
	gen := -1
	var key packetKey
	var pkt *sendPacket
	timeLost := false
	sb.dueNano = 0
	for g, m := range stream.inFlight {
		k, p, ok := m.first()
		// Step past best-effort entries (generation 0 only, never
		// retransmitted) so a ping with a lost ACK cannot block the data
		// behind it
		for ok && !p.needsReTx {
			k, p, ok = m.next(k)
		}
		if !ok || (closedBudget >= 0 && k.offset() != lowest && len(p.data) > closedBudget) {
			continue
		}
		rtoWithBackoff := backoff(baseRTO, max(uint(g), rtoBackoff))
		fastRetx := g == 0 && p.ackGap >= fastRetxThreshold
		// ACKs come in sending order. Until one comes for a packet sent
		// after this one, the ACKs before it are late and its timer runs
		// from the last of them, as TCP's restarts with every ACK (RFC 6298
		// 5.3): another flow's burst can add more than the RTO's margin, and
		// timers run from the send time would all expire behind it. Once
		// overtaken, with nothing sent after it, or as a retransmit, a
		// packet is timed by itself.
		start := p.sentTimeNano
		overtaken := p.ackGap > 0 || p.sentTimeNano < sb.ackedSentNano
		if g == 0 && !overtaken && p.sentTimeNano < sb.sentNano {
			start = max(start, sb.lastAckNano)
		}
		// The time threshold (RFC 9002 6.1.2, RACK): a packet that a packet
		// sent after it has overtaken, still unACKed a round trip and the
		// reorder window after it went out, is lost. The count above needs
		// packets sent after it, and at the end of a transfer there are none:
		// it would wait for its RTO, and the next for a doubled one. Only
		// there: while data waits to be sent, the count works, and the
		// threshold also ending a burst early made a window cut on burst loss
		// twice as likely to stick.
		late := uint64(0)
		if overtaken && lossDelayNano > 0 && !fastRetx && len(stream.queuedData) == 0 {
			late = p.sentTimeNano + lossDelayNano
		}
		lost := late > 0 && nowNano >= late
		if !fastRetx && !lost && (start >= nowNano || nowNano-start <= rtoWithBackoff) {
			due := start + rtoWithBackoff + 1
			if late > 0 {
				due = min(due, late)
			}
			if sb.dueNano == 0 || due < sb.dueNano {
				sb.dueNano = due
			}
			continue // not expired yet
		}
		if pkt == nil || p.sentTimeNano < pkt.sentTimeNano {
			gen, key, pkt = g, k, p
			timeLost = lost
		}
	}
	if pkt == nil {
		return nil, 0, false, cause, nil
	}

	// Out of attempts: a peer that has acknowledged nothing yet is not there,
	// and that ends the connection. Once it has, the path worked: the packet
	// was unlucky, or the path is out for a while, and it goes out again. A
	// peer silent for readDeadline ends the connection (see Flush), as QUIC's
	// idle timeout does.
	if pkt.sentCount >= maxRetry && sb.lastAckNano == 0 {
		return nil, 0, false, cause, errors.New("max retry attempts exceeded")
	}
	next := min(gen+1, int(maxRetry)) // the last generation is where it stays
	// A retransmit lost again is the loss already answered, as in TCP (RFC
	// 5681: ssthresh is held on repeated timeouts): only a first
	// transmission's loss is new evidence
	cause.timeout = !timeLost && (gen != 0 || pkt.ackGap < fastRetxThreshold)
	if gen == 0 && (timeLost || cause.timeout) {
		cause.lossSentNano = pkt.sentTimeNano
	}
	if pkt.mtuProbe {
		cause = retxCause{probeLost: pkt.sentCount == 0 && !pkt.shrunk, probeOvertaken: !cause.timeout}
	}

	if pkt.sentCount >= maxRetry-mtuProbeLastAttempts && probeMtu < mtu {
		mtu = probeMtu
	}

	overhead := calcDataOverhead(ack, key.offset())
	if overhead > mtu {
		return nil, 0, false, cause, errors.New("overhead larger than MTU")
	}
	maxData := mtu - overhead

	pkt.knownLost = timeLost || (gen == 0 && pkt.ackGap >= fastRetxThreshold)
	if len(pkt.data) <= maxData {
		stream.inFlight[gen].remove(key)
		pkt.sentTimeNano = nowNano
		pkt.sentCount++
		pkt.ackGap = 0
		stream.inFlight[next].put(key, pkt)
		return pkt.data, key.offset(), pkt.isClose, cause, nil
	}

	data = sb.splitAndRetransmit(stream, gen, next, key, pkt, maxData, nowNano)
	return data, key.offset(), false, cause, nil
}

func (sb *sender) splitAndRetransmit(
	stream *transmitBuffer, gen, next int, key packetKey, pkt *sendPacket,
	maxData int, nowNano uint64,
) []byte {

	leftData := pkt.data[:maxData]
	rightData := pkt.data[maxData:]

	// Left part goes out now; the right part keeps its stamp and generation
	leftKey := createPacketKey(key.offset(), uint16(maxData))
	left := &sendPacket{
		data:         leftData,
		sentTimeNano: nowNano,
		sentCount:    pkt.sentCount + 1,
		knownLost:    pkt.knownLost,
		needsReTx:    pkt.needsReTx,
		shrunk:       true,
		mtuProbe:     pkt.mtuProbe,
	}
	stream.inFlight[next].put(leftKey, left)

	rightKey := createPacketKey(key.offset()+uint64(maxData), uint16(len(rightData)))
	pkt.data = rightData
	pkt.shrunk = true
	stream.inFlight[gen].replace(key, rightKey, pkt)
	// In offset order the two take the place of the one
	stream.byOffset.replace(key, leftKey, left)
	stream.byOffset.insertAfter(stream.byOffset.items[leftKey], rightKey, pkt)

	return leftData
}

// drainExpiredBestEffort drops best-effort packets (unreliable data, pings)
// older than one RTO and returns their payload bytes
func (sb *sender) drainExpiredBestEffort(streamID uint32, baseRTO uint64, nowNano uint64) (droppedBytes int) {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	stream := sb.streams[streamID]
	if stream == nil {
		return 0
	}

	// Best-effort packets only ever live in generation 0
	for {
		key, pkt, ok := stream.inFlight[0].first()
		if !ok || pkt.needsReTx || pkt.sentTimeNano >= nowNano ||
			nowNano-pkt.sentTimeNano <= baseRTO {
			return droppedBytes
		}
		stream.inFlightRemove(key)
		droppedBytes += len(pkt.data)
		sb.size -= len(pkt.data)
	}
}

// =============================================================================
// Acknowledgment
// =============================================================================

// acknowledgeRange retires the ACKed packet (nil if nothing matched) and
// reports how many older originals this ACK declared lost: an ACK for an
// original is gap evidence for every older un-ACKed original, and one whose
// ackGap reaches fastRetxThreshold is lost. ACKs for retransmits are
// ambiguous and give no evidence.
//
// Packets that are merely reordered would meet that count too, so as in TCP
// (RACK, RFC 8985) the count is completed only by a packet sent at least
// reorderWindowNano later: overtaken by more than ordinary reordering.
//
// A packet sent at or before lossEpochNano was in flight when we last
// responded, so its loss is not new evidence (RFC 6582, RFC 9002 7.3.2).
// That gates only the count; it is still retransmitted.
//
// rttMinNano is the minimum round trip, 0 before a sample.
func (sb *sender) acknowledgeRange(ack *ack, lossEpochNano, reorderWindowNano, rttMinNano, nowNano uint64) (ackedPkt *sendPacket, lostCount int, retired []*sendPacket) {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	stream := sb.streams[ack.streamId]
	if stream == nil {
		return nil, 0, nil
	}
	// The run first: a packet it shows received is not counted lost below
	retired = sb.retireRun(stream, ack, nowNano)

	key := createPacketKey(ack.offset, ack.len)
	// An empty close has the offset and length of a ping, a probe or a window
	// announcement sent before it. The late ACK of one of those must not pass
	// for the close's, which may be lost: only a FIN_ACK acknowledges a close
	if pkt, ok := stream.inFlightGet(key); ok && pkt.isClose != ack.isClose {
		return nil, 0, retired
	}

	if pkt, ok := stream.inFlight[0].get(key); ok {
		// An original that pkt, sent after it, has overtaken
		overtake := func(p *sendPacket) {
			if p.needsReTx && p.ackGap < fastRetxThreshold &&
				(p.ackGap < fastRetxThreshold-1 || pkt.sentTimeNano >= p.sentTimeNano+reorderWindowNano) {
				p.ackGap++
				if p.ackGap == fastRetxThreshold && p.sentTimeNano > lossEpochNano && !p.mtuProbe {
					lostCount++
				}
			}
		}
		// Backwards from it, to the first packet that is counted lost already:
		// whatever overtook that one has overtaken every older one too, so all
		// of them are. Not so one that never left (see markRefused): it has no
		// send time, and is counted sooner than those before it.
		for k, p, more := stream.inFlight[0].prev(key); more; k, p, more = stream.inFlight[0].prev(k) {
			if p.ackGap >= fastRetxThreshold && p.sentTimeNano != 0 {
				break
			}
			overtake(p)
		}
		// The other streams' originals sent before it were overtaken too:
		// with several streams sending in turn, a stream sees only its share
		// of the ACKs, and its own count alone would leave a burst's losses
		// to the RTO
		for id, other := range sb.streams {
			if id == ack.streamId {
				continue
			}
			for k, p, more := other.inFlight[0].first(); more && p.sentTimeNano < pkt.sentTimeNano; k, p, more = other.inFlight[0].next(k) {
				overtake(p)
			}
		}
		stream.inFlightRemove(key)
		sb.size -= len(pkt.data)
		sb.lastAckNano = nowNano
		sb.ackedSentNano = max(sb.ackedSentNano, pkt.sentTimeNano)
		return pkt, lostCount, retired
	}

	pkt, ok := stream.inFlightRemove(key)
	if !ok {
		return nil, 0, retired
	}

	sb.size -= len(pkt.data)
	sb.lastAckNano = nowNano
	// For a retransmit it may answer either send. Coming a minimum round
	// trip after the retransmit or later, it is taken to answer that, which
	// overtakes what was sent before it (RACK, RFC 8985 6.2)
	if pkt.knownLost && rttMinNano > 0 && nowNano >= pkt.sentTimeNano+rttMinNano {
		sb.ackedSentNano = max(sb.ackedSentNano, pkt.sentTimeNano)
	}
	return pkt, 0, retired
}

// retireRun removes the in-flight packets with payload that the ACK's run
// shows received in full: their own ACKs were lost or are late. In offset
// order they lie right below the ACKed packet, so the walk goes backwards
// from it and ends with the run: what is missing below costs nothing. When
// the packet is acknowledged already, the ACK is a late or a repeated one and
// its run is taken as known: it hardly ever holds more than the ACK before.
func (sb *sender) retireRun(stream *transmitBuffer, ack *ack, nowNano uint64) []*sendPacket {
	acked := stream.byOffset.items[createPacketKey(ack.offset, ack.len)]
	if ack.run == 0 || acked == nil {
		return nil
	}
	low := ack.offset - min(ack.run, ack.offset)
	var out []*sendPacket
	for n := acked.prev; n != stream.byOffset.head && n.key.offset() >= low; {
		key, pkt := n.key, n.value
		n = n.prev
		length := uint64(uint16(key))
		if length == 0 || key.offset()+length > ack.offset {
			continue
		}
		stream.inFlightRemove(key)
		sb.size -= len(pkt.data)
		if pkt.sentCount == 0 {
			sb.ackedSentNano = max(sb.ackedSentNano, pkt.sentTimeNano)
		}
		out = append(out, pkt)
	}
	if len(out) > 0 {
		sb.lastAckNano = nowNano
	}
	return out
}

// markProbe marks the packet just sent as an MTU probe if it is larger than
// the path has carried and will be retransmitted
func (sb *sender) markProbe(streamID uint32, offset uint64, length uint16, proven int) bool {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	if stream := sb.streams[streamID]; stream != nil {
		if pkt, ok := stream.inFlightGet(createPacketKey(offset, length)); ok && pkt.needsReTx && int(pkt.wireLen) > proven {
			pkt.mtuProbe = true
			return true
		}
	}
	return false
}

// markRefused marks the packet just sent as one that never left, as it is too
// big for the path: it is due again as soon as it is the oldest original,
// split to the MTU as it is now, and like a lost probe it is no sign of
// congestion
func (sb *sender) markRefused(streamID uint32, offset uint64, length uint16) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	if stream := sb.streams[streamID]; stream != nil {
		if pkt, ok := stream.inFlightGet(createPacketKey(offset, length)); ok {
			pkt.sentTimeNano, pkt.mtuProbe = 0, true
		}
	}
}

// markSent stamps the packet once it is built and written
func (sb *sender) markSent(streamID uint32, offset uint64, length, wireLen uint16, nowNano uint64, acked ackState) {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	stream := sb.streams[streamID]
	if stream == nil {
		return
	}

	key := createPacketKey(offset, length)
	if pkt, ok := stream.inFlightGet(key); ok {
		if pkt.sentCount == 0 {
			sb.sentNano = nowNano
		}
		pkt.sentTimeNano = nowNano
		pkt.wireLen = wireLen
		// No ACK yet: anchor the intervals at this send
		if acked.timeNano == 0 {
			acked.timeNano = nowNano
		}
		if acked.sentNano == 0 {
			acked.sentNano = nowNano
		}
		pkt.ackedAtSend = acked
	}
}

// =============================================================================
// Stream lifecycle
// =============================================================================

func (sb *sender) close(streamID uint32) {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	stream := sb.getOrCreateStream(streamID)
	if stream.closeAtOffset == nil {
		offset := stream.bytesSentOffset + uint64(len(stream.queuedData))
		stream.closeAtOffset = &offset
	}
}

func (sb *sender) removeStream(streamID uint32) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	delete(sb.streams, streamID)
}

func (sb *sender) checkStreamFullyAcked(streamID uint32) bool {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	stream := sb.streams[streamID]
	if stream == nil || stream.closeAtOffset == nil {
		return false
	}

	return !stream.inFlightAny() && stream.bytesSentOffset >= *stream.closeAtOffset
}

// getOffsetAcked is the contiguous acked offset: where in-flight begins
func (sb *sender) getOffsetAcked(streamID uint32) uint64 {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	stream := sb.streams[streamID]
	if stream == nil {
		return 0
	}
	return stream.lowestInFlightOffset()
}

// lowestInFlightOffset is the send offset when nothing is in flight
func (t *transmitBuffer) lowestInFlightOffset() uint64 {
	if k, _, ok := t.byOffset.first(); ok {
		return k.offset()
	}
	return t.bytesSentOffset
}

func (sb *sender) getSendOffset(streamID uint32) uint64 {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	if stream := sb.streams[streamID]; stream != nil {
		return stream.bytesSentOffset
	}
	return 0
}

func (sb *sender) isClosing(streamID uint32) bool {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	stream := sb.streams[streamID]
	return stream != nil && stream.closeAtOffset != nil
}
