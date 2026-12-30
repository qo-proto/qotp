package qotp

import (
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/assert"
)

// =============================================================================
// CONSTRUCTOR TESTS
// =============================================================================

// resend is readyToRetransmit with its result taken apart
func resend(sb *sender, streamID uint32, limits retxLimits, nowNano uint64) (data []byte, offset uint64, isClose bool, cause retxCause, err error) {
	r, err := sb.readyToRetransmit(streamID, nil, limits, nowNano)
	if r.pkt == nil {
		return nil, 0, false, r.retxCause, err
	}
	return r.pkt.data, r.pkt.offset, r.pkt.isClose, r.retxCause, err
}

// sendNext is readyToSend with its packet taken apart; the data is nil if
// there is nothing to send
func sendNext(sb *sender, streamID uint32, ack *ack, mtu int, reliable bool) (data []byte, offset uint64, isClose bool) {
	pkt := sb.readyToSend(streamID, ack, mtu, reliable)
	if pkt == nil {
		return nil, 0, false
	}
	return pkt.data, pkt.offset, pkt.isClose
}

// markSent is sender.markSent for the packet in flight at an offset
func markSent(sb *sender, streamID uint32, offset uint64, length uint16, wireLen int, nowNano uint64, acked ackState) {
	pkt, _ := sb.streams[streamID].byOffset.get(createPacketKey(offset, length))
	sb.markSent(pkt, wireLen, nowNano, acked)
}

// inFlightSize returns the number of unacked packets across all generations.
// Test-only: production code uses byOffset.
func (t *transmitBuffer) inFlightSize() int {
	size := 0
	for _, m := range t.inFlight {
		size += m.size()
	}
	return size
}

// dataOverhead is the crypto+proto overhead of a Data packet with a stream
// header and no ACK. The MTU-split tests size against it rather than a literal,
// so they follow header-format changes automatically.
var dataOverhead = calcDataOverhead(nil, 0)

func TestSendBuffer_New(t *testing.T) {
	sb := newSendBuffer(1000)

	assert.NotNil(t, sb)
	assert.NotNil(t, sb.streams)
	assert.Equal(t, 1000, sb.capacity)
	assert.Equal(t, 0, sb.size)
}

func TestSendBuffer_New_ZeroCapacity(t *testing.T) {
	sb := newSendBuffer(0)

	assert.NotNil(t, sb)
	assert.Equal(t, 0, sb.capacity)
}

// =============================================================================
// QUEUEDATA TESTS
// =============================================================================

func TestSendBuffer_QueueData_Basic(t *testing.T) {
	sb := newSendBuffer(1000)

	n, _ := sb.queueData(1, []byte("test"))

	assert.Equal(t, 4, n)
	assert.Equal(t, []byte("test"), sb.streams[1].queuedData)
}

func TestSendBuffer_QueueData_CapacityLimit_Partial(t *testing.T) {
	sb := newSendBuffer(3)

	n, _ := sb.queueData(1, []byte("test"))

	assert.Equal(t, 3, n)
	assert.Equal(t, []byte("tes"), sb.streams[1].queuedData)
}

func TestSendBuffer_QueueData_CapacityLimit_Full(t *testing.T) {
	sb := newSendBuffer(4)
	sb.queueData(1, []byte("test"))

	n, _ := sb.queueData(1, []byte("more"))

	assert.Equal(t, 0, n)
	assert.Equal(t, []byte("test"), sb.streams[1].queuedData)
}

func TestSendBuffer_QueueData_EmptyData(t *testing.T) {
	sb := newSendBuffer(1000)

	n, _ := sb.queueData(1, []byte{})

	assert.Equal(t, 0, n)
	assert.Empty(t, sb.streams[1].queuedData)
}

func TestSendBuffer_QueueData_NilData(t *testing.T) {
	sb := newSendBuffer(1000)

	n, _ := sb.queueData(1, nil)

	assert.Equal(t, 0, n)
	assert.Empty(t, sb.streams[1].queuedData)
}

func TestSendBuffer_QueueData_CreatesStream(t *testing.T) {
	sb := newSendBuffer(1000)

	sb.queueData(1, []byte("test"))

	assert.NotNil(t, sb.streams[1])
}

// =============================================================================
// QUEUEPING TESTS
// =============================================================================

func TestSendBuffer_QueuePing(t *testing.T) {
	sb := newSendBuffer(1000)

	sb.queuePing(1)

	assert.True(t, sb.streams[1].pingRequested)
}

func TestSendBuffer_QueuePing_CreatesStream(t *testing.T) {
	sb := newSendBuffer(1000)

	sb.queuePing(1)

	assert.NotNil(t, sb.streams[1])
}

// =============================================================================
// READYTOSEND TESTS
// =============================================================================

func TestSendBuffer_ReadyToSend_Basic(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("hello"))

	d, offset, isClose := sendNext(sb, 1, nil, 1000, true)

	assert.Equal(t, []byte("hello"), d)
	assert.Equal(t, uint64(0), offset)
	assert.False(t, isClose)
}

func TestSendBuffer_ReadyToSend_UpdatesBytesSentOffset(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("hello"))

	sb.readyToSend(1, nil, 1000, true)

	assert.Equal(t, uint64(5), sb.streams[1].bytesSentOffset)
}

func TestSendBuffer_ReadyToSend_TracksInFlight(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("hello"))
	sb.readyToSend(1, nil, 1000, true)

	_, info, ok := sb.streams[1].inFlight[0].first()

	assert.True(t, ok)
	assert.Equal(t, []byte("hello"), info.data)
}

func TestSendBuffer_ReadyToSend_NoData(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("hello"))
	sb.readyToSend(1, nil, 1000, true)

	d, _, _ := sendNext(sb, 1, nil, 1000, true)

	assert.Nil(t, d)
}

func TestSendBuffer_ReadyToSend_NonexistentStream(t *testing.T) {
	sb := newSendBuffer(1000)

	d, _, _ := sendNext(sb, 999, nil, 1000, true)

	assert.Nil(t, d)
}

func TestSendBuffer_ReadyToSend_Ping(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queuePing(1)

	d, _, _ := sendNext(sb, 1, nil, 1000, true)

	assert.Equal(t, []byte{}, d)
	assert.Equal(t, 1, sb.streams[1].inFlightSize())
}

func TestSendBuffer_ReadyToSend_PingPriority(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("data"))
	sb.queuePing(1)

	// Ping should be sent first
	d1, _, _ := sendNext(sb, 1, nil, 1000, true)
	assert.Equal(t, []byte{}, d1)

	// Then data
	d1, _, _ = sendNext(sb, 1, nil, 1000, true)
	assert.Equal(t, []byte("data"), d1)
}

// =============================================================================
// READYTOSEND MTU SPLIT TESTS
// =============================================================================

func TestSendBuffer_ReadyToSend_MTUSplit_First(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("0123456789"))

	// MTU allowing exactly 5 bytes of data
	d, offset, _ := sendNext(sb, 1, nil, dataOverhead+5, true)

	assert.Equal(t, 5, len(d))
	assert.Equal(t, uint64(0), offset)
}

func TestSendBuffer_ReadyToSend_MTUSplit_Second(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("0123456789"))
	sb.readyToSend(1, nil, dataOverhead+5, true)

	d, offset, _ := sendNext(sb, 1, nil, dataOverhead+5, true)

	assert.Equal(t, 5, len(d))
	assert.Equal(t, uint64(5), offset)
}

// =============================================================================
// ACKNOWLEDGERANGE TESTS
// =============================================================================

func TestSendBuffer_AcknowledgeRange_Basic(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))
	sb.readyToSend(1, nil, 1000, true)

	pkt, _, _ := sb.acknowledgeRange(&ack{streamId: 1, offset: 0, len: 4}, 0, 0, 0, 0)

	assert.NotNil(t, pkt)
	assert.Equal(t, 0, sb.streams[1].inFlightSize())
}

func TestSendBuffer_AcknowledgeRange_Duplicate(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))
	sb.readyToSend(1, nil, 1000, true)
	sb.acknowledgeRange(&ack{streamId: 1, offset: 0, len: 4}, 0, 0, 0, 0)

	pkt, _, _ := sb.acknowledgeRange(&ack{streamId: 1, offset: 0, len: 4}, 0, 0, 0, 0)

	assert.Nil(t, pkt, "a duplicate matches nothing in flight")
}

func TestSendBuffer_AcknowledgeRange_NonexistentStream(t *testing.T) {
	sb := newSendBuffer(1000)

	pkt, _, _ := sb.acknowledgeRange(&ack{streamId: 999, offset: 0, len: 4}, 0, 0, 0, 0)

	assert.Nil(t, pkt, "an unknown stream matches nothing in flight")
}

// sendCross sends one 4-byte packet on stream 1 at time 1, then three on
// stream 2 at times 2, 3, 4
func sendCross(t *testing.T) *sender {
	t.Helper()
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("aaaa"))
	sb.queueData(2, []byte("bbbbccccdddd"))
	_, off, _ := sendNext(sb, 1, nil, dataOverhead+4, true)
	markSent(sb, 1, off, 4, 60, 1, ackState{})
	for i := range 3 {
		_, off, _ = sendNext(sb, 2, nil, dataOverhead+4, true)
		markSent(sb, 2, off, 4, 60, uint64(2+i), ackState{})
	}
	return sb
}

func TestSendBuffer_AcknowledgeRange_GapAcrossStreams(t *testing.T) {
	sb := sendCross(t)

	lost := 0
	for i := range 3 {
		_, n, _ := sb.acknowledgeRange(&ack{streamId: 2, offset: uint64(4 * i), len: 4}, 0, 0, 0, 10)
		lost += n
	}

	_, p, ok := sb.streams[1].inFlight[0].first()
	assert.True(t, ok)
	assert.Equal(t, uint8(fastRetxThreshold), p.ackGap, "three later packets of another stream ACKed")
	assert.Equal(t, 1, lost)
}

func TestSendBuffer_AcknowledgeRange_GapAcrossStreams_OnlyOlder(t *testing.T) {
	sb := sendCross(t)
	// Stream 1's packet was sent before stream 2's: an ACK for it says
	// nothing about stream 2's packets
	_, n, _ := sb.acknowledgeRange(&ack{streamId: 1, offset: 0, len: 4}, 0, 0, 0, 10)

	assert.Equal(t, 0, n)
	for k, p, ok := sb.streams[2].inFlight[0].first(); ok; k, p, ok = sb.streams[2].inFlight[0].next(k) {
		assert.Equal(t, uint8(0), p.ackGap)
	}
}

func TestSendBuffer_AcknowledgeRange_OutOfOrder_Middle(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("012345678901"))
	sb.readyToSend(1, nil, dataOverhead+4, true) // 4 bytes
	sb.readyToSend(1, nil, dataOverhead+4, true) // 4 bytes
	sb.readyToSend(1, nil, dataOverhead+4, true) // 4 bytes

	sb.acknowledgeRange(&ack{streamId: 1, offset: 4, len: 4}, 0, 0, 0, 0)

	assert.Equal(t, 2, sb.streams[1].inFlightSize())
}

func TestSendBuffer_AcknowledgeRange_OutOfOrder_Last(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("012345678901"))
	sb.readyToSend(1, nil, dataOverhead+4, true)
	sb.readyToSend(1, nil, dataOverhead+4, true)
	sb.readyToSend(1, nil, dataOverhead+4, true)
	sb.acknowledgeRange(&ack{streamId: 1, offset: 4, len: 4}, 0, 0, 0, 0)

	sb.acknowledgeRange(&ack{streamId: 1, offset: 8, len: 4}, 0, 0, 0, 0)

	assert.Equal(t, 1, sb.streams[1].inFlightSize())
}

func TestSendBuffer_AcknowledgeRange_OutOfOrder_First(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("012345678901"))
	sb.readyToSend(1, nil, dataOverhead+4, true)
	sb.readyToSend(1, nil, dataOverhead+4, true)
	sb.readyToSend(1, nil, dataOverhead+4, true)
	sb.acknowledgeRange(&ack{streamId: 1, offset: 4, len: 4}, 0, 0, 0, 0)
	sb.acknowledgeRange(&ack{streamId: 1, offset: 8, len: 4}, 0, 0, 0, 0)

	sb.acknowledgeRange(&ack{streamId: 1, offset: 0, len: 4}, 0, 0, 0, 0)

	assert.Equal(t, 0, sb.streams[1].inFlightSize())
}

// A packet is lost once three later packets are acknowledged, the last of
// them sent at least the reorder window after it. Overtaken by less, it is
// only reordered: no loss, and no retransmission before its timeout.
func TestSendBuffer_AcknowledgeRange_ReorderingIsNotLoss(t *testing.T) {
	const window = 5 * msNano
	// sendEvery sends n 4-byte packets, gap apart, and returns their offsets
	sendEvery := func(sb *sender, n int, gap uint64) []uint64 {
		var offsets []uint64
		for i := range n {
			d, offset, _ := sendNext(sb, 1, nil, dataOverhead+4, true)
			markSent(sb, 1, offset, uint16(len(d)), 60, secondNano+uint64(i)*gap, ackState{})
			offsets = append(offsets, offset)
		}
		return offsets
	}
	ackAll := func(sb *sender, offsets []uint64) (lost int) {
		for _, off := range offsets {
			_, l, _ := sb.acknowledgeRange(&ack{streamId: 1, offset: off, len: 4}, 0, window, 0, 0)
			lost += l
		}
		return lost
	}

	// Packet 0 is overtaken by three packets sent 1ms apart: within the
	// window, so it is reordering
	sb := newSendBuffer(1000)
	sb.queueData(1, make([]byte, 40))
	offsets := sendEvery(sb, 10, msNano)
	assert.Equal(t, 0, ackAll(sb, offsets[1:4]))
	d, _, _, _, _ := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 100 * msNano}, secondNano+4*msNano)
	assert.Nil(t, d, "not retransmitted early")

	// Acknowledgements keep coming: the one sent 5ms after packet 0
	// completes the evidence
	assert.Equal(t, 0, ackAll(sb, offsets[4:5]))
	assert.Equal(t, 1, ackAll(sb, offsets[5:6]), "packet 5 was sent 5ms after packet 0")
	d, offset, _, _, _ := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 100 * msNano}, secondNano+6*msNano)
	assert.NotNil(t, d)
	assert.Equal(t, offsets[0], offset)

	// Without a window the count alone decides, as before
	sb = newSendBuffer(1000)
	sb.queueData(1, make([]byte, 16))
	offsets = sendEvery(sb, 4, msNano)
	lost := 0
	for _, off := range offsets[1:] {
		_, l, _ := sb.acknowledgeRange(&ack{streamId: 1, offset: off, len: 4}, 0, 0, 0, 0)
		lost += l
	}
	assert.Equal(t, 1, lost)
}

// =============================================================================
// READYTORETRANSMIT TESTS
// =============================================================================

func TestSendBuffer_ReadyToRetransmit_NotExpired(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test1"))
	sb.readyToSend(1, nil, 1000, true)

	d, _, _, _, err := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 100}, 50)

	assert.Nil(t, err)
	assert.Nil(t, d)
}

func TestSendBuffer_ReadyToRetransmit_Expired(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test1"))
	sb.readyToSend(1, nil, 1000, true)

	d, offset, _, _, err := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 50}, 200)

	assert.Nil(t, err)
	assert.Equal(t, []byte("test1"), d)
	assert.Equal(t, uint64(0), offset)
}

func TestSendBuffer_ReadyToRetransmit_NonexistentStream(t *testing.T) {
	sb := newSendBuffer(1000)

	d, _, _, _, err := resend(sb, 999, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 50}, 200)

	assert.Nil(t, err)
	assert.Nil(t, d)
}

func TestSendBuffer_ReadyToRetransmit_EmptyInFlight(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))
	sb.readyToSend(1, nil, 1000, true)
	sb.acknowledgeRange(&ack{streamId: 1, offset: 0, len: 4}, 0, 0, 0, 0)

	d, _, _, _, err := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 50}, 200)

	assert.Nil(t, err)
	assert.Nil(t, d)
}

// =============================================================================
// READYTORETRANSMIT SPLIT TESTS
// =============================================================================

func TestSendBuffer_ReadyToRetransmit_Split_Left(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("0123456789"))
	sb.readyToSend(1, nil, 1000, true)

	// MTU allowing exactly 6 bytes of data
	d, offset, isClose, _, err := resend(sb, 1, retxLimits{mtu: dataOverhead + 6, probeMtu: dataOverhead + 6, rtoNano: 50}, 200)

	assert.Nil(t, err)
	assert.Equal(t, 6, len(d))
	assert.Equal(t, uint64(0), offset)
	assert.False(t, isClose)
}

func TestSendBuffer_ReadyToRetransmit_Split_Right(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("0123456789"))
	sb.readyToSend(1, nil, 1000, true)
	resend(sb, 1, retxLimits{mtu: dataOverhead + 6, probeMtu: dataOverhead + 6, rtoNano: 50}, 200)

	d, offset, _, _, err := resend(sb, 1, retxLimits{mtu: dataOverhead + 4, probeMtu: dataOverhead + 4, rtoNano: 50}, 300)

	assert.Nil(t, err)
	assert.Equal(t, 4, len(d))
	assert.Equal(t, uint64(6), offset)
}

// =============================================================================
// BEST-EFFORT DRAIN TESTS
// =============================================================================

func TestSendBuffer_ReadyToRetransmit_PingNotRetransmitted(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queuePing(1)
	sb.readyToSend(1, nil, 1000, true)

	// Expired ping: not retransmitted, and left for drainExpiredBestEffort
	d, _, _, _, err := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 50}, 200)

	assert.Nil(t, err)
	assert.Nil(t, d)
	assert.Equal(t, 1, sb.streams[1].inFlightSize())
}

func TestSendBuffer_DrainBestEffort_ExpiredPing(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queuePing(1)
	sb.readyToSend(1, nil, 1000, true)

	droppedBytes, _ := sb.drainExpiredBestEffort(1, 50, 200)

	assert.Equal(t, 0, droppedBytes, "ping carries no data")
	assert.Equal(t, 0, sb.streams[1].inFlightSize())
}

func TestSendBuffer_DrainBestEffort_ExpiredUnreliableData(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test1"))
	sb.readyToSend(1, nil, 1000, false) // reliable=false

	droppedBytes, _ := sb.drainExpiredBestEffort(1, 50, 200)

	assert.Equal(t, 5, droppedBytes)
	assert.Equal(t, 0, sb.streams[1].inFlightSize())
	assert.Equal(t, 0, sb.size, "sender capacity must be released")
}

func TestSendBuffer_DrainBestEffort_NotExpired(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test1"))
	sb.readyToSend(1, nil, 1000, false)

	droppedBytes, _ := sb.drainExpiredBestEffort(1, 100, 50)

	assert.Equal(t, 0, droppedBytes)
	assert.Equal(t, 1, sb.streams[1].inFlightSize())
}

func TestSendBuffer_DrainBestEffort_ReliableUntouched(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test1"))
	sb.readyToSend(1, nil, 1000, true) // reliable

	droppedBytes, _ := sb.drainExpiredBestEffort(1, 50, 200)

	assert.Equal(t, 0, droppedBytes)
	assert.Equal(t, 1, sb.streams[1].inFlightSize())
}

// =============================================================================
// CLOSE TESTS
// =============================================================================

func TestSendBuffer_Close_BeforeSend(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))

	sb.close(1)

	assert.Equal(t, uint64(4), *sb.streams[1].closeAtOffset)
}

func TestSendBuffer_Close_BeforeSend_DataHasCloseFlag(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))
	sb.close(1)

	d, offset, isClose := sendNext(sb, 1, nil, 1000, true)

	assert.Equal(t, []byte("test"), d)
	assert.Equal(t, uint64(0), offset)
	assert.True(t, isClose)
}

func TestSendBuffer_Close_AfterSend(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))
	sb.readyToSend(1, nil, 1000, true)
	sb.acknowledgeRange(&ack{streamId: 1, offset: 0, len: 4}, 0, 0, 0, 0)

	sb.close(1)

	assert.Equal(t, uint64(4), *sb.streams[1].closeAtOffset)
}

func TestSendBuffer_Close_AfterSend_EmptyClosePacket(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))
	sb.readyToSend(1, nil, 1000, true)
	sb.acknowledgeRange(&ack{streamId: 1, offset: 0, len: 4}, 0, 0, 0, 0)
	sb.close(1)

	d, offset, isClose := sendNext(sb, 1, nil, 1000, true)

	assert.Equal(t, []byte{}, d)
	assert.Equal(t, uint64(4), offset)
	assert.True(t, isClose)
}

func TestSendBuffer_Close_EmptyStream(t *testing.T) {
	sb := newSendBuffer(1000)

	sb.close(1)

	assert.Equal(t, uint64(0), *sb.streams[1].closeAtOffset)
}

func TestSendBuffer_Close_EmptyStream_ClosePacket(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.close(1)

	d, offset, isClose := sendNext(sb, 1, nil, 1000, true)

	assert.Equal(t, []byte{}, d)
	assert.Equal(t, uint64(0), offset)
	assert.True(t, isClose)
}

func TestSendBuffer_Close_Idempotent(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))
	sb.close(1)
	firstOffset := *sb.streams[1].closeAtOffset

	sb.readyToSend(1, nil, 1000, true)
	sb.close(1)

	assert.Equal(t, firstOffset, *sb.streams[1].closeAtOffset)
}

func TestSendBuffer_Close_PartialSend_FirstPacketNoClose(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("0123456789"))

	d, _, isClose := sendNext(sb, 1, nil, dataOverhead+5, true)

	assert.Equal(t, 5, len(d))
	assert.False(t, isClose)
}

func TestSendBuffer_Close_PartialSend_SecondPacketHasClose(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("0123456789"))
	sb.readyToSend(1, nil, dataOverhead+5, true)
	sb.close(1)

	d, offset, isClose := sendNext(sb, 1, nil, dataOverhead+5, true)

	assert.Equal(t, []byte("56789"), d)
	assert.Equal(t, uint64(5), offset)
	assert.True(t, isClose)
}

// =============================================================================
// CLOSE RETRANSMIT TESTS
// =============================================================================

func TestSendBuffer_Close_Retransmit_KeepsCloseFlag(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))
	sb.close(1)
	sb.readyToSend(1, nil, 1000, true)

	d, offset, isClose, _, err := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 50}, 200)

	assert.Nil(t, err)
	assert.Equal(t, []byte("test"), d)
	assert.Equal(t, uint64(0), offset)
	assert.True(t, isClose)
}

func TestSendBuffer_Close_RetransmitSplit_LeftNoClose(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("0123456789"))
	sb.close(1)
	sb.readyToSend(1, nil, 1000, true)

	d, offset, isClose, _, err := resend(sb, 1, retxLimits{mtu: dataOverhead + 6, probeMtu: dataOverhead + 6, rtoNano: 50}, 200)

	assert.Nil(t, err)
	assert.Equal(t, 6, len(d))
	assert.Equal(t, uint64(0), offset)
	assert.False(t, isClose)
}

func TestSendBuffer_Close_RetransmitSplit_RightHasClose(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("0123456789"))
	sb.close(1)
	sb.readyToSend(1, nil, 1000, true)
	resend(sb, 1, retxLimits{mtu: dataOverhead + 6, probeMtu: dataOverhead + 6, rtoNano: 50}, 200)

	d, offset, isClose, _, err := resend(sb, 1, retxLimits{mtu: dataOverhead + 4, probeMtu: dataOverhead + 4, rtoNano: 50}, 300)

	assert.Nil(t, err)
	assert.Equal(t, 4, len(d))
	assert.Equal(t, uint64(6), offset)
	assert.True(t, isClose)
}

// =============================================================================
// NEEDS RETX TESTS
// =============================================================================

func TestSendBuffer_AcknowledgeRange_ReturnsSentCount(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))
	sb.readyToSend(1, nil, 1000, true)
	resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 50}, 200) // one retransmit

	ackedPkt, _, _ := sb.acknowledgeRange(&ack{streamId: 1, offset: 0, len: 4}, 0, 0, 0, 0)

	assert.NotNil(t, ackedPkt)
	assert.Equal(t, uint(1), ackedPkt.sentCount, "ack after retransmit must be flagged as ambiguous")
}

func TestSendBuffer_ReadyToRetransmit_FinalRetryGetsWindow(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test1"))
	sb.readyToSend(1, nil, 1000, true)

	// Exhaust all retransmit attempts (sentCount reaches maxRetry)
	for i := 1; i <= int(maxRetry); i++ {
		d, _, _, _, err := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 50}, uint64(i*1000))
		assert.NoError(t, err)
		assert.NotNil(t, d, "retransmit %d", i)
	}

	// Immediately after the final retransmit: response window still open
	d, _, _, _, err := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 50}, uint64(int(maxRetry)*1000+10))
	assert.NoError(t, err)
	assert.Nil(t, d, "final retransmit must get its response window before the error")

	// Window expired without an ACK: give up
	_, _, _, _, err = resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 50}, uint64(int(maxRetry)*1000+10_000))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "max retry")
}

// A packet that is out of attempts ends the connection only if the peer has
// never acknowledged anything. Once it has, the path worked: under heavy loss
// some packet is unlucky sooner or later, and an outage can outlast the
// attempts. The packet goes out again; silence is the read deadline's.
func TestSendBuffer_ReadyToRetransmit_OutOfAttempts_OnlyIfNeverAcked(t *testing.T) {
	const rto = uint64(100 * msNano)
	const mtu = 1200
	sb := newSendBuffer(1 << 20)
	now := uint64(secondNano)

	// send queues, sends and stamps one packet of the stream
	send := func(streamID uint32) (offset uint64) {
		sb.queueData(streamID, []byte("data"))
		d, offset, _ := sendNext(sb, streamID, nil, mtu, true)
		assert.NotNil(t, d)
		markSent(sb, streamID, offset, uint16(len(d)), 60, now, ackState{})
		return offset
	}
	// resendUnlucky lets the unlucky packet expire and sends it again
	resendUnlucky := func() error {
		now += 10 * secondNano
		d, offset, _, _, err := resend(sb, 1, retxLimits{mtu: mtu, probeMtu: mtu, rtoNano: rto}, now)
		if err == nil {
			assert.Equal(t, []byte("data"), d)
			markSent(sb, 1, offset, uint16(len(d)), 60, now, ackState{})
		}
		return err
	}
	// otherPacketAcked: the peer acknowledges a packet of another stream
	otherPacketAcked := func() {
		offset := send(2)
		pkt, _, _ := sb.acknowledgeRange(&ack{streamId: 2, offset: offset, len: 4}, 0, 0, 0, now)
		assert.NotNil(t, pkt)
	}

	send(1) // the unlucky packet: never acknowledged
	for range maxRetry {
		assert.NoError(t, resendUnlucky())
	}
	// Out of attempts, and the peer has acknowledged nothing: it is not there
	assert.ErrorContains(t, resendUnlucky(), "max retry attempts exceeded")

	// Once it has acknowledged a packet, the unlucky one goes out again,
	// however long the peer is silent after
	otherPacketAcked()
	for range 2 * maxRetry {
		assert.NoError(t, resendUnlucky(), "the peer acknowledged another packet")
	}
}

func TestSendBuffer_ReadyToSend_PingSkippedWhenClosePending(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queuePing(1)
	sb.close(1)

	d, offset, isClose := sendNext(sb, 1, nil, 1000, true)

	// The ping is dropped (its zero-length key would collide with the FIN's);
	// the FIN goes out instead
	assert.Equal(t, []byte{}, d)
	assert.Equal(t, uint64(0), offset)
	assert.True(t, isClose)
	assert.False(t, sb.streams[1].pingRequested)
	_, info, ok := sb.streams[1].inFlight[0].first()
	assert.True(t, ok)
	assert.True(t, info.isClose)
}

func TestSendBuffer_NeedsReTx_DataPacket(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))
	sb.readyToSend(1, nil, 1000, true)

	_, info, _ := sb.streams[1].inFlight[0].first()
	assert.True(t, info.needsReTx)
}

func TestSendBuffer_NeedsReTx_PingPacket(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queuePing(1)
	sb.readyToSend(1, nil, 1000, true)

	_, info, _ := sb.streams[1].inFlight[0].first()
	assert.False(t, info.needsReTx)
}

func TestSendBuffer_NeedsReTx_ClosePacket(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.close(1)
	sb.readyToSend(1, nil, 1000, true)

	_, info, _ := sb.streams[1].inFlight[0].first()
	assert.True(t, info.needsReTx)
}

func TestSendBuffer_NeedsReTx_UnreliableDataPacket(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))
	sb.readyToSend(1, nil, 1000, false)

	_, info, _ := sb.streams[1].inFlight[0].first()
	assert.False(t, info.needsReTx)
}

func TestSendBuffer_NeedsReTx_UnreliableCloseStillRetransmits(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.close(1)
	sb.readyToSend(1, nil, 1000, false)

	_, info, _ := sb.streams[1].inFlight[0].first()
	assert.True(t, info.needsReTx)
}

func TestSendBuffer_Unreliable_PingNotRetransmitted(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queuePing(1)
	sb.readyToSend(1, nil, 1000, false)

	// Expired ping is never retransmitted; removal is drainExpiredBestEffort's job
	d, _, _, _, err := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 50}, 200)

	assert.Nil(t, err)
	assert.Nil(t, d)
	sb.drainExpiredBestEffort(1, 50, 200)
	assert.Equal(t, 0, sb.streams[1].inFlightSize())
}

func TestSendBuffer_Unreliable_DataNotRetransmitted(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))
	sb.readyToSend(1, nil, 1000, false)

	// Expired unreliable data is never retransmitted; drain removes it
	d, _, _, _, err := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 50}, 200)

	assert.Nil(t, err)
	assert.Nil(t, d)
	droppedBytes, _ := sb.drainExpiredBestEffort(1, 50, 200)
	assert.Equal(t, 4, droppedBytes)
	assert.Equal(t, 0, sb.streams[1].inFlightSize())
}

// =============================================================================
// CHECKSTREAMFULLYACKED TESTS
// =============================================================================

func TestSendBuffer_CheckStreamFullyAcked_NoStream(t *testing.T) {
	sb := newSendBuffer(1000)

	assert.False(t, sb.checkStreamFullyAcked(1))
}

func TestSendBuffer_CheckStreamFullyAcked_NotClosed(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))

	assert.False(t, sb.checkStreamFullyAcked(1))
}

func TestSendBuffer_CheckStreamFullyAcked_ClosedButNotSent(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))
	sb.close(1)

	assert.False(t, sb.checkStreamFullyAcked(1))
}

func TestSendBuffer_CheckStreamFullyAcked_SentButNotAcked(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))
	sb.close(1)
	sb.readyToSend(1, nil, 1000, true)

	assert.False(t, sb.checkStreamFullyAcked(1))
}

func TestSendBuffer_CheckStreamFullyAcked_FullyAcked(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))
	sb.close(1)
	sb.readyToSend(1, nil, 1000, true)
	sb.acknowledgeRange(&ack{streamId: 1, offset: 0, len: 4, isClose: true}, 0, 0, 0, 0)

	assert.True(t, sb.checkStreamFullyAcked(1))
}

// A ping that was given up leaves its offset to the close behind it: its late
// ACK acknowledges nothing any more, only a FIN_ACK does
func TestSendBuffer_CloseNeedsFinAck(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queuePing(1)
	_, offset, _ := sendNext(sb, 1, nil, 1000, true)
	markSent(sb, 1, offset, 0, 40, 1, ackState{})
	sb.drainExpiredBestEffort(1, 100, 1000)
	sb.close(1)
	data, closeOffset, isClose := sendNext(sb, 1, nil, 1000, true)
	assert.True(t, isClose)
	assert.Empty(t, data)
	assert.Equal(t, offset, closeOffset)

	pkt, _, _ := sb.acknowledgeRange(&ack{streamId: 1, offset: offset}, 0, 0, 0, 2000)
	assert.Nil(t, pkt)
	assert.False(t, sb.checkStreamFullyAcked(1), "the ping's ACK is not the close's")

	pkt, _, _ = sb.acknowledgeRange(&ack{streamId: 1, offset: offset, isClose: true}, 0, 0, 0, 3000)
	assert.NotNil(t, pkt)
	assert.True(t, sb.checkStreamFullyAcked(1))
}

// =============================================================================
// GETOFFSETS TESTS
// =============================================================================

func TestSendBuffer_NothingQueuedAfterClose(t *testing.T) {
	sb := newSendBuffer(1000)
	n, closing := sb.queueData(1, []byte("test"))
	assert.Equal(t, 4, n)
	assert.False(t, closing)

	sb.close(1)
	n, closing = sb.queueData(1, []byte("late"))
	assert.Equal(t, 0, n)
	assert.True(t, closing)
	assert.Equal(t, uint64(4), *sb.streams[1].closeAtOffset, "closes after the queued data")
	assert.Equal(t, 4, sb.size)
}

func TestSendBuffer_LowestInFlight_NoAcks(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("01234567"))
	sb.readyToSend(1, nil, dataOverhead+5, true)
	sb.readyToSend(1, nil, dataOverhead+5, true)

	assert.Equal(t, uint64(0), sb.streams[1].lowestInFlightOffset())
}

func TestSendBuffer_LowestInFlight_PartialAck(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("01234567"))
	sb.readyToSend(1, nil, dataOverhead+5, true)
	sb.readyToSend(1, nil, dataOverhead+5, true)
	sb.acknowledgeRange(&ack{streamId: 1, offset: 0, len: 5}, 0, 0, 0, 0)

	assert.Equal(t, uint64(5), sb.streams[1].lowestInFlightOffset())
}

func TestSendBuffer_LowestInFlight_FullAck(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("01234567"))
	sb.readyToSend(1, nil, dataOverhead+5, true)
	sb.readyToSend(1, nil, dataOverhead+5, true)
	sb.acknowledgeRange(&ack{streamId: 1, offset: 0, len: 5}, 0, 0, 0, 0)
	sb.acknowledgeRange(&ack{streamId: 1, offset: 5, len: 3}, 0, 0, 0, 0)

	assert.Equal(t, uint64(8), sb.streams[1].lowestInFlightOffset())
}

// =============================================================================
// MULTIPLE STREAMS TESTS
// =============================================================================

func TestSendBuffer_MultipleStreams_QueueData(t *testing.T) {
	sb := newSendBuffer(1000)

	sb.queueData(1, []byte("stream1"))
	sb.queueData(2, []byte("stream2"))
	sb.queueData(3, []byte("stream3"))

	assert.Equal(t, []byte("stream1"), sb.streams[1].queuedData)
	assert.Equal(t, []byte("stream2"), sb.streams[2].queuedData)
	assert.Equal(t, []byte("stream3"), sb.streams[3].queuedData)
}

func TestSendBuffer_MultipleStreams_ReadyToSend(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("stream1"))
	sb.queueData(2, []byte("stream2"))
	sb.queueData(3, []byte("stream3"))

	d1, _, _ := sendNext(sb, 1, nil, 1000, true)
	d2, _, _ := sendNext(sb, 2, nil, 1000, true)
	d3, _, _ := sendNext(sb, 3, nil, 1000, true)

	assert.Equal(t, []byte("stream1"), d1)
	assert.Equal(t, []byte("stream2"), d2)
	assert.Equal(t, []byte("stream3"), d3)
}

func TestSendBuffer_MultipleStreams_AckIsolation(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("stream1"))
	sb.queueData(2, []byte("stream2"))
	sb.queueData(3, []byte("stream3"))
	sb.readyToSend(1, nil, 1000, true)
	sb.readyToSend(2, nil, 1000, true)
	sb.readyToSend(3, nil, 1000, true)

	sb.acknowledgeRange(&ack{streamId: 2, offset: 0, len: 7}, 0, 0, 0, 0)

	assert.Equal(t, 1, sb.streams[1].inFlightSize())
	assert.Equal(t, 0, sb.streams[2].inFlightSize())
	assert.Equal(t, 1, sb.streams[3].inFlightSize())
}

// =============================================================================
// MARKSENT TESTS
// =============================================================================

func TestSendBuffer_MarkSent(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))
	sb.readyToSend(1, nil, 1000, true)

	markSent(sb, 1, 0, 4, 44, 12345, ackState{bytes: 5000})

	_, info, ok := sb.streams[1].inFlight[0].first()
	assert.True(t, ok)
	assert.Equal(t, uint64(12345), info.sentTimeNano)
	assert.Equal(t, uint64(5000), info.ackedAtSend.bytes)
}

func TestSendBuffer_AcknowledgeRange_ReturnsPacketInfo(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))
	sb.readyToSend(1, nil, 1000, true)
	markSent(sb, 1, 0, 4, 44, 12345, ackState{bytes: 5000})

	ackedPkt, _, _ := sb.acknowledgeRange(&ack{streamId: 1, offset: 0, len: 4}, 0, 0, 0, 0)

	assert.NotNil(t, ackedPkt)
	assert.Equal(t, uint64(12345), ackedPkt.sentTimeNano)
	assert.Equal(t, uint64(5000), ackedPkt.ackedAtSend.bytes)
}

// =============================================================================
// REMOVESTREAM TESTS
// =============================================================================

func TestSendBuffer_RemoveStream(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("test"))

	sb.removeStream(1)

	assert.Nil(t, sb.streams[1])
}

func TestSendBuffer_RemoveStream_NonexistentIsOk(t *testing.T) {
	sb := newSendBuffer(1000)

	// Should not panic
	sb.removeStream(999)
}

// =============================================================================
// PACKETKEY TESTS
// =============================================================================

func TestPacketKey_CreateAndOffset(t *testing.T) {
	key := createPacketKey(0x123456789ABC, 0x1234)

	assert.Equal(t, uint64(0x123456789ABC), key.offset())
}

func TestPacketKey_ZeroValues(t *testing.T) {
	key := createPacketKey(0, 0)

	assert.Equal(t, uint64(0), key.offset())
}

func TestPacketKey_MaxValues(t *testing.T) {
	key := createPacketKey(0xFFFFFFFFFFFF, 0xFFFF)

	assert.Equal(t, uint64(0xFFFFFFFFFFFF), key.offset())
}

// Ping and ACK probe share one in-flight key, so whichever gets there first
// owns it — otherwise the peer's ACK is misattributed to the other.
func TestSendBuffer_ZeroPayloadKey_SingleOwner(t *testing.T) {
	t.Run("probe blocks a later ping", func(t *testing.T) {
		sb := newSendBuffer(1000)
		sb.queueData(1, []byte("data"))
		assert.NotNil(t, sb.trackProbe(1))

		sb.queuePing(1)
		d, _, _ := sendNext(sb, 1, nil, 1000, true)
		assert.Equal(t, []byte("data"), d, "ping must be dropped, not overwrite the probe")
	})

	t.Run("ping blocks a later probe", func(t *testing.T) {
		sb := newSendBuffer(1000)
		sb.queuePing(1)
		assert.Nil(t, sb.trackProbe(1), "probe must defer to a pending ping")
	})

	t.Run("close owns the key", func(t *testing.T) {
		sb := newSendBuffer(1000)
		sb.close(1)
		assert.Nil(t, sb.trackProbe(1))
		sb.queuePing(1)
		d, _, isClose := sendNext(sb, 1, nil, 1000, true)
		assert.True(t, isClose, "the FIN owns the key, not the ping")
		assert.Empty(t, d)
	})
}

// A packet close to giving up is retransmitted at the floor size, so it gets
// through a path whose MTU shrank after its size was confirmed.
func TestSendBuffer_RetransmitProbesAtSmallerMtu(t *testing.T) {
	sb := newSendBuffer(10000)
	sb.queueData(1, make([]byte, 4000))

	big := dataOverhead + 400
	probe := dataOverhead + 40

	d, _, _ := sendNext(sb, 1, nil, big, true)
	assert.Equal(t, 400, len(d), "first send uses the working size")

	// sentCount is 0 on the first retransmit, so the working size is used
	// until it reaches maxRetry-mtuProbeLastAttempts.
	now := uint64(1000)
	for want := uint(0); want < maxRetry-mtuProbeLastAttempts; want++ {
		now += 1_000_000
		d, _, _, _, err := resend(sb, 1, retxLimits{mtu: big, probeMtu: probe, rtoNano: 1}, now)
		assert.NoError(t, err)
		assert.Equal(t, 400, len(d), "retransmit at sentCount=%d still uses the working size", want)
	}

	// Now at the probe stage: the same data goes out shrunk.
	now += 1_000_000
	d, _, _, _, err := resend(sb, 1, retxLimits{mtu: big, probeMtu: probe, rtoNano: 1}, now)
	assert.NoError(t, err)
	assert.Equal(t, 40, len(d), "the last attempts must probe at the smaller size")
}

// The give-up schedule: retransmits spaced by doubling backoff, and after the
// last one a full backed-off wait. The connection is given up only if the
// peer has acknowledged nothing in that time (see readyToRetransmit), so the
// wait has to be long enough for silence to mean something.
func TestSendBuffer_GiveUpSchedule(t *testing.T) {
	const rto = uint64(200 * msNano)
	const step = rto / 8
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("x"))
	sb.readyToSend(1, nil, 1200, true)
	markSent(sb, 1, 0, 1, 60, 0, ackState{})

	// Walk the clock forward, recording when each retransmit and the final
	// give-up happen.
	var events []uint64
	var gaveUp bool
	for nowNano := step; nowNano < 60*rto; nowNano += step {
		d, _, _, _, err := resend(sb, 1, retxLimits{mtu: 1200, probeMtu: 1200, rtoNano: rto}, nowNano)
		if err != nil {
			assert.Contains(t, err.Error(), "max retry attempts exceeded")
			events = append(events, nowNano)
			gaveUp = true
			break
		}
		if d != nil {
			events = append(events, nowNano)
		}
	}
	assert.True(t, gaveUp, "the schedule must terminate")
	assert.Len(t, events, int(maxRetry)+1, "maxRetry retransmits, then the give-up")

	// Gaps between events, rounded to whole RTOs.
	var gaps []uint64
	prev := uint64(0)
	for _, e := range events {
		gaps = append(gaps, (e-prev)/rto)
		prev = e
	}
	assert.Equal(t, []uint64{1, 2, 4, 8, 8}, gaps,
		"four retransmits with doubling waits, and a last wait as long as the one before")
	assert.Equal(t, uint(4), maxRetry, "a test that changes it puts it back")

	assert.Less(t, float64(events[len(events)-1])/float64(secondNano), 5.0,
		"whole schedule well inside the 30s read deadline")
}

// A loss burst is one congestion event, not many. Packets already in flight
// when the episode opened were doomed before we could respond, so their loss
// is not new evidence however late the gap evidence arrives. RFC 6582 for
// NewReno, RFC 9002 §7.3.2 for QUIC.
//
// Five packets go out; acking the last three completes the three-ACK gap
// evidence against the first two, which is what declares them lost.
func sendFivePackets(t *testing.T) *sender {
	t.Helper()
	sb := newSendBuffer(1000)
	for i := range 5 {
		sb.queueData(1, []byte("abcd"))
		sb.readyToSend(1, nil, 1000, true)
		markSent(sb, 1, uint64(i*4), 4, 40, uint64(i+1)*msNano, ackState{})
	}
	return sb
}

func ackLastThree(sb *sender, epochNano uint64) int {
	total := 0
	for _, off := range []uint64{8, 12, 16} {
		_, lost, _ := sb.acknowledgeRange(&ack{streamId: 1, offset: off, len: 4}, epochNano, 0, 0, 0)
		total += lost
	}
	return total
}

func TestSendBuffer_LossEpochCountsOneEpisode(t *testing.T) {
	sb := sendFivePackets(t)

	// Everything went out at or before 5ms, so an episode opened at 5ms owns
	// all of it.
	assert.Equal(t, 0, ackLastThree(sb, 5*msNano),
		"the tail of an answered episode must not count again")

	// Gating the report must not gate the repair.
	splitData, offset, _, _, err := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: msNano}, 6*msNano)
	assert.Nil(t, err)
	assert.NotNil(t, splitData, "the packet is still lost and must retransmit")
	assert.Equal(t, uint64(0), offset, "the oldest hole goes first")
}

func TestSendBuffer_LossAfterEpochCounts(t *testing.T) {
	sb := sendFivePackets(t)

	// The episode closed before these packets went out, so their loss is new
	// evidence: both head packets are reported.
	assert.Equal(t, 2, ackLastThree(sb, 0))
}

// A probe is a packet larger than the size proven. Its loss is the path's
// size, not congestion: it is not counted, and its retransmit reports it,
// overtaken when later packets got through.
func TestSendBuffer_ProbeLossIsNoCongestion(t *testing.T) {
	sb := sendFivePackets(t) // wire size 40 each
	_, first, _ := sb.streams[1].byOffset.first()
	first.mtuProbe = true

	assert.Equal(t, 1, ackLastThree(sb, 0), "only the second packet counts")

	_, offset, _, cause, err := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: msNano}, 6*msNano)
	assert.NoError(t, err)
	assert.Equal(t, uint64(0), offset)
	assert.Equal(t, retxCause{probeLost: true, probeOvertaken: true}, cause)
}

func TestSendBuffer_ProbeTimeoutIsNotOvertaken(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, []byte("abcd"))
	pkt := sb.readyToSend(1, nil, 1000, true)
	sb.markSent(pkt, 40, msNano, ackState{})
	pkt.mtuProbe = true

	_, _, _, cause, err := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: msNano}, 3*msNano)
	assert.NoError(t, err)
	assert.Equal(t, retxCause{probeLost: true}, cause, "no timeout either: one packet is not the path")
}

// While the peer's window is closed with no free space left (budget 0), only
// the lowest in-flight offset may be retransmitted: the peer accepts in-order
// data even when full, but would drop anything above it, and every such drop
// would otherwise burn an attempt. Held packets keep their attempt count and
// go out once the window opens.
func TestSendBuffer_Retransmit_WindowClosedHoldsAllButLowest(t *testing.T) {
	sb := newSendBuffer(10000)
	sb.queueData(1, make([]byte, 30))
	mtu10 := calcDataOverhead(nil, 0) + 10 // exactly 10 bytes of payload per packet
	for i := range 3 {
		_, off, _ := sendNext(sb, 1, nil, mtu10, true)
		markSent(sb, 1, off, 10, 60, uint64(i+1)*1000, ackState{})
	}
	// The lowest offset is acknowledged; 10 and 20 are in flight and expired.
	sb.acknowledgeRange(&ack{streamId: 1, offset: 0, len: 10}, 0, 0, 0, 0)
	now := uint64(10 * secondNano)

	// Window closed: 10 goes out (it is the gap filler), 20 is held.
	d, off, _, _, err := resend(sb, 1, retxLimits{mtu: mtu10, probeMtu: mtu10, rtoNano: 1000, windowClosed: true}, now)
	assert.NoError(t, err)
	assert.Len(t, d, 10)
	assert.Equal(t, uint64(10), off)
	d, _, _, _, err = resend(sb, 1, retxLimits{mtu: mtu10, probeMtu: mtu10, rtoNano: 1000, windowClosed: true}, now)
	assert.NoError(t, err)
	assert.Nil(t, d, "20 is above the lowest in-flight offset and must wait")
	pkt, _ := sb.streams[1].byOffset.get(createPacketKey(20, 10))
	assert.Equal(t, uint(0), pkt.sentCount, "a held packet does not spend an attempt")

	// Window open: 20 goes out.
	d, off, _, _, err = resend(sb, 1, retxLimits{mtu: mtu10, probeMtu: mtu10, rtoNano: 1000}, now)
	assert.NoError(t, err)
	assert.Len(t, d, 10)
	assert.Equal(t, uint64(20), off)
}

// The connection reduces its window for a timeout as for a loss found by gap
// evidence, and backs its RTO off; for that it has to tell the two apart and
// know when the packet that timed out had gone out.
func TestSendBuffer_ReadyToRetransmit_ReportsTimeouts(t *testing.T) {
	send := func(sb *sender, n int) []uint64 {
		var offsets []uint64
		for i := range n {
			d, offset, _ := sendNext(sb, 1, nil, dataOverhead+4, true)
			markSent(sb, 1, offset, uint16(len(d)), 60, secondNano+uint64(i)*msNano, ackState{})
			offsets = append(offsets, offset)
		}
		return offsets
	}

	// Gap evidence: a fast retransmission, not a timeout
	sb := newSendBuffer(1000)
	sb.queueData(1, make([]byte, 16))
	offsets := send(sb, 4)
	for _, off := range offsets[1:] {
		sb.acknowledgeRange(&ack{streamId: 1, offset: off, len: 4}, 0, 0, 0, 0)
	}
	d, _, _, cause, _ := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 100 * msNano}, secondNano+5*msNano)
	assert.NotNil(t, d)
	assert.Equal(t, retxCause{}, cause, "reported by acknowledgeRange")

	// Nothing acknowledged and the RTO has run out
	sb = newSendBuffer(1000)
	sb.queueData(1, make([]byte, 4))
	send(sb, 1)
	d, _, _, cause, _ = resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 100 * msNano}, secondNano+101*msNano)
	assert.NotNil(t, d)
	assert.True(t, cause.timeout)
	assert.Equal(t, uint64(secondNano), cause.lossSentNano, "when it had gone out, not when it went out again")

	// The retransmit times out too: counted, but the loss was answered
	d, _, _, cause, _ = resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 100 * msNano}, secondNano+400*msNano)
	assert.NotNil(t, d)
	assert.True(t, cause.timeout)
	assert.Equal(t, uint64(0), cause.lossSentNano, "no new evidence of congestion")
}

// A packet that has not timed out itself still waits out the connection's
// backoff: its RTO is as doubtful as that of the packet that did
func TestSendBuffer_ReadyToRetransmit_InheritsBackoff(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, make([]byte, 4))
	d, offset, _ := sendNext(sb, 1, nil, dataOverhead+4, true)
	markSent(sb, 1, offset, uint16(len(d)), 60, secondNano, ackState{})

	d, _, _, _, _ = resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 100 * msNano, rtoBackoff: 2}, secondNano+399*msNano)
	assert.Nil(t, d)
	d, _, _, _, _ = resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 100 * msNano, rtoBackoff: 2}, secondNano+401*msNano)
	assert.NotNil(t, d)
}

// While no ACK has come for a packet sent after it, a packet's turn has not
// come, and its timer runs from the last ACK, as TCP's does: a round trip
// that grows by more than the RTO's margin from one packet to the next must
// not time out every packet behind the step.
func TestSendBuffer_ReadyToRetransmit_TimerRunsFromLastAck(t *testing.T) {
	const rto = 100 * msNano
	send := func(n int) (*sender, []uint64) {
		sb := newSendBuffer(1000)
		sb.queueData(1, make([]byte, 4*n))
		var offsets []uint64
		for i := range n {
			d, offset, _ := sendNext(sb, 1, nil, dataOverhead+4, true)
			markSent(sb, 1, offset, uint16(len(d)), 60, secondNano+uint64(i)*msNano, ackState{})
			offsets = append(offsets, offset)
		}
		return sb, offsets
	}
	acked := func(sb *sender, offset, nowNano uint64) {
		sb.acknowledgeRange(&ack{streamId: 1, offset: offset, len: 4}, 0, 0, 0, nowNano)
	}
	var cause retxCause
	retransmit := func(sb *sender, nowNano uint64) (uint64, bool) {
		var d []byte
		var offset uint64
		d, offset, _, cause, _ = resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: rto}, nowNano)
		return offset, d != nil
	}

	// The first is acknowledged after 90ms, the ACKs behind it are late:
	// 150ms after the second went out, but 60ms after that ACK
	sb, offsets := send(3)
	acked(sb, offsets[0], secondNano+90*msNano)
	_, due := retransmit(sb, secondNano+150*msNano)
	assert.False(t, due, "ACKs are arriving: late is not lost")

	// Silence for a whole RTO since the last ACK
	offset, due := retransmit(sb, secondNano+191*msNano)
	assert.True(t, due)
	assert.Equal(t, offsets[1], offset)
	assert.True(t, cause.timeout)

	// The retransmit waits twice the RTO from when it went out, whatever is
	// acknowledged meanwhile
	acked(sb, offsets[2], secondNano+380*msNano)
	_, due = retransmit(sb, secondNano+390*msNano)
	assert.False(t, due)
	offset, due = retransmit(sb, secondNano+392*msNano)
	assert.True(t, due, "an ACK for another packet does not restart a retransmit's timer")
	assert.Equal(t, offsets[1], offset)

	// Overtaken: the ACK was for a packet sent after it, so its own is
	// overdue by its own clock
	sb, offsets = send(3)
	acked(sb, offsets[1], secondNano+90*msNano)
	_, due = retransmit(sb, secondNano+100*msNano)
	assert.False(t, due)
	offset, due = retransmit(sb, secondNano+101*msNano)
	assert.True(t, due, "a later packet was acknowledged: timed from when it was sent")
	assert.Equal(t, offsets[0], offset)

	// The last packet sent: nothing can overtake it, and nothing but its
	// own timer shows that it is lost
	sb, offsets = send(2)
	acked(sb, offsets[0], secondNano+90*msNano)
	_, due = retransmit(sb, secondNano+101*msNano)
	assert.False(t, due)
	offset, due = retransmit(sb, secondNano+102*msNano)
	assert.True(t, due, "the tail is timed from when it was sent")
	assert.Equal(t, offsets[1], offset)
}

// The ACKs that overtake a packet may all be for another stream. It is timed
// by itself all the same: or what a quiet stream has lost would wait for as
// long as a busy one keeps ACKs coming.
func TestSendBuffer_ReadyToRetransmit_OvertakenOnAnotherStream(t *testing.T) {
	const rto = 100 * msNano
	sb := newSendBuffer(1000)

	// Stream 1 sends two packets, and both are lost
	sb.queueData(1, make([]byte, 8))
	for i := range 2 {
		d, offset, _ := sendNext(sb, 1, nil, dataOverhead+4, true)
		markSent(sb, 1, offset, uint16(len(d)), 60, secondNano+uint64(i)*msNano, ackState{})
	}

	// Stream 2 sends every 10ms, and each packet is acknowledged after 50ms
	sb.queueData(2, make([]byte, 4*40))
	for i := range uint64(40) {
		now := secondNano + (10+i*10)*msNano
		if i == 5 {
			d, _, _, _, _ := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: rto}, now)
			assert.Nil(t, d, "60ms after it went out, and nothing sent after it acknowledged yet")
		}
		d, offset, _ := sendNext(sb, 2, nil, dataOverhead+4, true)
		markSent(sb, 2, offset, uint16(len(d)), 60, now, ackState{})
		if i >= 5 {
			sb.acknowledgeRange(&ack{streamId: 2, offset: (i - 5) * 4, len: 4}, 0, 0, 0, now)
		}
	}

	d, offset, _, _, _ := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: rto}, secondNano+410*msNano)
	assert.NotNil(t, d, "overtaken by the packets of stream 2, however fresh the last ACK")
	assert.Equal(t, uint64(0), offset)
}

// The time threshold: an original overtaken by a later one that was ACKed is
// lost a round trip and the reorder window after it went out, whatever came
// after it. It is no timeout, and the next due time is reported.
func TestSendBuffer_TimeThreshold(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, make([]byte, 12))
	var offsets []uint64
	for i := range 3 {
		d, offset, _ := sendNext(sb, 1, nil, dataOverhead+4, true)
		markSent(sb, 1, offset, uint16(len(d)), 60, secondNano+uint64(i)*msNano, ackState{})
		offsets = append(offsets, offset)
	}
	const lossDelay = 30 * msNano
	// Packet 2 is ACKed; 0 and 1 are overtaken, by one packet only
	sb.acknowledgeRange(&ack{streamId: 1, offset: offsets[2], len: 4}, 0, 5*msNano, 0, secondNano+22*msNano)

	r, _ := sb.readyToRetransmit(1, nil, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 200 * msNano, lossDelayNano: lossDelay}, secondNano+29*msNano)
	assert.Nil(t, r.pkt)
	assert.Equal(t, uint64(secondNano+30*msNano), r.dueNano, "due when the threshold runs out")

	d, offset, _, cause, _ := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 200 * msNano, lossDelayNano: lossDelay}, secondNano+30*msNano)
	assert.NotNil(t, d)
	assert.Equal(t, offsets[0], offset)
	assert.Equal(t, retxCause{lossSentNano: secondNano}, cause, "a loss, not a timeout")

	// Without the threshold the RTO decides
	r, _ = sb.readyToRetransmit(1, nil, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 200 * msNano}, secondNano+31*msNano)
	assert.Nil(t, r.pkt)
	assert.Equal(t, uint64(secondNano+msNano+200*msNano+1), r.dueNano)
}

// While data waits to be sent the count decides: the threshold is for the
// end of a transfer
func TestSendBuffer_TimeThreshold_OnlyAtTheEnd(t *testing.T) {
	sb := newSendBuffer(1000)
	sb.queueData(1, make([]byte, 16))
	var offsets []uint64
	for i := range 3 {
		d, offset, _ := sendNext(sb, 1, nil, dataOverhead+4, true)
		markSent(sb, 1, offset, uint16(len(d)), 60, secondNano+uint64(i)*msNano, ackState{})
		offsets = append(offsets, offset)
	}
	const lossDelay = 30 * msNano
	sb.acknowledgeRange(&ack{streamId: 1, offset: offsets[2], len: 4}, 0, 5*msNano, 0, secondNano+22*msNano)

	r, _ := sb.readyToRetransmit(1, nil, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 200 * msNano, lossDelayNano: lossDelay}, secondNano+30*msNano)
	assert.Nil(t, r.pkt, "4 bytes wait to be sent")
	assert.Equal(t, uint64(secondNano+200*msNano+1), r.dueNano, "the RTO decides")

	d, offset, _ := sendNext(sb, 1, nil, dataOverhead+4, true)
	markSent(sb, 1, offset, uint16(len(d)), 60, secondNano+30*msNano, ackState{})
	d, offset, _, cause, _ := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 200 * msNano, lossDelayNano: lossDelay}, secondNano+30*msNano)
	assert.NotNil(t, d)
	assert.Equal(t, offsets[0], offset)
	assert.Equal(t, retxCause{lossSentNano: secondNano}, cause)
}

// A retransmit's ACK that comes a minimum round trip after it overtakes what
// went out before it, a retransmit as well; one that comes sooner may answer
// the first send, and so may one for a retransmit that a timeout sent: the
// first send may only be late
func TestSendBuffer_TimeThreshold_RetransmitOvertakes(t *testing.T) {
	const lossDelay, rttMin = 30 * msNano, 20 * msNano
	// Packets 0 and 1 go out again, 0 before 1: for a loss, when packet 2
	// overtook them, or for a timeout
	setup := func(forLoss bool) (*sender, []uint64) {
		sb := newSendBuffer(1000)
		sb.queueData(1, make([]byte, 12))
		var offsets []uint64
		for range 3 {
			d, offset, _ := sendNext(sb, 1, nil, dataOverhead+4, true)
			markSent(sb, 1, offset, uint16(len(d)), 60, secondNano, ackState{})
			offsets = append(offsets, offset)
		}
		now, lossDelay := uint64(secondNano+300*msNano), uint64(0)
		if forLoss {
			now, lossDelay = secondNano+30*msNano, 30*msNano
		}
		sb.acknowledgeRange(&ack{streamId: 1, offset: offsets[2], len: 4}, 0, 5*msNano, rttMin, secondNano+20*msNano)
		for i := range 2 {
			d, _, _, _, _ := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 200 * msNano, lossDelayNano: lossDelay}, now)
			assert.NotNil(t, d)
			markSent(sb, 1, offsets[i], 4, 60, now+uint64(i)*msNano, ackState{})
		}
		return sb, offsets
	}

	// 1's retransmit is ACKed 25ms after it went out: 0's retransmit, sent
	// before it, is lost once the threshold runs out, and not as a timeout
	sb, offsets := setup(true)
	sb.acknowledgeRange(&ack{streamId: 1, offset: offsets[1], len: 4}, 0, 5*msNano, rttMin, secondNano+56*msNano)
	d, offset, _, cause, _ := resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 200 * msNano, lossDelayNano: lossDelay}, secondNano+60*msNano)
	assert.NotNil(t, d)
	assert.Equal(t, offsets[0], offset)
	assert.Equal(t, retxCause{}, cause, "no timeout, and a retransmit lost again is no new evidence")

	// ACKed 10ms after: it may be the first send's, and 0 waits
	sb, offsets = setup(true)
	sb.acknowledgeRange(&ack{streamId: 1, offset: offsets[1], len: 4}, 0, 5*msNano, rttMin, secondNano+41*msNano)
	d, _, _, _, _ = resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 200 * msNano, lossDelayNano: lossDelay}, secondNano+60*msNano)
	assert.Nil(t, d)

	// Sent again for a timeout: the first send may be in a queue, and its
	// ACK may come any time
	sb, offsets = setup(false)
	sb.acknowledgeRange(&ack{streamId: 1, offset: offsets[1], len: 4}, 0, 5*msNano, rttMin, secondNano+326*msNano)
	d, _, _, _, _ = resend(sb, 1, retxLimits{mtu: 1000, probeMtu: 1000, rtoNano: 200 * msNano, lossDelayNano: lossDelay}, secondNano+340*msNano)
	assert.Nil(t, d)
}

// While the peer's window is closed, a hole above the lowest one goes out if
// it fits in the free space the peer reported (less what was retransmitted
// into it since): only the lowest would repair one hole per round trip.
func TestSendBuffer_Retransmit_WindowClosedBudget(t *testing.T) {
	sb := newSendBuffer(10000)
	sb.queueData(1, make([]byte, 40))
	mtu10 := calcDataOverhead(nil, 0) + 10
	for i := range 4 {
		_, off, _ := sendNext(sb, 1, nil, mtu10, true)
		markSent(sb, 1, off, 10, 60, uint64(i+1)*1000, ackState{})
	}
	sb.acknowledgeRange(&ack{streamId: 1, offset: 0, len: 10}, 0, 0, 0, 0)
	now := uint64(10 * secondNano)

	d, off, _, _, err := resend(sb, 1, retxLimits{mtu: mtu10, probeMtu: mtu10, rtoNano: 1000, windowClosed: true, closedBudget: 10}, now)
	assert.NoError(t, err)
	assert.Len(t, d, 10)
	assert.Equal(t, uint64(10), off, "the lowest first")
	d, off, _, _, err = resend(sb, 1, retxLimits{mtu: mtu10, probeMtu: mtu10, rtoNano: 1000, windowClosed: true, closedBudget: 10}, now)
	assert.NoError(t, err)
	assert.Len(t, d, 10)
	assert.Equal(t, uint64(20), off, "20 fits in the budget")
	d, _, _, _, err = resend(sb, 1, retxLimits{mtu: mtu10, probeMtu: mtu10, rtoNano: 1000, windowClosed: true, closedBudget: 9}, now)
	assert.NoError(t, err)
	assert.Nil(t, d, "30 does not fit in 9 bytes")
}

// =============================================================================
// THE TWO LISTS OF PACKETS IN FLIGHT
// =============================================================================

// A packet sent again for the fifth time goes behind the others of the last
// generation, but its data is still the lowest that is missing
func TestSendBuffer_LowestInFlight_LastGeneration(t *testing.T) {
	sb := newSendBuffer(1 << 20)
	sb.lastAckNano = 1 // the peer has answered before: no giving up
	sb.queueData(0, make([]byte, 2000))
	now := uint64(secondNano)
	for range 2 {
		_, offset, _ := sendNext(sb, 0, nil, 1040, true)
		markSent(sb, 0, offset, 1000, 1000, now, ackState{})
		now += msNano
	}
	for i := range 20 {
		now += 20 * secondNano
		_, offset, _, _, err := resend(sb, 0, retxLimits{mtu: 1040, probeMtu: 1040, rtoNano: 100 * msNano}, now)
		assert.NoError(t, err)
		markSent(sb, 0, offset, 1000, 1000, now, ackState{})
		assert.Equal(t, uint64(0), sb.streams[0].lowestInFlightOffset(), "nothing is acknowledged after %d retransmits", i+1)
	}
	sb.acknowledgeRange(&ack{offset: 1000, len: 1000}, 0, 0, 0, now)
	assert.Equal(t, uint64(0), sb.streams[0].lowestInFlightOffset(), "the first packet is still missing")
	sb.acknowledgeRange(&ack{offset: 0, len: 1000}, 0, 0, 0, now)
	assert.Equal(t, uint64(2000), sb.streams[0].lowestInFlightOffset())
}

// checkInFlight: the two lists hold the same packets, each in its order
func checkInFlight(t *testing.T, sb *sender) {
	t.Helper()
	size := 0
	for id, stream := range sb.streams {
		size += len(stream.queuedData)
		n := 0
		for g, m := range stream.inFlight {
			last := uint64(0)
			for k, p, ok := m.first(); ok; k, p, ok = m.next(k) {
				n++
				size += len(p.data)
				same, _ := stream.byOffset.get(k)
				if same != p || p.generation() != g || len(p.data) != int(uint16(k)) {
					t.Fatalf("stream %d, generation %d: packet %d is not the same in both lists", id, g, k.offset())
				}
				if p.sentTimeNano != 0 { // 0: refused by the socket
					if p.sentTimeNano < last {
						t.Fatalf("stream %d, generation %d is not in send order", id, g)
					}
					last = p.sentTimeNano
				}
			}
		}
		if n != stream.byOffset.size() {
			t.Fatalf("stream %d: %d packets in send order, %d in offset order", id, n, stream.byOffset.size())
		}
		end := uint64(0)
		for k, _, ok := stream.byOffset.first(); ok; k, _, ok = stream.byOffset.next(k) {
			if k.offset() < end {
				t.Fatalf("stream %d is not in offset order at %d", id, k.offset())
			}
			end = k.offset() + uint64(uint16(k))
		}
	}
	if size != sb.size {
		t.Fatalf("size is %d, but the packets and the queue have %d", sb.size, size)
	}
}

// Whatever happens to packets, in any order, the two lists stay in step, and
// the walks that stop early find what a walk over every packet finds
func TestSendBuffer_InFlight_Random(t *testing.T) {
	lost, retired, splits, refused, repeated := 0, 0, 0, 0, 0
	for seed := range uint64(150) {
		r := rand.New(rand.NewPCG(seed, 7))
		sb := newSendBuffer(1 << 20)
		sb.lastAckNano = 1
		now, window := uint64(secondNano), uint64(r.IntN(30_000))
		var old []packetKey // acknowledged before
		for range 300 {
			now += uint64(1 + r.IntN(3000))
			id := uint32(r.IntN(2))
			switch op := r.IntN(100); {
			case op < 50: // send
				if r.IntN(20) == 0 {
					sb.queuePing(id)
				}
				sb.queueData(id, make([]byte, 1+r.IntN(1000)))
				pkt := sb.readyToSend(id, nil, 1040, r.IntN(8) > 0)
				if pkt == nil {
					continue
				}
				sb.markSent(pkt, len(pkt.data)+40, now, ackState{})
				if r.IntN(25) == 0 { // the kernel refused its size
					pkt.sentTimeNano, pkt.mtuProbe = 0, true
					refused++
				}
			case op < 65: // send again, now and then in smaller packets
				mtu := 1040 - r.IntN(2)*600
				before := 0
				if s := sb.streams[id]; s != nil {
					before = s.byOffset.size()
				}
				if d, offset, _, _, err := resend(sb, id, retxLimits{mtu: mtu, probeMtu: mtu, rtoNano: 20_000}, now); err == nil && d != nil {
					markSent(sb, id, offset, uint16(len(d)), len(d)+40, now, ackState{})
					splits += sb.streams[id].byOffset.size() - before
				}
			case op < 68:
				sb.drainExpiredBestEffort(id, 20_000, now)
			default: // an ACK, some for a packet that is gone
				stream := sb.streams[id]
				if stream == nil || stream.byOffset.size() == 0 {
					continue
				}
				key, _, _ := stream.byOffset.first()
				for range r.IntN(stream.byOffset.size()) {
					key, _, _ = stream.byOffset.next(key)
				}
				if len(old) > 0 && r.IntN(6) == 0 {
					key = old[r.IntN(len(old))]
					repeated++
				}
				old = append(old, key)
				a := &ack{streamId: id, offset: key.offset(), len: uint16(key), run: uint64(r.IntN(2) * r.IntN(4000))}

				// What a walk over every packet finds: first the run, then,
				// for an original, the older ones that it has overtaken
				wantRetired, wantLost, wantGap := 0, 0, map[*sendPacket]uint8{}
				gone := map[*sendPacket]bool{}
				_, inFlight := stream.byOffset.get(key)
				for k, p, ok := stream.byOffset.first(); ok; k, p, ok = stream.byOffset.next(k) {
					end := k.offset() + uint64(uint16(k))
					if inFlight && a.run > 0 && uint16(k) > 0 && end <= a.offset && k.offset()+a.run >= a.offset {
						gone[p] = true
						wantRetired++
					}
				}
				if pkt, ok := stream.inFlight[0].get(key); ok {
					for sid, s := range sb.streams {
						for k, p, ok := s.inFlight[0].first(); ok; k, p, ok = s.inFlight[0].next(k) {
							if sid == id && k == key || sid != id && p.sentTimeNano >= pkt.sentTimeNano {
								break
							}
							if gone[p] {
								continue
							}
							gap := p.ackGap
							if p.needsReTx && gap < fastRetxThreshold && (gap < fastRetxThreshold-1 || pkt.sentTimeNano >= p.sentTimeNano+window) {
								if gap++; gap == fastRetxThreshold && !p.mtuProbe && p.sentTimeNano > 0 {
									wantLost++
								}
							}
							wantGap[p] = gap
						}
					}
				}

				_, gotLost, gotRetired := sb.acknowledgeRange(a, 0, window, 0, now)
				if gotLost != wantLost || len(gotRetired) != wantRetired {
					t.Fatalf("seed %d: %d lost and %d retired, a full walk finds %d and %d", seed, gotLost, len(gotRetired), wantLost, wantRetired)
				}
				for p, gap := range wantGap {
					if p.ackGap != gap {
						t.Fatalf("seed %d: a packet was overtaken %d times, a full walk finds %d", seed, p.ackGap, gap)
					}
				}
				lost, retired = lost+gotLost, retired+len(gotRetired)
			}
			checkInFlight(t, sb)
		}
	}
	t.Logf("lost %d, retired by a run %d, split %d, refused %d, acknowledged again %d", lost, retired, splits, refused, repeated)
	for _, n := range []int{lost, retired, splits, refused, repeated} {
		assert.Greater(t, n, 50, "the test has to reach every case")
	}
}
