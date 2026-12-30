package qotp

import (
	"math"
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// CONSTRUCTOR TESTS
// =============================================================================

func TestReceiveBuffer_New(t *testing.T) {
	rb := newReceiveBuffer(1000)

	assert.NotNil(t, rb)
	assert.NotNil(t, rb.streams)
	assert.Equal(t, 1000, rb.capacity)
	assert.Equal(t, 0, rb.len)
}

func TestReceiveBuffer_New_ZeroCapacity(t *testing.T) {
	rb := newReceiveBuffer(0)

	assert.NotNil(t, rb)
	assert.Equal(t, 0, rb.capacity)
}

// =============================================================================
// BASIC INSERT AND READ TESTS
// =============================================================================

func TestReceiveBuffer_Insert_SingleSegment(t *testing.T) {
	rb := newReceiveBuffer(1000)

	status := rb.insert(1, 0, []byte("data"), false, 0)

	assert.True(t, status)
}

func TestReceiveBuffer_RemoveOldestInOrder_SingleSegment(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("data"), false, 0)

	data := rb.removeOldestInOrder(1)

	assert.Equal(t, []byte("data"), data)
}

func TestReceiveBuffer_RemoveOldestInOrder_EmptyAfterRead(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("data"), false, 0)
	rb.removeOldestInOrder(1)

	data := rb.removeOldestInOrder(1)

	require.Empty(t, data)
}

func TestReceiveBuffer_RemoveOldestInOrder_NonexistentStream(t *testing.T) {
	rb := newReceiveBuffer(1000)

	data := rb.removeOldestInOrder(999)

	assert.Nil(t, data)
}

// =============================================================================
// DUPLICATE SEGMENT TESTS
// =============================================================================

func TestReceiveBuffer_Insert_DuplicateSegment(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("data"), false, 0)

	status := rb.insert(1, 0, []byte("data"), false, 0)

	assert.True(t, status)
}

func TestReceiveBuffer_Insert_DuplicateDoesNotAffectData(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("data"), false, 0)
	rb.insert(1, 0, []byte("data"), false, 0)

	data := rb.removeOldestInOrder(1)

	assert.Equal(t, []byte("data"), data)
}

func TestReceiveBuffer_Insert_AlreadyDelivered_Complete(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("ABCD"), false, 0)
	rb.removeOldestInOrder(1)

	// Segment completely before delivered data
	status := rb.insert(1, 0, []byte("AB"), false, 0)

	assert.True(t, status)
}

func TestReceiveBuffer_Insert_AlreadyDelivered_Partial(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("ABCD"), false, 0)
	rb.removeOldestInOrder(1)

	// Segment partially overlaps delivered data
	status := rb.insert(1, 2, []byte("CD"), false, 0)

	assert.True(t, status)
}

func TestReceiveBuffer_Insert_AfterDelivered(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("ABCD"), false, 0)
	rb.removeOldestInOrder(1)

	// Insert at next expected offset
	status := rb.insert(1, 4, []byte("EFGH"), false, 0)

	assert.True(t, status)
}

// =============================================================================
// OUT-OF-ORDER AND GAP TESTS
// =============================================================================

func TestReceiveBuffer_Insert_OutOfOrder(t *testing.T) {
	rb := newReceiveBuffer(1000)

	status := rb.insert(1, 10, []byte("later"), false, 0)

	assert.True(t, status)
}

func TestReceiveBuffer_RemoveOldestInOrder_WithGap(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 10, []byte("later"), false, 0)
	rb.insert(1, 0, []byte("early"), false, 0)

	// Should get early segment first
	data := rb.removeOldestInOrder(1)
	assert.Equal(t, []byte("early"), data)

	// Gap remains - cannot read out-of-order segment
	data = rb.removeOldestInOrder(1)
	assert.Nil(t, data)
}

func TestReceiveBuffer_RemoveOldestInOrder_GapFilled(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 10, []byte("later"), false, 0)
	rb.insert(1, 0, []byte("early"), false, 0)
	rb.removeOldestInOrder(1)

	// Fill the gap
	rb.insert(1, 5, []byte("middl"), false, 0)

	// Now get ALL contiguous data in one call
	data := rb.removeOldestInOrder(1)
	assert.Equal(t, []byte("middllater"), data)
}

// =============================================================================
// MULTIPLE STREAM TESTS
// =============================================================================

func TestReceiveBuffer_Insert_MultipleStreams(t *testing.T) {
	rb := newReceiveBuffer(1000)

	status1 := rb.insert(1, 0, []byte("stream1-first"), false, 0)
	status2 := rb.insert(2, 0, []byte("stream2-first"), false, 0)

	assert.True(t, status1)
	assert.True(t, status2)
}

func TestReceiveBuffer_RemoveOldestInOrder_MultipleStreams(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("stream1-first"), false, 0)
	rb.insert(2, 0, []byte("stream2-first"), false, 0)
	rb.insert(1, 13, []byte("stream1-second"), false, 0)

	// Read from stream 1 - gets ALL contiguous data
	data1 := rb.removeOldestInOrder(1)
	assert.Equal(t, []byte("stream1-firststream1-second"), data1)

	// Read from stream 2
	data2 := rb.removeOldestInOrder(2)
	assert.Equal(t, []byte("stream2-first"), data2)
}

// =============================================================================
// BUFFER CAPACITY TESTS
// =============================================================================

func TestReceiveBuffer_Insert_BufferFull(t *testing.T) {
	rb := newReceiveBuffer(4)
	rb.insert(1, 0, []byte("data"), false, 0)

	status := rb.insert(1, 4, []byte("more"), false, 0)

	assert.False(t, status)
	assert.Equal(t, 4, rb.len)
}

func TestReceiveBuffer_Insert_AfterReadFreesSpace(t *testing.T) {
	rb := newReceiveBuffer(4)
	rb.insert(1, 0, []byte("data"), false, 0)
	rb.removeOldestInOrder(1)

	status := rb.insert(1, 4, []byte("more"), false, 0)

	assert.True(t, status)
}

func TestReceiveBuffer_Insert_ExactCapacity(t *testing.T) {
	rb := newReceiveBuffer(8)

	status := rb.insert(1, 0, []byte("12345678"), false, 0)

	assert.True(t, status)
	assert.Equal(t, 8, rb.len)
}

// =============================================================================
// OVERLAP TESTS
// =============================================================================

// Overlapping segments are stored as they arrive and reconciled on delivery.
func TestReceiveBuffer_Overlap_PreviousSegment(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("ABCDE"), false, 0)
	assert.True(t, rb.insert(1, 3, []byte("DEFGH"), false, 0))

	assert.Equal(t, []byte("ABCDEFGH"), rb.removeOldestInOrder(1))
	assert.Equal(t, 0, rb.len)
}

func TestReceiveBuffer_Overlap_NextSegment(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 5, []byte("FGHI"), false, 0)
	assert.True(t, rb.insert(1, 0, []byte("ABCDEFG"), false, 0))

	assert.Equal(t, []byte("ABCDEFGHI"), rb.removeOldestInOrder(1))
	assert.Equal(t, 0, rb.len)
}

func TestReceiveBuffer_Overlap_CoversBothNeighbours(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("12345"), false, 0)
	rb.insert(1, 15, []byte("WXYZ"), false, 0)
	assert.True(t, rb.insert(1, 2, []byte("345ABCDEFGHIJWXYZUV"), false, 0))

	assert.Equal(t, []byte("12345ABCDEFGHIJWXYZUV"), rb.removeOldestInOrder(1))
	assert.Equal(t, 0, rb.len)
}

func TestReceiveBuffer_Overlap_CompletelyCovered(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 100, []byte("ABCDEFGH"), false, 0)
	rb.insert(1, 102, []byte("CD"), false, 0)

	// Both are stored; delivery yields each byte once
	rb.streams[1].nextInOrder = 100
	assert.Equal(t, []byte("ABCDEFGH"), rb.removeOldestInOrder(1))
}

// =============================================================================
// EXACT OFFSET REPLACEMENT TESTS
// =============================================================================

func TestReceiveBuffer_Insert_ExactOffset_LargerReplaces(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 100, []byte("ABCD"), false, 0)

	status := rb.insert(1, 100, []byte("ABCDEFGH"), false, 0)

	assert.True(t, status)

	stream := rb.streams[1]
	rcvValue, exists := stream.segments.get(100)
	assert.True(t, exists)
	assert.Equal(t, []byte("ABCDEFGH"), rcvValue.data)
}

func TestReceiveBuffer_Insert_ExactOffset_SmallerIsDuplicate(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 100, []byte("ABCDEFGH"), false, 0)

	status := rb.insert(1, 100, []byte("ABCD"), false, 0)

	assert.True(t, status)
}

func TestReceiveBuffer_Insert_ExactOffset_SameSizeIsDuplicate(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 100, []byte("ABCD"), false, 0)

	status := rb.insert(1, 100, []byte("ABCD"), false, 0)

	assert.True(t, status)
}

// =============================================================================
// SIZE ACCOUNTING TESTS
// =============================================================================

func TestReceiveBuffer_Size_AfterInsert(t *testing.T) {
	rb := newReceiveBuffer(1000)

	rb.insert(1, 0, []byte("ABCDE"), false, 0)

	assert.Equal(t, 5, rb.len)
}

func TestReceiveBuffer_Size_OverlappingCountsStored(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("ABCDE"), false, 0)

	rb.insert(1, 2, []byte("CDEFG"), false, 0)

	assert.Equal(t, 10, rb.len) // overlaps are resolved on delivery
}

func TestReceiveBuffer_Size_AfterRead(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("ABCDE"), false, 0)
	rb.insert(1, 2, []byte("CDEFG"), false, 0)

	data := rb.removeOldestInOrder(1)

	assert.Equal(t, []byte("ABCDEFG"), data)
	assert.Equal(t, 0, rb.len)
}

// =============================================================================
// CLOSE TESTS
// =============================================================================

func TestReceiveBuffer_Close_Basic(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("ABCD"), false, 0)

	rb.close(1, 10, 0)

	stream := rb.streams[1]
	assert.NotNil(t, stream.closeAtOffset)
	assert.Equal(t, uint64(10), *stream.closeAtOffset)
}

func TestReceiveBuffer_Close_Idempotent(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.close(1, 10, 0)

	rb.close(1, 20, 0)

	assert.Equal(t, uint64(10), *rb.streams[1].closeAtOffset)
}

func TestReceiveBuffer_Close_CreatesStream(t *testing.T) {
	rb := newReceiveBuffer(1000)

	rb.close(1, 10, 0)

	assert.NotNil(t, rb.streams[1])
}

func TestReceiveBuffer_Insert_BeforeCloseOffset(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.close(1, 10, 0)

	status := rb.insert(1, 0, []byte("ABCD"), false, 0)

	assert.True(t, status)
}

func TestReceiveBuffer_Insert_AtCloseOffset(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.close(1, 10, 0)

	status := rb.insert(1, 10, []byte("XXXX"), false, 0)

	assert.True(t, status)
}

func TestReceiveBuffer_Insert_AfterCloseOffset(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.close(1, 10, 0)

	status := rb.insert(1, 15, []byte("XXXX"), false, 0)

	assert.True(t, status)
}

func TestReceiveBuffer_Insert_AfterClose_StillAcked(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.close(1, 10, 0)
	rb.insert(1, 0, []byte("ABCD"), false, 0)

	rb.insert(1, 10, []byte("XXXX"), false, 0)

	// First ack is from Insert at offset 0
	ack := rb.getSndAck()
	assert.NotNil(t, ack)
	assert.Equal(t, uint64(0), ack.offset)
	assert.Equal(t, uint16(4), ack.len)

	// Second ack is from Insert at offset 10 (dropped but still ACKed)
	ack = rb.getSndAck()
	assert.NotNil(t, ack)
	assert.Equal(t, uint64(10), ack.offset)
	assert.Equal(t, uint16(4), ack.len)
}

// =============================================================================
// ISREADYTOCLOSE TESTS
// =============================================================================

func TestReceiveBuffer_IsReadyToClose_NoStream(t *testing.T) {
	rb := newReceiveBuffer(1000)

	assert.False(t, rb.isReadyToClose(1))
}

func TestReceiveBuffer_IsReadyToClose_NoCloseSet(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("data"), false, 0)

	assert.False(t, rb.isReadyToClose(1))
}

func TestReceiveBuffer_IsReadyToClose_NotYetReached(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("ABCD"), false, 0)
	rb.close(1, 10, 0)

	assert.False(t, rb.isReadyToClose(1))
}

func TestReceiveBuffer_IsReadyToClose_ReachedAfterRead(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("ABCD"), false, 0)
	rb.close(1, 4, 0)
	rb.removeOldestInOrder(1)

	assert.True(t, rb.isReadyToClose(1))
}

func TestReceiveBuffer_IsReadyToClose_ExactlyAtOffset(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("ABCDEFGHIJ"), false, 0)
	rb.close(1, 10, 0)
	rb.removeOldestInOrder(1)

	assert.True(t, rb.isReadyToClose(1))
}

// =============================================================================
// GETOFFSETCLOSEDAT TESTS
// =============================================================================

// getOffsetClosedAt is a test helper exposing the close offset of a stream.
func (rb *receiver) getOffsetClosedAt(streamID uint32) *uint64 {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if s := rb.streams[streamID]; s != nil {
		return s.closeAtOffset
	}
	return nil
}

func TestReceiveBuffer_GetOffsetClosedAt_NoStream(t *testing.T) {
	rb := newReceiveBuffer(1000)

	result := rb.getOffsetClosedAt(1)

	assert.Nil(t, result)
}

func TestReceiveBuffer_GetOffsetClosedAt_NotClosed(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("data"), false, 0)

	result := rb.getOffsetClosedAt(1)

	assert.Nil(t, result)
}

func TestReceiveBuffer_GetOffsetClosedAt_Closed(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.close(1, 100, 0)

	result := rb.getOffsetClosedAt(1)

	require.NotNil(t, result)
	assert.Equal(t, uint64(100), *result)
}

// =============================================================================
// REMOVESTREAM TESTS
// =============================================================================

func TestReceiveBuffer_RemoveStream(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("data"), false, 0)

	rb.removeStream(1)

	assert.Nil(t, rb.streams[1])
	assert.True(t, rb.isFinished(1))
}

func TestReceiveBuffer_RemoveStream_NonexistentIsOk(t *testing.T) {
	rb := newReceiveBuffer(1000)

	rb.removeStream(999)

	assert.True(t, rb.isFinished(999))
}

// =============================================================================
// ISFINISHED TESTS
// =============================================================================

// Each finished stream is remembered for good, in any order they finish and
// with any IDs, and those that count up take no memory
func TestReceiveBuffer_FinishedStreams(t *testing.T) {
	rb := newReceiveBuffer(1000)
	const count = 10_000
	open := uint32(5000)
	for _, id := range rand.Perm(count) {
		if uint32(id) != open {
			rb.removeStream(uint32(id))
		}
	}
	rb.removeStream(math.MaxUint32)

	for id := range uint32(count) {
		assert.Equal(t, id != open, rb.isFinished(id), "stream %d", id)
	}
	assert.False(t, rb.isFinished(count+32))
	assert.False(t, rb.isFinished(math.MaxUint32-1))
	assert.True(t, rb.isFinished(math.MaxUint32))

	rb.removeStream(open)
	assert.True(t, rb.isFinished(open))
	assert.LessOrEqual(t, len(rb.finished), 2, "the last IDs, and the one far off")
}

func TestReceiveBuffer_IsFinished_NotFinished(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("data"), false, 0)

	assert.False(t, rb.isFinished(1))
}

func TestReceiveBuffer_IsFinished_AfterRemove(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("data"), false, 0)
	rb.removeStream(1)

	assert.True(t, rb.isFinished(1))
}

func TestReceiveBuffer_IsFinished_NeverExisted(t *testing.T) {
	rb := newReceiveBuffer(1000)

	assert.False(t, rb.isFinished(999))
}

// =============================================================================
// ACK MANAGEMENT TESTS
// =============================================================================

func TestReceiveBuffer_QueueAck(t *testing.T) {
	rb := newReceiveBuffer(1000)

	rb.queueAck(1, 100, 50, false)

	ack := rb.getSndAck()
	assert.NotNil(t, ack)
	assert.Equal(t, uint32(1), ack.streamId)
	assert.Equal(t, uint64(100), ack.offset)
	assert.Equal(t, uint16(50), ack.len)
}

func TestReceiveBuffer_GetSndAck_Empty(t *testing.T) {
	rb := newReceiveBuffer(1000)

	ack := rb.getSndAck()

	assert.Nil(t, ack)
}

func TestReceiveBuffer_GetSndAck_FIFO(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.queueAck(1, 100, 10, false)
	rb.queueAck(2, 200, 20, false)

	ack1 := rb.getSndAck()
	ack2 := rb.getSndAck()

	assert.Equal(t, uint32(1), ack1.streamId)
	assert.Equal(t, uint32(2), ack2.streamId)
}

func TestReceiveBuffer_HasPendingAcks_Empty(t *testing.T) {
	rb := newReceiveBuffer(1000)

	assert.False(t, rb.hasPendingAcks())
}

func TestReceiveBuffer_HasPendingAcks_WithAcks(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("data"), false, 0)

	assert.True(t, rb.hasPendingAcks())
}

// =============================================================================
// INSERT GENERATES ACK TESTS
// =============================================================================

func TestReceiveBuffer_Insert_GeneratesAck(t *testing.T) {
	rb := newReceiveBuffer(1000)

	rb.insert(1, 50, []byte("data"), false, 0)

	ack := rb.getSndAck()
	require.NotNil(t, ack)
	assert.Equal(t, uint32(1), ack.streamId)
	assert.Equal(t, uint64(50), ack.offset)
	assert.Equal(t, uint16(4), ack.len)
}

func TestReceiveBuffer_Insert_Duplicate_StillGeneratesAck(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("data"), false, 0)
	rb.getSndAck() // consume first ack

	rb.insert(1, 0, []byte("data"), false, 0)

	ack := rb.getSndAck()
	require.NotNil(t, ack)
	assert.Equal(t, uint64(0), ack.offset)
}

// =============================================================================
// UNRELIABLE STREAM - GAP SKIP TESTS
// =============================================================================

const testDeadline = uint64(100 * msNano)

func TestReceiveBuffer_GapSkip_AfterDeadline(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.markUnreliable(1)

	// Offset 0-9 lost; data at 10 arrives
	rb.insert(1, 10, []byte("later"), false, 1_000_000_000)
	rb.checkGap(1, 1_000_000_000, testDeadline)
	require.Empty(t, rb.removeOldestInOrder(1), "gap not yet expired")

	rb.checkGap(1, 1_000_000_000+testDeadline+1, testDeadline)

	assert.Equal(t, []byte("later"), rb.removeOldestInOrder(1), "gap skipped, data deliverable")
}

func TestReceiveBuffer_GapSkip_NotBeforeDeadline(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.markUnreliable(1)

	rb.insert(1, 10, []byte("later"), false, 1_000_000_000)
	rb.checkGap(1, 1_000_000_000, testDeadline)
	rb.checkGap(1, 1_000_000_000+testDeadline/2, testDeadline)

	require.Empty(t, rb.removeOldestInOrder(1), "gap within deadline must not be skipped")
}

func TestReceiveBuffer_GapSkip_ReliableNeverSkips(t *testing.T) {
	rb := newReceiveBuffer(1000)

	rb.insert(1, 10, []byte("later"), false, 1_000_000_000)
	rb.checkGap(1, 1_000_000_000, testDeadline)
	rb.checkGap(1, 5_000_000_000, testDeadline)

	require.Empty(t, rb.removeOldestInOrder(1), "reliable stream waits for retransmission")
}

func TestReceiveBuffer_GapSkip_FilledNaturally(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.markUnreliable(1)

	rb.insert(1, 5, []byte("later"), false, 1_000_000_000)
	rb.checkGap(1, 1_000_000_000, testDeadline)
	// Reordered data arrives in time
	rb.insert(1, 0, []byte("early"), false, 1_000_000_500)
	rb.checkGap(1, 1_000_000_500, testDeadline)

	assert.Equal(t, []byte("earlylater"), rb.removeOldestInOrder(1))
	rb.insert(1, 20, []byte("next"), false, 2_000_000_000)
	rb.checkGap(1, 2_000_000_000, testDeadline)
	require.Empty(t, rb.removeOldestInOrder(1), "new gap starts a fresh deadline")
}

// Every gap is as old as the data behind it: two gaps of the same age are
// skipped at the same time, not one timeout after the other
func TestReceiveBuffer_GapSkip_GapsAgeTogether(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.markUnreliable(1)
	rb.insert(1, 10, []byte("one,"), false, 1000)
	rb.insert(1, 20, []byte("two"), false, 2000)

	assert.Equal(t, uint64(0), rb.checkGap(1, 2000+testDeadline, testDeadline))
	assert.Equal(t, []byte("one,"), rb.removeOldestInOrder(1))
	assert.Equal(t, uint64(0), rb.checkGap(1, 2000+testDeadline, testDeadline))
	assert.Equal(t, []byte("two"), rb.removeOldestInOrder(1))
}

// Data that comes late and fills only the end of a gap does not make the
// rest of it any younger
func TestReceiveBuffer_GapSkip_LateDataKeepsAge(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.markUnreliable(1)
	rb.insert(1, 10, []byte("two"), false, 1000)
	rb.insert(1, 5, []byte("late,"), false, 1000+testDeadline/2)

	assert.Equal(t, testDeadline/2, rb.checkGap(1, 1000+testDeadline/2, testDeadline))
	assert.Equal(t, uint64(0), rb.checkGap(1, 1000+testDeadline, testDeadline))
	assert.Equal(t, []byte("late,two"), rb.removeOldestInOrder(1))
}

func TestReceiveBuffer_GapSkip_CloseBehindGap(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.markUnreliable(1)

	// Tail of the stream (0-9) lost, FIN at offset 10, nothing buffered
	rb.close(1, 10, 1_000_000_000)
	rb.checkGap(1, 1_000_000_000, testDeadline)
	assert.False(t, rb.isReadyToClose(1))

	rb.checkGap(1, 1_000_000_000+testDeadline+1, testDeadline)

	assert.True(t, rb.isReadyToClose(1), "stream must close despite lost tail")
}

func TestReceiveBuffer_LateArrival_Dropped(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.markUnreliable(1)

	rb.insert(1, 10, []byte("later"), false, 0)
	rb.checkGap(1, 1_000_000_000, testDeadline)
	rb.checkGap(1, 1_000_000_000+testDeadline+1, testDeadline) // skips [0,10)

	// The lost packet finally arrives - too late
	status := rb.insert(1, 0, []byte("0123456789"), false, 0)

	assert.True(t, status)
	assert.Equal(t, []byte("later"), rb.removeOldestInOrder(1), "too late: not delivered")
}

// =============================================================================
// STRADDLING SEGMENT TESTS (prefix below nextInOrder must be trimmed)
// =============================================================================

func TestReceiveBuffer_Insert_StraddlesSkippedBoundary(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.markUnreliable(1)

	// Data at 10 arrives, gap [0,10) expires and is skipped
	rb.insert(1, 10, []byte("world"), false, 0)
	rb.checkGap(1, 1_000_000_000, testDeadline)
	rb.checkGap(1, 1_000_000_000+testDeadline+1, testDeadline)

	// The lost packet arrives late, straddling the skipped boundary [8,12)
	rb.insert(1, 8, []byte("XXwo"), false, 0)

	// Delivery must not be blocked by a segment stored below nextInOrder
	assert.Equal(t, []byte("world"), rb.removeOldestInOrder(1))
}

func TestReceiveBuffer_Insert_StraddlesDelivered_Trimmed(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("ABCD"), false, 0)
	rb.removeOldestInOrder(1) // nextInOrder = 4

	// Segment [2,6): prefix [2,4) already delivered, suffix [4,6) is new
	status := rb.insert(1, 2, []byte("CDEF"), false, 0)

	assert.True(t, status)
	assert.Equal(t, []byte("EF"), rb.removeOldestInOrder(1))
}

// =============================================================================
// FULL-BUFFER IN-ORDER ACCEPTANCE (reassembly deadlock avoidance)
// =============================================================================

func TestReceiveBuffer_Insert_InOrderAcceptedWhenFull(t *testing.T) {
	rb := newReceiveBuffer(10)

	// Fill the buffer with an out-of-order segment (gap at [0,5))
	rb.insert(1, 5, []byte("ABCDEFGHIJ"), false, 0) // 10 bytes at offset 5, buffer now full
	assert.Equal(t, 10, rb.len)

	// The in-order gap-filler must be accepted despite the buffer being full,
	// otherwise the stream deadlocks
	status := rb.insert(1, 0, []byte("12345"), false, 0)
	assert.True(t, status)

	// It advances delivery, and reading drains everything
	assert.Equal(t, []byte("12345ABCDEFGHIJ"), rb.removeOldestInOrder(1))
}

func TestReceiveBuffer_Insert_OutOfOrderRejectedWhenFull(t *testing.T) {
	rb := newReceiveBuffer(10)
	rb.insert(1, 5, []byte("ABCDEFGHIJ"), false, 0) // full

	// A further out-of-order segment is still rejected
	status := rb.insert(1, 20, []byte("XX"), false, 0)
	assert.False(t, status)
}

// =============================================================================
// RECEIVED-ON-ARRIVAL COUNTER TESTS
// =============================================================================

func TestReceiveBuffer_BytesReceived_CountsOutOfOrder(t *testing.T) {
	rb := newReceiveBuffer(1000)

	// Out-of-order segment: nothing is deliverable yet, but it did arrive.
	rb.insert(1, 10, []byte("later"), false, 0)
	assert.Equal(t, uint64(5), rb.bytesReceived())
	assert.Nil(t, rb.removeOldestInOrder(1))

	// Filling the gap adds its own bytes, it does not re-count the tail.
	rb.insert(1, 0, []byte("0123456789"), false, 0)
	assert.Equal(t, uint64(15), rb.bytesReceived())
	assert.Equal(t, []byte("0123456789later"), rb.removeOldestInOrder(1))
}

func TestReceiveBuffer_BytesReceived_SurvivesDelivery(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("data"), false, 0)
	rb.removeOldestInOrder(1)

	// Draining to the application must not undo the count.
	assert.Equal(t, uint64(4), rb.bytesReceived())
	assert.Equal(t, 0, rb.len)
}

func TestReceiveBuffer_BytesReceived_IgnoresDuplicates(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("ABCD"), false, 0)
	rb.insert(1, 0, []byte("ABCD"), false, 0)

	assert.Equal(t, uint64(4), rb.bytesReceived())
}

func TestReceiveBuffer_BytesReceived_CountsStoredBytes(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("ABCD"), false, 0)
	rb.insert(1, 2, []byte("CDEF"), false, 0)

	assert.Equal(t, uint64(8), rb.bytesReceived())
	assert.Equal(t, []byte("ABCDEF"), rb.removeOldestInOrder(1))
}

func TestReceiveBuffer_BytesReceived_ExcludesAlreadyDelivered(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("ABCD"), false, 0)
	rb.removeOldestInOrder(1)

	// A retransmit of delivered data is dropped, not counted.
	rb.insert(1, 0, []byte("ABCD"), false, 0)
	assert.Equal(t, uint64(4), rb.bytesReceived())

	// A partial retransmit contributes only the part past nextInOrder.
	rb.insert(1, 2, []byte("CDEF"), false, 0)
	assert.Equal(t, uint64(6), rb.bytesReceived())
}

// Connection-wide, and it outlives the stream it counted -- which is why the
// counter sits on the receiver and not on the per-stream reassembly buffer.
func TestReceiveBuffer_BytesReceived_SpansStreams(t *testing.T) {
	rb := newReceiveBuffer(1000)
	rb.insert(1, 0, []byte("aaa"), false, 0)
	rb.insert(2, 0, []byte("bbbb"), false, 0)
	assert.Equal(t, uint64(7), rb.bytesReceived())

	rb.removeStream(1)
	assert.Equal(t, uint64(7), rb.bytesReceived())
}
