package qotp

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// TEST HELPERS
// =============================================================================

func encodePayload(payload *payloadHeader, data []byte) []byte {
	encoded := encodeProto(payload, data)
	return encoded
}

func mustDecodePayload(t *testing.T, encoded []byte) (*payloadHeader, []byte) {
	decoded, data, err := decodeProto(encoded)
	require.NoError(t, err)
	return decoded, data
}

func roundTrip(t *testing.T, payload *payloadHeader, data []byte) (*payloadHeader, []byte) {
	encoded := encodePayload(payload, data)
	return mustDecodePayload(t, encoded)
}

func assertPayloadEqual(t *testing.T, expected, actual *payloadHeader) {
	assert.Equal(t, expected.streamId, actual.streamId)
	assert.Equal(t, expected.streamOffset, actual.streamOffset)
	assert.Equal(t, expected.isClose, actual.isClose)
	assert.Equal(t, expected.maxPayload, actual.maxPayload)
	assert.Equal(t, expected.unreliable, actual.unreliable)

	if expected.ack == nil {
		assert.Nil(t, actual.ack)
	} else {
		require.NotNil(t, actual.ack)
		assert.Equal(t, expected.ack.streamId, actual.ack.streamId)
		assert.Equal(t, expected.ack.offset, actual.ack.offset)
		assert.Equal(t, expected.ack.len, actual.ack.len)
	}

	// rcvWnd rides the header on every packet, and its encoding is lossy
	{
		expectedDecoded := decodeRcvWindow(encodeRcvWindow(expected.rcvWnd))
		assert.Equal(t, expectedDecoded, actual.rcvWnd)
	}
}

// =============================================================================
// TYPE: DATA WITHOUT ACK
// =============================================================================

func TestProto_DataNoAck_WithData(t *testing.T) {
	original := &payloadHeader{
		streamId:     12345,
		streamOffset: 100,
	}
	originalData := []byte("test data")

	decoded, decodedData := roundTrip(t, original, originalData)

	assertPayloadEqual(t, original, decoded)
	assert.Equal(t, originalData, decodedData)
}

func TestProto_DataNoAck_EmptyData(t *testing.T) {
	original := &payloadHeader{
		streamId:     1,
		streamOffset: 0,
	}

	decoded, decodedData := roundTrip(t, original, []byte{})

	assertPayloadEqual(t, original, decoded)
	assert.Empty(t, decodedData)
}

func TestProto_DataNoAck_ZeroStreamID(t *testing.T) {
	original := &payloadHeader{
		streamId:     0,
		streamOffset: 100,
	}
	originalData := []byte("data")

	decoded, decodedData := roundTrip(t, original, originalData)

	assertPayloadEqual(t, original, decoded)
	assert.Equal(t, originalData, decodedData)
}

func TestProto_DataNoAck_MaxStreamID(t *testing.T) {
	original := &payloadHeader{
		streamId:     0xFFFFFFFF, // every stream ID is an identifier
		streamOffset: 100,
	}
	originalData := []byte("data")

	decoded, decodedData := roundTrip(t, original, originalData)

	assertPayloadEqual(t, original, decoded)
	assert.Equal(t, originalData, decodedData)
}

// =============================================================================
// TYPE: DATA WITH ACK
// =============================================================================

func TestProto_DataWithAck_AndData(t *testing.T) {
	original := &payloadHeader{
		streamId:     1,
		streamOffset: 100,
		ack:          &ack{streamId: 10, offset: 200, len: 300},
	}
	originalData := []byte("payload")

	decoded, decodedData := roundTrip(t, original, originalData)

	assertPayloadEqual(t, original, decoded)
	assert.Equal(t, originalData, decodedData)
}

func TestProto_DataWithAck_EmptyData(t *testing.T) {
	original := &payloadHeader{
		streamId:     1,
		streamOffset: 100,
		ack:          &ack{streamId: 1, offset: 50, len: 0},
	}

	decoded, decodedData := roundTrip(t, original, []byte{})

	assertPayloadEqual(t, original, decoded)
	assert.Empty(t, decodedData)
}

func TestProto_DataWithAck_AckOnly(t *testing.T) {
	original := &payloadHeader{
		ack: &ack{streamId: 10, offset: 200, len: 300},
	}

	decoded, decodedData := roundTrip(t, original, nil)

	assert.NotNil(t, decoded.ack)
	assert.Equal(t, uint32(10), decoded.ack.streamId)
	assert.Nil(t, decodedData)
}

func TestProto_DataWithAck_ZeroLen(t *testing.T) {
	original := &payloadHeader{
		streamId:     1,
		streamOffset: 100,
		ack:          &ack{streamId: 1, offset: 100, len: 0},
	}

	decoded, _ := roundTrip(t, original, []byte{})

	assertPayloadEqual(t, original, decoded)
	assert.Equal(t, uint16(0), decoded.ack.len)
}

func TestProto_DataWithAck_MaxLen(t *testing.T) {
	original := &payloadHeader{
		streamId:     1,
		streamOffset: 100,
		ack:          &ack{streamId: 1, offset: 100, len: 0xFFFF},
	}

	decoded, _ := roundTrip(t, original, []byte{})

	assertPayloadEqual(t, original, decoded)
	assert.Equal(t, uint16(0xFFFF), decoded.ack.len)
}

// =============================================================================
// TYPE: CLOSE WITH ACK
// =============================================================================

func TestProto_CloseWithAck(t *testing.T) {
	original := &payloadHeader{
		isClose:      true,
		streamId:     1,
		streamOffset: 9999,
		ack:          &ack{streamId: 1, offset: 123456, len: 10},
	}
	originalData := []byte("closing")

	decoded, decodedData := roundTrip(t, original, originalData)

	assertPayloadEqual(t, original, decoded)
	assert.Equal(t, originalData, decodedData)
}

func TestProto_CloseWithAck_NoData(t *testing.T) {
	original := &payloadHeader{
		isClose:      true,
		streamId:     1,
		streamOffset: 100,
		ack:          &ack{streamId: 1, offset: 50, len: 10},
	}

	decoded, decodedData := roundTrip(t, original, []byte{})

	assertPayloadEqual(t, original, decoded)
	assert.Empty(t, decodedData)

	// A close has to be acknowledged, and only a packet with a stream header
	// is: so a close always has one, even next to an ACK and with nothing
	// given as data. Its length is then zero.
	enc := encodeProto(original, nil)
	assert.Equal(t, uint8(kindClose|flagAck), enc[0])
	decoded, decodedData, err := decodeProto(enc)
	assert.NoError(t, err)
	assert.True(t, decoded.isClose)
	assert.Equal(t, uint64(100), decoded.streamOffset)
	assert.NotNil(t, decodedData, "a stream header of length zero, not an ACK-only packet")
	assert.Empty(t, decodedData)
}

// =============================================================================
// TYPE: CLOSE WITHOUT ACK
// =============================================================================

func TestProto_CloseNoAck(t *testing.T) {
	original := &payloadHeader{
		isClose:      true,
		streamId:     1,
		streamOffset: 100,
	}

	decoded, _ := roundTrip(t, original, []byte{})

	assertPayloadEqual(t, original, decoded)
}

func TestProto_CloseNoAck_WithData(t *testing.T) {
	original := &payloadHeader{
		isClose:      true,
		streamId:     1,
		streamOffset: 100,
	}
	originalData := []byte("final data")

	decoded, decodedData := roundTrip(t, original, originalData)

	assertPayloadEqual(t, original, decoded)
	assert.Equal(t, originalData, decodedData)
}

// =============================================================================
// NEEDS RETX FLAG TESTS
// =============================================================================

func TestProto_Unreliable_Reliable(t *testing.T) {
	original := &payloadHeader{streamId: 1, streamOffset: 100}
	decoded, _ := roundTrip(t, original, []byte("data"))

	assert.False(t, decoded.unreliable)
	assert.Equal(t, uint32(1), decoded.streamId)
}

func TestProto_Unreliable_BestEffort(t *testing.T) {
	original := &payloadHeader{streamId: 1, streamOffset: 100, unreliable: true}
	decoded, _ := roundTrip(t, original, []byte("data"))

	assert.True(t, decoded.unreliable)
	assert.Equal(t, uint32(1), decoded.streamId, "the marker bit must not leak into the id")
}

func TestProto_Unreliable_AckOnly(t *testing.T) {
	original := &payloadHeader{ack: &ack{streamId: 1, offset: 100, len: 50}}
	decoded, _ := roundTrip(t, original, nil)

	assert.False(t, decoded.unreliable)
}

// =============================================================================
// OFFSET SIZE TESTS (24-bit vs 48-bit)
// =============================================================================

func TestProto_Offset_24BitMax(t *testing.T) {
	original := &payloadHeader{
		streamId:     1,
		streamOffset: 0xFFFFFF,
	}

	decoded, _ := roundTrip(t, original, []byte{})

	assertPayloadEqual(t, original, decoded)
}

func TestProto_Offset_48BitMin(t *testing.T) {
	original := &payloadHeader{
		streamId:     1,
		streamOffset: 0x1000000,
	}

	decoded, _ := roundTrip(t, original, []byte{})

	assertPayloadEqual(t, original, decoded)
}

func TestProto_Offset_48BitWithAck(t *testing.T) {
	original := &payloadHeader{
		streamId:     5,
		streamOffset: 0x1000000,
		ack:          &ack{streamId: 50, offset: 0x1000000, len: 200},
	}

	decoded, _ := roundTrip(t, original, []byte{})

	assertPayloadEqual(t, original, decoded)
}

func TestProto_Offset_MixedData48BitAck24Bit(t *testing.T) {
	// Data needs 48-bit, ACK needs 24-bit - both use 48-bit encoding
	original := &payloadHeader{
		streamId:     1,
		streamOffset: 0x1000000,
		ack:          &ack{streamId: 10, offset: 100, len: 50},
	}

	decoded, _ := roundTrip(t, original, []byte{})

	assertPayloadEqual(t, original, decoded)
}

func TestProto_Offset_MixedAck48BitData24Bit(t *testing.T) {
	// ACK needs 48-bit, Data needs 24-bit - both use 48-bit encoding
	original := &payloadHeader{
		streamId:     1,
		streamOffset: 100,
		ack:          &ack{streamId: 10, offset: 0x1000000, len: 50},
	}

	decoded, _ := roundTrip(t, original, []byte{})

	assertPayloadEqual(t, original, decoded)
}

func TestProto_Offset_MaxValue(t *testing.T) {
	original := &payloadHeader{
		streamId:     1,
		streamOffset: 0xFFFFFFFFFFFF, // max 48-bit
	}

	decoded, _ := roundTrip(t, original, []byte{})

	assertPayloadEqual(t, original, decoded)
}

// =============================================================================
// DECODE ERROR TESTS
// =============================================================================

func TestProto_Decode_EmptyBuffer(t *testing.T) {
	_, _, err := decodeProto([]byte{})
	assert.Error(t, err)
}

func TestProto_Decode_TooSmall_ForAck(t *testing.T) {
	data := make([]byte, 5)
	data[0] = kindAck // an ACK packet, but not enough bytes

	_, _, err := decodeProto(data)
	assert.Error(t, err)
}

func TestProto_Decode_MinimumValidSize_AckOnly(t *testing.T) {
	// ACK only: 2 + 4 + 3 + 2 + 2 + 2 = 15 bytes (24-bit offset)
	original := &payloadHeader{
		ack: &ack{streamId: 1, offset: 100, len: 50},
	}

	decoded, _ := roundTrip(t, original, nil)

	assert.NotNil(t, decoded.ack)
}

// =============================================================================
// RCVWINDOW ENCODING TESTS
// =============================================================================

func TestProto_RcvWindow_Zero(t *testing.T) {
	assert.Equal(t, uint8(0), encodeRcvWindow(0))
	assert.Equal(t, uint64(0), decodeRcvWindow(0))
}

func TestProto_RcvWindow_One(t *testing.T) {
	assert.Equal(t, uint8(1), encodeRcvWindow(1))
	assert.Equal(t, uint64(128), decodeRcvWindow(1))
}

func TestProto_RcvWindow_SmallValues(t *testing.T) {
	assert.Equal(t, uint8(1), encodeRcvWindow(128))
	assert.Equal(t, uint8(1), encodeRcvWindow(255))
	assert.Equal(t, uint8(2), encodeRcvWindow(256))
	assert.Equal(t, uint64(256), decodeRcvWindow(2))
}

func TestProto_RcvWindow_MonotonicallyIncreasing(t *testing.T) {
	prev := decodeRcvWindow(2)
	for i := uint8(3); i <= 254; i++ {
		curr := decodeRcvWindow(i)
		assert.Greater(t, curr, prev, "decodeRcvWindow should be monotonically increasing at %d", i)
		prev = curr
	}
}

func TestProto_RcvWindow_MaxValue(t *testing.T) {
	assert.Equal(t, uint8(255), encodeRcvWindow(1<<63))

	decoded := decodeRcvWindow(255)
	assert.Greater(t, decoded, uint64(800_000_000_000))
}

func TestProto_RcvWindow_RoundTrip(t *testing.T) {
	testValues := []uint64{0, 512, 1024, 65536, 1048576}

	for _, input := range testValues {
		encoded := encodeRcvWindow(input)
		decoded := decodeRcvWindow(encoded)
		assert.LessOrEqual(t, input, decoded, "round trip should preserve or increase value for %d", input)
	}
}

// =============================================================================
// OVERHEAD CALCULATION TESTS
// =============================================================================

// =============================================================================
// LARGE DATA TESTS
// =============================================================================

func TestProto_LargeData(t *testing.T) {
	largeData := make([]byte, 65000)
	for i := range largeData {
		largeData[i] = byte(i % 256)
	}

	original := &payloadHeader{
		streamId:     1,
		streamOffset: 0,
	}

	decoded, decodedData := roundTrip(t, original, largeData)

	assertPayloadEqual(t, original, decoded)
	assert.Equal(t, largeData, decodedData)
}

func TestProto_LargeData_WithAck(t *testing.T) {
	largeData := make([]byte, 65000)
	for i := range largeData {
		largeData[i] = byte(i % 256)
	}

	original := &payloadHeader{
		streamId:     1,
		streamOffset: 0,
		ack:          &ack{streamId: 2, offset: 1000, len: 500},
	}

	decoded, decodedData := roundTrip(t, original, largeData)

	assertPayloadEqual(t, original, decoded)
	assert.Equal(t, largeData, decodedData)
}

// =============================================================================
// FLAG ENCODING TESTS
// =============================================================================

// What can go together is in the flags themselves. The kind says what the
// packet is: an ACK, or one of three with a stream header, which is what
// gets a packet acknowledged. So a close and maxPayload cannot be written
// without a stream header, and not with each other. An ACK block and the
// best-effort marker can go with any stream header.
func TestProto_Flags_WhatGoesTogether(t *testing.T) {
	a := &ack{streamId: 7, offset: 100, len: 50}
	for _, tc := range []struct {
		name           string
		header         payloadHeader
		userData       []byte
		wantFlags      uint8
		wantMaxPayload uint16
	}{
		{"ACK only", payloadHeader{ack: a}, nil, kindAck, 0},
		{"data", payloadHeader{streamId: 1}, []byte("d"), kindData, 0},
		{"data with an ACK", payloadHeader{streamId: 1, ack: a}, []byte("d"), kindData | flagAck, 0},
		{"probe", payloadHeader{streamId: 1}, []byte{}, kindData, 0},
		{"close", payloadHeader{streamId: 1, isClose: true}, nil, kindClose, 0},
		{"close with data and an ACK", payloadHeader{streamId: 1, isClose: true, ack: a}, []byte("d"), kindClose | flagAck, 0},
		{"best-effort data", payloadHeader{streamId: 0xFFFFFFFF, unreliable: true}, []byte("d"), kindData | flagUnreliable, 0},
		{"best-effort close", payloadHeader{streamId: 1, unreliable: true, isClose: true}, nil, kindClose | flagUnreliable, 0},
		{"data with maxPayload", payloadHeader{streamId: 1, maxPayload: 1400}, []byte("d"), kindMaxPayload, 1400},
		{"best-effort data with maxPayload", payloadHeader{streamId: 1, unreliable: true, maxPayload: 1400}, []byte("d"), kindMaxPayload | flagUnreliable, 1400},
		{"probe with maxPayload and an ACK", payloadHeader{streamId: 1, maxPayload: 1400, ack: a}, []byte{}, kindMaxPayload | flagAck, 1400},
		{"48-bit offsets", payloadHeader{streamId: 1, streamOffset: 1 << 24}, []byte("d"), kindData | flagExtend, 0},
		{"48-bit offset in an ACK", payloadHeader{ack: &ack{streamId: 7, offset: 1 << 24, len: 50}}, nil, kindAck | flagExtend, 0},

		// What does not go together, the encoder leaves out
		{"a close does not carry maxPayload", payloadHeader{streamId: 1, isClose: true, maxPayload: 1400}, nil, kindClose, 0},
		{"an ACK packet does not carry maxPayload", payloadHeader{ack: a, maxPayload: 1400}, nil, kindAck, 0},
		{"an ACK packet has no best-effort marker", payloadHeader{ack: a, unreliable: true}, nil, kindAck, 0},
	} {
		enc := encodeProto(&tc.header, tc.userData)
		assert.Equal(t, tc.wantFlags, enc[0], tc.name)

		decoded, userData, err := decodeProto(enc)
		assert.NoError(t, err, tc.name)
		hasStream := enc[0]&kindMask != kindAck
		assert.Equal(t, hasStream, userData != nil, tc.name)
		assert.Equal(t, tc.header.isClose, decoded.isClose, tc.name)
		assert.Equal(t, tc.header.unreliable && hasStream, decoded.unreliable, tc.name)
		assert.Equal(t, tc.wantMaxPayload, decoded.maxPayload, tc.name)
		assert.Equal(t, tc.header.ack, decoded.ack, tc.name)
		if hasStream {
			assert.Equal(t, tc.header.streamId, decoded.streamId, tc.name)
			assert.Equal(t, tc.header.streamOffset, decoded.streamOffset, tc.name)
			assert.Equal(t, len(tc.userData), len(userData), tc.name)
		}
	}
}

// There is no flags byte the decoder refuses. The only values the encoder
// never writes are an ACK packet with the ACK or the best-effort flag set:
// both mean nothing there, and the packet is the ACK packet it is anyway.
func TestProto_Flags_NothingToRefuse(t *testing.T) {
	ackOnly := encodeProto(&payloadHeader{ack: &ack{streamId: 7, offset: 100, len: 50}}, nil)
	want, _, err := decodeProto(ackOnly)
	assert.NoError(t, err)

	for _, extra := range []uint8{flagAck, flagUnreliable, flagAck | flagUnreliable} {
		enc := append([]byte{}, ackOnly...)
		enc[0] |= extra
		got, userData, err := decodeProto(enc)
		assert.NoError(t, err)
		assert.Nil(t, userData)
		assert.Equal(t, want, got)
	}

	// What is refused is a packet that ends before what its kind promises
	_, _, err = decodeProto([]byte{kindMaxPayload, 0, 0x78})
	assert.ErrorContains(t, err, "too small")
	_, _, err = decodeProto([]byte{kindAck, 0, 1, 2, 3})
	assert.ErrorContains(t, err, "too small")
	_, _, err = decodeProto([]byte{kindData, 0, 1, 2, 3})
	assert.ErrorContains(t, err, "too small")
}

// The receive window is on every packet; maxPayload, an ACK and a stream
// header are paid for only by the packets that carry them
func TestProto_Overhead(t *testing.T) {
	for _, tc := range []struct {
		hasAck, hasStream, isExtend, hasMaxPayload bool
		want                                       int
	}{
		{false, true, false, false, 2 + 4 + 3},
		{false, true, true, false, 2 + 4 + 6},
		{true, false, false, false, 2 + 4 + 3 + 2 + 2 + 2},
		{true, false, true, false, 2 + 4 + 6 + 2 + 2 + 2},
		{true, true, false, false, 2 + 4 + 3 + 2 + 2 + 2 + 4 + 3},
		{false, true, false, true, 2 + 2 + 4 + 3},
		{true, true, true, true, 2 + 2 + 4 + 6 + 2 + 2 + 2 + 4 + 6},
	} {
		assert.Equal(t, tc.want, calcProtoOverhead(tc.hasAck, tc.hasStream, tc.isExtend, tc.hasMaxPayload), "%+v", tc)
	}
	assert.Equal(t, minProtoSize, calcProtoOverhead(false, true, false, false), "the smallest payload")
}

// =============================================================================
// STREAM HEADER PRESENCE TESTS
// =============================================================================

func TestProto_StreamHeader_NoAckMeansStreamHeader(t *testing.T) {
	// When there's no ACK, stream header is always included (for minimum packet size)
	original := &payloadHeader{
		streamId:     42,
		streamOffset: 123,
	}

	decoded, userData := roundTrip(t, original, nil)

	assert.Equal(t, uint32(42), decoded.streamId)
	assert.Equal(t, uint64(123), decoded.streamOffset)
	assert.NotNil(t, userData) // empty slice, not nil
	assert.Empty(t, userData)
}

func TestProto_StreamHeader_AckOnlyNoStreamHeader(t *testing.T) {
	// ACK-only packets don't include stream header
	original := &payloadHeader{
		ack: &ack{streamId: 10, offset: 200, len: 50},
	}

	decoded, userData := roundTrip(t, original, nil)

	assert.NotNil(t, decoded.ack)
	assert.Nil(t, userData) // nil means no stream header was parsed
}

func TestProto_StreamHeader_AckWithDataHasStreamHeader(t *testing.T) {
	// ACK with data includes stream header
	original := &payloadHeader{
		streamId:     5,
		streamOffset: 50,
		ack:          &ack{streamId: 10, offset: 200, len: 50},
	}

	decoded, userData := roundTrip(t, original, []byte("test"))

	assert.NotNil(t, decoded.ack)
	assert.Equal(t, uint32(5), decoded.streamId)
	assert.Equal(t, []byte("test"), userData)
}

// Bits 5-7 are reserved: the encoder must never set them, whatever the header.
func TestProto_ReservedFlagBitsNeverSet(t *testing.T) {
	for _, p := range []*payloadHeader{
		{streamId: 1, streamOffset: 100, maxPayload: 1400},
		{streamId: 1, streamOffset: 0x1000000, unreliable: true},
		{streamId: 1, isClose: true},
		{streamId: 1, isClose: true, ack: &ack{streamId: 2, offset: 0x1000000, len: 50}},
		{ack: &ack{streamId: 2, offset: 100, len: 50}},
	} {
		encoded := encodeProto(p, []byte("d"))
		assert.Zero(t, encoded[0]&0xE0, "flags=%08b", encoded[0])
	}
}
