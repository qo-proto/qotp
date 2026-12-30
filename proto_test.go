package qotp

import (
	"bytes"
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
	assert.Equal(t, expected.maxPU, actual.maxPU)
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
	assert.Equal(t, uint8(flagAck|flagStream|flagClose), enc[0])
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
	// Data needs 48-bit, ACK needs 24-bit: each block has its own width
	original := &payloadHeader{
		streamId:     1,
		streamOffset: 0x1000000,
		ack:          &ack{streamId: 10, offset: 100, len: 50},
	}

	enc := encodeProto(original, []byte{})
	assert.Equal(t, uint8(flagAck|flagStream|flagExtendData), enc[0])
	assert.Len(t, enc, 2+11+10)
	decoded, _ := mustDecodePayload(t, enc)

	assertPayloadEqual(t, original, decoded)
}

func TestProto_Offset_MixedAck48BitData24Bit(t *testing.T) {
	// ACK needs 48-bit, Data needs 24-bit: each block has its own width. The
	// wide offset comes first on the wire, and none of its bytes may end up
	// in the narrow one behind it.
	original := &payloadHeader{
		streamId:     1,
		streamOffset: 100,
		ack:          &ack{streamId: 10, offset: 0xFFFFFFFFFFFF, len: 50},
	}

	enc := encodeProto(original, []byte{})
	assert.Equal(t, uint8(flagAck|flagExtendAck|flagStream), enc[0])
	assert.Len(t, enc, 2+14+7)
	decoded, _ := mustDecodePayload(t, enc)

	assertPayloadEqual(t, original, decoded)
}

// An ACK packet has no stream header, so its width is the ACK offset's alone,
// however far our own stream has got
func TestProto_Offset_AckOnlyIgnoresOwnOffset(t *testing.T) {
	original := &payloadHeader{
		streamOffset: 0x1000000,
		ack:          &ack{streamId: 10, offset: 100, len: 50},
	}

	enc := encodeProto(original, nil)
	assert.Equal(t, uint8(flagAck), enc[0])
	assert.Len(t, enc, 2+11)
	decoded, userData := mustDecodePayload(t, enc)
	assert.Nil(t, userData)
	assert.Equal(t, *original.ack, *decoded.ack)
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
	data[0] = flagAck // an ACK packet, but not enough bytes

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

// What can go together is in the flags themselves: one bit for each thing a
// packet may have. A packet has an ACK block, a stream header, or both. A
// stream header is what gets a packet acknowledged, so a close cannot be
// written without one; with one, everything goes with everything. maxPU
// goes on any packet.
func TestProto_Flags_WhatGoesTogether(t *testing.T) {
	a := &ack{streamId: 7, offset: 100, len: 50}
	far := &ack{streamId: 7, offset: 1 << 24, len: 50}
	for _, tc := range []struct {
		name      string
		header    payloadHeader
		userData  []byte
		wantFlags uint8
		wantMaxPU uint16
	}{
		{"ACK only", payloadHeader{ack: a}, nil, flagAck, 0},
		{"data", payloadHeader{streamId: 1}, []byte("d"), flagStream, 0},
		{"data with an ACK", payloadHeader{streamId: 1, ack: a}, []byte("d"), flagAck | flagStream, 0},
		{"probe", payloadHeader{streamId: 1}, []byte{}, flagStream, 0},
		{"close", payloadHeader{streamId: 1, isClose: true}, nil, flagStream | flagClose, 0},
		{"close with data and an ACK", payloadHeader{streamId: 1, isClose: true, ack: a}, []byte("d"), flagAck | flagStream | flagClose, 0},
		{"best-effort data", payloadHeader{streamId: 0xFFFFFFFF, unreliable: true}, []byte("d"), flagStream | flagUnreliable, 0},
		{"best-effort close", payloadHeader{streamId: 1, unreliable: true, isClose: true}, nil, flagStream | flagClose | flagUnreliable, 0},
		{"data with maxPU", payloadHeader{streamId: 1, maxPU: 1400}, []byte("d"), flagStream | flagMaxPU, 1400},
		{"best-effort data with maxPU", payloadHeader{streamId: 1, unreliable: true, maxPU: 1400}, []byte("d"), flagStream | flagUnreliable | flagMaxPU, 1400},
		{"probe with maxPU and an ACK", payloadHeader{streamId: 1, maxPU: 1400, ack: a}, []byte{}, flagAck | flagStream | flagMaxPU, 1400},
		{"close with maxPU", payloadHeader{streamId: 1, isClose: true, maxPU: 1400}, nil, flagStream | flagClose | flagMaxPU, 1400},

		// Each block has its own offset width
		{"48-bit stream offset", payloadHeader{streamId: 1, streamOffset: 1 << 24}, []byte("d"), flagStream | flagExtendData, 0},
		{"48-bit offset in an ACK", payloadHeader{ack: far}, nil, flagAck | flagExtendAck, 0},
		{"48-bit stream offset, 24-bit ACK", payloadHeader{streamId: 1, streamOffset: 1 << 24, ack: a}, []byte("d"), flagAck | flagStream | flagExtendData, 0},
		{"24-bit stream offset, 48-bit ACK", payloadHeader{streamId: 1, streamOffset: 100, ack: far}, []byte("d"), flagAck | flagExtendAck | flagStream, 0},
		{"both 48-bit", payloadHeader{streamId: 1, streamOffset: 1 << 24, ack: far}, []byte("d"), flagAck | flagExtendAck | flagStream | flagExtendData, 0},
		{"everything", payloadHeader{streamId: 1, streamOffset: 1 << 24, ack: far, isClose: true, unreliable: true, maxPU: 1400}, []byte("d"),
			flagAck | flagExtendAck | flagStream | flagExtendData | flagClose | flagUnreliable | flagMaxPU, 1400},

		// An ACK packet can carry maxPU
		{"ACK only with maxPU", payloadHeader{ack: a, maxPU: 1400}, nil, flagAck | flagMaxPU, 1400},
		{"48-bit ACK only with maxPU", payloadHeader{ack: far, maxPU: 1400}, nil, flagAck | flagExtendAck | flagMaxPU, 1400},

		// What needs a stream header, the encoder leaves out of an ACK packet
		{"an ACK packet has no best-effort marker", payloadHeader{ack: a, unreliable: true}, nil, flagAck, 0},
		{"an ACK packet is not widened by our own offset", payloadHeader{ack: a, streamOffset: 1 << 24}, nil, flagAck, 0},
	} {
		enc := encodeProto(&tc.header, tc.userData)
		assert.Equal(t, tc.wantFlags, enc[0], tc.name)
		assert.Len(t, enc, calcProtoOverhead(tc.wantFlags)+len(tc.userData), tc.name)

		decoded, userData, err := decodeProto(enc)
		assert.NoError(t, err, tc.name)
		hasStream := enc[0]&flagStream != 0
		assert.Equal(t, hasStream, userData != nil, tc.name)
		assert.Equal(t, tc.header.isClose, decoded.isClose, tc.name)
		assert.Equal(t, tc.header.unreliable && hasStream, decoded.unreliable, tc.name)
		assert.Equal(t, tc.wantMaxPU, decoded.maxPU, tc.name)
		assert.Equal(t, tc.header.ack, decoded.ack, tc.name)
		if hasStream {
			assert.Equal(t, tc.header.streamId, decoded.streamId, tc.name)
			assert.Equal(t, tc.header.streamOffset, decoded.streamOffset, tc.name)
			assert.Equal(t, len(tc.userData), len(userData), tc.name)
		}
	}
}

// Of the 256 values of the flags byte 88 are valid: 8 with an ACK block
// alone, 16 with a stream header alone, 64 with both. Each of them decodes,
// and encodes again to the same bytes. The others are refused: neither block,
// or a flag for a block that is not there.
func TestProto_Flags_AllValues(t *testing.T) {
	valid := 0
	for f := range 256 {
		flags := uint8(f)
		// Every field at its largest, so that an encoder which gets a wide
		// offset from a narrow one, or the reverse, shows
		enc := bytes.Repeat([]byte{0xFF}, calcProtoOverhead(flags))
		enc[0] = flags
		p, userData, err := decodeProto(enc)

		hasAck, hasStream := flags&flagAck != 0, flags&flagStream != 0
		want := (hasAck || hasStream) &&
			(hasAck || flags&(flagExtendAck|flagFinAck) == 0) &&
			(hasStream || flags&(flagExtendData|flagClose|flagUnreliable) == 0)
		if !want {
			assert.ErrorContains(t, err, "invalid flags", "flags=%08b", flags)
			continue
		}
		valid++
		if !assert.NoError(t, err, "flags=%08b", flags) {
			continue
		}
		assert.Equal(t, hasAck, p.ack != nil, "flags=%08b", flags)
		assert.Equal(t, flags&flagFinAck != 0, hasAck && p.ack.isClose, "flags=%08b", flags)
		assert.Equal(t, hasStream, userData != nil, "flags=%08b", flags)
		assert.Equal(t, flags&flagClose != 0, p.isClose, "flags=%08b", flags)
		assert.Equal(t, flags&flagUnreliable != 0, p.unreliable, "flags=%08b", flags)
		assert.Equal(t, flags&flagMaxPU != 0, p.maxPU != 0, "flags=%08b", flags)
		assert.Equal(t, enc, encodeProto(p, userData), "flags=%08b", flags)
	}
	assert.Equal(t, 88, valid)

	// Also refused is a packet that ends before what its flags promise
	_, _, err := decodeProto([]byte{flagStream | flagMaxPU, 0, 0x78})
	assert.ErrorContains(t, err, "too small")
	_, _, err = decodeProto([]byte{flagAck, 0, 1, 2, 3})
	assert.ErrorContains(t, err, "too small")
	_, _, err = decodeProto([]byte{flagStream, 0, 1, 2, 3})
	assert.ErrorContains(t, err, "too small")
}

// The receive window is on every packet; maxPU, an ACK and a stream
// header are paid for only by the packets that carry them, and a 48-bit
// offset only by the block that needs it
func TestProto_Overhead(t *testing.T) {
	for _, tc := range []struct {
		flags uint8
		want  int
	}{
		{flagStream, 2 + 4 + 3},
		{flagStream | flagExtendData, 2 + 4 + 6},
		{flagAck, 2 + 4 + 3 + 2 + 2},
		{flagAck | flagExtendAck, 2 + 4 + 6 + 2 + 2},
		{flagAck | flagStream, 2 + 4 + 3 + 2 + 2 + 4 + 3},
		{flagAck | flagExtendAck | flagStream, 2 + 4 + 6 + 2 + 2 + 4 + 3},
		{flagAck | flagStream | flagExtendData, 2 + 4 + 3 + 2 + 2 + 4 + 6},
		{flagStream | flagMaxPU, 2 + 2 + 4 + 3},
		{flagAck | flagMaxPU, 2 + 2 + 4 + 3 + 2 + 2},
		{flagStream | flagClose | flagUnreliable, 2 + 4 + 3},
		{flagAck | flagExtendAck | flagStream | flagExtendData | flagMaxPU, 2 + 2 + 4 + 6 + 2 + 2 + 4 + 6},
	} {
		assert.Equal(t, tc.want, calcProtoOverhead(tc.flags), "flags=%08b", tc.flags)
	}
	assert.Equal(t, minProtoSize, calcProtoOverhead(flagStream), "the smallest payload")
}

// A sender sizes a packet before it encodes it (see calcDataOverhead): what
// it reserves is what the encoder writes, for every width of the two offsets
func TestProto_Overhead_MatchesEncoding(t *testing.T) {
	const cryptoOverhead = minDataSizeHdr + footerDataSize
	userData := []byte("hello")
	for _, a := range []*ack{nil, {streamId: 7, offset: 100, len: 50}, {streamId: 7, offset: 1 << 24, len: 50}} {
		for _, streamOffset := range []uint64{0, 0xFFFFFF, 1 << 24, 1 << 40} {
			enc := encodeProto(&payloadHeader{streamId: 1, streamOffset: streamOffset, ack: a}, userData)
			assert.Equal(t, calcDataOverhead(a, streamOffset)-cryptoOverhead, len(enc)-len(userData), "ack=%+v offset=%d", a, streamOffset)
		}
	}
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

// A FIN_ACK is about the packet it acknowledges, not about the one it is on
func TestProto_FinAck(t *testing.T) {
	for _, finAck := range []bool{false, true} {
		for _, isClose := range []bool{false, true} {
			p, _ := roundTrip(t, &payloadHeader{streamId: 1, isClose: isClose, ack: &ack{streamId: 2, offset: 100, isClose: finAck}}, []byte("d"))
			assert.Equal(t, finAck, p.ack.isClose)
			assert.Equal(t, isClose, p.isClose)
		}
	}
	assert.Zero(t, encodeProto(&payloadHeader{streamId: 1, isClose: true}, nil)[0]&flagFinAck, "nothing is acknowledged")
}
