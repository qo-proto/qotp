package qotp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
)

// =============================================================================
// Transport layer encoding
//
// [flags][rcvWnd][maxPU?][ack?][streamId+offset?][data]
//
// rcvWnd is on every packet so a drained buffer reaches the peer without
// "already announced" state; a sender blocked on a stale window has nothing
// to acknowledge, so rcvWnd cannot live in the ACK block. maxPU changes
// rarely, if ever: a sender puts it on its packets until the peer has
// acknowledged one of them (see Conn.maxPUDue).
// =============================================================================

const (
	// flags + rcvWnd + streamId + 24-bit offset
	minProtoSize = 1 + 1 + 4 + 3
	// What a packet that carries the sender's maxPU has more
	maxPUSize = 2

	// The flags byte: one bit for each thing a packet may have. A packet has
	// an ACK block, a stream header, or both. flagExtendAck and flagFinAck
	// describe the ACK block, the three after flagStream the stream header,
	// and none of them is set without its block. A stream header is what gets
	// a packet acknowledged; so a close, which has to be confirmed, cannot be
	// written without one. maxPU goes with either block: any packet
	// may be the first to arrive (see Conn.maxPUDue). That leaves 88 valid
	// values, and a receiver refuses the others (see validFlags).
	flagAck        = 1 << 0 // an ACK block
	flagExtendAck  = 1 << 1 // its offset is 48-bit, not 24
	flagStream     = 1 << 2 // a stream header; data may follow, and with none it is a probe
	flagExtendData = 1 << 3 // its offset is 48-bit, not 24
	flagClose      = 1 << 4 // the stream ends with this packet
	flagUnreliable = 1 << 5 // the stream is best-effort: on every packet of it, as one that said so once could be lost
	flagMaxPU      = 1 << 6 // the sender's maxPU is on the packet
	flagFinAck     = 1 << 7 // the packet that the ACK block acknowledges had flagClose (see acknowledgeRange)

	// The flags that describe the ACK block
	ackFlags = flagExtendAck | flagFinAck
	// The flags that describe the stream header
	streamFlags = flagExtendData | flagClose | flagUnreliable
)

type payloadHeader struct {
	maxPU        uint16 // sender's max UDP payload, 0 if the packet does not carry it
	rcvWnd       uint64 // free space in the sender's receive buffer
	isClose      bool
	unreliable   bool
	ack          *ack
	streamId     uint32
	streamOffset uint64
}

type ack struct {
	streamId uint32
	offset   uint64
	len      uint16
	isClose  bool   // of the packet it acknowledges
	run      uint64 // bytes right below offset received without a gap, rounded down (see encodeAckRun)
}

// The run is on every ACK: if the ACKs of the packets below were lost, it
// acknowledges them. It is encoded logarithmically, as the receive window, in
// two bytes: 5 bits of exponent and 11 of fraction, exact below 4096 and
// rounded down by less than 1/2048 above, 0xFFFF = about 4.4TB. Rounded down,
// it never claims a byte that did not arrive.
func encodeAckRun(n uint64) uint16 {
	if n < 2048 {
		return uint16(n)
	}
	highBit := bits.Len64(n) - 1
	if highBit > 41 {
		return 0xFFFF
	}
	return uint16(highBit-10)<<11 | uint16(n>>(highBit-11))&0x7FF
}

func decodeAckRun(e uint16) uint64 {
	exp := e >> 11
	if exp == 0 {
		return uint64(e)
	}
	return uint64(0x800|e&0x7FF) << (exp - 1)
}

// The receive window is encoded logarithmically in one byte, 8 steps per
// power of two: 1 = 128B, 18 = 1KB, 98 = 1MB, 255 = about 893GB.

func encodeRcvWindow(actualBytes uint64) uint8 {
	if actualBytes == 0 {
		return 0
	}
	if actualBytes <= 255 {
		return 1
	}

	highBit := bits.Len64(actualBytes) - 1
	lowerBits := (actualBytes >> (highBit - 3)) & 0x7

	encoded := (highBit-8)*8 + int(lowerBits) + 2
	if encoded > 255 {
		return 255
	}
	return uint8(encoded)
}

func decodeRcvWindow(encoded uint8) uint64 {
	if encoded == 0 {
		return 0
	}
	if encoded == 1 {
		return 128
	}

	adjusted := encoded - 2
	highBit := int(adjusted/8) + 8
	subStep := adjusted % 8

	base := uint64(1) << highBit
	increment := base / 8

	return base + uint64(subStep)*increment
}

// validFlags: a packet has an ACK block, a stream header or both, no flag for
// a block it does not have
func validFlags(flags uint8) bool {
	hasAck, hasStream := flags&flagAck != 0, flags&flagStream != 0
	return (hasAck || hasStream) &&
		(hasAck || flags&ackFlags == 0) &&
		(hasStream || flags&streamFlags == 0)
}

// blockFlags says which blocks a packet has and how wide their offsets are.
// An offset is 24-bit while it fits, each block for itself. The size of a
// packet follows from these flags alone (see calcDataOverhead).
func blockFlags(a *ack, hasStream bool, streamOffset uint64) uint8 {
	var flags uint8
	if a != nil {
		flags |= flagAck
		if a.isClose {
			flags |= flagFinAck
		}
		if a.offset > 0xFFFFFF {
			flags |= flagExtendAck
		}
	}
	if hasStream {
		flags |= flagStream
		if streamOffset > 0xFFFFFF {
			flags |= flagExtendData
		}
	}
	return flags
}

// An offset on the wire is the low 3 bytes of its 64-bit little-endian form,
// or the low 6 with the extend flag of its block

func offSize(extend bool) int {
	if extend {
		return 6
	}
	return 3
}

// putOffset returns how many bytes it wrote
func putOffset(b []byte, v uint64, extend bool) int {
	var le [8]byte
	binary.LittleEndian.PutUint64(le[:], v)
	return copy(b, le[:offSize(extend)])
}

// getOffset returns the offset and how many bytes it read
func getOffset(b []byte, extend bool) (uint64, int) {
	var le [8]byte
	n := copy(le[:], b[:offSize(extend)])
	return binary.LittleEndian.Uint64(le[:]), n
}

func encodeProto(p *payloadHeader, userData []byte) []byte {
	// The stream header is present with a close, with user data (empty for a
	// ping), or when there is no ACK either
	hasStream := p.isClose || userData != nil || p.ack == nil

	flags := blockFlags(p.ack, hasStream, p.streamOffset)
	if hasStream {
		if p.isClose {
			flags |= flagClose
		}
		if p.unreliable {
			flags |= flagUnreliable
		}
	}
	if p.maxPU != 0 {
		flags |= flagMaxPU
	}

	encoded := make([]byte, calcProtoOverhead(flags)+len(userData))
	encoded[0] = flags
	encoded[1] = encodeRcvWindow(p.rcvWnd)
	offset := 2

	if flags&flagMaxPU != 0 {
		binary.LittleEndian.PutUint16(encoded[offset:], p.maxPU)
		offset += maxPUSize
	}

	if p.ack != nil {
		binary.LittleEndian.PutUint32(encoded[offset:], p.ack.streamId)
		offset += 4
		offset += putOffset(encoded[offset:], p.ack.offset, flags&flagExtendAck != 0)
		binary.LittleEndian.PutUint16(encoded[offset:], p.ack.len)
		offset += 2
		binary.LittleEndian.PutUint16(encoded[offset:], encodeAckRun(p.ack.run))
		offset += 2
	}

	if hasStream {
		binary.LittleEndian.PutUint32(encoded[offset:], p.streamId)
		offset += 4
		offset += putOffset(encoded[offset:], p.streamOffset, flags&flagExtendData != 0)
	}

	copy(encoded[offset:], userData)
	return encoded
}

func decodeProto(data []byte) (*payloadHeader, []byte, error) {
	if len(data) < 2 {
		return nil, nil, errors.New("payload too small")
	}

	flags := data[0]
	if !validFlags(flags) {
		return nil, nil, fmt.Errorf("invalid flags: %08b", flags)
	}
	if len(data) < calcProtoOverhead(flags) {
		return nil, nil, errors.New("payload too small")
	}

	p := &payloadHeader{
		rcvWnd:     decodeRcvWindow(data[1]),
		isClose:    flags&flagClose != 0,
		unreliable: flags&flagUnreliable != 0,
	}
	offset := 2

	if flags&flagMaxPU != 0 {
		p.maxPU = binary.LittleEndian.Uint16(data[offset:])
		offset += maxPUSize
	}

	if flags&flagAck != 0 {
		p.ack = &ack{
			streamId: binary.LittleEndian.Uint32(data[offset:]),
			isClose:  flags&flagFinAck != 0,
		}
		offset += 4
		var n int
		p.ack.offset, n = getOffset(data[offset:], flags&flagExtendAck != 0)
		offset += n
		p.ack.len = binary.LittleEndian.Uint16(data[offset:])
		offset += 2
		p.ack.run = decodeAckRun(binary.LittleEndian.Uint16(data[offset:]))
		offset += 2
	}

	var userData []byte
	if flags&flagStream != 0 {
		p.streamId = binary.LittleEndian.Uint32(data[offset:])
		offset += 4
		var n int
		p.streamOffset, n = getOffset(data[offset:], flags&flagExtendData != 0)
		offset += n
		userData = data[offset:]
	} else if len(data) > offset {
		return nil, nil, errors.New("trailing bytes without stream header")
	}

	return p, userData, nil
}

// calcProtoOverhead is the size of the payload header that the flags describe
func calcProtoOverhead(flags uint8) int {
	overhead := 1 + 1 // flags + rcvWnd
	if flags&flagMaxPU != 0 {
		overhead += maxPUSize
	}
	if flags&flagAck != 0 {
		overhead += 4 + offSize(flags&flagExtendAck != 0) + 2 + 2 // streamId + offset + len + run
	}
	if flags&flagStream != 0 {
		overhead += 4 + offSize(flags&flagExtendData != 0) // streamId + offset
	}
	return overhead
}
