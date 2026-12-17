package qotp

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

// =============================================================================
// Transport layer encoding
//
// [flags][rcvWnd][maxPayload?][ack?][streamId+offset?][data]
//
// rcvWnd is on every packet so a drained buffer reaches the peer without
// "already announced" state; a sender blocked on a stale window has nothing
// to acknowledge, so rcvWnd cannot live in the ACK block. maxPayload changes
// rarely, if ever: a sender puts it on its packets until the peer has
// acknowledged one of them (see Conn.maxPayloadDue).
// =============================================================================

const (
	// flags + rcvWnd + streamId + 24-bit offset
	minProtoSize = 1 + 1 + 4 + 3
	// What a packet that carries the sender's maxPayload has more
	maxPayloadSize = 2

	// The flags byte. The kind, in the two low bits, says what the packet
	// is, and all four values are in use. Three kinds have a stream header,
	// which is what gets a packet acknowledged; so what has to be confirmed,
	// a close or maxPayload, is a kind of its own and cannot be written
	// without one. A close does not carry maxPayload.
	kindMask       = 0x3
	kindAck        = 0 // an ACK block and nothing else
	kindData       = 1 // a stream header with data, or with none: a probe
	kindClose      = 2 // a stream header, and the stream ends with this packet
	kindMaxPayload = 3 // a stream header, and the sender's maxPayload on the packet

	// What a packet with a stream header may have besides. On an ACK packet
	// they mean nothing and are ignored: there is no flags byte to refuse.
	flagAck        = 1 << 2 // an ACK block as well
	flagUnreliable = 1 << 3 // the stream is best-effort: on every packet of it, as one that said so once could be lost
	flagExtend     = 1 << 4 // 48-bit offsets, not 24
	flagHold       = 1 << 5 // the sender asks for held ACKs (see ackPath)
)

type payloadHeader struct {
	maxPayload   uint16 // sender's max UDP payload, 0 if the packet does not carry it
	rcvWnd       uint64 // free space in the sender's receive buffer
	isClose      bool
	unreliable   bool
	holdAcks     bool
	ack          *ack
	streamId     uint32
	streamOffset uint64
}

type ack struct {
	streamId uint32
	offset   uint64
	len      uint16
	run      uint64 // bytes right below offset received without a gap, rounded down (see encodeAckRun)
	time     uint16 // the receiver's clock when the ACK left (see ackTimeShift)
}

// Every ACK carries the receiver's clock when it left, bits 16 to 31 of its
// nowNano: a unit of 65.5us that wraps every 4.3s. The sender only compares
// stamps with each other, so the clocks need not agree (see ackPath).
const ackTimeShift = 16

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

func encodeProto(p *payloadHeader, userData []byte) []byte {
	isExtend := p.streamOffset > 0xFFFFFF || (p.ack != nil && p.ack.offset > 0xFFFFFF)

	// The stream header is present with a close, with user data (empty for a
	// ping), or when there is no ACK either
	hasStream := p.isClose || userData != nil || p.ack == nil
	hasMaxPayload := p.maxPayload != 0 && hasStream && !p.isClose

	var flags uint8
	switch {
	case !hasStream:
		flags = kindAck
	case p.isClose:
		flags = kindClose
	case hasMaxPayload:
		flags = kindMaxPayload
	default:
		flags = kindData
	}
	if hasStream && p.ack != nil {
		flags |= flagAck
	}
	if hasStream && p.unreliable {
		flags |= flagUnreliable
	}
	if isExtend {
		flags |= flagExtend
	}
	if hasStream && p.holdAcks {
		flags |= flagHold
	}

	overhead := calcProtoOverhead(p.ack != nil, hasStream, isExtend, hasMaxPayload)
	encoded := make([]byte, overhead+len(userData))
	encoded[0] = flags
	encoded[1] = encodeRcvWindow(p.rcvWnd)
	offset := 2

	if hasMaxPayload {
		binary.LittleEndian.PutUint16(encoded[offset:], p.maxPayload)
		offset += maxPayloadSize
	}

	if p.ack != nil {
		binary.LittleEndian.PutUint32(encoded[offset:], p.ack.streamId)
		offset += 4
		offset += putOffsetVarint(encoded[offset:], p.ack.offset, isExtend)
		binary.LittleEndian.PutUint16(encoded[offset:], p.ack.len)
		offset += 2
		binary.LittleEndian.PutUint16(encoded[offset:], encodeAckRun(p.ack.run))
		offset += 2
		binary.LittleEndian.PutUint16(encoded[offset:], p.ack.time)
		offset += 2
	}

	if hasStream {
		binary.LittleEndian.PutUint32(encoded[offset:], p.streamId)
		offset += 4
		offset += putOffsetVarint(encoded[offset:], p.streamOffset, isExtend)
	}

	copy(encoded[offset:], userData)
	return encoded
}

func decodeProto(data []byte) (*payloadHeader, []byte, error) {
	if len(data) < 2 {
		return nil, nil, errors.New("payload too small")
	}

	flags := data[0]
	kind := flags & kindMask
	hasStream := kind != kindAck
	hasAck := !hasStream || flags&flagAck != 0
	isExtend := flags&flagExtend != 0

	if len(data) < calcProtoOverhead(hasAck, hasStream, isExtend, kind == kindMaxPayload) {
		return nil, nil, errors.New("payload too small")
	}

	p := &payloadHeader{
		rcvWnd:     decodeRcvWindow(data[1]),
		isClose:    kind == kindClose,
		unreliable: hasStream && flags&flagUnreliable != 0,
		holdAcks:   hasStream && flags&flagHold != 0,
	}
	offset := 2

	if kind == kindMaxPayload {
		p.maxPayload = binary.LittleEndian.Uint16(data[offset:])
		offset += maxPayloadSize
	}

	if hasAck {
		p.ack = &ack{
			streamId: binary.LittleEndian.Uint32(data[offset:]),
		}
		offset += 4
		p.ack.offset = offsetVarint(data[offset:], isExtend)
		offset += offsetSize(isExtend)
		p.ack.len = binary.LittleEndian.Uint16(data[offset:])
		offset += 2
		p.ack.run = decodeAckRun(binary.LittleEndian.Uint16(data[offset:]))
		offset += 2
		p.ack.time = binary.LittleEndian.Uint16(data[offset:])
		offset += 2
	}

	var userData []byte
	if hasStream {
		p.streamId = binary.LittleEndian.Uint32(data[offset:])
		offset += 4
		p.streamOffset = offsetVarint(data[offset:], isExtend)
		offset += offsetSize(isExtend)
		userData = data[offset:]
	} else if len(data) > offset {
		return nil, nil, errors.New("trailing bytes without stream header")
	}

	return p, userData, nil
}

func calcProtoOverhead(hasAck, hasStream, isExtend, hasMaxPayload bool) int {
	overhead := 1 + 1 // flags + rcvWnd
	if hasMaxPayload {
		overhead += maxPayloadSize
	}
	if hasAck {
		overhead += 4 + offsetSize(isExtend) + 2 + 2 + 2 // streamId + offset + len + run + time
	}
	if hasStream {
		overhead += 4 + offsetSize(isExtend) // streamId + offset
	}
	return overhead
}
