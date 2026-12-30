package qotp

import (
	"math/rand"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAckRun_Encoding(t *testing.T) {
	prev := uint64(0)
	for e := 0; e < 1<<16; e++ {
		d := decodeAckRun(uint16(e))
		if e > 0 {
			assert.Greater(t, d, prev, "monotonic")
		}
		assert.Equal(t, uint16(e), encodeAckRun(d), "every code is reached")
		prev = d
	}
	for _, n := range []uint64{0, 1, 127, 128, 255, 1400, 4095, 4097, 5000, 65535, 65536, 1400 * 1000, 123456789, 1 << 39} {
		d := decodeAckRun(encodeAckRun(n))
		assert.LessOrEqual(t, d, n, "rounds down")
		if n >= 256 {
			assert.Greater(t, d, n-n/2048-1, "by less than one step")
		}
	}
	assert.Equal(t, prev, decodeAckRun(encodeAckRun(1<<50)), "capped at the largest code")
}

func TestAckRun_RoundTrip(t *testing.T) {
	for _, off := range []uint64{1000, 1 << 30} {
		a := &ack{streamId: 7, offset: off, len: 1200, run: 999}
		for _, data := range [][]byte{nil, []byte("hello")} {
			p := &payloadHeader{rcvWnd: 1 << 20, ack: a, streamId: 3, streamOffset: 50}
			got, ud, err := decodeProto(encodeProto(p, data))
			assert.NoError(t, err)
			assert.Equal(t, *a, *got.ack)
			assert.Equal(t, data, ud)
		}
	}
}

func rcvWith(next uint64, segs ...[2]uint64) *reassemblyBuffer {
	s := &reassemblyBuffer{segments: newLinkedMap[uint64, segment](), nextInOrder: next}
	for _, sg := range segs {
		s.segments.putOrdered(sg[0], segment{data: make([]byte, sg[1])})
	}
	return s
}

func TestAckRun_Receiver(t *testing.T) {
	// in order up to 1000; buffered 2000-3000, 3000-4000, 5000-6000
	s := rcvWith(1000, [2]uint64{2000, 1000}, [2]uint64{3000, 1000}, [2]uint64{5000, 1000})
	assert.Equal(t, uint64(1000), s.receivedBelow(3000), "back to the gap at 1000-2000")
	assert.Equal(t, uint64(0), s.receivedBelow(5000), "a gap right below")
	assert.Equal(t, uint64(0), s.receivedBelow(4500), "not buffered: no anchor")
	assert.Equal(t, uint64(800), s.receivedBelow(800), "in order")
	s = rcvWith(1000, [2]uint64{1000, 500}, [2]uint64{1500, 700})
	assert.Equal(t, uint64(1500), s.receivedBelow(1500), "joins the in-order part")
}

func TestAckRun_SenderRetires(t *testing.T) {
	sb := newSendBuffer(1 << 20)
	sb.queueData(1, make([]byte, 40))
	for i := 0; i < 10; i++ {
		_, off, _ := sendNext(sb, 1, nil, 4+calcDataOverhead(nil, 0), true)
		markSent(sb, 1, off, 4, 50, uint64(i+1), ackState{})
	}
	// Packets at 0..36, 4 bytes each. ACK for 32: the 14 bytes below received
	pkt, lost, retired := sb.acknowledgeRange(&ack{streamId: 1, offset: 32, len: 4, run: 14}, 0, 0, 0, 100)
	assert.NotNil(t, pkt)
	assert.Len(t, retired, 3) // 28, 24, 20; 16 only in part
	assert.Equal(t, 0, lost)
	var left []uint64
	for k, _, ok := sb.streams[1].inFlight[0].first(); ok; k, _, ok = sb.streams[1].inFlight[0].next(k) {
		left = append(left, k.offset())
	}
	assert.Equal(t, []uint64{0, 4, 8, 12, 16, 36}, left)
	_, _, retired = sb.acknowledgeRange(&ack{streamId: 1, offset: 36, len: 4, run: 36}, 0, 0, 0, 100)
	assert.Len(t, retired, 5)
}

// walkReceivedBelow is receivedBelow without the cached run: every segment
// walked down to the gap
func walkReceivedBelow(s *reassemblyBuffer, offset uint64) uint64 {
	low := offset
	if offset > s.nextInOrder {
		if _, ok := s.segments.get(offset); !ok {
			return 0
		}
		for k, v, ok := s.segments.prev(offset); ok && low > s.nextInOrder; k, v, ok = s.segments.prev(k) {
			if k+uint64(len(v.data)) < low {
				return offset - low
			}
			low = min(low, k)
		}
		if low > s.nextInOrder {
			return offset - low
		}
	}
	return offset
}

// The cached run gives what the full walk gives, for arrivals in any order,
// with holes filled later and data delivered in between
func TestAckRun_ReceiverCachedRun(t *testing.T) {
	for seed := int64(0); seed < 2000; seed++ {
		r := rand.New(rand.NewSource(seed))
		rb := newReceiveBuffer(1 << 30)
		const seg = 100
		n := 50 + r.Intn(400)
		order := r.Perm(n)
		if r.Intn(2) == 0 { // mostly in order, some swapped
			for i := range order {
				order[i] = i
			}
			for range n / 10 {
				a, b := r.Intn(n), r.Intn(n)
				order[a], order[b] = order[b], order[a]
			}
		}
		for _, i := range order {
			off := uint64(i * seg)
			rb.insert(1, off, make([]byte, seg), false, 0)
			if r.Intn(4) == 0 {
				rb.removeOldestInOrder(1)
			}
			s := rb.streams[1]
			if s.segments.items[off] == nil {
				continue // delivered: both answer from nextInOrder
			}
			want := walkReceivedBelow(s, off)
			if got := s.receivedBelow(off); got != want {
				t.Fatalf("seed %d offset %d: %d, the walk gives %d", seed, off, got, want)
			}
		}
	}
}
