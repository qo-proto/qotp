package qotp

import (
	"math/rand"
	"testing"

	"github.com/stretchr/testify/assert"
)

// A path for ackPath: an ACK every ackEvery, forward and backward one-way
// delays (base plus queue), and the receiver's clock as a function of the
// true time. Returns how often the sender asked, and for how much of the
// run it was asking.
type ackPathRun struct {
	seconds        float64
	fwd, back      func(t uint64) uint64 // one-way delays at true time t
	backHeld       func(t uint64) uint64 // back while ACKs are held, if it differs
	rttMinFrom     uint64                // rttMin forgets what came before (as its filter does)
	clock          func(t uint64) uint64 // the receiver's nowNano at true time t
	ackEveryNano   uint64
	asks           int
	askingFraction float64
	firstAskNano   uint64
}

func (r *ackPathRun) run() *ackPathRun {
	var a ackPath
	every := r.ackEveryNano
	if every == 0 {
		every = msNano
	}
	start := uint64(1000 * secondNano) // our clock, unrelated to the peer's
	rttMin := uint64(1<<63 - 1)
	srtt := uint64(0)
	asking := uint64(0)
	end := uint64(r.seconds * float64(secondNano))
	for t := uint64(secondNano); t < end; t += every {
		back := r.back(t)
		if a.hold && r.backHeld != nil {
			back = r.backHeld(t)
		}
		rtt := r.fwd(t-back) + back
		if r.rttMinFrom > 0 && t >= r.rttMinFrom && t < r.rttMinFrom+every {
			rttMin = rtt
		}
		rttMin = min(rttMin, rtt)
		if srtt == 0 {
			srtt = rtt
		}
		srtt = (srtt*7 + rtt) / 8
		stamp := uint16(r.clock(t-back) >> ackTimeShift)
		was := a.hold
		a.observe(stamp, rtt, rttMin, srtt, start+t)
		if a.hold && !was {
			r.asks++
			if r.firstAskNano == 0 {
				r.firstAskNano = t
			}
		}
		if a.hold {
			asking += every
		}
	}
	r.askingFraction = float64(asking) / float64(end-secondNano)
	return r
}

func ms(n uint64) func(uint64) uint64 { return func(uint64) uint64 { return n * msNano } }

// The peer's clock: far from ours, wrapping the 16-bit stamp every 4.3s
func peerClock(t uint64) uint64 { return 123456789*secondNano + 977*msNano + t }

func TestAckPath_CleanPathNeverAsks(t *testing.T) {
	r := (&ackPathRun{seconds: 60, fwd: ms(20), back: ms(20), clock: peerClock}).run()
	assert.Equal(t, 0, r.asks)
}

// A queue on the way forward is not the ACKs'
func TestAckPath_ForwardQueueDoesNotAsk(t *testing.T) {
	fwd := func(t uint64) uint64 { return 20*msNano + (t/secondNano%4)*40*msNano }
	r := (&ackPathRun{seconds: 60, fwd: fwd, back: ms(20), clock: peerClock}).run()
	assert.Equal(t, 0, r.asks)
}

// The ACKs queue on the way back from 2s on, and held they do not: asked
// within a few round trips, and asked again after each request runs out
func TestAckPath_QueueOnTheWayBackAsks(t *testing.T) {
	back := func(t uint64) uint64 {
		if t < 2*secondNano {
			return 20 * msNano
		}
		return 80 * msNano
	}
	r := (&ackPathRun{seconds: 35, fwd: ms(20), back: back, backHeld: ms(20), clock: peerClock}).run()
	assert.Less(t, r.firstAskNano, uint64(2*secondNano+300*msNano), "within a few round trips of the queue")
	assert.GreaterOrEqual(t, r.asks, 3, "asked again after each ackHoldAskNano")
	assert.Greater(t, r.askingFraction, 0.85)
}

// The queue stands, and held ACKs do not remove it (other traffic fills
// the way back too). rttMin's filter has since forgotten the empty path:
// the queue now looks longer than our round trip rose, which is no reason
// to distrust the peer. The request holds until our own minimum forgets the
// empty path as well.
func TestAckPath_StandingQueueKeepsAsking(t *testing.T) {
	back := func(t uint64) uint64 {
		if t < 2*secondNano {
			return 20 * msNano
		}
		return 80 * msNano
	}
	r := (&ackPathRun{seconds: 14, fwd: ms(20), back: back, clock: peerClock, rttMinFrom: 6 * secondNano}).run()
	assert.Equal(t, 1, r.asks)
	assert.Greater(t, r.askingFraction, 0.9)
}

// A queue below ackPathQueueNano, or below a quarter of rttMin, is not enough
func TestAckPath_SmallQueueDoesNotAsk(t *testing.T) {
	r := (&ackPathRun{seconds: 30, fwd: ms(10), back: ms(11), clock: peerClock}).run()
	assert.Equal(t, 0, r.asks, "1ms")
	r = (&ackPathRun{seconds: 30, fwd: ms(100), back: func(t uint64) uint64 {
		if t < 2*secondNano {
			return 100 * msNano
		}
		return 140 * msNano
	}, clock: peerClock}).run()
	assert.Equal(t, 0, r.asks, "40ms on a 200ms path")
}

// A path shorter than ackHoldMinRttNano: even a queue on the way back
// does not ask, the hold would be most of the round trip
func TestAckPath_ShortRttDoesNotAsk(t *testing.T) {
	back := func(t uint64) uint64 {
		if t < 2*secondNano {
			return 500 * 1000
		}
		return 10 * msNano
	}
	r := (&ackPathRun{seconds: 20, fwd: func(uint64) uint64 { return 500 * 1000 }, back: back, clock: peerClock}).run()
	assert.Equal(t, 0, r.asks)
}

// Data center and localhost: round trips of 10-100us, below the stamp's unit
func TestAckPath_ShortPathNeverAsks(t *testing.T) {
	for _, us := range []uint64{5, 50} {
		d := func(uint64) uint64 { return us * 1000 }
		jitter := func(t uint64) uint64 { return us*1000 + (t*2654435761)%(us*2000) }
		r := (&ackPathRun{seconds: 20, fwd: d, back: jitter, clock: peerClock, ackEveryNano: 20 * 1000}).run()
		assert.Equal(t, 0, r.asks, "%dus", us)
	}
}

// The peer's clock runs at its own rate, up to 100ppm off
func TestAckPath_DriftDoesNotAsk(t *testing.T) {
	for _, ppm := range []int64{-100, 100} {
		clock := func(t uint64) uint64 { return uint64(int64(peerClock(t)) + int64(t)/1_000_000*ppm) }
		r := (&ackPathRun{seconds: 60, fwd: ms(20), back: ms(20), clock: clock}).run()
		assert.Equal(t, 0, r.asks, "%dppm", ppm)
	}
}

// The stamp unwraps exactly across many wraps
func TestAckPath_Unwrap(t *testing.T) {
	// 100s, 23 wraps; the delay rises by 0.5ms per ACK up to 1.5s, then
	// falls back by 1.5s at once
	var b ackPath
	peer := uint64(4*secondNano + 290*msNano) // just before a wrap
	first := int64(0)
	for i := uint64(0); i < 100_000; i++ {
		now := 7*secondNano + i*msNano
		back := 20*msNano + (i%3000)*msNano/2
		b.observe(uint16((peer+i*msNano-back)>>ackTimeShift), back+20*msNano, 40*msNano, 40*msNano, now)
		if i == 0 {
			first = b.delay - int64(back)
		}
		assert.InDelta(t, first+int64(back), b.delay, float64(2<<ackTimeShift), "ACK %d", i)
		if t.Failed() {
			return
		}
	}
}

// Bogus stamps: the peer's clock is random, stopped, steps, or runs 1% off.
// With a forward queue our round trip rises, which a stamp could claim was
// the ACKs'. The sender may ask for a short time at most, never for long.
func TestAckPath_BogusClocks(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	fwd := func(t uint64) uint64 { return 20*msNano + (t/secondNano%3)*30*msNano }
	for _, tc := range []struct {
		name  string
		clock func(t uint64) uint64
	}{
		{"random", func(uint64) uint64 { return rnd.Uint64() }},
		{"stopped", func(uint64) uint64 { return 77 * secondNano }},
		{"stopped after 3s", func(t uint64) uint64 { return peerClock(min(t, 3*secondNano)) }},
		{"back 5s at 3s", func(t uint64) uint64 {
			if t > 3*secondNano {
				return peerClock(t) - 5*secondNano
			}
			return peerClock(t)
		}},
		{"ahead 5s at 3s", func(t uint64) uint64 {
			if t > 3*secondNano {
				return peerClock(t) + 5*secondNano
			}
			return peerClock(t)
		}},
		{"1% slow", func(t uint64) uint64 { return peerClock(t - t/100) }},
		{"1% fast", func(t uint64) uint64 { return peerClock(t + t/100) }},
	} {
		r := (&ackPathRun{seconds: 60, fwd: fwd, back: ms(20), clock: tc.clock}).run()
		assert.Less(t, r.askingFraction, 0.2, tc.name)
	}
}

// With bogus stamps and no rise of our own round trip, never: the cap
func TestAckPath_BogusClocksFlatPathNeverAsks(t *testing.T) {
	rnd := rand.New(rand.NewSource(2))
	for _, clock := range []func(uint64) uint64{
		func(uint64) uint64 { return rnd.Uint64() },
		func(uint64) uint64 { return 77 * secondNano },
		func(t uint64) uint64 { return peerClock(t - t/100) },
	} {
		r := (&ackPathRun{seconds: 30, fwd: ms(20), back: ms(20), clock: clock}).run()
		assert.Equal(t, 0, r.asks)
	}
}

// The receiver holds an ACK only when the peer asks
func TestReceiver_HoldsOnlyWhenAsked(t *testing.T) {
	for _, asked := range []bool{false, true} {
		rb := newReceiveBuffer(1 << 20)
		rb.holdWanted.Store(asked)
		data := make([]byte, 100)
		rb.insert(1, 0, 1000, data)
		assert.NotNil(t, rb.getSndAck(1000), "the first packet: no gap known yet")
		rb.insert(1, 100, 2000, data)
		got := rb.getSndAck(2000)
		if asked {
			assert.Nil(t, got, "held")
			assert.Equal(t, ackHoldNano, rb.heldWait(2000))
			assert.NotNil(t, rb.getSndAck(2000+ackHoldNano), "due")
		} else {
			assert.NotNil(t, got, "not asked: at once")
		}
	}
}

func TestProto_AckTimeAndHoldFlag(t *testing.T) {
	p := &payloadHeader{
		holdAcks:     true,
		ack:          &ack{streamId: 3, offset: 1000, len: 100, time: 0xBEEF},
		streamId:     3,
		streamOffset: 5000,
	}
	enc := encodeProto(p, []byte("x"))
	assert.NotZero(t, enc[0]&flagHold)
	got, data, err := decodeProto(enc)
	assert.NoError(t, err)
	assert.Equal(t, []byte("x"), data)
	assert.True(t, got.holdAcks)
	assert.Equal(t, uint16(0xBEEF), got.ack.time)

	// An ACK-only packet has no stream header, so no request
	p = &payloadHeader{holdAcks: true, ack: &ack{streamId: 3, offset: 1000, len: 100, time: 7}}
	enc = encodeProto(p, nil)
	assert.Zero(t, enc[0]&flagHold)
	got, _, err = decodeProto(enc)
	assert.NoError(t, err)
	assert.False(t, got.holdAcks)
	assert.Equal(t, uint16(7), got.ack.time)
}
