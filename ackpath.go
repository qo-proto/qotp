package qotp

import "math"

// =============================================================================
// ACK path: whether to ask the peer to hold its ACKs
//
// On a path whose way back is slow (ADSL, cable, an LTE uplink) the ACKs fill
// that direction's queue, and a sender clocked by them gets only what it lets
// through. Held ACKs (see ackHoldNano) cut them to a third there. Elsewhere
// holding only bunches the ACKs, and the sender's packets with them, and a
// sender whose window waits for an ACK waits out the hold. So the receiver
// holds only when the sender asks (flagHold), and the sender asks when its
// ACKs queue on their way back.
//
// Every ACK carries the receiver's clock when it left (ack.time). Our clock
// at its arrival minus that stamp is the offset between the clocks plus the
// ACK's one-way delay. The offset is unknown but constant, so how far the
// difference rises above its recent minimum is the queue on the way back.
//
// The stamp decides only this, and only within what our own clock measured:
// the queue it shows is capped at the rise of our own round trip. A peer
// whose clock jumps, stops, drifts or lies can at worst have ACKs held where
// they need not be, or not held where they should be; both work. A queue
// longer than the whole round trip cannot be; more than a quarter of such
// readings, in this period or the last, stop the requests.
// =============================================================================

const (
	// The minimum is over this period and the one before. Two clocks
	// drift apart by up to 100ppm, 1ms in 10s.
	ackPathPeriodNano = uint64(5 * secondNano)
	// Ask when the queue exceeds this, above the drift, and a fraction of
	// rttMin, for every ACK of a round trip
	ackPathQueueNano = uint64(2 * msNano)
	ackPathQueueDiv  = uint64(4)
	// Room for the drift, the hold in our sample and the unit, above the
	// rise of our round trip (the cap) and above the round trip itself
	ackPathSlackNano = uint64(2 * msNano)
	// A request lasts this long after a round trip last showed the queue:
	// held ACKs may take it away
	ackHoldAskNano = uint64(10 * secondNano)
	// A held ACK waits up to ackHoldNano, so only on a path whose round
	// trip is several times that. On a shorter one the wait reads as a
	// queue, the window shrinks to a few packets, and then every ACK waits
	// out the hold: on localhost, 1452-byte packets with ACKs always held
	// were stuck at 17 Mbit/s in 6 of 10 runs. There a busy sender's own
	// socket buffer looks like a queue on the way back.
	ackHoldMinRttNano = 4 * ackHoldNano
)

type ackPath struct {
	seen  bool
	wire  uint16 // our clock minus the stamp, in stamp units, as it wraps
	delay int64  // the same in nanoseconds, unwrapped: offset plus delay
	// The minimum of delay in this period and the one before
	minCur, minPrev int64
	periodNano      uint64
	// This period's readings, and those longer than the round trip
	readings, implausible uint64
	distrusted            bool // more than a quarter of last period's readings were
	roundMin              uint64
	roundEndNano          uint64
	hold                  bool // ask the peer to hold ACKs
	holdUntilNano         uint64
}

// observe takes an ACK's stamp with the round trip it measured
func (a *ackPath) observe(stamp uint16, rttNano, rttMinNano, srtt, nowNano uint64) {
	w := uint16(nowNano>>ackTimeShift) - stamp
	if !a.seen {
		a.seen, a.wire, a.periodNano = true, w, nowNano
		a.roundMin, a.roundEndNano = math.MaxUint64, nowNano+srtt
	}
	// A difference that moved by less than half the wrap (2.1s) since the
	// last ACK is read right; a larger jump is a wrong reading like any
	// other, and the minimum forgets it within two periods.
	a.delay += int64(int16(w-a.wire)) << ackTimeShift
	a.wire = w

	if nowNano-a.periodNano >= ackPathPeriodNano {
		a.distrusted = a.implausible*4 > a.readings
		a.readings, a.implausible = 0, 0
		a.minPrev, a.minCur = a.minCur, a.delay
		a.periodNano = nowNano
	}
	a.minCur = min(a.minCur, a.delay)

	queue := uint64(a.delay - min(a.minCur, a.minPrev))
	a.readings++
	if queue > rttNano+ackPathSlackNano {
		a.implausible++
	}
	queue = min(queue, rttNano-min(rttMinNano, rttNano)+ackPathSlackNano)
	a.roundMin = min(a.roundMin, queue)
	if nowNano < a.roundEndNano {
		return
	}

	distrusted := a.distrusted || a.implausible*4 > a.readings
	switch {
	case !distrusted && rttMinNano >= ackHoldMinRttNano &&
		a.roundMin > max(ackPathQueueNano, rttMinNano/ackPathQueueDiv):
		a.hold, a.holdUntilNano = true, nowNano+ackHoldAskNano
	case a.hold && (distrusted || nowNano >= a.holdUntilNano):
		a.hold = false
	}
	a.roundMin, a.roundEndNano = math.MaxUint64, nowNano+srtt
}
