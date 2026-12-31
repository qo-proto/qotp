package qotp

import (
	"log/slog"
	"math"
	"slices"
)

// =============================================================================
// Constants
// =============================================================================

const (
	secondNano = 1_000_000_000
	msNano     = 1_000_000

	ipOverhead      = 48   // IP and UDP header, IPv6: the worst case
	ipv4Overhead    = 28   // the same for IPv4
	conservativeMTU = 1232 // IPv6 minimum link MTU (1280) minus ipOverhead; hard floor

	// A packet this close to giving up is retransmitted at conservativeMTU,
	// so data still gets through when the path's MTU shrinks after its size
	// was confirmed (see conn.observeMTU). Loss never moves the MTU.
	mtuProbeLastAttempts = 2
	filterLen            = 10 // rolling window of the min-RTT and max-bandwidth filters
)

// Vars, as tests shorten them
var (
	maxRetry     = uint(4) // five sends in all: 10s at maxRTO
	readDeadline = uint64(30 * secondNano)
	// A dialed peer keeps an unfinished handshake for as long as the dialing
	// peer may still finish it: all its sends at maxRTO
	halfOpenDeadline = uint64(maxRetry+1) * maxRTO
)

// Tunables, see Tuning.md
const (
	defaultRTO = uint64(200 * msNano)
	// Until the first reply the path is unknown, and a handshake flight
	// re-sent too early costs three full packets and three replies
	handshakeRTO = uint64(1000 * msNano)
	// Floor of the RTO's margin above srtt, not of the RTO (Linux
	// tcp_rto_min): rttvar settles near zero within a round trip, while a
	// filling queue can add a whole one
	minRTO = uint64(100 * msNano)
	maxRTO = uint64(2000 * msNano)

	// Declare an original packet lost once this many later packets are
	// ACKed (RFC 9002 kPacketThreshold), the last of them sent at least
	// rttMin/reorderWindowDiv later, so reordering is not loss (RACK)
	fastRetxThreshold = uint8(3)
	reorderWindowDiv  = uint64(4)

	// Pace at the delivery rate and bound what is in flight by cwndGainPct
	// of the BDP, and by inflightHi once a congestion loss has set it (BBRv2)
	cwndGainPct = uint64(400)
	// A congestion loss sets inflightHi to inflightBetaPct of what was in
	// flight, and the flow cruises at headroomPct of that: 0.765 in all,
	// between Reno's 0.5 and BBRv2's 0.85, which yields too little to a
	// flow that joins
	inflightBetaPct = uint64(85)
	headroomPct     = uint64(90)
	// A probe paces at probeGain and raises inflightHi by probeStepPct for
	// each round without congestion loss, up to probeRounds; one round at
	// drainGain follows. Small steps, because a policer has no queue for the
	// excess and drops it from every flow. Paced lower, a probe finds less
	// than random loss takes. While the rate, not inflightHi, holds the flow
	// back, the probe goes on as long as no queue shows and the delivery rate
	// grows by probeGrowPct a round (once it grew, one round without growth
	// is allowed), up to probeGrowRounds: a path whose rate rose is found
	// within one probe, not over many.
	probeGain         = uint64(125)
	probeStepPct      = uint64(105)
	probeRounds       = uint64(5)
	probeGrowPct      = uint64(110)
	probeGrowRounds   = uint64(30)
	probeNoGrowRounds = uint64(2)
	drainGain         = uint64(75)
	// The next probe is due when a loss-based flow of the same window would
	// be back after a loss: probeIntervalPct round trips per 100 packets of
	// window, or CUBIC's K (RFC 9438, C 0.4, reduction to 0.765) of
	// cbrt(window x probeCubic) seconds, whichever comes first
	probeIntervalPct = uint64(40)
	probeCubic       = (1 - float64(inflightBetaPct*headroomPct)/10000) / 0.4
	// A reduction takes more than a probe gives back. Below the bound of the
	// last loss with a queue the wait is recoverPct of that (two probes per
	// K of twice the reduction: cbrt(2)/2). Not after loss without a queue:
	// a policer drops above its rate whatever the bound was.
	recoverPct = uint64(63)

	// Slow start paces the window over a round trip, above 100% so that
	// pacing is never what holds it back (Linux: 200%)
	startupGain = uint64(200)
	// Slow start also ends once the delivery rate has grown by less than
	// startupGrowthPct for startupExitRounds rounds in a row
	startupExitRounds = uint64(3)
	startupGrowthPct  = uint64(125)

	minWindowPackets = uint64(2) // RFC 9438 4.6

	// A loss is congestion only if at least queuedPackets of the flow's
	// packets are queued at the bottleneck, estimated from how far the round
	// trip is above the lowest one of the connection (TCP Veno): slowing
	// down does not save a packet the path had room for. Not above the
	// recent floor: with a queue that never drains, that includes the queue.
	queuedPackets = uint64(3)
	// A queue shows when the smoothed round trip is queueDelayMin plus
	// queueJitterGain deviations above the floor, or in the top
	// 100-queuePeakPct percent of its range if that is queuePeakMin or more:
	// a small buffer drops when it is full. The floor is the lowest smoothed
	// round trip of the last two floorPeriodNano periods, so it includes
	// jitter. queueDelayMin needs a precise wait (see preciseWait).
	queueDelayMin   = uint64(500 * 1000)
	queuePeakPct    = uint64(70)
	queuePeakMin    = uint64(300 * 1000)
	floorPeriodNano = uint64(5 * secondNano)
	queueJitterGain = uint64(6)
	// Random loss also falls while a queue shows: up to randomLossRatio
	// times the loss rate without one is random. That much is credited, at
	// most lossCreditMax packets; and if the loss rate with a queue showing
	// stays below it, the queue does not cause the loss (jitter passes for a
	// queue), which is then judged as loss without a queue
	randomLossRatio          = uint64(2)
	lossCreditMax            = 3.0
	correlationWindowPackets = uint64(65536)
	correlationMinPackets    = uint64(1000)
	// Loss without a queue is the path's or a policer's, and slowing down
	// tells them apart: random loss goes on, a rate limit's stops. Such a
	// loss reduces to lossTestBetaPct, and the packets after a reduction are
	// a test, long enough for lossTestEvents loss events at the path's rate
	// and two windows at least; if half of them come, the loss stayed.
	// Loss within half a round trip of an event's first loss is that event
	// (TFRC, RFC 5348), so a burst is one. The rate that stayed averages
	// this test and the ones before; up to persistGain times it is then
	// tolerated, with a credit of what persistHorizon packets lose at it.
	// The path's rate and the test are capped at the path window (see
	// pathWindow): at 1e-5 loss a shorter window rarely holds two events,
	// the test then finds none, and every random loss reduces again.
	lossTestBetaPct   = uint64(75)
	lossTestEvents    = uint64(4)
	pathWindowPackets = uint64(65536)
	pathWindowSeconds = uint64(10)
	persistGain       = 2.0
	persistHorizon    = 4096.0
	persistCreditMin  = 8.0
	// Loss above lossRatePct of the last lossWindowPackets is congestion
	// regardless: a queue of a few packets does not show in the round trip.
	// lossRateLargePct from lossRateWindow packets of window on, and without
	// a queue at least what persistGain tolerates.
	lossRatePct       = uint64(5)
	lossRateLargePct  = uint64(10)
	lossRateWindow    = uint64(30)
	lossWindowPackets = uint64(512)
	// A buffer too small to show as delay shows as loss: a probe that loses
	// in probeLossEvents loss events or more, at more than probeLossRatio
	// times the rate between probes, has filled one
	probeLossEvents     = uint64(2)
	probeLossRatio      = uint64(3)
	cruiseWindowPackets = uint64(8192)

	// TCP's initial window (RFC 6928). Until the first RTT sample it is
	// paced assuming defaultRTO
	initialWindowPackets  = uint64(10)
	initialWindowInterval = defaultRTO / initialWindowPackets

	// Token-bucket depth: unspent send slots a late wakeup may catch up in
	// one burst, maxBurstLen packets or maxBurstNano of sending if that is
	// more (wakeups come about 1ms apart; quic-go does the same). More
	// packets overflow small buffers at every probe, fewer leave the flow
	// smoother than TCP and with more than its share.
	maxBurstLen  = uint64(5)
	maxBurstNano = uint64(2 * msNano)

	minDeadline = uint64(100 * msNano)

	rttMinTTLNano = uint64(10 * secondNano)
	// A minimum not seen again for probeRTTAfterNano may be the flow's own
	// queue: for probeRTTNano, and at least a round trip, at most half the
	// BDP is in flight, so the queue drains and the minimum shows again
	probeRTTAfterNano = uint64(8 * secondNano)
	probeRTTNano      = uint64(200 * msNano)
)

// rttMinEntry is a min-RTT candidate that becomes the minimum once older,
// smaller samples expire.
type rttMinEntry struct {
	rttNano  uint64
	timeNano uint64
}

type ccState uint8

const (
	ccStartup   ccState = iota // slow start: the window grows by what is ACKed
	ccAvoidance                // after it: pace at the delivery rate, probe now and then
)

// =============================================================================
// Measurements - RTT estimation and congestion control
// =============================================================================

// ackState is where the ACK bookkeeping stood at some moment
type ackState struct {
	bytes    uint64 // total wire bytes the peer has ACKed
	timeNano uint64 // when the latest ACK arrived
	sentNano uint64 // when the packet that ACK acknowledged had been sent
}

// ccPhase is what the round in progress does once slow start is over
type ccPhase uint8

const (
	ccCruise ccPhase = iota // pace at the delivery rate, below inflightHi
	ccProbe                 // up to probeRounds rounds above both
	ccDrain                 // one round below, to empty the queue the probe built
)

// ccWindow is what a reduction changes, and what is set back when it turns
// out not to have been needed (see onLoss, onSpuriousRetransmit)
type ccWindow struct {
	state ccState
	cwnd  uint64 // congestion window in payload bytes, the unit of dataInFlight
	// Bound on the bytes in flight, learned from congestion loss; MaxUint64
	// until the first one
	inflightHi uint64
	// The bound at the last loss with a queue, 0 after one without (see
	// recoverPct)
	hiAtLoss uint64
	// When the next probe is due: in so many rounds or at a time, whichever
	// comes first
	roundsToProbe, probeAtNano uint64
	// Whether a loss test runs, and whether the reduction it calls for is
	// still to be made (see lossTestBetaPct)
	lossTest, lossTestCut bool
	bwCycle               [2]uint64 // best sample of this probe cycle and the one before
}

type measurements struct {
	srtt, rttvar uint64 // RTT estimation (RFC 6298)

	// Min-RTT filter: candidates ascending in age and value, [0] is the minimum
	rttMinWin                       []rttMinEntry
	rttMinNano                      uint64 // rttMinWin[0].rttNano, cached
	rttMinSeenNano, probeRTTEndNano uint64

	// Consecutive RTO retransmissions without a new RTT sample in between:
	// every packet waits this many doublings of the RTO, or a path that has
	// become slower than the RTO never yields a sample (Karn, RFC 6298 5.5)
	rtoBackoff         uint
	rtoBackoffLastNano uint64

	// The reorder window in quarters of rttMin, doubled whenever an ACK
	// shows a retransmission was not needed (see reorderWindowNano)
	reorderQuarters uint64

	// The window before the reduction in progress, and the retransmissions
	// since that are not yet known to be needed: when ACKs show that none
	// was, the loss was reordering and the reduction is undone
	undo      ccWindow
	undoArmed bool
	undoRetx  int

	// Max-bandwidth filter over the best sample of each recent round
	bwRounds   [filterLen]uint64
	bwRoundIdx int
	bwMax      uint64 // max of bwRounds and the round in progress, cached

	ccWindow
	noGrowthRounds uint64 // consecutive rounds without startupGrowthPct of growth
	roundLimited   bool   // the window was in use this round, so its rate says something

	// A packet sent at or before lossEpochNano was in flight at the last
	// reduction, so its loss is not new evidence (see acknowledgeRange)
	lossEpochNano uint64

	recent lossCount // over about lossWindowPackets (see lossRatePct)
	// The loss test (see lossTestBetaPct): loss over the path window; when
	// the latest loss event began; from when and for how many packets the
	// test counts, and what it counted; what it found
	path                       lossCount
	eventNano                  uint64
	lossTestNano, testLen      uint64
	test                       lossCount
	persistRate, persistCredit float64

	// The lowest and highest smoothed round trip of this floorPeriodNano
	// period and the one before (see rttFloor)
	floorCur, floorPrev uint64
	floorAtNano         uint64
	floorEver           uint64 // the lowest of the connection (see queuedPackets)
	ceilCur, ceilPrev   uint64
	// The highest of the round in progress and of the round before (see queueShowed)
	srttRound, srttPrevRound uint64
	rttDev                   uint64 // deviation of the round trip, smoothed over 32 samples

	// Loss while a queue shows and while none does, and the credit against
	// the first (see randomLossRatio)
	queue, clear lossCount
	lossCredit   float64

	// Loss of packets sent in probe rounds and between them (see
	// probeLossEvents); a round's ACKs are for packets sent in sentPhase
	sentPhase      ccPhase
	probe, cruise  lossCount
	probeCongested bool // the probe was answered with a reduction already

	inFlight    uint64  // in flight before the latest ACK
	probePhase  ccPhase // of the round in progress
	probeByTime bool    // the probe in progress was due by time, not by rounds
	probeRound  uint64  // rounds of the probe in progress so far
	congested   bool    // a congestion loss in the round in progress

	// Each send copies this into the packet, so its ACK can compute a
	// bandwidth sample over the interval since (BBR delivery-rate estimation)
	acked ackState

	// Packet-timed rounds
	roundAckedTarget uint64 // acked.bytes at which the current round ends
	roundBwBest      uint64
	lastRoundBw      uint64 // roundBwBest of the round that just ended
	probeBwPrev      uint64 // rate at the last round of the probe that grew
	probeNoGrow      uint64 // rounds since
	probeGrew        bool
	prevRoundBwBest  uint64
}

func newMeasurements() measurements {
	return measurements{
		ccWindow:   ccWindow{cwnd: initialWindowPackets * conservativeMTU, inflightHi: math.MaxUint64},
		rttMinNano: math.MaxUint64,
		// As if a clean half window had been sent, so that the first loss
		// does not count as a rate of 100%
		recent:          lossCount{sent: lossWindowPackets / 2},
		floorCur:        math.MaxUint64,
		floorPrev:       math.MaxUint64,
		floorEver:       math.MaxUint64,
		reorderQuarters: 1,
	}
}

// lossCount is packets lost, packets sent (lost ones included) and loss
// events (see lossTestBetaPct)
type lossCount struct{ lost, sent, events uint64 }

// add counts an ACK and the packets it reported lost; all is halved when
// sent reaches window, unless that is 0
func (c *lossCount) add(lost uint64, event bool, window uint64) {
	c.lost += lost
	c.sent += lost + 1
	if event {
		c.events++
	}
	if window > 0 && c.sent >= window {
		c.halve()
	}
}

func (c *lossCount) halve() {
	c.lost, c.sent, c.events = c.lost/2, c.sent/2, c.events/2
}

// =============================================================================
// RTT and bandwidth updates
// =============================================================================

// updateMeasurements folds one acknowledged packet into the estimates. It
// counts wire bytes, the unit calcPacing spends; payload bytes are tracked
// separately for flow control and the application.
func (m *measurements) updateMeasurements(rttNano uint64, pkt *sendPacket, nowNano uint64) {
	if rttNano > readDeadline {
		slog.Warn("suspiciously high RTT", "rtt_seconds", rttNano/secondNano)
		return
	}

	m.acked = ackState{bytes: m.acked.bytes + uint64(pkt.wireLen), timeNano: nowNano, sentNano: pkt.sentTimeNano}

	m.updateRTT(rttNano)
	m.rtoBackoff = 0
	m.updateMinRTT(rttNano, nowNano)
	// Near the minimum counts: within what jitter adds (see queueShowsAt)
	if rttNano <= m.rttMinNano+queueDelayMin+queueJitterGain*m.rttDev || m.rttMinSeenNano == 0 {
		m.rttMinSeenNano = nowNano
	}
	if m.state != ccStartup {
		switch {
		case m.probeRTTEndNano == 0 && nowNano-m.rttMinSeenNano > probeRTTAfterNano:
			m.probeRTTEndNano = nowNano + max(probeRTTNano, m.srtt)
		case m.probeRTTEndNano != 0 && nowNano >= m.probeRTTEndNano:
			m.probeRTTEndNano, m.rttMinSeenNano = 0, nowNano
		}
	}
	if nowNano-m.floorAtNano > floorPeriodNano {
		m.floorAtNano, m.floorPrev, m.floorCur = nowNano, m.floorCur, m.srtt
		m.ceilPrev, m.ceilCur = m.ceilCur, m.srtt
	}
	m.floorCur = min(m.floorCur, m.srtt)
	m.floorEver = min(m.floorEver, m.srtt)
	m.ceilCur = max(m.ceilCur, m.srtt)
	m.srttRound = max(m.srttRound, m.srtt)
	m.updateBandwidth(pkt, nowNano)
	if m.state == ccStartup && m.noGrowthRounds >= startupExitRounds {
		m.exitStartup(nowNano)
	}
}

// updateRTT is RFC 6298
func (m *measurements) updateRTT(rttNano uint64) {
	if m.srtt == 0 {
		m.srtt = rttNano
		m.rttvar = rttNano / 2
	} else {
		delta := max(rttNano, m.srtt) - min(rttNano, m.srtt)
		m.rttvar = (m.rttvar*3 + delta) / 4
		m.rttDev = (m.rttDev*31 + delta) / 32
		m.srtt = (m.srtt*7 + rttNano) / 8
	}
}

// updateMinRTT keeps a time-windowed minimum as a monotonic staircase: a new
// sample evicts every older candidate at or above it, so the candidates stay
// ascending in both age and value and [0] is always the current minimum.
func (m *measurements) updateMinRTT(rttNano uint64, nowNano uint64) {
	win := m.rttMinWin
	for len(win) > 0 && nowNano-win[0].timeNano > rttMinTTLNano {
		win = win[1:]
	}
	for len(win) > 0 && win[len(win)-1].rttNano >= rttNano {
		win = win[:len(win)-1]
	}
	// When full the new sample is the largest candidate and the least needed
	if len(win) < filterLen {
		win = append(win, rttMinEntry{rttNano: rttNano, timeNano: nowNano})
	}
	m.rttMinWin, m.rttMinNano = win, win[0].rttNano
}

func (m *measurements) updateBandwidth(pkt *sendPacket, nowNano uint64) {
	bwSample, valid := m.deliveryRateSample(pkt, nowNano)
	if !valid {
		return
	}

	// bwMax rises at once; it falls only as rounds retire from the window
	m.roundBwBest = max(m.roundBwBest, bwSample)
	m.bwCycle[0] = max(m.bwCycle[0], bwSample)
	m.bwMax = max(m.bwMax, bwSample)

	// A round ends once everything in flight at its start is ACKed
	if pkt.ackedAtSend.bytes >= m.roundAckedTarget {
		m.finishRound()
	}
}

// deliveryRateSample is BBR's delivery-rate estimate: bytes delivered since
// the packet was sent, over the longer of the ACK-side and send-side
// intervals. A rush of backlogged ACKs compresses the ACK interval, but those
// ACKs belong to older packets and stretch the send interval by the same
// amount, so taking the larger keeps samples at or below the true rate.
func (m *measurements) deliveryRateSample(pkt *sendPacket, nowNano uint64) (uint64, bool) {
	// A packet with no payload went out because there was nothing else to
	// send; its rate measures our idleness, not the link
	if len(pkt.data) == 0 {
		return 0, false
	}
	if m.acked.bytes <= pkt.ackedAtSend.bytes {
		return 0, false
	}
	bytes := m.acked.bytes - pkt.ackedAtSend.bytes

	ackElapsed := nowNano - pkt.ackedAtSend.timeNano
	sendElapsed := pkt.sentTimeNano - pkt.ackedAtSend.sentNano
	elapsed := max(ackElapsed, sendElapsed)
	if elapsed == 0 {
		return 0, false
	}
	return (bytes * secondNano) / elapsed, true
}

func (m *measurements) finishRound() {
	m.srttPrevRound, m.srttRound = m.srttRound, m.srtt
	// A round in which the window was not in use measures the application:
	// it may raise the estimate but does not age it, or an application that
	// sent little for a while would be held to that rate
	if m.roundLimited {
		if m.prevRoundBwBest != 0 {
			if m.roundBwBest >= (m.prevRoundBwBest*startupGrowthPct)/100 {
				m.noGrowthRounds = 0
			} else {
				m.noGrowthRounds++
			}
		}
		m.prevRoundBwBest = m.roundBwBest
		m.bwRoundIdx = (m.bwRoundIdx + 1) % filterLen
		m.bwRounds[m.bwRoundIdx] = 0
	}
	m.bwRounds[m.bwRoundIdx] = max(m.bwRounds[m.bwRoundIdx], m.roundBwBest)
	m.bwMax = slices.Max(m.bwRounds[:])
	if m.state == ccAvoidance {
		// Paced at the estimate, the flow delivers that less the loss, and
		// the estimate would sink with it: the best of this probe cycle and
		// the one before count too, until a congestion loss (BBRv2)
		m.bwMax = max(m.bwMax, m.bwCycle[0], m.bwCycle[1])
	}

	m.roundAckedTarget = m.acked.bytes
	m.lastRoundBw = m.roundBwBest
	m.roundBwBest = 0
	m.roundLimited = false
	if m.state == ccAvoidance {
		m.advancePhase(m.acked.timeNano)
	}
}

// =============================================================================
// Congestion window
// =============================================================================

// exitStartup ends slow start because the delivery rate has stopped growing.
// The window has outgrown the path for startupExitRounds round trips and is
// set back to the BDP; losses of packets sent before do not reduce it again.
func (m *measurements) exitStartup(nowNano uint64) {
	m.state = ccAvoidance
	if bdp, ok := m.bdp(); ok {
		m.cwnd = max(min(m.cwnd, bdp), initialWindowPackets*conservativeMTU)
	}
	m.lossEpochNano = nowNano
}

// windowInUse: at least half of the window was in flight
func (m *measurements) windowInUse() bool { return m.inFlight*2 >= m.cwnd }

// pathInUse is the same for what the path holds, once that is known: after
// slow start the window is several times as much, and never filled
func (m *measurements) pathInUse() bool {
	if bdp, ok := m.bdp(); ok && m.state == ccAvoidance {
		return m.inFlight*2 >= min(m.cwnd, bdp)
	}
	return m.windowInUse()
}

// onAck grows the window for ackedBytes of newly acknowledged payload. A
// window that is not in use does not grow, or an idle connection would
// collect one it never tested (RFC 7661).
func (m *measurements) onAck(ackedBytes uint64) {
	if !m.windowInUse() {
		return
	}
	m.roundLimited = true

	if m.state == ccStartup {
		m.cwnd += ackedBytes
		return
	}

	m.setWindow()
}

// queueShows reports whether the smoothed round trip says that packets are
// queued at the bottleneck (see queueDelayMin, queuePeakPct)
func (m *measurements) queueShows() bool {
	return m.queueShowsAt(m.srtt)
}

// queueShowed is the same over the round in progress and the one before: a
// loss is known a round trip after the packet was sent, when a short queue
// has drained. It says what kind a congestion loss is (see lossTestBetaPct,
// recoverPct), not whether it is one: the queue of the flow's own probe is
// near most random loss.
func (m *measurements) queueShowed() bool {
	return m.queueShowsAt(max(m.srtt, m.srttRound, m.srttPrevRound))
}

func (m *measurements) queueShowsAt(rtt uint64) bool {
	floor := m.rttFloor()
	if rtt <= floor {
		return false
	}
	delay := rtt - floor
	if delay > queueDelayMin+queueJitterGain*m.rttDev {
		return true
	}
	ceil := max(m.ceilCur, m.ceilPrev)
	return ceil >= floor+queuePeakMin && delay*100 >= (ceil-floor)*queuePeakPct
}

// rttFloor is the round trip without a queue: the lowest smoothed round trip
// of this period and the one before, so that jitter is part of it
func (m *measurements) rttFloor() uint64 {
	return min(m.floorCur, m.floorPrev)
}

// countLoss counts every acknowledged packet and the packets its ACK showed
// to be lost, and reports whether these call for a smaller window (see
// queuedPackets)
func (m *measurements) countLoss(lost, mss uint64) bool {
	// Timed from where the event began, not from its last loss, or loss on
	// every ACK would be one event for ever
	event := lost > 0 && m.acked.timeNano > m.eventNano+m.srtt/2
	if event {
		m.eventNano = m.acked.timeNano
	}
	m.recent.add(lost, event, lossWindowPackets)
	m.path.add(lost, event, m.pathWindow(mss))
	switch m.sentPhase {
	case ccCruise:
		m.cruise.add(lost, event, cruiseWindowPackets)
	case ccProbe:
		m.probe.add(lost, event, 0)
	}

	queue := m.queueShows()
	if queue {
		if m.clear.sent > 0 {
			m.lossCredit = min(m.lossCredit+float64(randomLossRatio)*float64(lost+1)*float64(m.clear.lost)/float64(m.clear.sent), lossCreditMax)
		}
		m.queue.add(lost, event, 0)
	} else if m.acked.timeNano > m.lossEpochNano+2*m.srtt {
		// Not right after a reduction: the queue's drops are still reported
		// when it has drained
		m.clear.add(lost, event, 0)
	}
	if m.queue.sent+m.clear.sent >= correlationWindowPackets {
		m.queue.halve()
		m.clear.halve()
	}
	if m.lossTest {
		if m.acked.timeNano > m.lossTestNano {
			m.test.add(lost, event, 0)
			if m.test.sent >= m.testLen {
				m.endLossTest()
			}
		}
	} else if !queue {
		m.persistCredit = min(m.persistCredit+persistGain*float64(lost+1)*m.persistRate, m.persistCreditMax())
	}
	if lost == 0 {
		return false
	}
	// An application that sends little has not found out what the path takes:
	// its losses do not reduce the window, or it would be held to its own rate
	if !m.pathInUse() {
		return false
	}

	limit := float64(lossRatePct)
	if m.cwnd >= lossRateWindow*mss {
		limit = float64(lossRateLargePct)
	}
	if !queue {
		limit = max(limit, persistGain*m.persistRate*100)
	}
	// Not during a loss test: the reduction is made, and the window of recent
	// packets still holds the losses that called for it
	if !m.lossTest && float64(m.recent.lost)*100 > float64(m.recent.sent)*limit {
		return true
	}
	if !queue || !m.lossFollowsQueue() {
		if m.state == ccStartup || m.lossTest {
			return false // slow start ends by itself; a test: the reduction is made, see whether the loss stays
		}
		if m.persistCredit >= float64(lost) {
			m.persistCredit -= float64(lost)
			return false
		}
		// Reduce, and test (see lossTestBetaPct). The reduction is the one
		// for a queue if there was one when the packet was sent.
		m.lossTestCut = !m.queueShowed()
		return true
	}
	if min(m.cwnd, m.inFlight+mss)*(m.srtt-m.floorEver)/m.srtt < queuedPackets*mss {
		return false
	}
	if m.lossCredit >= float64(lost) {
		m.lossCredit -= float64(lost)
		return false
	}
	m.lossCredit = 0
	return true
}

// lossFollowsQueue reports whether loss is more frequent while a queue
// shows than while none does (see randomLossRatio); without enough of
// both to tell, it is taken to be
func (m *measurements) lossFollowsQueue() bool {
	if m.queue.sent < correlationMinPackets || m.clear.sent < correlationMinPackets || m.clear.lost == 0 {
		return true
	}
	return m.queue.lost*m.clear.sent >= randomLossRatio*m.clear.lost*m.queue.sent
}

// startLossTest begins the test that follows a reduction (see
// lossTestBetaPct). Packets sent before the reduction are not part of it:
// their ACKs take a round trip.
func (m *measurements) startLossTest(mss uint64) {
	m.lossTest = true
	m.lossTestNano = m.acked.timeNano + m.srtt
	m.testLen, m.test = m.pathWindow(mss), lossCount{}
	if m.path.events > 0 {
		m.testLen = min(lossTestEvents*m.path.sent/m.path.events, m.pathWindow(mss))
	}
	m.testLen = max(m.testLen, 2*m.cwnd/mss)
}

// endLossTest takes what the test found: did the loss stay when the flow
// slowed down?
func (m *measurements) endLossTest() {
	m.lossTest, m.persistCredit = false, 0
	if m.test.sent == 0 {
		return
	}
	// A test that a probe cut short is judged by the part that ran
	expected := float64(lossTestEvents) * float64(min(m.test.sent, m.testLen)) / float64(m.testLen)
	found := 0.0
	if float64(m.test.events)*2 >= expected {
		found = float64(m.test.lost) / float64(m.test.sent)
	}
	m.persistRate = (m.persistRate + found) / 2
	if m.persistRate*float64(m.testLen) < 0.25 {
		m.persistRate = 0 // less than a quarter of a packet per test: none
	}
	if m.persistRate > 0 {
		m.persistCredit = m.persistCreditMax()
	}
}

func (m *measurements) persistCreditMax() float64 {
	return max(persistCreditMin, persistGain*m.persistRate*persistHorizon)
}

// onLoss answers a congestion loss: what is in flight now is more than the
// path takes, and so is the bound if it allows more. The caller reports only
// losses of packets sent after lossEpochNano, which this moves to now.
func (m *measurements) onLoss(mss, nowNano uint64) {
	// A reduction while one is still unresolved keeps the window before both
	if !m.undoArmed || m.undoRetx == 0 {
		m.undo = m.ccWindow
		m.undoArmed, m.undoRetx = true, 0
	}
	testStarts := m.state == ccAvoidance && !m.lossTest
	if testStarts {
		m.startLossTest(mss)
	}
	m.state = ccAvoidance
	m.lossEpochNano = nowNano
	m.congested = true
	m.probeCongested = true
	m.bwCycle = [2]uint64{}
	beta := inflightBetaPct
	if m.lossTestCut {
		beta, m.lossTestCut, m.hiAtLoss = lossTestBetaPct, false, 0
	} else if m.inflightHi != math.MaxUint64 {
		m.hiAtLoss = m.inflightHi
	}
	// What is in flight can be little (after slow start, say): one reduction
	// takes no more than half the bound
	least := minWindowPackets * mss
	if m.inflightHi != math.MaxUint64 {
		least = max(least, m.inflightHi/2)
	}
	top := min(m.inflightHi, m.inFlight)
	if held, ok := m.pathHolds(mss); testStarts && ok && top*beta/100 > held {
		top, least = held, minWindowPackets*mss
	}
	m.inflightHi = max(top*beta/100, least)
	// The next probe is due when a flow of the window that is left would be
	// back, if that is sooner than what was planned for the window before
	packets := m.inflightHi / conservativeMTU
	m.roundsToProbe = min(m.roundsToProbe, probeRoundsFor(packets))
	m.probeAtNano = min(m.probeAtNano, nowNano+m.probeWait(packets))
	m.setWindow()
}

// pathHolds is what the path keeps in flight: the delivery rate of the last
// round times the round trip. A loss test asks whether the loss goes on
// although the flow slowed down, so a reduction that leaves more than this
// says nothing: a rate limiter drops the rest, and the test would take that
// for random loss. Not known while a queue shows, which is part of the round
// trip then, nor for a small window, where one round's rate says too little.
func (m *measurements) pathHolds(mss uint64) (uint64, bool) {
	if m.lastRoundBw == 0 || m.queueShows() || m.cwnd < lossRateWindow*mss {
		return 0, false
	}
	return m.lastRoundBw * m.srtt / secondNano, true
}

// probeRoundsFor is the number of rounds until the next probe for a window
// of so many packets (see probeIntervalPct)
func probeRoundsFor(packets uint64) uint64 {
	return max(packets*probeIntervalPct/100, 1)
}

// probeWait is the time until the next probe for a window of so many
// packets (see probeCubic, recoverPct)
func (m *measurements) probeWait(packets uint64) uint64 {
	wait := uint64(math.Cbrt(float64(packets)*probeCubic) * secondNano)
	if m.inflightHi < m.hiAtLoss {
		wait = wait * recoverPct / 100
	}
	return wait
}

// setWindow bounds what may be in flight: cwndGainPct of the BDP, and below
// inflightHi except in a probe, which goes a step past it
func (m *measurements) setWindow() {
	cwnd := m.bdpWindow()
	if m.inflightHi != math.MaxUint64 {
		gain := headroomPct
		if m.probePhase == ccProbe {
			gain = probeStepPct
		}
		cwnd = min(cwnd, m.inflightHi*gain/100)
	}
	if bdp, ok := m.bdp(); ok && m.probeRTTEndNano != 0 {
		cwnd = min(cwnd, bdp/2)
	}
	if cwnd != math.MaxUint64 {
		m.cwnd = max(cwnd, minWindowPackets*conservativeMTU)
	}
}

// rateBound reports whether a probe round at probeGain stays below the bound
func (m *measurements) rateBound() bool {
	if m.inflightHi == math.MaxUint64 {
		return true
	}
	bdp, ok := m.bdp()
	return ok && m.inflightHi*headroomPct/100 >= bdp*probeGain/100
}

// bdp is what the path holds at the delivery rate over the minimum round
// trip, false until both are known
func (m *measurements) bdp() (uint64, bool) {
	if m.bwMax == 0 || m.rttMinNano == math.MaxUint64 {
		return 0, false
	}
	return m.bwMax * m.rttMinNano / secondNano, true
}

// bdpWindow is cwndGainPct of the BDP, MaxUint64 until that is known
func (m *measurements) bdpWindow() uint64 {
	if bdp, ok := m.bdp(); ok {
		return bdp * cwndGainPct / 100
	}
	return math.MaxUint64
}

// advancePhase runs once per round: cruise until a probe is due, probe for
// up to probeRounds rounds, drain for one round
func (m *measurements) advancePhase(nowNano uint64) {
	if m.roundsToProbe > 0 {
		m.roundsToProbe--
	}
	m.sentPhase = m.probePhase
	switch m.probePhase {
	case ccProbe:
		m.probeRound++
		// The first round's ACKs are for packets sent before it
		if m.probeRound > 1 {
			if m.lastRoundBw >= m.probeBwPrev*probeGrowPct/100 {
				m.probeBwPrev, m.probeNoGrow, m.probeGrew = m.lastRoundBw, 0, true
			} else {
				m.probeNoGrow++
			}
		}
		recovered := false
		if !m.congested && m.inflightHi != math.MaxUint64 && m.probeRound <= probeRounds {
			recovering := m.inflightHi < m.hiAtLoss
			m.inflightHi = m.inflightHi * probeStepPct / 100
			if recovering && m.probeByTime && m.inflightHi >= m.hiAtLoss {
				// Recovery ends where the loss came; beyond is a new probe
				m.inflightHi = m.hiAtLoss
				recovered = true
			}
		}
		if !m.congested && !recovered && m.probeRound < probeRounds && m.inflightHi != math.MaxUint64 &&
			m.inflightHi*headroomPct/100 < m.bdpWindow() {
			break // another step, while the bound is what holds the flow back
		}
		// The rate, not the bound, holds the flow back: the probe goes on
		// while the delivery rate grows without a queue
		if !m.congested && m.rateBound() && !m.queueShows() && m.probeRound < probeGrowRounds &&
			(m.probeNoGrow == 0 || m.probeGrew && m.probeNoGrow < probeNoGrowRounds) {
			break
		}
		m.probePhase = ccDrain
		packets := m.cwnd / conservativeMTU
		m.roundsToProbe = probeRoundsFor(packets)
		m.probeAtNano = nowNano + m.probeWait(packets)
	case ccDrain:
		m.probePhase = ccCruise
		// The probe's losses are known now (see probeLossEvents): reduce,
		// and recover to no more than the bound before its last step
		if m.probe.events >= probeLossEvents &&
			m.probe.lost*m.cruise.sent > probeLossRatio*m.cruise.lost*m.probe.sent && !m.probeCongested {
			if m.inflightHi != math.MaxUint64 {
				m.inflightHi = m.inflightHi * 100 / probeStepPct
			}
			m.onLoss(conservativeMTU, nowNano)
		}
		m.probe = lossCount{}
	default:
		if m.roundsToProbe == 0 || nowNano >= m.probeAtNano {
			m.probePhase = ccProbe
			m.probeByTime = m.roundsToProbe > 0
			m.probeRound = 0
			m.probeBwPrev, m.probeNoGrow, m.probeGrew = m.bwMax, 0, false
			m.probeCongested = false
			m.bwCycle[1], m.bwCycle[0] = m.bwCycle[0], 0
			if m.lossTest {
				// The probe would bring back the loss the test is watching
				// for: the test ends here
				m.endLossTest()
			}
		}
	}
	m.congested = false
	m.setWindow()
}

// onRetransmitTimeout doubles the RTO for everything in flight and sent from
// now on, once per RTO, until a packet is acknowledged that was sent only once
func (m *measurements) onRetransmitTimeout(nowNano uint64) {
	if nowNano-m.rtoBackoffLastNano < m.rtoNano() {
		return
	}
	m.rtoBackoffLastNano = nowNano
	m.rtoBackoff = min(m.rtoBackoff+1, maxRetry)
}

// =============================================================================
// RTO and pacing
// =============================================================================

// reorderWindowNano is how far, in sending time, a packet may be overtaken
// before it counts as lost; nothing before the first RTT sample
func (m *measurements) reorderWindowNano() uint64 {
	if m.rttMinNano == math.MaxUint64 {
		return 0
	}
	return m.rttMinNano * m.reorderQuarters / reorderWindowDiv
}

// onReorderShown widens the reorder window (see checkRetransmit)
func (m *measurements) onReorderShown() {
	m.reorderQuarters = min(m.reorderQuarters*2, reorderWindowDiv)
}

// onSpuriousRetransmit: a packet had been overtaken, not lost (see
// checkRetransmit)
func (m *measurements) onSpuriousRetransmit() {
	if !m.undoArmed || m.undoRetx == 0 {
		return
	}
	m.undoRetx--
	if m.undoRetx > 0 {
		return
	}
	// Every retransmission since the reduction was for a packet that had
	// only been overtaken: there was no congestion loss
	m.undoArmed = false
	m.undo.cwnd = max(m.cwnd, m.undo.cwnd)
	m.ccWindow = m.undo
	if m.state != ccStartup {
		m.setWindow()
	}
}

// onRetransmit counts a retransmission against the reduction in progress;
// one after a timeout, or one that was needed, leaves it as it is
func (m *measurements) onRetransmit(timeout bool) {
	if timeout {
		m.undoArmed = false
	} else if m.undoArmed {
		m.undoRetx++
	}
}

// onRetransmitNeeded: the ACK for a retransmission came a round trip after
// it, so the packet was lost and the reduction stays
func (m *measurements) onRetransmitNeeded() {
	m.undoArmed = false
}

func (m *measurements) rtoNano() uint64 {
	rto := defaultRTO
	if m.srtt != 0 {
		rto = min(m.srtt+max(4*m.rttvar, minRTO), maxRTO)
	}
	return rto
}

// backoff doubles the RTO per attempt. The attempt is clamped to the last
// one: the caller decides when to give up, and its final try is owed a full
// window.
func backoff(rtoNano uint64, attempt uint) uint64 {
	for range min(attempt, maxRetry-1) {
		rtoNano = min(rtoNano*2, maxRTO)
	}
	return rtoNano
}

// pathWindow is pathWindowPackets, or what pathWindowSeconds carry at the
// path's rate if that is more: rare loss is rare in time, not in packets
func (m *measurements) pathWindow(mss uint64) uint64 {
	return max(pathWindowPackets, pathWindowSeconds*m.bwMax/max(mss, 1))
}

// calcPacing spreads the window over a round trip: the time one packet of
// packetSize takes at gain x cwnd / srtt
func (m *measurements) calcPacing(packetSize uint64) uint64 {
	// No RTT sample yet: the initial window over defaultRTO, scaled by the
	// actual size so an ACK does not cost as much send budget as a data packet
	if m.srtt == 0 {
		return (packetSize * initialWindowInterval) / conservativeMTU
	}

	if m.state == ccStartup || m.bwMax == 0 {
		return (packetSize * m.srtt * 100) / (max(m.cwnd, minWindowPackets*conservativeMTU) * startupGain)
	}
	gain := uint64(100)
	switch m.probePhase {
	case ccProbe:
		gain = probeGain
	case ccDrain:
		gain = drainGain
	}
	return packetSize * secondNano * 100 / (m.bwMax * gain)
}
