package qotp

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
)

// =============================================================================
// TEST HELPER
// =============================================================================

func newTestConnection() *Conn {
	return &Conn{
		measurements: newMeasurements(),
	}
}

// testUpdateMeasurements simulates an ACK for a packet sent rttNano ago with
// the given ackedBytesAtSend snapshot. The delivery-rate anchors are set to
// the send time (no delivery event since), so the sample interval equals the
// RTT — the pre-delivery-rate-estimation behavior the assertions encode.
func (c *Conn) testUpdateMeasurements(rttNano uint64, ackLen uint16, ackedBytesAtSend uint64, nowNano uint64) {
	sentTime := nowNano - rttNano
	pkt := &sendPacket{
		// A real data packet: it carries payload, and the estimate counts its
		// wire size. Here they are the same number so the existing
		// expectations about acked.bytes still read directly.
		data:         make([]byte, ackLen),
		wireLen:      ackLen,
		sentTimeNano: sentTime,
		ackedAtSend:  ackState{bytes: ackedBytesAtSend, timeNano: sentTime, sentNano: sentTime},
	}
	c.roundLimited = true // as onAck marks a round whose window was in use
	c.updateMeasurements(rttNano, pkt, nowNano)
}

// =============================================================================
// NEWMEASUREMENTS TESTS
// =============================================================================

func TestMeasurements_New(t *testing.T) {
	m := newMeasurements()

	assert.Equal(t, ccStartup, m.state)
	assert.Equal(t, ccStartup, m.state)
}

// =============================================================================
// INVALID INPUT TESTS
// =============================================================================

func TestMeasurements_UpdateMeasurements_ZeroBytesAcked(t *testing.T) {
	conn := newTestConnection()

	conn.testUpdateMeasurements(100_000_000, 0, 0, 1_000_000_000)
	assert.Equal(t, uint64(0), conn.bwMax, "bandwidth should not update with zero bytes")
}

func TestMeasurements_UpdateMeasurements_ExtremeRTT(t *testing.T) {
	conn := newTestConnection()

	// RTT greater than readDeadline should be rejected
	conn.testUpdateMeasurements(readDeadline+1, 1000, 0, 1_000_000_000)
	assert.Equal(t, uint64(0), conn.bwMax, "bandwidth should not update with extreme RTT")
}

// =============================================================================
// FIRST MEASUREMENT TESTS
// =============================================================================

func TestMeasurements_FirstMeasurement_SRTT(t *testing.T) {
	conn := newTestConnection()

	conn.testUpdateMeasurements(100_000_000, 1000, 0, 1_000_000_000)

	assert.Equal(t, uint64(100_000_000), conn.srtt, "first SRTT should equal measurement")
}

func TestMeasurements_FirstMeasurement_RTTVar(t *testing.T) {
	conn := newTestConnection()

	conn.testUpdateMeasurements(100_000_000, 1000, 0, 1_000_000_000)

	assert.Equal(t, uint64(50_000_000), conn.rttvar, "first RTTVAR should be half of measurement")
}

func TestMeasurements_FirstMeasurement_RTTMin(t *testing.T) {
	conn := newTestConnection()

	conn.testUpdateMeasurements(100_000_000, 1000, 0, 1_000_000_000)

	assert.Equal(t, uint64(100_000_000), conn.rttMinNano, "first RTT should be stored as minimum")
}

func TestMeasurements_FirstMeasurement_Bandwidth(t *testing.T) {
	conn := newTestConnection()

	// First ACK: ackedBytesAtSend=0, acked.bytes becomes 1000
	// delivery rate = (1000 - 0) * 1e9 / 100ms = 10000 B/s
	conn.testUpdateMeasurements(100_000_000, 1000, 0, 1_000_000_000)
	assert.Equal(t, uint64(10000), conn.bwMax, "delivery rate: 1000 bytes delivered over 100ms RTT")
	assert.Equal(t, uint64(1000), conn.acked.bytes, "should track delivered bytes")
	assert.Equal(t, uint64(0), conn.noGrowthRounds, "noGrowthRounds should be 0 after bandwidth increase")
}

func TestMeasurements_FirstMeasurement_StartupState(t *testing.T) {
	conn := newTestConnection()

	conn.testUpdateMeasurements(100_000_000, 1000, 0, 1_000_000_000)

	assert.Equal(t, ccStartup, conn.state, "should remain in startup state")
	assert.Equal(t, ccStartup, conn.state, "should maintain startup gain")
}

// =============================================================================
// RTT CALCULATION TESTS
// =============================================================================

func TestMeasurements_RTT_Increasing(t *testing.T) {
	conn := newTestConnection()
	conn.srtt = 100 * msNano
	conn.rttvar = 50 * msNano

	conn.testUpdateMeasurements(200*msNano, 1000, 0, 1_000_000_000)

	assert.Equal(t, uint64(112500*1000), conn.srtt)
	assert.Equal(t, uint64(62500*1000), conn.rttvar)
}

func TestMeasurements_RTT_Decreasing(t *testing.T) {
	conn := newTestConnection()
	conn.srtt = 200 * msNano
	conn.rttvar = 80 * msNano

	conn.testUpdateMeasurements(100*msNano, 1000, 0, 1_000_000_000)

	assert.Equal(t, uint64(187500*1000), conn.srtt)
	assert.Equal(t, uint64(85*msNano), conn.rttvar)
}

func TestMeasurements_RTT_Stable(t *testing.T) {
	conn := newTestConnection()
	conn.srtt = 100 * msNano
	conn.rttvar = 20 * msNano

	conn.testUpdateMeasurements(100*msNano, 1000, 0, 1_000_000_000)

	assert.Equal(t, uint64(100*msNano), conn.srtt)
	assert.Equal(t, uint64(15*msNano), conn.rttvar)
}

func TestMeasurements_RTT_SmallValues(t *testing.T) {
	conn := newTestConnection()
	conn.srtt = 7
	conn.rttvar = 3

	conn.testUpdateMeasurements(7, 1000, 0, 1_000_000_000)

	// SRTT = 7/8 * 7 + 1/8 * 7 = 7 (stable)
	assert.Equal(t, uint64(7), conn.srtt)
	// RTTVAR = 3/4 * 3 + 1/4 * 0 = 2 (delta=0, integer truncation: 9/4=2)
	assert.Equal(t, uint64(2), conn.rttvar)
}

func TestMeasurements_RTT_VarianceUnderflow(t *testing.T) {
	conn := newTestConnection()
	conn.srtt = 1000
	conn.rttvar = 1

	// Should not panic or underflow
	assert.NotPanics(t, func() {
		conn.testUpdateMeasurements(1000, 1000, 0, 1_000_000_000)
	})
}

// =============================================================================
// RTT MIN TRACKING TESTS
// =============================================================================

func TestMeasurements_RTTMin_Initial(t *testing.T) {
	conn := newTestConnection()

	conn.testUpdateMeasurements(100_000_000, 1000, 0, 1_000_000_000)

	assert.Equal(t, uint64(100_000_000), conn.rttMinNano)
}

func TestMeasurements_RTTMin_HigherDoesNotReplace(t *testing.T) {
	conn := newTestConnection()

	conn.testUpdateMeasurements(100_000_000, 1000, 0, 1_000_000_000)
	conn.testUpdateMeasurements(150_000_000, 1000, 0, 2_000_000_000)

	assert.Equal(t, uint64(100_000_000), conn.rttMinNano, "minimum RTT should not change")
}

func TestMeasurements_RTTMin_LowerReplaces(t *testing.T) {
	conn := newTestConnection()

	conn.testUpdateMeasurements(100_000_000, 1000, 0, 1_000_000_000)
	conn.testUpdateMeasurements(50_000_000, 1000, 0, 3_000_000_000)

	assert.Equal(t, uint64(50_000_000), conn.rttMinNano, "lower RTT should become new minimum")
}

func TestMeasurements_RTTMin_SurvivesHigherSamples(t *testing.T) {
	conn := newTestConnection()

	// First sample: low RTT
	conn.testUpdateMeasurements(50_000_000, 1000, 0, 1_000_000_000)
	assert.Equal(t, uint64(50_000_000), conn.rttMinNano)

	// Many higher samples within the TTL must NOT displace the minimum
	delivered := conn.acked.bytes
	for i := 0; i < filterLen; i++ {
		conn.testUpdateMeasurements(150_000_000, 1000, delivered, uint64(2_000_000_000+i*100_000_000))
		delivered = conn.acked.bytes
	}

	assert.Equal(t, uint64(50_000_000), conn.rttMinNano, "minimum must survive queue-inflated samples within TTL")
}

func TestMeasurements_RTTMin_TTLExpiry(t *testing.T) {
	conn := newTestConnection()

	// First sample: low RTT
	conn.testUpdateMeasurements(50_000_000, 1000, 0, 1_000_000_000)
	assert.Equal(t, uint64(50_000_000), conn.rttMinNano)

	// A higher candidate recorded within the TTL
	delivered := conn.acked.bytes
	conn.testUpdateMeasurements(150_000_000, 1000, delivered, 5_000_000_000)
	assert.Equal(t, uint64(50_000_000), conn.rttMinNano, "minimum still valid")

	// Beyond the 10s TTL of the first sample: the stored candidate takes over
	delivered = conn.acked.bytes
	conn.testUpdateMeasurements(200_000_000, 1000, delivered, 12_000_000_000)
	assert.Equal(t, uint64(150_000_000), conn.rttMinNano,
		"expired minimum falls back to the best still-valid candidate")
}

// =============================================================================
// BANDWIDTH CALCULATION TESTS
// =============================================================================

func TestMeasurements_Bandwidth_Initial(t *testing.T) {
	conn := newTestConnection()

	// ackedBytesAtSend=0, ackLen=1000, rtt=100ms
	// acked.bytes becomes 1000, delivered = 1000-0 = 1000
	// bw = 1000 * 1e9 / 100_000_000 = 10000
	conn.testUpdateMeasurements(100_000_000, 1000, 0, 1_000_000_000)
	assert.Equal(t, uint64(10000), conn.bwMax, "delivery rate: 10000 B/s")
}

func TestMeasurements_Bandwidth_IncreasingDeliveryRate(t *testing.T) {
	conn := newTestConnection()

	// Packet 1: sent when acked.bytes=0, acked with 1000 bytes, rtt=100ms
	// bw = 1000 * 1e9 / 100ms = 10000
	conn.testUpdateMeasurements(100_000_000, 1000, 0, 1_000_000_000)
	assert.Equal(t, uint64(10000), conn.bwMax)

	// Packet 2: sent when acked.bytes=0, acked with 1000 bytes, rtt=50ms
	// acked.bytes now = 2000, delivered = 2000-0 = 2000
	// bw = 2000 * 1e9 / 50ms = 40000
	conn.testUpdateMeasurements(50_000_000, 1000, 0, 2_000_000_000)
	assert.Equal(t, uint64(40000), conn.bwMax, "higher delivery rate should update bwMax")
}

func TestMeasurements_Bandwidth_MaintainsMaxDeliveryRate(t *testing.T) {
	conn := newTestConnection()

	// Packet 1: bw = 1000 * 1e9 / 50ms = 20000
	conn.testUpdateMeasurements(50_000_000, 1000, 0, 1_000_000_000)
	assert.Equal(t, uint64(20000), conn.bwMax)

	// Packet 2: sent when acked.bytes=500, acked with 1000 bytes, rtt=100ms
	// acked.bytes = 2000, delivered = 2000-500 = 1500
	// bw = 1500 * 1e9 / 100ms = 15000 (lower)
	conn.testUpdateMeasurements(100_000_000, 1000, 500, 2_000_000_000)
	assert.Equal(t, uint64(20000), conn.bwMax, "bwMax should not decrease")
}

// =============================================================================
// SLOW START EXIT TESTS
// =============================================================================

func TestMeasurements_StartupToNormal_Transition(t *testing.T) {
	conn := newTestConnection()

	// Round 0: establish baseline bandwidth
	conn.testUpdateMeasurements(50_000_000, 1000, 0, 1_000_000_000)
	assert.Equal(t, ccStartup, conn.state)

	// Simulate 3 rounds with no bandwidth growth (< 25% increase).
	// Each round: send an ACK whose ackedBytesAtSend >= roundAckedTarget
	// to trigger round completion, with the same bandwidth.
	for i := 0; i < int(startupExitRounds); i++ {
		delivered := conn.acked.bytes
		conn.testUpdateMeasurements(50_000_000, 1000, delivered, uint64(2_000_000_000+i*500_000_000))
	}

	assert.Equal(t, ccAvoidance, conn.state, "3 rounds without growth end slow start")
}

func TestMeasurements_StartupToNormal_RemainsInStartup(t *testing.T) {
	conn := newTestConnection()

	// Round 0: establish baseline bandwidth
	conn.testUpdateMeasurements(50_000_000, 1000, 0, 1_000_000_000)

	// Only 2 non-increasing rounds — not enough
	for i := 0; i < int(startupExitRounds)-1; i++ {
		delivered := conn.acked.bytes
		conn.testUpdateMeasurements(50_000_000, 1000, delivered, uint64(2_000_000_000+i*500_000_000))
	}

	assert.Equal(t, ccStartup, conn.state, "should remain in startup before 3 non-increasing rounds")
}

// =============================================================================
// RTO CALCULATION TESTS
// =============================================================================

func TestMeasurements_RTO_Default(t *testing.T) {
	conn := newTestConnection()

	rto := conn.rtoNano()

	assert.Equal(t, uint64(200*msNano), rto, "default RTO should be 200ms")
}

func TestMeasurements_RTO_Standard(t *testing.T) {
	conn := newTestConnection()
	conn.srtt = 100 * msNano
	conn.rttvar = 25 * msNano

	rto := conn.rtoNano()

	assert.Equal(t, uint64(200*msNano), rto, "RTO should be SRTT + 4*RTTVAR")
}

func TestMeasurements_RTO_Minimum(t *testing.T) {
	conn := newTestConnection()
	conn.srtt = 10 * msNano
	conn.rttvar = 5 * msNano

	rto := conn.rtoNano()

	assert.Equal(t, uint64(110*msNano), rto, "the margin above SRTT is at least minRTO")
}

func TestMeasurements_RTO_Maximum(t *testing.T) {
	conn := newTestConnection()
	conn.srtt = 3000 * msNano
	conn.rttvar = 500 * msNano

	rto := conn.rtoNano()

	assert.Equal(t, uint64(2000*msNano), rto, "RTO should be capped at maximum 2s")
}

// =============================================================================
// PACING CALCULATION TESTS
// =============================================================================

func TestMeasurements_Pacing_NoSRTT(t *testing.T) {
	conn := newTestConnection()

	// The initial-window interval is the cost of one full-size packet...
	assert.Equal(t, initialWindowInterval, conn.calcPacing(conservativeMTU),
		"a full-size packet should cost the initial-window interval when no SRTT")
	// ...and a smaller packet costs proportionally less.
	assert.Equal(t, initialWindowInterval/2, conn.calcPacing(conservativeMTU/2))
}

// The window is paced out over one round trip, faster by the gain
func TestMeasurements_Pacing_SpreadsWindowOverRTT(t *testing.T) {
	conn := newTestConnection()
	conn.srtt = 100 * msNano
	conn.cwnd = 10 * 1000

	assert.Equal(t, 100*msNano/10*100/startupGain, conn.calcPacing(1000), "slow start")
	assert.Equal(t, conn.calcPacing(1000)/2, conn.calcPacing(500), "proportional to size")

	// After slow start the delivery rate is paced, whatever the window
	conn.state = ccAvoidance
	conn.bwMax = 1_000_000
	assert.Equal(t, uint64(msNano), conn.calcPacing(1000), "cruise")
	conn.probePhase = ccProbe
	assert.Equal(t, msNano*100/probeGain, conn.calcPacing(1000), "probe")
	conn.probePhase = ccDrain
	assert.Equal(t, msNano*100/drainGain, conn.calcPacing(1000), "drain")
	assert.Equal(t, uint64(0), conn.calcPacing(0))
}

// An ACK is ~3% of a full packet, and must be charged as such: charging it a
// full packet's interval is what let a receiver run up seconds of pacing debt.
func TestMeasurements_Pacing_InitialWindowIsByteProportional(t *testing.T) {
	for _, srtt := range []uint64{0, 100_000_000} {
		conn := newTestConnection()
		conn.srtt = srtt

		full := conn.calcPacing(conservativeMTU)
		ackSized := conn.calcPacing(44)

		assert.Equal(t, full*44/conservativeMTU, ackSized, "srtt=%d", srtt)
		assert.Less(t, ackSized*20, full, "an ACK must cost far less than a full packet")
	}
}

// =============================================================================
// BACKOFF TESTS
// =============================================================================

func TestBackoff(t *testing.T) {
	base := uint64(200 * msNano)
	for _, tc := range []struct {
		name    string
		rto     uint64
		attempt uint
		want    uint64
	}{
		{"none", base, 0, base},
		{"1x", base, 1, base * 2},
		{"2x", base, 2, base * 4},
		{"3x", base, 3, base * 8},
		{"capped at maxRTO", 500 * msNano, 3, maxRTO},
		{"large rto capped", 1000 * msNano, 4, maxRTO},
		{"zero base", 0, 3, 0},
		{"tiny rto", 1, 2, 4},
		// Past the last attempt the schedule stays put: giving up is the
		// caller's decision, and its final try is owed a full window.
		{"clamped to last attempt", base, maxRetry, base << (maxRetry - 1)},
		{"way past", base, 100, base << (maxRetry - 1)},
		{"clamp visible with small rto", 1, 100, 1 << (maxRetry - 1)},
	} {
		assert.Equal(t, tc.want, backoff(tc.rto, tc.attempt), tc.name)
	}
}

// =============================================================================
// EDGE CASE TESTS
// =============================================================================

func TestMeasurements_DivisionByZeroProtection(t *testing.T) {
	conn := newTestConnection()

	// ackedBytesAtSend=0, ackLen=1000, rtt=100ms
	// delivered = 1000 - 0 = 1000, bw = 1000 * 1e9 / 1e8 = 10000
	conn.testUpdateMeasurements(100_000_000, 1000, 0, 1_000_000_000)

	assert.Equal(t, uint64(100_000_000), conn.rttMinNano)
	assert.Equal(t, uint64(10000), conn.bwMax)
}

// NOTE: measurements are updated only by the event-loop goroutine (Flush +
// Listen run in sequence on it), so they are intentionally NOT concurrency-safe
// and there is no concurrent-access test. Supported cross-goroutine access
// (user Write/Read/Ping) goes through the sender/receiver locks instead. See the Thread Safety notes in the README.

// =============================================================================
// INTEGRATION TESTS
// =============================================================================

func TestMeasurements_Integration_StartupToNormal(t *testing.T) {
	conn := newTestConnection()

	// Startup phase - increasing delivery rate (more bytes ACK'd, same RTT)
	for i := 0; i < 5; i++ {
		conn.testUpdateMeasurements(50_000_000, uint16(1000*(i+1)), 0, uint64(1_000_000_000+i*500_000_000))
	}
	assert.Equal(t, ccStartup, conn.state)

	// Plateau - rounds with no bandwidth growth to trigger startup exit.
	// First plateau round still carries high roundBwBest from startup, so
	// we need startupExitRounds+1 rounds: 1 that resets noGrowthRounds + 3 that increment.
	for i := 0; i < int(startupExitRounds)+1; i++ {
		delivered := conn.acked.bytes
		conn.testUpdateMeasurements(50_000_000, 1000, delivered, uint64(4_000_000_000+i*500_000_000))
	}
	assert.NotEqual(t, ccStartup, conn.state)

	// Verify pacing calculation works
	interval := conn.calcPacing(1000)
	assert.Greater(t, interval, uint64(0))
}

// The bandwidth estimate and the pacer must count the same thing. calcPacing
// is handed the encrypted packet size, so the estimate counts wire bytes too —
// otherwise the two drift apart by the header overhead, and an ACK costs send
// budget while contributing nothing to the rate it is charged against.
func TestMeasurements_EstimateCountsWireBytes(t *testing.T) {
	c := newTestConnection()
	const payload, wire = 1400, 1452

	pkt := &sendPacket{
		data:         make([]byte, payload),
		wireLen:      wire,
		sentTimeNano: 1_000_000,
		ackedAtSend:  ackState{timeNano: 1_000_000, sentNano: 1_000_000},
	}
	c.updateMeasurements(1_000_000, pkt, 2_000_000)

	assert.Equal(t, uint64(wire), c.acked.bytes,
		"the estimate counts the packet on the wire, not just its payload")
}

// A zero-payload packet is only ever sent when there is nothing else to send,
// so its rate measures our idleness. It must not pull the estimate down.
func TestMeasurements_ZeroPayloadPacketGivesNoBandwidthSample(t *testing.T) {
	c := newTestConnection()

	probe := &sendPacket{
		data:         nil,
		wireLen:      51,
		sentTimeNano: 1_000_000,
		ackedAtSend:  ackState{timeNano: 1_000_000, sentNano: 1_000_000},
	}
	c.updateMeasurements(1_000_000, probe, 2_000_000)

	assert.Positive(t, c.srtt, "a probe still yields an RTT sample")
	assert.Zero(t, c.bwMax, "but never a bandwidth sample")
}

// =============================================================================
// CONGESTION WINDOW (CUBIC, RFC 9438)
// =============================================================================

const testMss = uint64(1000)

func TestCwnd_SlowStartGrowsByAckedBytes(t *testing.T) {
	m := newMeasurements()
	start := m.cwnd

	m.inFlight = start
	m.onAck(testMss)
	assert.Equal(t, start+testMss, m.cwnd, "one segment per segment ACKed: doubling per round trip")
}

// An application that sends less than the window has not tested it
func TestCwnd_UnusedWindowDoesNotGrow(t *testing.T) {
	m := newMeasurements()
	start := m.cwnd

	m.inFlight = start/2 - 1
	m.onAck(testMss)
	assert.Equal(t, start, m.cwnd)
	assert.False(t, m.roundLimited)

	m.state = ccAvoidance
	m.onAck(testMss)
	assert.Equal(t, start, m.cwnd)
}

// A loss with nothing of ours queued at the bottleneck is not congestion
func TestCongestion_NeedsQueuedPackets(t *testing.T) {
	m := newMeasurements()
	m.cwnd, m.inFlight = 100*testMss, 100*testMss
	m.floorCur, m.floorEver = 20*msNano, 20*msNano

	m.srtt = 20 * msNano
	assert.False(t, m.countLoss(1, testMss), "round trip at its minimum")

	m.srtt = 20*msNano + 400*1000
	assert.False(t, m.countLoss(1, testMss), "two packets queued, and 0.4ms is timing noise")

	m.srtt = 22 * msNano
	assert.True(t, m.countLoss(1, testMss), "nine packets queued")

	m.cwnd = 20 * testMss
	assert.False(t, m.countLoss(1, testMss), "two packets queued")
	assert.False(t, m.countLoss(0, testMss), "nothing lost")
}

// A queue that never drains is part of the recent floor, so what is above that
// is only the top of it: how much is queued is told by the lowest round trip
// of the connection
func TestCongestion_StandingQueueCounts(t *testing.T) {
	m := newMeasurements()
	m.cwnd, m.inFlight = 15*testMss, 15*testMss
	m.floorCur, m.srtt = 130*msNano, 150*msNano
	assert.True(t, m.queueShows())

	m.floorEver = 130 * msNano
	assert.False(t, m.countLoss(1, testMss), "two of 15 packets above a path of 130ms")

	m.floorEver = 50 * msNano
	assert.True(t, m.countLoss(1, testMss), "ten of 15 packets above a path of 50ms")
}

// Without a visible queue, loss is congestion once it is more than
// lossRatePct of what was sent recently, or lossRateLargePct at a window
// large enough for the other checks
func TestCongestion_LossRate(t *testing.T) {
	run := func(cwndPackets, every uint64) bool {
		m := newMeasurements()
		m.cwnd, m.inFlight = cwndPackets*testMss, cwndPackets*testMss
		m.floorCur, m.floorEver, m.srtt = 20*msNano, 20*msNano, 20*msNano
		congested := false
		for i := range 20 * lossWindowPackets {
			lost := uint64(0)
			if i%every == 0 {
				lost = 1
			}
			congested = m.countLoss(lost, testMss) || congested
		}
		return congested
	}
	assert.False(t, run(100, 100), "1%")
	assert.False(t, run(100, 15), "7% at a large window")
	assert.True(t, run(20, 15), "7% at a small window")
	assert.True(t, run(100, 5), "20%")
}

// Loss at the rate seen without a queue is not held against a queue
func TestCongestion_LossCredit(t *testing.T) {
	m := newMeasurements()
	m.cwnd, m.inFlight = 100*testMss, 100*testMss
	m.floorCur, m.floorEver, m.srtt = 20*msNano, 20*msNano, 20*msNano
	m.acked.timeNano = secondNano

	// 1% without a queue
	for i := range uint64(1000) {
		lost := uint64(0)
		if i%100 == 0 {
			lost = 1
		}
		assert.False(t, m.countLoss(lost, testMss))
	}

	// With one, the first loss after 100 packets is covered
	m.srtt = 25 * msNano
	for range 100 {
		assert.False(t, m.countLoss(0, testMss))
	}
	assert.False(t, m.countLoss(1, testMss), "covered by the credit")
	assert.True(t, m.countLoss(3, testMss), "more than the credit")
	assert.Zero(t, m.lossCredit, "a reduction clears the credit")
}

// Jitter raises how far above its minimum the round trip must be
func TestCongestion_JitterMargin(t *testing.T) {
	m := newMeasurements()
	m.cwnd, m.inFlight = 100*testMss, 100*testMss
	m.floorCur, m.floorEver, m.srtt = 20*msNano, 20*msNano, 25*msNano
	assert.True(t, m.countLoss(1, testMss))

	m.rttDev = msNano
	assert.False(t, m.countLoss(1, testMss), "5ms is within 1.5ms + 6 x 1ms")
}

// A probe that loses clearly more than the rounds between probes has filled
// a buffer too small to show as delay: its growth is taken back
func TestProbe_LossWithoutDelay(t *testing.T) {
	// The probe's 100 packets are reported 1ms apart; the first probeLost
	// ACKs every `every` report a loss
	probe := func(cruiseLost, probeLost, every uint64) (before, after, hiAtLoss uint64) {
		m := newMeasurements()
		m.state = ccAvoidance
		m.cwnd, m.inFlight = 100*testMss, 100*testMss
		m.inflightHi = 100 * testMss
		m.floorCur, m.floorEver, m.srtt = 20*msNano, 20*msNano, 20*msNano
		m.probePhase, m.probeRound = ccProbe, probeRounds-1
		m.cruise = lossCount{lost: cruiseLost, sent: 1000}
		m.advancePhase(secondNano) // the probe's last round is over: its packets are reported next
		// Each loss alone is tolerated (as loss the path has): the rule is
		// for what no single loss shows
		m.persistRate, m.persistCredit = 0.01, 10
		for i := range uint64(100) {
			m.acked.timeNano = secondNano + i*msNano
			lost := uint64(0)
			if i%every == 0 && i/every < probeLost {
				lost = 1
			}
			assert.False(t, m.countLoss(lost, testMss))
		}
		before = m.inflightHi
		m.advancePhase(secondNano + 100*msNano)
		return before, m.inflightHi, m.hiAtLoss
	}

	before, after, hiAtLoss := probe(0, 5, 20)
	assert.Less(t, after, before*100/probeStepPct, "5% in the probe, none between")
	assert.Equal(t, before*100/probeStepPct, hiAtLoss, "it recovers to the bound before the last step")

	before, after, _ = probe(10, 2, 20)
	assert.Equal(t, before, after, "2% in the probe, 1% between: random loss")

	before, after, _ = probe(0, 1, 20)
	assert.Equal(t, before, after, "a single packet")

	before, after, _ = probe(0, 5, 1)
	assert.Equal(t, before, after, "5 in a row, 4ms: one burst, one loss event")
}

// Slow start that ends because the rate stopped growing has let the window
// run ahead of the path for startupExitRounds round trips
func TestCwnd_ExitStartupSetsWindowToBDP(t *testing.T) {
	m := newMeasurements()
	m.cwnd = 500_000
	m.bwMax = 1_000_000 // bytes per second
	m.rttMinNano = 100 * msNano

	m.exitStartup(secondNano)
	assert.Equal(t, ccAvoidance, m.state)
	assert.Equal(t, uint64(100_000), m.cwnd, "one round trip of the measured rate")
	assert.Equal(t, uint64(secondNano), m.lossEpochNano, "slow start's own losses do not reduce it again")

	// Never below the initial window, and never raised
	m = newMeasurements()
	m.bwMax, m.rttMinNano = 1000, msNano
	m.exitStartup(secondNano)
	assert.Equal(t, initialWindowPackets*conservativeMTU, m.cwnd)
}

// Losses of a sender that hardly uses the path, a chat say, do not reduce its
// window: its rate is not the path's, and a transfer after it would crawl
func TestCwnd_LossWithUnusedPathReducesNothing(t *testing.T) {
	congested := func(state ccState, inFlight uint64) bool {
		m := newMeasurements()
		m.state = state
		m.cwnd, m.inFlight = 400*testMss, inFlight
		m.bwMax, m.rttMinNano = 100*testMss*50, 20*msNano // the path holds 100 packets
		m.floorCur, m.floorEver, m.srtt = 20*msNano, 20*msNano, 20*msNano
		found := false
		for i := range 20 * lossWindowPackets {
			lost := uint64(0)
			if i%5 == 0 {
				lost = 1
			}
			found = m.countLoss(lost, testMss) || found
		}
		return found
	}
	assert.False(t, congested(ccStartup, testMss), "one packet at a time")
	assert.True(t, congested(ccStartup, 400*testMss), "a full window")
	assert.False(t, congested(ccAvoidance, testMss), "one packet at a time")
	assert.True(t, congested(ccAvoidance, 100*testMss), "a full path, though not a full window")
}

// A round in which the application did not fill the window says nothing about
// the path and must not end slow start
func TestCwnd_AppLimitedRoundsDoNotEndStartup(t *testing.T) {
	c := newTestConnection()
	pkt := func(ackedAtSend, sent uint64) *sendPacket {
		return &sendPacket{data: make([]byte, 1000), wireLen: 1000, sentTimeNano: sent,
			ackedAtSend: ackState{bytes: ackedAtSend, timeNano: sent, sentNano: sent}}
	}
	for i := range uint64(10) {
		now := (i + 1) * secondNano
		c.updateMeasurements(50*msNano, pkt(c.acked.bytes, now-50*msNano), now)
	}
	assert.Equal(t, ccStartup, c.state)
}

// =============================================================================
// RTO BACKOFF CARRIES OVER (RFC 6298 5.5-5.7)
// =============================================================================

// The measured failure: RTO 103ms on a 100ms path, a competing flow fills the
// queue, the RTT passes the RTO, every packet is retransmitted before its ACK
// and none of them gives a sample that could raise the RTO again.
func TestRTO_BackoffCarriesOverUntilFreshSample(t *testing.T) {
	c := newTestConnection()
	c.srtt, c.rttvar = 100*msNano, 0
	rto := c.rtoNano()

	c.onRetransmitTimeout(secondNano)
	assert.Equal(t, uint(1), c.rtoBackoff)

	// A burst of timeouts is one event
	c.onRetransmitTimeout(secondNano + msNano)
	assert.Equal(t, uint(1), c.rtoBackoff)

	c.onRetransmitTimeout(secondNano + rto)
	assert.Equal(t, uint(2), c.rtoBackoff)

	// A packet sent once and acknowledged: the path is measured again
	c.testUpdateMeasurements(250*msNano, 1000, 0, 3*secondNano)
	assert.Equal(t, uint(0), c.rtoBackoff)
	assert.Greater(t, c.rtoNano(), rto, "and the sample itself has raised the RTO")
}

func TestRTO_BackoffIsCapped(t *testing.T) {
	c := newTestConnection()
	c.srtt = 500 * msNano
	for i := range uint64(20) {
		c.onRetransmitTimeout((i + 1) * 10 * secondNano)
	}
	assert.Equal(t, maxRetry, c.rtoBackoff)
}

// The queue is measured against the lowest smoothed round trip of the last
// two periods: a path whose round trip has changed is learned again
func TestCongestion_FloorFollowsPath(t *testing.T) {
	m := newMeasurements()
	m.updateMeasurements(20*msNano, &sendPacket{}, secondNano)
	assert.Equal(t, uint64(20*msNano), m.rttFloor())

	for i := range uint64(100) {
		m.updateMeasurements(40*msNano, &sendPacket{}, secondNano+floorPeriodNano/2+i)
	}
	assert.Equal(t, uint64(20*msNano), m.rttFloor(), "still within two periods")

	for i := range uint64(3) {
		m.updateMeasurements(40*msNano, &sendPacket{}, 2*secondNano+(i+1)*floorPeriodNano)
	}
	assert.InDelta(t, float64(40*msNano), float64(m.rttFloor()), float64(msNano))
	assert.Equal(t, uint64(20*msNano), m.floorEver)
}

// A congestion loss bounds the flight below what was in flight, and the
// sender cruises below the bound
func TestCwnd_LossSetsInflightHi(t *testing.T) {
	m := newMeasurements()
	m.cwnd, m.inFlight = 100*testMss, 90*testMss

	m.onLoss(testMss, secondNano)
	assert.Equal(t, 90*testMss*inflightBetaPct/100, m.inflightHi)
	assert.Equal(t, m.inflightHi*headroomPct/100, m.cwnd)
	assert.Equal(t, ccAvoidance, m.state, "loss ends slow start")
	assert.Equal(t, uint64(secondNano), m.lossEpochNano, "packets sent before now are the same episode")

	// More in flight than the bound, in a probe: the bound is what is cut
	hi := m.inflightHi
	m.inFlight = 2 * hi
	m.onLoss(testMss, 2*secondNano)
	assert.Equal(t, hi*inflightBetaPct/100, m.inflightHi)
}

func TestCwnd_LossFloor(t *testing.T) {
	m := newMeasurements()
	for i := range 50 {
		m.onLoss(testMss, uint64(i+1)*secondNano)
	}
	assert.Equal(t, minWindowPackets*conservativeMTU, m.cwnd)
}

// The window is cwndGainPct of the BDP until a loss has set inflightHi
func TestCwnd_BoundedByBDP(t *testing.T) {
	m := newMeasurements()
	m.state = ccAvoidance
	m.bwMax, m.rttMinNano = 1_000_000, 100*msNano

	m.setWindow()
	assert.Equal(t, 100_000*cwndGainPct/100, m.cwnd)

	m.inflightHi = 200_000
	m.setWindow()
	assert.Equal(t, 200_000*headroomPct/100, m.cwnd)
}

// stepped is hi after n clean rounds of a probe
func stepped(hi, n uint64) uint64 {
	for range n {
		hi = hi * probeStepPct / 100
	}
	return hi
}

// Cruise until a probe is due, probe up to probeRounds rounds, drain one
// round. Every clean round of the probe raises inflightHi, a congested one
// ends it.
func TestProbe_Cycle(t *testing.T) {
	m := newMeasurements()
	m.state = ccAvoidance
	m.bwMax, m.rttMinNano = 1_000_000, 100*msNano
	m.inflightHi = 100 * conservativeMTU

	now := uint64(secondNano)
	m.advancePhase(now)
	assert.Equal(t, ccProbe, m.probePhase, "first probe is due at once")
	assert.Equal(t, 100*conservativeMTU*probeStepPct/100, m.cwnd, "probe goes past inflightHi")

	for range probeRounds - 1 {
		m.advancePhase(now)
		assert.Equal(t, ccProbe, m.probePhase, "a clean round: another step")
	}
	assert.Equal(t, stepped(100*conservativeMTU, probeRounds-1)*probeStepPct/100, m.cwnd)
	m.advancePhase(now)
	assert.Equal(t, ccDrain, m.probePhase)
	assert.Equal(t, stepped(100*conservativeMTU, probeRounds), m.inflightHi, "clean probe")

	m.advancePhase(now)
	assert.Equal(t, ccCruise, m.probePhase)

	// The probe's last round ran with 127 packets of window: the next one
	// is 127 x 0.4 = 50 rounds after it, the drain round included
	rounds := 0
	for m.probePhase == ccCruise {
		m.advancePhase(now)
		rounds++
	}
	assert.Equal(t, 49, rounds)

	m.advancePhase(now)
	assert.Equal(t, ccProbe, m.probePhase)
	m.onLoss(testMss, now)
	hi := m.inflightHi
	m.advancePhase(now)
	assert.Equal(t, ccDrain, m.probePhase, "a congested round ends the probe")
	assert.Equal(t, hi, m.inflightHi, "and takes no step")
}

// A probe takes more steps only while the bound is what holds the flow back:
// not when it is above cwndGainPct of the BDP, nor before there is one
func TestProbe_StepsWhileTheBoundHolds(t *testing.T) {
	probe := func(hi uint64) *measurements {
		m := newMeasurements()
		m.state = ccAvoidance
		m.bwMax, m.rttMinNano = 1_000_000, 100*msNano // the BDP cap is 400kB
		m.inflightHi = hi
		m.advancePhase(secondNano)
		assert.Equal(t, ccProbe, m.probePhase)
		m.advancePhase(secondNano)
		return &m
	}

	m := probe(300_000)
	assert.Equal(t, ccProbe, m.probePhase, "300kB x 0.9 is below the cap: another step")

	// Above the cap the rate, not the bound, holds the flow back: the first
	// round's ACKs are for packets sent before it, so a second round sees
	// whether the delivery rate grows (see TestProbe_GoesOnWhileTheRateGrows)
	m = probe(450_000)
	assert.Equal(t, ccProbe, m.probePhase, "450kB x 0.9 is above the cap: the rate is judged next round")
	assert.Equal(t, uint64(450_000*probeStepPct/100), m.inflightHi, "one step")
	m.advancePhase(secondNano)
	assert.Equal(t, ccDrain, m.probePhase, "the rate did not grow")

	m = probe(math.MaxUint64)
	assert.Equal(t, ccProbe, m.probePhase, "no bound yet: the rate is judged next round")
	m.advancePhase(secondNano)
	assert.Equal(t, ccDrain, m.probePhase, "the rate did not grow")
	assert.Equal(t, uint64(math.MaxUint64), m.inflightHi)
}

// The rate, not the bound, holds the flow back: the probe goes on while the
// delivery rate grows by probeGrowPct a round, up to probeGrowRounds rounds,
// one round without growth allowed. A queue ends it.
func TestProbe_GoesOnWhileTheRateGrows(t *testing.T) {
	start := func() *measurements {
		m := newMeasurements()
		m.state = ccAvoidance
		m.bwMax, m.rttMinNano = 1_000_000, 100*msNano // the BDP cap is 400kB
		m.inflightHi = 450_000                        // above it
		m.advancePhase(secondNano)
		assert.Equal(t, ccProbe, m.probePhase)
		m.advancePhase(secondNano) // round 1: not judged
		assert.Equal(t, ccProbe, m.probePhase)
		return &m
	}
	grow := func(m *measurements) {
		m.lastRoundBw = max(m.lastRoundBw, m.bwMax) * probeGrowPct / 100
	}

	m := start()
	for range probeGrowRounds - 2 {
		grow(m)
		m.advancePhase(secondNano)
		assert.Equal(t, ccProbe, m.probePhase, "the rate grows")
	}
	grow(m)
	m.advancePhase(secondNano)
	assert.Equal(t, ccDrain, m.probePhase, "probeGrowRounds at most")
	hi := uint64(450_000)
	for range probeRounds {
		hi = hi * probeStepPct / 100
	}
	assert.Equal(t, hi, m.inflightHi, "the bound steps probeRounds times only")

	m = start()
	grow(m)
	m.advancePhase(secondNano)
	assert.Equal(t, ccProbe, m.probePhase, "grew")
	m.advancePhase(secondNano)
	assert.Equal(t, ccProbe, m.probePhase, "one round without growth goes on")
	m.advancePhase(secondNano)
	assert.Equal(t, ccDrain, m.probePhase, "the second ends the probe")

	m = start()
	m.floorCur, m.floorEver, m.srtt = 20*msNano, 20*msNano, 25*msNano
	grow(m)
	m.advancePhase(secondNano)
	assert.Equal(t, ccDrain, m.probePhase, "a queue ends it, growth or not")
}

// An ACK sooner after a retransmission than half the minimum round trip is
// for the original: the reorder window doubles, up to a whole rttMin
func TestReorderWindow_WidensOnSpuriousRetransmit(t *testing.T) {
	m := newMeasurements()
	m.rttMinNano = 100 * msNano
	assert.Equal(t, uint64(25*msNano), m.reorderWindowNano())
	m.onReorderShown()
	assert.Equal(t, uint64(50*msNano), m.reorderWindowNano())
	m.onReorderShown()
	m.onReorderShown()
	assert.Equal(t, uint64(100*msNano), m.reorderWindowNano())
}

// On a long path the next probe is due when CUBIC would be back, whatever
// the round trip
func TestProbe_TimeLimit(t *testing.T) {
	m := newMeasurements()
	m.state = ccAvoidance
	m.inflightHi = 800 * conservativeMTU
	m.advancePhase(secondNano) // the probe
	for m.probePhase == ccProbe {
		m.advancePhase(secondNano) // its last round runs with 1021 packets of window
	}
	m.advancePhase(secondNano)    // drain
	m.advancePhase(9300 * msNano) // cbrt(1021 x 0.59) = 8.4s after the probe
	assert.Equal(t, ccCruise, m.probePhase)
	m.advancePhase(9500 * msNano)
	assert.Equal(t, ccProbe, m.probePhase)
}

// A round in which the window was not in use may raise the bandwidth
// estimate but does not age it
func TestBandwidth_UnusedWindowDoesNotAge(t *testing.T) {
	m := newMeasurements()
	m.roundBwBest, m.roundLimited = 1000, true
	m.finishRound()

	for range 2 * filterLen {
		m.roundBwBest = 10
		m.finishRound()
	}
	assert.Equal(t, uint64(1000), m.bwMax, "application sent little")

	for range filterLen {
		m.roundBwBest, m.roundLimited = 10, true
		m.finishRound()
	}
	assert.Equal(t, uint64(10), m.bwMax, "the path gave little")
}

// Below lossRateWindow a loss rate above lossRatePct is congestion, unless no
// queue shows and it is no more than persistGain times the loss the tests
// found staying
func TestCongestion_LossRateLimitAndThePathsLoss(t *testing.T) {
	m := newMeasurements()
	m.state = ccAvoidance
	m.cwnd, m.inFlight, m.inflightHi = 20*testMss, 20*testMss, 20*testMss
	m.floorCur, m.floorEver, m.srtt = 20*msNano, 20*msNano, 20*msNano
	m.acked.timeNano = secondNano

	m.recent = lossCount{lost: 30, sent: 500}
	assert.True(t, m.countLoss(1, testMss), "6%, above 5%")

	m.recent = lossCount{lost: 30, sent: 500}
	m.persistRate, m.persistCredit = 0.04, persistCreditMin
	assert.False(t, m.countLoss(1, testMss), "the tests found 4%: up to 8% is the path's")

	m.recent = lossCount{lost: 28, sent: 500}
	m.persistRate, m.persistCredit = 0.0299, persistCreditMin
	assert.False(t, m.countLoss(1, testMss), "5.8% is below 2 x 2.99%")

	m.recent = lossCount{lost: 30, sent: 500}
	m.persistRate, m.persistCredit = 0.04, persistCreditMin
	m.srtt = 30 * msNano
	assert.True(t, m.countLoss(1, testMss), "with a queue the limit stays")
}

// After slow start, a loss without a queue reduces the window once, and the
// packets after the reduction show whether the loss is the path's: if it
// stays, it is not held against the flow again; if it stops, it was
// congestion, as on a policer, which has no queue to show.
func TestCongestion_LossWithoutQueueIsTested(t *testing.T) {
	start := func() *measurements {
		m := newMeasurements()
		m.cwnd, m.inFlight, m.inflightHi = 100*testMss, 100*testMss, 100*testMss
		m.floorCur, m.floorEver, m.srtt = 20*msNano, 20*msNano, 20*msNano
		m.acked.timeNano = secondNano
		assert.False(t, m.countLoss(1, testMss), "slow start ends by itself")

		m.state = ccAvoidance
		assert.True(t, m.countLoss(1, testMss), "the first loss without a queue")
		m.onLoss(testMss, m.acked.timeNano)
		assert.Equal(t, 100*testMss*lossTestBetaPct/100, m.inflightHi)
		assert.True(t, m.lossTest)
		assert.Equal(t, uint64(200), m.testLen, "two windows: more than four losses' worth at the rate so far")
		assert.False(t, m.countLoss(1, testMss), "reduced already: now it is watched")
		m.acked.timeNano += m.srtt + 1 // what was sent before the reduction is not part of the test
		return &m
	}

	// The loss stays: 4 in 200 packets, 25ms apart (four loss events)
	m := start()
	for i := range uint64(200) {
		m.acked.timeNano += msNano / 2
		lost := uint64(0)
		if i%50 == 25 {
			lost = 1
		}
		assert.False(t, m.countLoss(lost, testMss))
	}
	assert.False(t, m.lossTest)
	assert.InDelta(t, 0.01, m.persistRate, 0.001, "half of the 2% found, half of the 0 before")
	// 8% now: four times what stayed. The credit, 82 packets, covers a
	// burst, and each loss takes three quarters of a packet more than
	// twice the rate that stayed gives back.
	tolerated := 0
	for i := 0; ; i++ {
		lost := uint64(0)
		if i%12 == 0 {
			lost = 1
		}
		if m.countLoss(lost, testMss) {
			break
		}
		tolerated += int(lost)
	}
	assert.InDelta(t, persistGain*0.01*persistHorizon/0.74, tolerated, 10, "more loss than stayed is not the path's")
	assert.True(t, m.lossTestCut, "and the path is tested again")

	// The loss stops
	m = start()
	for range uint64(200) {
		assert.False(t, m.countLoss(0, testMss))
	}
	assert.False(t, m.lossTest)
	assert.Zero(t, m.persistRate)
	assert.True(t, m.countLoss(1, testMss), "it was congestion, and so is the next")
}

// A loss test only says something about a flow that has slowed down: when it
// starts far above what the path holds, as after slow start on a rate
// limiter, the reduction goes down to that
func TestCongestion_LossTestStartsAtWhatThePathHolds(t *testing.T) {
	reduce := func(packets uint64, change func(m *measurements)) *measurements {
		m := newMeasurements()
		m.state = ccAvoidance
		m.cwnd, m.inFlight, m.inflightHi = packets*testMss, packets*testMss, packets*testMss
		m.floorCur, m.floorEver, m.srtt = 20*msNano, 20*msNano, 20*msNano
		m.lastRoundBw = 100 * testMss * 50 // 100 packets per round trip
		m.acked.timeNano = secondNano
		change(&m)
		m.onLoss(testMss, m.acked.timeNano)
		return &m
	}
	usual := func(packets uint64) uint64 { return packets * testMss * inflightBetaPct / 100 }

	m := reduce(300, func(m *measurements) {})
	assert.Equal(t, usual(100), m.inflightHi, "three times too many: from the 100 the path holds")
	assert.True(t, m.lossTest)

	m = reduce(110, func(m *measurements) {})
	assert.Equal(t, usual(110), m.inflightHi, "the usual reduction is enough")

	m = reduce(300, func(m *measurements) { m.lossTest = true })
	assert.Equal(t, usual(300), m.inflightHi, "no test starts")

	m = reduce(300, func(m *measurements) { m.state = ccStartup })
	assert.Equal(t, usual(300), m.inflightHi, "slow start ends without a test")

	m = reduce(300, func(m *measurements) { m.srtt = 40 * msNano })
	assert.Equal(t, usual(300), m.inflightHi, "a queue shows: the round trip includes it")

	m = reduce(20, func(m *measurements) { m.lastRoundBw /= 20 })
	assert.Equal(t, usual(20), m.inflightHi, "too few packets for a round to tell the rate")
}

// The flow's own probe would bring back what a rate limit dropped: a test
// that is still running when the probe starts ends there, and is judged by
// the part that ran
func TestCongestion_ProbeEndsLossTest(t *testing.T) {
	run := func(sent, lost uint64) float64 {
		m := newMeasurements()
		m.state = ccAvoidance
		m.cwnd, m.inFlight, m.inflightHi = 100*testMss, 100*testMss, 100*testMss
		// Each loss its own event
		m.lossTest, m.testLen, m.test = true, 200, lossCount{lost: lost, sent: sent, events: lost}
		m.advancePhase(secondNano) // the probe is due
		assert.Equal(t, ccProbe, m.probePhase)
		assert.False(t, m.lossTest)
		return m.persistRate
	}
	assert.Zero(t, run(100, 0), "half the test without a loss: it stopped")
	assert.InDelta(t, 0.01, run(100, 2), 0.0001, "2 in 100 where 4 in 200 were due: it stayed")
	assert.Zero(t, run(0, 0), "nothing seen")
}

// What is reported lost within half a round trip of an event's first loss is
// one loss event: a burst is one, dense loss one per half round trip
func TestCongestion_LossEvents(t *testing.T) {
	m := newMeasurements()
	m.state = ccStartup // no reductions, only the counting
	m.cwnd, m.inFlight = 100*testMss, 100*testMss
	m.floorCur, m.floorEver, m.srtt = 20*msNano, 20*msNano, 20*msNano
	m.acked.timeNano = secondNano

	// A run of 20 lost packets, reported over 5 ACKs 1ms apart
	for range 5 {
		m.acked.timeNano += msNano
		m.countLoss(4, testMss)
	}
	assert.Equal(t, uint64(20), m.path.lost)
	assert.Equal(t, uint64(1), m.path.events, "one burst")

	// A loss on every ACK, 1ms apart, for 200ms: a new event 11ms after the
	// last one began
	m.acked.timeNano += 100 * msNano
	for range 200 {
		m.acked.timeNano += msNano
		m.countLoss(1, testMss)
	}
	assert.Equal(t, uint64(1+19), m.path.events, "one per 11ms, not one for all")
}

// The test after a reduction is sized by how often loss events come, not by
// how many packets they take: 0.5% in runs of 20 is a run in 4000 packets
func TestCongestion_LossTestSizedByEvents(t *testing.T) {
	// The test sees runs of 20, 8000 packets apart, each reported over 5
	// ACKs; the ACKs are 0.1ms apart
	run := func(runs int) float64 {
		m := newMeasurements()
		m.state = ccAvoidance
		m.cwnd, m.inFlight = 100*testMss, 100*testMss
		m.floorCur, m.floorEver, m.srtt = 20*msNano, 20*msNano, 20*msNano
		m.acked.timeNano = secondNano
		m.path = lossCount{lost: 40, sent: 8000, events: 2}
		m.startLossTest(testMss)
		assert.Equal(t, uint64(16000), m.testLen, "four runs' worth, not 800 packets")

		m.acked.timeNano += m.srtt + 1
		for i := 0; m.lossTest; i++ {
			m.acked.timeNano += msNano / 10
			lost := uint64(0)
			if i%8000 >= 4000 && i%8000 < 4005 && i/8000 < runs {
				lost = 4
			}
			assert.False(t, m.countLoss(lost, testMss), "a test: the reduction is made")
		}
		return m.persistRate
	}
	assert.InDelta(t, 0.0025/2, run(2), 0.0001, "both runs seen: the loss stayed")
	assert.Zero(t, run(1), "one run where four were due: it stopped")
}

// A queue too short to pass the threshold still shows: a buffer drops when
// it is full, so the round trip around its losses is at the top of its range
func TestCongestion_QueueAtPeak(t *testing.T) {
	m := newMeasurements()
	m.cwnd, m.inFlight = 100*testMss, 100*testMss
	m.floorCur, m.rttDev = 20*msNano, 200*1000 // threshold: 0.5ms + 6 x 0.2ms
	m.ceilCur = 20*msNano + 1200*1000

	m.srtt = 20*msNano + 1000*1000
	assert.True(t, m.queueShows(), "1.0ms of a range of 1.2ms")
	assert.True(t, m.countLoss(1, testMss))

	m.srtt = 20*msNano + 600*1000
	assert.False(t, m.queueShows(), "the middle of the range: where random loss falls")

	m.ceilCur, m.srtt = 20*msNano+200*1000, 20*msNano+190*1000
	assert.False(t, m.queueShows(), "a range of 0.2ms is timing noise")
}

// Between probes the estimate is not left to decay with the loss rate: the
// best sample of this probe cycle and of the one before count, until a
// congestion loss
func TestBandwidth_KeepsBestOfProbeCycles(t *testing.T) {
	m := newMeasurements()
	m.state = ccAvoidance
	m.cwnd, m.inFlight, m.inflightHi = 100*testMss, 100*testMss, 100*testMss
	m.roundsToProbe, m.probeAtNano = math.MaxUint64, math.MaxUint64
	m.bwCycle[0] = 1000
	for range 2 * filterLen {
		m.roundLimited, m.roundBwBest = true, 960 // what arrives of 1000 at 4% loss
		m.finishRound()
	}
	assert.Equal(t, uint64(1000), m.bwMax)

	m.onLoss(testMss, secondNano)
	m.roundLimited, m.roundBwBest = true, 960
	m.finishRound()
	assert.Equal(t, uint64(960), m.bwMax, "after a congestion loss: what the last rounds delivered")
}

// One reduction takes at most half the bound, however little is in flight
// at that moment, and the next probe is not left where the window before
// had put it
func TestLoss_TakesAtMostHalfTheBound(t *testing.T) {
	m := newMeasurements()
	m.state = ccAvoidance
	m.cwnd, m.inflightHi = 1000*conservativeMTU, 1000*conservativeMTU
	m.inFlight = 10 * conservativeMTU
	m.roundsToProbe, m.probeAtNano = 10_000, 100*secondNano

	m.onLoss(conservativeMTU, secondNano)

	assert.Equal(t, uint64(500*conservativeMTU), m.inflightHi)
	assert.Equal(t, probeRoundsFor(500), m.roundsToProbe)
	wait := uint64(math.Cbrt(500*probeCubic) * secondNano)
	assert.Equal(t, secondNano+wait*recoverPct/100, m.probeAtNano, "cbrt(500 x 0.59) = 6.6s, recovering: 4.2s from now")
}

// A short queue has drained when its loss is known. The loss is then judged
// as loss without a queue - but the reduction is the one for a queue if
// there was one in the round the packet was sent in.
func TestCongestion_QueueWhenThePacketWasSent(t *testing.T) {
	start := func() *measurements {
		m := newMeasurements()
		m.state = ccAvoidance
		m.cwnd, m.inFlight, m.inflightHi = 100*testMss, 100*testMss, 100*testMss
		m.floorCur, m.floorEver, m.srtt = 100*msNano, 100*msNano, 100*msNano
		m.acked.timeNano = secondNano
		return &m
	}

	m := start()
	assert.True(t, m.countLoss(1, testMss))
	assert.True(t, m.lossTestCut, "no queue then or now: a rate limit, or the path's own loss")

	m = start()
	m.srttRound = 104 * msNano
	m.finishRound() // the round the lost packet was sent in
	m.srttRound = 100 * msNano
	assert.False(t, m.queueShows())
	assert.True(t, m.queueShowed())
	assert.True(t, m.countLoss(1, testMss))
	assert.False(t, m.lossTestCut)
	m.onLoss(testMss, m.acked.timeNano)
	assert.Equal(t, 100*testMss*inflightBetaPct/100, m.inflightHi)
	assert.True(t, m.lossTest, "tested all the same")

	m.finishRound()
	m.finishRound()
	assert.False(t, m.queueShowed(), "two rounds on")
}

// After a loss with a queue the probes come sooner until the bound is back
// where the loss came, and stop there; after a loss without one they do not
func TestProbe_RecoversToTheBoundOfTheLoss(t *testing.T) {
	start := func(withoutQueue bool) *measurements {
		m := newMeasurements()
		m.state = ccAvoidance
		m.rttMinNano = 100 * msNano
		m.cwnd, m.inFlight, m.inflightHi = 1000*conservativeMTU, 1000*conservativeMTU, 1000*conservativeMTU
		m.roundsToProbe, m.probeAtNano = math.MaxUint64, math.MaxUint64
		m.lossTestCut = withoutQueue
		m.onLoss(conservativeMTU, secondNano)
		m.roundsToProbe = math.MaxUint64 // a long path: the time rule is the one that counts
		return &m
	}
	usual := func(packets uint64) uint64 {
		return uint64(math.Cbrt(float64(packets)*probeCubic) * secondNano)
	}
	probe := func(m *measurements, now uint64) (packets uint64) {
		m.advancePhase(now) // cruise: the probe is due
		assert.Equal(t, ccProbe, m.probePhase)
		for m.probePhase == ccProbe {
			packets = m.cwnd / conservativeMTU // the window of the probe's last round
			m.advancePhase(now)
		}
		m.advancePhase(now) // drain
		m.roundsToProbe = math.MaxUint64
		return packets
	}

	m := start(false)
	assert.Equal(t, uint64(1000*conservativeMTU), m.hiAtLoss)
	assert.Equal(t, uint64(850*conservativeMTU), m.inflightHi)
	assert.Equal(t, secondNano+usual(850)*recoverPct/100, m.probeAtNano, "5.0s instead of 7.9s")

	now := m.probeAtNano
	packets := probe(m, now)
	assert.Equal(t, uint64(1000*conservativeMTU), m.inflightHi, "850 x 1.05^4 is past where the loss came: the probe ends there")
	assert.Equal(t, now+usual(packets), m.probeAtNano, "back there: the usual wait")

	now = m.probeAtNano
	probe(m, now)
	assert.Equal(t, stepped(1000*conservativeMTU, probeRounds), m.inflightHi, "and the usual steps")

	// Two reductions: the first probe is short of the bound, the next is due early too
	m = start(false)
	m.inFlight = m.inflightHi
	m.onLoss(conservativeMTU, 2*secondNano)
	assert.Equal(t, uint64(850*conservativeMTU), m.hiAtLoss, "where the latest loss came")
	hi := m.inflightHi
	m.hiAtLoss = 1000 * conservativeMTU
	now = m.probeAtNano
	packets = probe(m, now)
	assert.Equal(t, stepped(hi, probeRounds), m.inflightHi)
	assert.Equal(t, now+usual(packets)*recoverPct/100, m.probeAtNano)

	// A probe that was due by rounds comes at its usual time and takes its usual step
	m = start(false)
	m.roundsToProbe = 0
	probe(m, m.probeAtNano-1)
	assert.Equal(t, stepped(850*conservativeMTU, probeRounds), m.inflightHi)

	m = start(true)
	assert.Zero(t, m.hiAtLoss)
	assert.Equal(t, uint64(1000*conservativeMTU*lossTestBetaPct/100), m.inflightHi)
	assert.Equal(t, secondNano+usual(750), m.probeAtNano, "loss without a queue: the usual wait")
	probe(m, m.probeAtNano)
	assert.Equal(t, stepped(750*conservativeMTU, probeRounds), m.inflightHi)
}

// Loss no more frequent while a queue shows than while none does is the
// path's: the queue verdicts were jitter. Loss that follows the queue is
// congestion, and so is any while there is too little to tell.
func TestCongestion_LossThatDoesNotFollowTheQueue(t *testing.T) {
	run := func(queueLost, queueSent uint64) (bool, *measurements) {
		m := newMeasurements()
		m.state = ccAvoidance
		m.cwnd, m.inFlight, m.inflightHi = 100*testMss, 100*testMss, 100*testMss
		m.floorCur, m.floorEver, m.srtt = 20*msNano, 20*msNano, 25*msNano
		m.acked.timeNano = 10 * secondNano
		m.clear = lossCount{lost: 50, sent: 5000} // 1% without a queue
		m.queue = lossCount{lost: queueLost, sent: queueSent}
		m.persistCredit = 5 // the path's loss, as the tests found it
		assert.True(t, m.queueShows())
		return m.countLoss(1, testMss), &m
	}

	r, m := run(20, 2000)
	assert.False(t, r, "1% with a queue showing, 1% without: the path's loss")
	assert.InDelta(t, 4.0, m.persistCredit, 0.001, "as loss without a queue: the tested rate covers it")

	r, _ = run(100, 2000)
	assert.True(t, r, "5% with a queue showing: the queue makes the loss")

	r, _ = run(5, 500)
	assert.True(t, r, "too little seen with a queue to tell")

	// Counted over the long run: not cleared by a reduction, halved when full
	m.onLoss(testMss, m.acked.timeNano)
	assert.Equal(t, uint64(5000), m.clear.sent)
	m.clear.sent = correlationWindowPackets - m.queue.sent - 1
	m.countLoss(0, testMss)
	assert.InDelta(t, correlationWindowPackets/2, m.queue.sent+m.clear.sent, 1)
}

// Rare loss is rare in time, not in packets: on a fast path the window that
// counts the path's loss covers pathWindowSeconds at the path's rate
func TestPathWindow_CoversSecondsOnAFastPath(t *testing.T) {
	m := newMeasurements()
	assert.Equal(t, pathWindowPackets, m.pathWindow(conservativeMTU), "no rate yet")
	m.bwMax = 1_250_000 // 10 Mbit/s: 10s are ~10k packets
	assert.Equal(t, pathWindowPackets, m.pathWindow(conservativeMTU))
	m.bwMax = 125_000_000 // 1 Gbit/s: 10s are ~1M packets
	assert.Equal(t, pathWindowSeconds*m.bwMax/conservativeMTU, m.pathWindow(conservativeMTU))
}

// A minimum not seen again for probeRTTAfterNano may be the flow's own queue:
// for probeRTTNano, and at least a round trip, at most half the BDP is in
// flight, so the queue drains. A sample near the minimum resets the watch.
func TestProbeRTT_DrainsAQueueThatHidesTheMinimum(t *testing.T) {
	m := newMeasurements()
	m.state = ccAvoidance
	m.bwMax = 1_000_000 // with a 20ms minimum the BDP is 20kB
	start := uint64(secondNano)
	now := start
	sample := func(rtt uint64) {
		m.updateMeasurements(rtt, &sendPacket{}, now)
		m.setWindow()
	}

	sample(20 * msNano)
	for now < start+probeRTTAfterNano {
		now += 100 * msNano
		sample(60 * msNano) // the queue hides the minimum
		assert.Zero(t, m.probeRTTEndNano, "not before probeRTTAfterNano")
	}
	for m.probeRTTEndNano == 0 && now < start+rttMinTTLNano {
		now += 100 * msNano
		sample(60 * msNano)
	}
	assert.NotZero(t, m.probeRTTEndNano, "before the minimum expires")
	assert.Equal(t, uint64(20*msNano), m.rttMinNano)
	assert.Equal(t, uint64(10_000), m.cwnd, "half the BDP")
	began := now

	for m.probeRTTEndNano != 0 {
		now += 50 * msNano
		sample(20 * msNano) // drained
	}
	assert.Equal(t, began+probeRTTNano, now, "probeRTTNano, longer than srtt here")
	assert.Greater(t, m.cwnd, uint64(10_000), "the window is back")
	assert.Equal(t, now, m.rttMinSeenNano, "the watch starts over")

	// Near the minimum, within what jitter adds, is seen
	for range 300 {
		now += 100 * msNano
		if now%(5*secondNano) == 0 {
			sample(20*msNano + queueDelayMin/2)
		} else {
			sample(60 * msNano)
		}
		assert.Zero(t, m.probeRTTEndNano, "the minimum shows every 5s")
	}
}

// In startup the window grows from the minimum: no ProbeRTT
func TestProbeRTT_NotInStartup(t *testing.T) {
	m := newMeasurements()
	now := uint64(secondNano)
	m.updateMeasurements(20*msNano, &sendPacket{}, now)
	for range 100 {
		now += 100 * msNano
		m.updateMeasurements(60*msNano, &sendPacket{}, now)
	}
	assert.Equal(t, ccStartup, m.state)
	assert.Zero(t, m.probeRTTEndNano)
}

// A loss that ended slow start, whose retransmissions all prove unneeded,
// was reordering: slow start resumes with the window it had
func TestCwnd_UndoSpuriousStartupExit(t *testing.T) {
	m := newMeasurements()
	m.cwnd, m.inFlight = 40*testMss, 38*testMss

	m.onLoss(testMss, secondNano)
	m.onRetransmit(false)
	m.onRetransmit(false)
	assert.Equal(t, ccAvoidance, m.state)

	m.onSpuriousRetransmit()
	assert.Equal(t, ccAvoidance, m.state, "one retransmission still open")
	m.onSpuriousRetransmit()
	assert.Equal(t, ccStartup, m.state)
	assert.Equal(t, uint64(math.MaxUint64), m.inflightHi)
	assert.Equal(t, 40*testMss, m.cwnd)
	assert.False(t, m.undoArmed)
}

// One needed retransmission, or a timeout, leaves the reduction as it is
func TestCwnd_UndoNotAfterNeededRetransmit(t *testing.T) {
	for _, needed := range []func(m *measurements){
		func(m *measurements) { m.onRetransmitNeeded() },
		func(m *measurements) { m.onRetransmit(true) },
	} {
		m := newMeasurements()
		m.cwnd, m.inFlight = 40*testMss, 38*testMss
		m.onLoss(testMss, secondNano)
		m.onRetransmit(false)
		hi := m.inflightHi
		needed(&m)
		m.onSpuriousRetransmit()
		assert.Equal(t, ccAvoidance, m.state)
		assert.Equal(t, hi, m.inflightHi)
	}
}

// Two reductions before the first is resolved: undo goes back before both
func TestCwnd_UndoTwoReductions(t *testing.T) {
	m := newMeasurements()
	m.state, m.cwnd, m.inFlight, m.inflightHi = ccAvoidance, 100*testMss, 90*testMss, 100*testMss
	m.onLoss(testMss, secondNano)
	m.onRetransmit(false)
	m.onLoss(testMss, 2*secondNano)
	m.onRetransmit(false)
	assert.Less(t, m.inflightHi, 80*testMss)

	m.onSpuriousRetransmit()
	m.onSpuriousRetransmit()
	assert.Equal(t, 100*testMss, m.inflightHi)
	assert.False(t, m.lossTest, "the loss test of the undone reduction is dropped")
}
