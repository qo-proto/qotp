package qotp

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// =============================================================================
// Two listeners joined by a simulated path that loses, repeats and reorders
// packets. One goroutine and its own clock: a seed gives the same run always.
// =============================================================================

type lossyNet struct {
	t         *testing.T
	nowNano   uint64
	delayNano uint64
	// what happens to a packet: how often it arrives, and how much later
	fate     func(from *lossySide) (copies int, extraNano uint64)
	sides    [2]*lossySide
	callback func(side int, s *Stream) // as the one of Loop
}

type lossySide struct {
	net      *lossyNet
	id       int
	listener *Listener
	arriving []lossyPacket // by arrival time
	sent     int
	dueNano  uint64 // when Flush wants to be called again
	woken    bool
}

type lossyPacket struct {
	atNano uint64
	data   []byte
}

func lossyAddr(side int) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(side + 1)}), 1)
}

func (c *lossySide) hasArrived() bool {
	return len(c.arriving) > 0 && c.arriving[0].atNano <= c.net.nowNano
}

func (c *lossySide) ReadFromUDPAddrPort(p []byte, _, _ uint64) (int, netip.AddrPort, netip.Addr, uint64, error) {
	if !c.hasArrived() {
		return 0, netip.AddrPort{}, netip.Addr{}, 0, os.ErrDeadlineExceeded
	}
	n := copy(p, c.arriving[0].data)
	c.arriving = c.arriving[1:]
	return n, lossyAddr(1 - c.id), netip.Addr{}, 0, nil
}

func (c *lossySide) WriteToUDPAddrPort(b []byte, _ netip.AddrPort, _ netip.Addr, _ uint64) error {
	c.sent++
	peer := c.net.sides[1-c.id]
	copies, extraNano := c.net.fate(c)
	for range copies {
		peer.arriving = append(peer.arriving, lossyPacket{c.net.nowNano + c.net.delayNano + extraNano, bytes.Clone(b)})
	}
	slices.SortStableFunc(peer.arriving, func(x, y lossyPacket) int { return cmp.Compare(x.atNano, y.atNano) })
	return nil
}

func (c *lossySide) TimeoutReadNow() error   { c.woken = true; return nil }
func (c *lossySide) Close() error            { return nil }
func (c *lossySide) LocalAddrString() string { return "simulated" }

// newLossyNet has side 0 dial side 1 over a path that delivers everything
func newLossyNet(t *testing.T, delayNano uint64) (*lossyNet, *Conn) {
	n := &lossyNet{
		t: t, nowNano: 100 * secondNano, delayNano: delayNano,
		fate:     func(*lossySide) (int, uint64) { return 1, 0 },
		callback: func(int, *Stream) {},
	}
	for i, seed := range [][64]byte{testPrvSeed1, testPrvSeed2} {
		side := &lossySide{net: n, id: i}
		l, err := Listen(withNetworkConn(side), WithSeed(seed))
		assert.NoError(t, err)
		side.listener = l
		n.sides[i] = side
	}
	c, err := n.sides[0].listener.Dial(lossyAddr(1).String())
	assert.NoError(t, err)
	return n, c
}

// run is Loop for both sides, until the time is over or done says so
func (n *lossyNet) run(d time.Duration, done func() bool) time.Duration {
	start := n.nowNano
	for n.nowNano < start+uint64(d) && !done() {
		for _, c := range n.sides {
			for n.nowNano >= c.dueNano || c.woken || c.hasArrived() {
				c.woken = false
				c.dueNano = n.nowNano + c.listener.Flush(n.nowNano)
				s, err := c.listener.Listen(0, n.nowNano)
				assert.NoError(n.t, err)
				n.callback(c.id, s)
			}
		}
		n.nowNano += msNano / 10
	}
	return time.Duration(n.nowNano - start)
}

func never() bool { return false }

// loseNext loses the next packet of a side and nothing else
func (n *lossyNet) loseNext(side int) {
	lost := n.sides[side].sent + 1
	n.fate = func(from *lossySide) (int, uint64) {
		if from.id == side && from.sent == lost {
			return 0, 0
		}
		return 1, 0
	}
}

// readAll reads what there is, and reports the end of the stream
func readAll(t *testing.T, s *Stream) (data []byte, ended bool) {
	for {
		part, err := s.Read()
		data = append(data, part...)
		if err != nil {
			assert.ErrorIs(t, err, io.EOF)
			return data, true
		}
		if part == nil {
			return data, false
		}
	}
}

// =============================================================================
// SINGLE LOSSES AT THE END OF A STREAM
// =============================================================================

// A best-effort packet that is lost right before the close is never
// acknowledged, and the sender is done all the same
func TestLossy_BestEffortLostBeforeClose(t *testing.T) {
	n, c := newLossyNet(t, 10*msNano)
	n.callback = func(side int, s *Stream) {
		if side == 1 && s != nil {
			if _, ended := readAll(t, s); ended {
				s.Close()
			}
		}
	}
	s := c.Stream(1)
	s.SetReliable(false)
	s.Write([]byte("first"))
	n.run(time.Second, never)

	n.loseNext(0)
	s.Write([]byte("lost"))
	n.run(2*time.Millisecond, never)
	s.Write([]byte("last"))
	s.Close()
	took := n.run(10*time.Second, func() bool { return !c.listener.HasActiveStreams() })

	assert.Less(t, took, time.Second)
	assert.NoError(t, c.closeError())
}

// The data behind a gap, and the end, come without a packet when the gap
// times out: the callback is given the stream for them
func TestLossy_BestEffortGapReachesCallback(t *testing.T) {
	n, c := newLossyNet(t, 10*msNano)
	var got []byte
	ended := false
	n.callback = func(side int, s *Stream) {
		if side == 1 && s != nil {
			part, end := readAll(t, s)
			got, ended = append(got, part...), ended || end
		}
	}
	s := c.Stream(1)
	s.SetReliable(false)
	s.Write([]byte("one,"))
	n.run(time.Second, never)

	n.loseNext(0)
	s.Write([]byte("two,"))
	n.run(2*time.Millisecond, never)
	s.Write([]byte("three"))
	s.Close()
	n.run(time.Second, func() bool { return ended })

	assert.Equal(t, "one,three", string(got))
	assert.True(t, ended)
}

// A callback that reads once per call sees the end too, though the last data
// and the close came in one packet
func TestLossy_EndReachesCallbackThatReadsOnce(t *testing.T) {
	n, c := newLossyNet(t, 10*msNano)
	var got []byte
	ended := false
	n.callback = func(side int, s *Stream) {
		if side == 1 && s != nil {
			part, err := s.Read()
			got, ended = append(got, part...), ended || err == io.EOF
		}
	}
	s := c.Stream(1)
	s.Write([]byte("all"))
	s.Close()
	n.run(time.Second, never)

	assert.Equal(t, "all", string(got))
	assert.True(t, ended)
}

// A packet of the peer that arrives between Close and the close going out
// must not pass for its acknowledgement: a lost close would not be repeated
func TestLossy_CloseNotAckedBeforeItIsSent(t *testing.T) {
	n, c := newLossyNet(t, 10*msNano)
	var atPeer *Stream
	ended := false
	n.callback = func(side int, s *Stream) {
		if side == 1 && s != nil {
			atPeer = s
			_, end := readAll(t, s)
			ended = ended || end
		}
	}
	s := c.Stream(1)
	s.Write([]byte("question"))
	n.run(time.Second, never)

	atPeer.Write([]byte("answer"))
	atPeer.Close()
	n.run(time.Second, func() bool { return len(n.sides[0].arriving) > 0 })
	n.nowNano = n.sides[0].arriving[0].atNano
	s.Close()
	_, err := c.listener.Listen(0, n.nowNano) // the loop was waiting for a packet
	assert.NoError(t, err)
	_, end := readAll(t, s)
	assert.True(t, end)

	n.loseNext(0)
	n.run(5*time.Second, func() bool { return ended })
	assert.True(t, ended)
}

// =============================================================================
// BEST-EFFORT STREAMS AND PINGS OVER A LOSSY PATH
// =============================================================================

// Every gap waits for its own timeout, not for those of the gaps before it:
// with 20 losses a second the stream must not fall behind
func TestLossy_BestEffortKeepsUp(t *testing.T) {
	const size = 500
	n, c := newLossyNet(t, 25*msNano)
	r := rand.New(rand.NewPCG(1, 1))
	var unread []byte
	read, oldestNano := 0, uint64(0)
	n.callback = func(side int, s *Stream) {
		if side == 0 || s == nil {
			return
		}
		part, _ := s.Read()
		unread = append(unread, part...)
		for ; len(unread) >= size; unread = unread[size:] { // whole packets are lost, so the framing holds
			read++
			oldestNano = max(oldestNano, n.nowNano-binary.LittleEndian.Uint64(unread))
		}
	}
	s := c.Stream(1)
	s.SetReliable(false)
	const messages = 2000
	for i := range messages {
		message := make([]byte, size)
		binary.LittleEndian.PutUint64(message, n.nowNano)
		s.Write(message)
		n.run(2500*time.Microsecond, never)
		if i == messages/5 { // from here on each message has a packet of its own
			oldestNano = 0
			n.fate = func(from *lossySide) (int, uint64) {
				if from.id == 0 && r.IntN(100) < 5 {
					return 0, 0
				}
				return 1, 0
			}
		}
	}
	assert.Greater(t, read, messages*90/100)
	assert.Less(t, oldestNano, 25*msNano+defaultGapTimeoutNano+20*msNano, "the path, one gap timeout, and what was sent at once")
}

// The dialed side has no RTT sample from a handshake that lost a packet. On a
// path slower than defaultRTO its best-effort packets must be tracked until
// their ACKs can arrive, or it never gets one
func TestLossy_BestEffortGetsRTTSample(t *testing.T) {
	n, c := newLossyNet(t, 150*msNano)
	n.loseNext(0)
	var atPeer *Stream
	n.callback = func(side int, s *Stream) {
		if side == 1 && s != nil {
			atPeer = s
		}
	}
	c.Stream(1).Write([]byte("request"))
	n.run(5*time.Second, func() bool { return atPeer != nil })
	assert.Zero(t, atPeer.conn.srtt)

	atPeer.SetReliable(false)
	for range 100 {
		atPeer.Write(make([]byte, 1000))
		n.run(20*time.Millisecond, never)
	}
	assert.InDelta(t, 300*msNano, atPeer.conn.srtt, 20*msNano)
}

// A ping that is lost goes again: with one every 20s, one loss would end an
// idle connection
func TestLossy_PingKeepsIdleConnection(t *testing.T) {
	n, c := newLossyNet(t, 25*msNano)
	s := c.Stream(1)
	s.Write([]byte("hello"))
	n.run(time.Second, never)
	for range 4 {
		n.loseNext(0)
		s.Ping()
		n.run(20*time.Second, never)
	}
	for _, side := range n.sides {
		assert.Len(t, side.listener.connMap.values(), 1)
	}
}

// =============================================================================
// RANDOM CONNECTIONS
// =============================================================================

// lossyFlow is what one side sends and receives on a stream
type lossyFlow struct {
	s       *Stream
	data    []byte
	written int
	closed  bool
	got     []byte
	ended   bool
}

// Whatever the path does, both sides see the end of every stream, reliable
// data is complete, and nothing is left of the streams afterwards
func TestLossy_RandomConnections(t *testing.T) {
	for seed := range uint64(150) {
		randomConnection(t, seed, false)
		randomConnection(t, seed, true)
		if t.Failed() {
			t.Fatalf("seed %d", seed)
		}
	}
}

// randomConnection opens up to 8 streams at side 0, sends random data on them
// in both directions and closes them. Every third is best-effort. readOnce:
// the callback reads once per call.
func randomConnection(t *testing.T, seed uint64, readOnce bool) {
	r := rand.New(rand.NewPCG(seed, 7))
	n, c := newLossyNet(t, uint64(1+r.IntN(60))*msNano)
	lossPct := []int{0, 1, 5, 20}[r.IntN(4)]
	repeatPct := []int{0, 0, 10}[r.IntN(3)]
	jitterNano := []uint64{0, 2 * msNano, 20 * msNano}[r.IntN(3)]
	n.fate = func(*lossySide) (int, uint64) {
		copies := 1
		if r.IntN(100) < lossPct {
			copies = 0
		} else if r.IntN(100) < repeatPct {
			copies = 2
		}
		return copies, r.Uint64N(jitterNano + 1)
	}
	smallBuffer := r.IntN(3) == 0
	streams := uint32(1 + r.IntN(8))

	var flows [2]map[uint32]*lossyFlow
	flow := func(side int, s *Stream) *lossyFlow {
		f := flows[side][s.StreamID()]
		if f == nil {
			f = &lossyFlow{s: s, data: make([]byte, r.IntN(4)*r.IntN(20_000))}
			for i := range f.data {
				f.data[i] = byte(r.Uint32())
			}
			if s.StreamID()%3 == 0 {
				s.SetReliable(false)
				s.SetGapTimeoutNano(r.Uint64N(200) * msNano)
			}
			flows[side][s.StreamID()] = f
		}
		return f
	}
	n.callback = func(side int, s *Stream) {
		if s == nil {
			return
		}
		if smallBuffer {
			s.conn.rcv.capacity = 8000
		}
		f := flow(side, s)
		if readOnce {
			part, err := s.Read()
			f.got, f.ended = append(f.got, part...), f.ended || err == io.EOF
		} else {
			part, ended := readAll(t, s)
			f.got, f.ended = append(f.got, part...), ended
		}
	}
	for side := range flows {
		flows[side] = make(map[uint32]*lossyFlow)
	}
	for id := range streams {
		flow(0, c.Stream(id))
	}

	done := func() bool {
		for side := range flows {
			for id := range streams {
				if f := flows[side][id]; f == nil || !f.ended || !f.closed {
					return false
				}
			}
		}
		return !n.sides[0].listener.HasActiveStreams() && !n.sides[1].listener.HasActiveStreams()
	}
	for took := time.Duration(0); took < 60*time.Second && !done(); {
		for side := range flows {
			for id := range streams {
				f := flows[side][id]
				switch {
				case f == nil: // not opened at the peer yet
				case f.written < len(f.data):
					part := f.data[f.written:]
					sent, err := f.s.Write(part[:min(len(part), 1+r.IntN(5000))])
					assert.NoError(t, err)
					f.written += sent
				case !f.closed:
					f.s.Close()
					f.closed = true
				case r.IntN(40) == 0:
					f.s.Ping()
				}
			}
		}
		took += n.run(time.Duration(1+r.IntN(30))*time.Millisecond, never)
	}

	what := fmt.Sprintf("seed %d, read once %v", seed, readOnce)
	assert.True(t, done(), what)
	for side := range flows {
		for id, f := range flows[side] {
			if sent := flows[1-side][id]; sent != nil && id%3 != 0 {
				assert.True(t, bytes.Equal(sent.data, f.got), "%s: data of stream %d", what, id)
			}
		}
		for _, c := range n.sides[side].listener.connMap.values() {
			assert.NoError(t, c.closeError(), what)
			assert.Zero(t, c.dataInFlight, what)
			assert.Zero(t, c.snd.size, what)
			assert.Zero(t, c.rcv.len, what)
			assert.Zero(t, c.peerStreams, what)
			assert.Empty(t, c.streams.values(), what)
			assert.Empty(t, c.snd.streams, what)
			assert.Empty(t, c.rcv.streams, what)
		}
	}
}
