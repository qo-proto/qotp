package qotp

import (
	"net"
	"runtime"
	"syscall"
	"testing"
	"weak"

	"github.com/stretchr/testify/assert"
)

// readyConn is an established connection of a test listener, which last heard
// from its peer at the time given
func readyConn(t *testing.T, l *Listener, connId, heardNano uint64) *Conn {
	t.Helper()
	c, err := l.newConn(connId, getTestRemoteAddr(), nil)
	assert.NoError(t, err)
	key := make([]byte, 32)
	c.sndKey, c.rcvKey, c.phase = key, key, phaseReady
	c.maxPUDue = false
	c.lastReadTimeNano = heardNano
	c.updateRTT(20 * msNano)
	c.rcv.freeAdvertise() // the peer knows the window
	return c
}

// A write that fails is a lost packet: the link may be back in a moment. Only
// a closed socket ends the connection at once.
func TestFlush_WriteErrorIsALostPacket(t *testing.T) {
	l, _ := createTestListeners()
	socket := l.localConn.(*testSocket)
	now := uint64(secondNano)
	c := readyConn(t, l, 1, now)
	s := c.Stream(0)
	_, err := s.Write([]byte("data"))
	assert.NoError(t, err)

	socket.err = syscall.ENETUNREACH
	l.Flush(now)
	assert.NoError(t, c.closeError())
	assert.Equal(t, 4, c.dataInFlight, "in flight like a packet that was sent")

	socket.err = nil
	now += c.rtoNano() + msNano
	l.Flush(now)
	assert.Len(t, sent(l), 1, "sent again once the RTO has run out")

	socket.err = net.ErrClosed
	_, err = s.Write([]byte("more"))
	assert.NoError(t, err)
	l.Flush(now + 100*msNano)
	assert.ErrorIs(t, c.closeError(), ErrConnectionClosed)
}

// Flush goes on to the other connections after it has ended one
func TestFlush_GoesOnAfterAnEndedConnection(t *testing.T) {
	now := uint64(100 * secondNano)
	silent := now - readDeadline - 1
	for name, end := range map[string]func(l *Listener){
		"silent, without streams": func(l *Listener) { readyConn(t, l, 1, silent) },
		"silent, with a stream":   func(l *Listener) { readyConn(t, l, 1, silent).Stream(0) },
		"finished for too long":   func(l *Listener) { readyConn(t, l, 1, now).finishedNano = silent },
		"stream out of attempts": func(l *Listener) {
			c := readyConn(t, l, 1, now)
			c.Stream(0)
			c.snd.queueData(0, []byte("lost"))
			pkt := c.snd.readyToSend(0, nil, 1000, true)
			c.snd.markSent(pkt, 44, silent, ackState{})
			pkt.sentCount = maxRetry
		},
	} {
		t.Run(name, func(t *testing.T) {
			l, _ := createTestListeners()
			end(l)
			_, err := readyConn(t, l, 2, now).Stream(0).Write([]byte("due now"))
			assert.NoError(t, err)

			l.Flush(now)
			assert.Equal(t, 1, l.connMap.size(), "the first connection is gone")
			assert.Len(t, sent(l), 1, "and the second one has sent")
		})
	}
}

// A connection whose streams had all finished is removed after a while. A
// stream opened on it later says so instead of taking data that goes nowhere.
func TestFlush_RemovedConnectionTakesNoData(t *testing.T) {
	l, _ := createTestListeners()
	now := uint64(secondNano)
	c := readyConn(t, l, 1, now)
	l.Flush(now) // finished as of now

	now += readDeadline + 1
	c.lastReadTimeNano = now // the peer is still there
	l.Flush(now)
	assert.Equal(t, 0, l.connMap.size())

	n, err := c.Stream(7).Write([]byte("data"))
	assert.Equal(t, 0, n)
	assert.ErrorIs(t, err, ErrConnectionClosed)
}

// Flush leaves out a connection with nothing due, until a packet for it
// arrives, the user does something with it, or the wait it reported is over
func TestFlush_LeavesOutWhatIsNotDue(t *testing.T) {
	l, _ := createTestListeners()
	now := uint64(secondNano)
	c := readyConn(t, l, 1, now)
	s := c.Stream(0)
	assert.Equal(t, minDeadline, l.Flush(now))

	c.snd.queueData(0, []byte("a")) // nobody says so
	now += minDeadline / 4
	assert.Equal(t, minDeadline*3/4, l.Flush(now), "what is left of the wait")
	assert.Empty(t, sent(l))
	now += minDeadline * 3 / 4
	l.Flush(now)
	assert.Len(t, sent(l), 1, "the wait is over")

	for l.Flush(now) == 0 {
	}
	_, err := s.Write([]byte("b"))
	assert.NoError(t, err)
	now += msNano
	l.Flush(now)
	assert.Len(t, sent(l), 1, "the user has written")
}

// What happens by itself has to be in the wait that Flush reports: nothing
// else may wake the loop for it
func TestFlush_WaitCoversEveryTimer(t *testing.T) {
	now := uint64(secondNano)
	inFlight := func(t *testing.T, c *Conn, streamID uint32, reliable bool, sentNano uint64) {
		c.snd.queueData(streamID, make([]byte, 100))
		pkt := c.snd.readyToSend(streamID, nil, 1000, reliable)
		c.snd.markSent(pkt, 140, sentNano, ackState{})
		c.dataInFlight += 100
	}
	for _, tt := range []struct {
		name  string
		setup func(t *testing.T, c *Conn) (wantNano uint64)
	}{
		{"a best-effort packet expires", func(t *testing.T, c *Conn) uint64 {
			inFlight(t, c, 0, false, now-50*msNano)
			return c.rtoNano() - 50*msNano
		}},
		{"the room of an expired one is for any stream", func(t *testing.T, c *Conn) uint64 {
			inFlight(t, c, 0, false, now-c.rtoNano())
			return 0
		}},
		{"a gap is skipped", func(t *testing.T, c *Conn) uint64 {
			c.Stream(0).SetGapTimeoutNano(30 * msNano)
			c.rcv.markUnreliable(0)
			c.rcv.insert(0, 10, make([]byte, 10), false, now)
			for c.rcv.getSndAck() != nil {
			}
			return 30 * msNano
		}},
		{"a second ACK is not paced", func(t *testing.T, c *Conn) uint64 {
			c.rcv.queueAck(0, 0, 1, false)
			c.rcv.queueAck(0, 1, 1, false)
			return 0
		}},
		{"a packet is lost while the peer's window is closed", func(t *testing.T, c *Conn) uint64 {
			inFlight(t, c, 0, true, now)
			c.snd.streams[0].inFlight[0].head.next.value.ackGap = 1 // overtaken: the time threshold holds
			c.rcvWndSize, c.rwndProbeNano = 0, now
			return c.srtt + c.reorderWindowNano()
		}},
		{"a round trip after a retransmission into the closed window", func(t *testing.T, c *Conn) uint64 {
			c.dataInFlight, c.rcvWndSize, c.rwndProbeNano = 5000, 2000, now
			c.closedRetxBytes, c.closedRetxStartNano = 1000, now-5*msNano
			return c.srtt - 5*msNano
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l, _ := createTestListeners()
			c := readyConn(t, l, 1, now)
			c.Stream(0)
			want := tt.setup(t, c)
			assert.Less(t, want, minDeadline, "or the wait shows nothing")
			assert.Equal(t, want, l.Flush(now))
		})
	}
}

// What may be retransmitted into a closed window is limited per round trip.
// The round trip starts with its first retransmission, whenever Flush ran.
func TestFlush_ClosedWindowRoundTripStartsWithARetransmission(t *testing.T) {
	l, _ := createTestListeners()
	now := uint64(secondNano)
	c := readyConn(t, l, 1, now)
	c.Stream(0)
	c.snd.queueData(0, make([]byte, 100))
	pkt := c.snd.readyToSend(0, nil, 1000, true)
	c.snd.markSent(pkt, 140, now, ackState{})
	c.dataInFlight, c.rcvWndSize = 5000, 2000

	for ; pkt.sentCount == 0; now += msNano {
		c.touched.Store(true)
		assert.Zero(t, c.closedRetxBytes)
		l.Flush(now)
	}
	assert.Equal(t, 100, c.closedRetxBytes)
	assert.Equal(t, now-msNano, c.closedRetxStartNano)
}

// Nothing of the listener's holds on to a connection that has ended: it may
// have megabytes of data
func TestFlush_EndedConnectionsAreFreed(t *testing.T) {
	l, _ := createTestListeners()
	now := uint64(100 * secondNano)
	var conns []weak.Pointer[Conn]
	for id := range uint64(5) {
		c := readyConn(t, l, id+1, now)
		_, err := c.Stream(0).Write([]byte("data"))
		assert.NoError(t, err)
		conns = append(conns, weak.Make(c))
	}
	for range 10 {
		l.Flush(now)
	}
	now += readDeadline + 1
	l.Flush(now)
	for range conns {
		s, err := l.Listen(0, now)
		assert.NoError(t, err)
		assert.NotNil(t, s, "each stream is told")
	}
	l.Flush(now)

	runtime.GC()
	for i, c := range conns {
		assert.Nil(t, c.Value(), "connection %d", i)
	}
	runtime.KeepAlive(l)
}
