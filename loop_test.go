package qotp

import (
	"net"
	"syscall"
	"testing"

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
			pkt, _ := c.snd.readyToSend(0, nil, 1000, true)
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
