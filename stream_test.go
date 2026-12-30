package qotp

import (
	"bytes"
	"io"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

// =============================================================================
// TEST HELPERS
// =============================================================================

// setupDialTest returns a connection that has sent nothing yet: the next
// flush is the handshake's first flight
func setupDialTest(t *testing.T) (connA *Conn, listenerB *Listener, connPair *ConnPair) {
	connPair = NewConnPair("alice", "bob")
	listenerA, err := Listen(withNetworkConn(connPair.Conn1), WithPrvKeyId(testPrvKey1))
	assert.Nil(t, err)
	listenerB, err = Listen(withNetworkConn(connPair.Conn2), WithPrvKeyId(testPrvKey2))
	assert.Nil(t, err)
	connA, err = listenerA.dial(netip.AddrPort{}, nil)
	assert.Nil(t, err)
	assert.NotEmpty(t, connA)

	t.Cleanup(func() {
		connPair.Conn1.Close()
		connPair.Conn2.Close()
	})
	return connA, listenerB, connPair
}

// setupStreamTest returns an established connection. The handshake has its
// own tests; past it, one flush is one packet, which is what the stream
// tests count.
func setupStreamTest(t *testing.T) (connA *Conn, listenerB *Listener, connPair *ConnPair) {
	connA, listenerB, connPair = setupDialTest(t)

	key := bytes.Repeat([]byte{1}, 32)
	connB, err := listenerB.newConn(connA.connId, netip.AddrPort{}, nil)
	assert.Nil(t, err)
	for _, c := range []*Conn{connA, connB} {
		c.sndKey, c.rcvKey, c.hs, c.phase = key, key, nil, phaseReady
	}
	return connA, listenerB, connPair
}

// waitForStream polls until a stream is available or times out
func waitForStream(t *testing.T, listener *Listener, connPair *ConnPair, isRecipient bool) *Stream {
	var stream *Stream
	var err error
	var localTime uint64
	if isRecipient {
		localTime = connPair.Conn2.localTime
	} else {
		localTime = connPair.Conn1.localTime
	}
	for i := 0; i < 100 && stream == nil; i++ {
		stream, err = listener.Listen(minDeadline, localTime)
	}
	assert.NotNil(t, stream, "timeout waiting for stream")
	assert.Nil(t, err)
	return stream
}

// =============================================================================
// BASIC SEND/RECEIVE TESTS
// =============================================================================

func TestStream_BasicSendReceive(t *testing.T) {
	connA, listenerB, connPair := setupStreamTest(t)

	// Send data from A to B
	data := []byte("hello")
	streamA := connA.getOrCreateStream(0)
	_, err := streamA.Write(data)
	assert.Nil(t, err)

	minPacing := connA.listener.Flush(connPair.Conn1.localTime)
	assert.Equal(t, uint64(0), minPacing)

	_, err = connPair.senderToRecipient(0)
	assert.Nil(t, err)

	// Receive
	streamB := waitForStream(t, listenerB, connPair, true)
	assert.False(t, isClosing(streamB))

	received, err := streamB.Read()
	assert.Nil(t, err)
	assert.Equal(t, data, received)
}

func TestStream_ReadReturnsNilWhenNoData(t *testing.T) {
	connA, listenerB, connPair := setupStreamTest(t)

	streamA := connA.getOrCreateStream(0)
	_, err := streamA.Write([]byte("data"))
	assert.Nil(t, err)
	connA.listener.Flush(connPair.Conn1.localTime)
	connPair.senderToRecipient(0)

	streamB := waitForStream(t, listenerB, connPair, true)

	// First read gets data
	received, err := streamB.Read()
	assert.Nil(t, err)
	assert.Equal(t, []byte("data"), received)

	// Second read returns nil (no more data)
	received, err = streamB.Read()
	assert.Nil(t, err)
	assert.Nil(t, received)
}

func TestStream_WriteEmptyData(t *testing.T) {
	connA, _, _ := setupStreamTest(t)

	streamA := connA.getOrCreateStream(0)

	n, err := streamA.Write([]byte{})
	assert.Nil(t, err)
	assert.Equal(t, 0, n)

	n, err = streamA.Write(nil)
	assert.Nil(t, err)
	assert.Equal(t, 0, n)
}

// peerIdOf is the peer's ID as the streams of a connection report it
func peerIdOf(c *Conn) ([hashSize]byte, bool) { return (&Stream{conn: c}).PeerPubKeyHash() }

// isClosing: Close was called
func isClosing(s *Stream) bool {
	snd := s.conn.snd
	snd.mu.Lock()
	defer snd.mu.Unlock()
	stream := snd.streams[s.streamID]
	return stream != nil && stream.closeAtOffset != nil
}

// isClosed: both directions are done, or the connection has ended
func isClosed(s *Stream) bool {
	return s.rcvClosed.Load() && s.sndClosed.Load() || s.conn.closeError() != nil
}

// wakeCounter counts how often a stream asked the event loop to run.
type wakeCounter struct {
	networkConn
	wakes int
}

func (w *wakeCounter) TimeoutReadNow() error { w.wakes++; return nil }

// A partial fill is still data to send: the loop must be woken for it, not
// only when everything fit.
func TestStream_Write_PartialFillWakesLoop(t *testing.T) {
	wc := &wakeCounter{}
	c := &Conn{listener: &Listener{localConn: wc}, snd: newSendBuffer(3), rcv: newReceiveBuffer(1000)}
	s := &Stream{streamID: 1, conn: c}

	n, err := s.Write([]byte("test"))
	assert.NoError(t, err)
	assert.Equal(t, 3, n)
	assert.Equal(t, 1, wc.wakes)

	// Nothing taken, nothing to flush
	n, err = s.Write([]byte("more"))
	assert.NoError(t, err)
	assert.Equal(t, 0, n)
	assert.Equal(t, 1, wc.wakes)

	// A ping and a close are something to send too
	s.Ping()
	assert.Equal(t, 2, wc.wakes)
	s.Close()
	assert.Equal(t, 3, wc.wakes)
}

// =============================================================================
// MULTIPLE STREAMS TESTS
// =============================================================================

func TestStream_MultipleStreams_SendReceive(t *testing.T) {
	connA, listenerB, connPair := setupStreamTest(t)

	// Send on stream 0
	data1 := []byte("stream0-data")
	streamA1 := connA.getOrCreateStream(0)
	_, err := streamA1.Write(data1)
	assert.Nil(t, err)
	connA.listener.Flush(connPair.Conn1.localTime)

	// Send on stream 1
	data2 := []byte("stream1-data")
	streamA2 := connA.getOrCreateStream(1)
	_, err = streamA2.Write(data2)
	assert.Nil(t, err)

	// First packet sent
	connPair.senderToRecipientAll()

	// Receive stream 0
	streamB1 := waitForStream(t, listenerB, connPair, true)
	assert.False(t, isClosing(streamB1))
	received1, err := streamB1.Read()
	assert.Nil(t, err)
	assert.Equal(t, data1, received1)

	// Send ACK to allow more packets
	streamB1.Write(nil)
	listenerB.Flush(connPair.Conn2.localTime)
	connPair.recipientToSender(0)

	// Process ACK. A pure ACK now yields no stream: maxPU lives in the
	// fixed header, so an ACK-only packet no longer drags a stream header
	// along (see TestConn_ProcessIncomingPayload_AckOnlyNoPhantomStream).
	_, err = connA.listener.Listen(minDeadline, connPair.Conn1.localTime)
	assert.Nil(t, err)
	connA.listener.Flush(connPair.Conn1.localTime)
	connPair.senderToRecipient(0, 1)

	// Receive stream 1
	streamB2 := waitForStream(t, listenerB, connPair, true)
	assert.False(t, isClosing(streamB2))
	received2, err := streamB2.Read()
	assert.Nil(t, err)
	assert.Equal(t, data2, received2)
}

// =============================================================================
// RETRANSMISSION TESTS
// =============================================================================

func TestStream_Retransmission_FirstRetry(t *testing.T) {
	connA, listenerB, connPair := setupStreamTest(t)

	data := []byte("test")
	streamA := connA.getOrCreateStream(0)
	_, err := streamA.Write(data)
	assert.Nil(t, err)

	minPacing := connA.listener.Flush(0)
	assert.Equal(t, uint64(0), minPacing)

	// Drop the packet
	err = connPair.dropSender(0)
	assert.Nil(t, err)

	// First retransmission after RTO (200ms)
	minPacing = connA.listener.Flush((200 * msNano) + 1)
	assert.Equal(t, uint64(0), minPacing)

	// Deliver retransmitted packet
	_, err = connPair.senderToRecipient(0)
	assert.Nil(t, err)

	streamB := waitForStream(t, listenerB, connPair, true)
	assert.False(t, isClosing(streamB))
}

func TestStream_Retransmission_ExponentialBackoff(t *testing.T) {
	connA, listenerB, connPair := setupStreamTest(t)

	data := []byte("test")
	streamA := connA.getOrCreateStream(0)
	_, err := streamA.Write(data)
	assert.Nil(t, err)

	// Initial send
	connA.listener.Flush(0)
	connPair.dropSender(0)

	// 1st retry: 200ms
	connA.listener.Flush((200 * msNano) + 1)
	connPair.dropSender(0)

	// 2nd retry: 200 + 400 = 600ms
	connA.listener.Flush(((200 + 400) * msNano) + 2)
	connPair.dropSender(0)

	// 3rd retry: 200 + 400 + 800 = 1400ms
	connA.listener.Flush(((200 + 400 + 800) * msNano) + 3)
	connPair.dropSender(0)

	// 4th retry: 200 + 400 + 800 + 1600 = 3000ms
	minPacing := connA.listener.Flush(((200 + 400 + 800 + 1600) * msNano) + 4)
	assert.Equal(t, uint64(0), minPacing)

	// Finally deliver
	_, err = connPair.senderToRecipient(0)
	assert.Nil(t, err)

	streamB := waitForStream(t, listenerB, connPair, true)
	assert.NotNil(t, streamB)
	assert.False(t, isClosing(streamB))
}

func TestStream_Retransmission_MaxRetriesRemovesConnection(t *testing.T) {
	connA, _, connPair := setupStreamTest(t)

	data := []byte("test")
	streamA := connA.getOrCreateStream(0)
	_, err := streamA.Write(data)
	assert.Nil(t, err)

	// Initial send
	connA.listener.Flush(0)
	connPair.dropSender(0)

	// Exhaust all retries
	connA.listener.Flush((200 * msNano) + 1)
	connPair.dropSender(0)

	connA.listener.Flush(((200 + 400) * msNano) + 2)
	connPair.dropSender(0)

	connA.listener.Flush(((200 + 400 + 800) * msNano) + 3)
	connPair.dropSender(0)

	connA.listener.Flush(((200 + 400 + 800 + 1600) * msNano) + 4)
	connPair.dropSender(0)

	// The last retransmit keeps a full response window, as long as the wait
	// before it: the connection must not be removed yet
	connA.listener.Flush(((200 + 400 + 800 + 1600 + 1500) * msNano) + 4)
	assert.Equal(t, 1, connA.listener.connMap.size(), "final retransmit still has its response window")

	// Window expired, and the peer has acknowledged nothing in it: the
	// connection is removed
	connA.listener.Flush(((200 + 400 + 800 + 1600 + 1600) * msNano) + 5)
	assert.Equal(t, 0, connA.listener.connMap.size(), "connection should be removed after max retries")

	// The application learns it: Listen returns the stream once, and Read
	// and Write tell
	s, err := connA.listener.Listen(0, 0)
	assert.NoError(t, err)
	assert.Same(t, streamA, s)
	assert.Empty(t, connA.listener.ready)
	_, err = streamA.Read()
	assert.ErrorIs(t, err, ErrConnectionClosed)
	assert.ErrorContains(t, err, "max retry attempts exceeded")
	_, err = streamA.Write(data)
	assert.ErrorIs(t, err, ErrConnectionClosed)
	assert.True(t, isClosed(streamA))
}

// A peer that never answers the handshake: after five flights the dialing
// side gives up, and the stream the application wrote to says so
func TestStream_HandshakeGivesUp(t *testing.T) {
	lAlice, _ := createTestListeners()
	conn, err := lAlice.dial(getTestRemoteAddr(), nil)
	assert.NoError(t, err)
	s := conn.Stream(0)
	_, err = s.Write([]byte("hello"))
	assert.NoError(t, err)

	flights := 0
	for now := uint64(secondNano); now < 20*secondNano && lAlice.connMap.size() > 0; now += 100 * msNano {
		lAlice.Flush(now)
		if len(sent(lAlice)) > 0 {
			flights++
		}
	}
	assert.Equal(t, int(maxRetry+1), flights)
	assert.Equal(t, 0, lAlice.connMap.size())

	got, err := lAlice.Listen(0, 0)
	assert.NoError(t, err)
	assert.Same(t, s, got)
	_, err = s.Read()
	assert.ErrorIs(t, err, ErrConnectionClosed)
	assert.ErrorContains(t, err, "handshake")
}

// =============================================================================
// CLOSE TESTS - SENDER INITIATED
// =============================================================================

func TestStream_Close_SenderInitiated_DataWithFIN(t *testing.T) {
	connA, listenerB, connPair := setupStreamTest(t)

	streamA := connA.getOrCreateStream(0)
	data := []byte("final")
	_, err := streamA.Write(data)
	assert.Nil(t, err)

	streamA.Close()
	assert.True(t, isClosing(streamA))

	connA.listener.Flush(connPair.Conn1.localTime)
	connPair.senderToRecipient(0)

	streamB := waitForStream(t, listenerB, connPair, true)

	// Read data
	received, err := streamB.Read()
	assert.Nil(t, err)
	assert.Equal(t, data, received)

	// Next read returns EOF (FIN received)
	_, err = streamB.Read()
	assert.Equal(t, io.EOF, err)
}

func TestStream_Close_SenderInitiated_HalfClose(t *testing.T) {
	connA, listenerB, connPair := setupStreamTest(t)

	streamA := connA.getOrCreateStream(0)
	_, err := streamA.Write([]byte("data"))
	assert.Nil(t, err)
	streamA.Close()

	connA.listener.Flush(connPair.Conn1.localTime)
	connPair.senderToRecipient(0)

	streamB := waitForStream(t, listenerB, connPair, true)
	streamB.Read()
	streamB.Read() // consume EOF

	// Half-close: receive side closed, send side open
	_, err = streamB.Read()
	assert.Equal(t, io.EOF, err)
	assert.False(t, isClosing(streamB))
}

func TestStream_Close_SenderInitiated_FullClose(t *testing.T) {
	connA, listenerB, connPair := setupStreamTest(t)

	streamA := connA.getOrCreateStream(0)
	_, err := streamA.Write([]byte("data"))
	assert.Nil(t, err)
	streamA.Close()
	assert.True(t, isClosing(streamA))

	connA.listener.Flush(connPair.Conn1.localTime)
	connPair.senderToRecipient(0)

	streamB := waitForStream(t, listenerB, connPair, true)
	streamB.Read()

	// Bob closes his send side
	streamB.Close()
	assert.True(t, isClosing(streamB))

	streamB.conn.listener.Flush(connPair.Conn2.localTime)
	connPair.recipientToSender(0)

	// Alice receives Bob's FIN
	streamA = nil
	for i := 0; i < 100 && streamA == nil; i++ {
		streamA, _ = connA.listener.Listen(minDeadline, connPair.Conn1.localTime)
	}
	assert.NotNil(t, streamA)

	// Alice is now fully closed
	connA.listener.Flush(connPair.Conn1.localTime)
	assert.True(t, isClosed(streamA))
}

// =============================================================================
// CLOSE TESTS - RECEIVER INITIATED
// =============================================================================

func TestStream_Close_ReceiverInitiated(t *testing.T) {
	connA, listenerB, connPair := setupStreamTest(t)

	streamA := connA.getOrCreateStream(0)
	data := []byte("data")
	_, err := streamA.Write(data)
	assert.Nil(t, err)
	assert.False(t, isClosing(streamA))

	connA.listener.Flush(connPair.Conn1.localTime)
	connPair.senderToRecipient(0)

	streamB := waitForStream(t, listenerB, connPair, true)

	// Bob initiates close
	streamB.Close()
	assert.True(t, isClosing(streamB))

	received, err := streamB.Read()
	assert.Nil(t, err)
	assert.Equal(t, data, received)

	streamB.conn.listener.Flush(connPair.Conn2.localTime)
	connPair.recipientToSender(0)

	// Alice receives FIN
	streamA = nil
	for i := 0; i < 100 && streamA == nil; i++ {
		streamA, _ = connA.listener.Listen(minDeadline, connPair.Conn1.localTime)
	}
	assert.NotNil(t, streamA)

	// Half-close: Alice's receive side closed, send side open
	_, err = streamA.Read()
	assert.Equal(t, io.EOF, err)
	assert.False(t, isClosing(streamA))
}

// A request, a reply, both sides close: Bob's stream is cleaned up and his
// connection has none left. Silence for longer than readDeadline still ends
// it, as it ends a connection with streams.
func TestStream_Close_FinishedConnectionTimesOut(t *testing.T) {
	connA, listenerB, connPair := setupStreamTest(t)
	listenerA := connA.listener
	streamA := connA.getOrCreateStream(0)
	_, err := streamA.Write([]byte("request"))
	assert.NoError(t, err)
	streamA.Close()

	var streamB *Stream
	for range 30 {
		listenerA.Flush(connPair.Conn1.localTime)
		_, err = connPair.senderToRecipientAll()
		assert.NoError(t, err)
		for range 5 {
			if s, _ := listenerB.Listen(minDeadline, connPair.Conn2.localTime); s != nil && streamB == nil {
				streamB = s
				_, err = streamB.Read()
				assert.NoError(t, err)
				_, err = streamB.Write([]byte("reply"))
				assert.NoError(t, err)
				streamB.Close()
			}
		}
		listenerB.Flush(connPair.Conn2.localTime)
		_, err = connPair.recipientToSenderAll()
		assert.NoError(t, err)
		for range 5 {
			listenerA.Listen(minDeadline, connPair.Conn1.localTime)
		}
	}
	connB, ok := listenerB.connMap.get(connA.connId)
	assert.True(t, ok)
	assert.Equal(t, 0, connB.streams.size(), "Bob's stream is finished and cleaned up")

	later := max(connPair.Conn1.localTime, connPair.Conn2.localTime) + readDeadline + secondNano
	listenerA.Flush(later)
	listenerB.Flush(later)
	assert.Equal(t, 0, listenerA.connMap.size())
	assert.Equal(t, 0, listenerB.connMap.size(), "a connection without streams times out too")
}

// =============================================================================
// WRITE AFTER CLOSE TESTS
// =============================================================================

func TestStream_Write_AfterClose_ReturnsEOF(t *testing.T) {
	connA, _, _ := setupStreamTest(t)

	streamA := connA.getOrCreateStream(0)
	streamA.Close()

	n, err := streamA.Write([]byte("data"))

	assert.Equal(t, io.EOF, err)
	assert.Equal(t, 0, n)
}

// =============================================================================
// FLOW CONTROL TESTS
// =============================================================================

func TestStream_FlowControl_SenderBufferFull(t *testing.T) {
	connA, _, _ := setupStreamTest(t)

	streamA := connA.getOrCreateStream(0)

	// Try to write more than buffer capacity
	data := make([]byte, rcvBufferCapacity+1)
	n, err := streamA.Write(data)

	assert.NoError(t, err)
	assert.Equal(t, rcvBufferCapacity, n) // Only capacity bytes accepted
}

func TestStream_FlowControl_ReceiverWindowReduced(t *testing.T) {
	connA, listenerB, connPair := setupStreamTest(t)

	streamA := connA.getOrCreateStream(0)
	data := make([]byte, rcvBufferCapacity)
	streamA.Write(data)

	connA.listener.Flush(connPair.Conn1.localTime)
	connPair.senderToRecipientAll()

	streamB := waitForStream(t, listenerB, connPair, true)
	assert.Equal(t, uint64(0x1000000), streamB.conn.rcvWndSize) // 16MB

	// B sends data back
	streamB.Write(make([]byte, rcvBufferCapacity))
	streamB.conn.listener.Flush(connPair.Conn2.localTime)
	connPair.recipientToSenderAll()

	// A receives - window reduced
	for i := 0; i < 100; i++ {
		s, _ := connA.listener.Listen(minDeadline, connPair.Conn1.localTime)
		if s != nil {
			break
		}
	}

	assert.Less(t, streamA.conn.rcvWndSize, uint64(0x1000000))
}

// =============================================================================
// DUPLICATE PACKET TESTS
// =============================================================================

func TestStream_DuplicatePacket_DeliveredOnce(t *testing.T) {
	connA, listenerB, connPair := setupStreamTest(t)

	streamA := connA.getOrCreateStream(0)
	data := []byte("test data")
	_, err := streamA.Write(data)
	assert.NoError(t, err)

	connA.listener.Flush(connPair.Conn1.localTime)

	// Send same packet twice
	_, err = connPair.senderToRecipient(0, 0)
	assert.NoError(t, err)

	streamB := waitForStream(t, listenerB, connPair, true)

	// First read gets data
	received, err := streamB.Read()
	assert.NoError(t, err)
	assert.Equal(t, data, received)

	// Second read returns nil (duplicate not delivered twice)
	received, err = streamB.Read()
	assert.NoError(t, err)
	assert.Nil(t, received)
}

// =============================================================================
// UNRELIABLE STREAM - END TO END
// =============================================================================

// A best-effort stream with a permanently lost middle packet must skip the gap
// after the gap timeout and deliver the data past it, rather than stalling.
func TestStream_Unreliable_SkipsLostPacketEndToEnd(t *testing.T) {
	connA, listenerB, connPair := setupStreamTest(t)

	streamA := connA.Stream(0)
	streamA.SetReliable(false)

	testData := make([]byte, 6*conservativeMTU)
	for i := range testData {
		testData[i] = byte(i)
	}
	_, err := streamA.Write(testData)
	assert.NoError(t, err)

	// Data/init packets are near-MTU on the wire; ACKs are tiny. Peek the
	// front packet's size to drop a data chunk rather than an ACK.
	peekSize := func() int {
		connPair.Conn1.writeQueueMu.Lock()
		defer connPair.Conn1.writeQueueMu.Unlock()
		if len(connPair.Conn1.writeQueue) == 0 {
			return 0
		}
		return len(connPair.Conn1.writeQueue[0].data)
	}

	received := []byte{}
	var streamB *Stream
	largeSeen := 0
	dropped := false

	// Advance time by 50ms/iteration so both the sender RTO (drops the lost
	// best-effort packet) and the receiver gap timeout (100ms) elapse.
	for i := 0; i < 80; i++ {
		connA.listener.Listen(minDeadline, connPair.Conn1.localTime)
		connA.listener.Flush(connPair.Conn1.localTime)
		connPair.Conn1.localTime += 50 * msNano

		// Deliver sender packets one at a time; permanently drop the 3rd
		// large (data) packet — past the init and any single init re-send.
		for connPair.nrOutgoingPacketsSender() > 0 {
			if !dropped && peekSize() > conservativeMTU/2 {
				largeSeen++
				if largeSeen == 3 {
					_ = connPair.dropSender(0)
					dropped = true
					continue
				}
			}
			_, _ = connPair.senderToRecipient(0)
		}

		s, _ := listenerB.Listen(minDeadline, connPair.Conn2.localTime)
		if s != nil {
			streamB = s
		}
		if streamB != nil {
			if d, _ := streamB.Read(); len(d) > 0 {
				received = append(received, d...)
			}
		}
		listenerB.Flush(connPair.Conn2.localTime)
		connPair.Conn2.localTime += 50 * msNano

		// Return path (handshake replies + ACKs) delivered reliably, so the
		// handshake completes and the sender learns what was received
		_, _ = connPair.recipientToSenderAll()
	}

	if streamB == nil {
		t.Fatal("receiver never saw the stream")
	}
	assert.True(t, dropped, "test did not exercise a data-packet drop")
	// Progressed past the gap (more than one packet delivered)...
	assert.Greater(t, len(received), 2*conservativeMTU, "must deliver data past the skipped gap, not stall on it")
	// ...and the lost best-effort packet was never delivered.
	assert.Less(t, len(received), len(testData), "lost packet must not appear in the delivered stream")
}

func TestStream_NotClosingInitially(t *testing.T) {
	connA, _, _ := setupStreamTest(t)

	streamA := connA.getOrCreateStream(0)

	assert.False(t, isClosing(streamA))
	assert.False(t, isClosed(streamA))
	_, err := streamA.Read()
	assert.NoError(t, err, "receive side open")
}

func TestStream_IsClosing_AfterClose(t *testing.T) {
	connA, _, _ := setupStreamTest(t)

	streamA := connA.getOrCreateStream(0)
	streamA.Close()

	assert.True(t, isClosing(streamA))
	assert.False(t, isClosed(streamA), "FIN not acknowledged yet")
}

// =============================================================================
// STREAM ID AND CONN ID TESTS
// =============================================================================

func TestStream_StreamID(t *testing.T) {
	connA, _, _ := setupStreamTest(t)

	stream0 := connA.getOrCreateStream(0)
	stream5 := connA.getOrCreateStream(5)

	assert.Equal(t, uint32(0), stream0.StreamID())
	assert.Equal(t, uint32(5), stream5.StreamID())
}

func TestStream_ConnID(t *testing.T) {
	connA, _, _ := setupStreamTest(t)

	stream := connA.getOrCreateStream(0)

	assert.Equal(t, connA.connId, stream.ConnID())
}

// Close and Ping on a stream that has finished leave nothing behind
func TestStream_CloseAndPingAfterTheEnd(t *testing.T) {
	c := createTestConn(true, true)
	s := c.Stream(1)
	s.sndClosed.Store(true)
	c.cleanupStream(s)

	s.Close()
	s.Ping()
	assert.Empty(t, c.snd.streams)
}

// Reading from a full buffer wakes the loop, as the peer waits for the room.
// Any other read does not: the next ACK tells the peer.
func TestStream_Read_WakesTheLoopForABlockedPeer(t *testing.T) {
	c := createTestConn(true, true)
	c.rcv = newReceiveBuffer(2 * maxUDPPayload)
	socket := c.listener.localConn.(*testSocket)
	s := c.Stream(1)

	c.rcv.freeAdvertise()
	c.rcv.insert(1, 0, make([]byte, maxUDPPayload), false, 0)
	_, err := s.Read()
	assert.NoError(t, err)
	assert.Equal(t, 0, socket.wakes, "the peer knows of room for a packet")
	assert.True(t, c.touched.Load(), "but the next Flush looks at the connection")

	c.rcv.insert(1, maxUDPPayload, make([]byte, maxUDPPayload), false, 0)
	c.rcv.insert(1, 2*maxUDPPayload, make([]byte, 10), false, 0)
	c.rcv.freeAdvertise()
	_, err = s.Read()
	assert.NoError(t, err)
	assert.Equal(t, 1, socket.wakes)
	_, err = s.Read()
	assert.NoError(t, err)
	assert.Equal(t, 1, socket.wakes, "nothing was read, nothing to tell")
}

// =============================================================================
// PING TESTS
// =============================================================================

func TestStream_Ping(t *testing.T) {
	connA, listenerB, connPair := setupStreamTest(t)

	streamA := connA.getOrCreateStream(0)

	// Queue a ping
	streamA.Ping()

	connA.listener.Flush(connPair.Conn1.localTime)

	// Ping packet sent
	assert.Equal(t, 1, connPair.nrOutgoingPacketsSender())

	_, err := connPair.senderToRecipient(0)
	assert.Nil(t, err)

	// Receiver processes ping
	streamB := waitForStream(t, listenerB, connPair, true)
	assert.NotNil(t, streamB)
}

// =============================================================================
// NOTIFY DATA AVAILABLE TESTS
// =============================================================================
