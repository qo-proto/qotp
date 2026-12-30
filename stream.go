package qotp

import (
	"io"
	"sync/atomic"
)

const defaultGapTimeoutNano = uint64(100 * msNano) // see SetGapTimeoutNano

// Stream is a bidirectional byte stream within a connection. The two
// directions close independently.
type Stream struct {
	streamID uint32
	conn     *Conn
	fromPeer bool // the peer opened it (see Conn.peerStream); only for the event loop

	// Set by the user, read by the event loop
	unreliable     atomic.Bool
	gapTimeoutNano atomic.Uint64

	// Written by the event loop and by Read on the user's goroutine
	rcvClosed atomic.Bool // FIN received and delivered
	sndClosed atomic.Bool // FIN sent and ACKed
}

// =============================================================================
// Read/Write
// =============================================================================

// Read returns available in-order data, nil if none yet, and io.EOF once
// the peer's FIN and everything before it have been delivered. If the
// connection ends first, the data received in order still comes, then an
// error that wraps ErrConnectionClosed.
func (s *Stream) Read() ([]byte, error) {
	if s.rcvClosed.Load() {
		return nil, io.EOF
	}

	data := s.conn.rcv.removeOldestInOrder(s.streamID)
	if data != nil {
		s.conn.touched.Store(true) // more room, and maybe the next gap
		if s.conn.rcv.peerBlocked() {
			s.conn.wakeLoop() // the peer waits for the room
		}
	}

	if s.conn.rcv.isReadyToClose(s.streamID) {
		s.rcvClosed.Store(true)
	}
	if data == nil {
		if err := s.conn.closeError(); err != nil {
			return nil, err
		}
	}

	return data, nil
}

// Write queues data. It returns less than len(userData) when the send
// buffer is full, io.EOF once the stream is closing, and an error that wraps
// ErrConnectionClosed once the connection has ended.
func (s *Stream) Write(userData []byte) (int, error) {
	if err := s.conn.closeError(); err != nil {
		return 0, err
	}
	if s.sndClosed.Load() || s.conn.snd.isClosing(s.streamID) {
		return 0, io.EOF
	}

	n := s.conn.snd.queueData(s.streamID, userData)
	if n > 0 {
		if err := s.conn.wakeLoop(); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// =============================================================================
// Stream lifecycle
// =============================================================================

// Close closes the send direction; receiving continues until the peer's FIN
func (s *Stream) Close() {
	if !s.sndClosed.Load() {
		s.conn.snd.close(s.streamID)
		s.conn.wakeLoop()
	}
}

// =============================================================================
// Configuration
// =============================================================================

// SetReliable controls whether lost data is retransmitted (default true).
// Call it before the first Write: the receiver's marking is sticky, so a
// stream can be made best-effort but not reliable again. On an unreliable
// stream lost ranges are removed from the byte stream after the gap timeout,
// so the application must do its own framing. The FIN is always
// retransmitted.
func (s *Stream) SetReliable(reliable bool) {
	s.unreliable.Store(!reliable)
}

// SetGapTimeoutNano sets how long an unreliable stream waits for a missing
// packet before skipping it and delivering the data behind it (default
// 100ms). In-order data is never delayed.
func (s *Stream) SetGapTimeoutNano(timeoutNano uint64) {
	s.gapTimeoutNano.Store(timeoutNano)
}

// =============================================================================
// Misc
// =============================================================================

func (s *Stream) StreamID() uint32 {
	return s.streamID
}

// BytesDelivered is the connection's acknowledged payload, of all its streams
// and in any order, so it does not stop at a packet that is missing. Safe from
// any goroutine.
func (s *Stream) BytesDelivered() uint64 {
	return s.conn.deliveredBytes.Load()
}

// BytesReceived is the connection's payload accepted into the receive
// buffer, counted on arrival: the receive-side counterpart of
// BytesDelivered. Safe from any goroutine.
func (s *Stream) BytesReceived() uint64 {
	return s.conn.rcv.bytesReceived()
}

func (s *Stream) ConnID() uint64 {
	return s.conn.connId
}

// PeerPubKeyHash is the ID of the peer at the other end (see
// Listener.PubKeyHash), and false until the handshake has proven that the
// peer holds that key. A stream that the peer opened only exists once it has.
func (s *Stream) PeerPubKeyHash() ([hashSize]byte, bool) {
	if id := s.conn.peerId.Load(); id != nil {
		return *id, true
	}
	return [hashSize]byte{}, false
}

// Ping queues a best-effort ping. There is no automatic keep-alive: a
// connection that hears nothing for 30s ends, and a ping every 20s or so,
// which the peer acknowledges, keeps an idle one.
func (s *Stream) Ping() {
	if !s.sndClosed.Load() {
		s.conn.snd.queuePing(s.streamID)
		s.conn.wakeLoop()
	}
}
