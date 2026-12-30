package qotp

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
)

// handshake is what the dialing peer, Snd, holds until its session key is
// settled. Each of the three key pairs gives one part of that key (see
// part): Snd's ephemeral pair, for forward secrecy, and the identity pair of
// each peer, which proves its owner.
type handshake struct {
	prvKeyEp  hpke.PrivateKey // opens ctEp
	pubKeyEp  []byte
	wantIdRcv []byte // the ID Rcv must have, nil for any

	partEp, partIdSnd, partIdRcv []byte // nil until the reply has arrived
	// Rcv's identity key, from InitKeyIdRcv, and the hash of its signing
	// key, from the first Ct reply; or both, at the dial, from what the
	// listener knows (see AddPeerIdentity). Together they give Rcv's ID.
	keyIdRcv, hashSigRcv []byte
	// ctIdRcv and the hash of our signing key, sent in InitReqIdRcv and
	// InitCtIdRcv
	ctIdRcv []byte
	ctSent  bool           // InitReqIdRcv has gone out with ctIdRcv: Rcv can confirm with its reply
	idRcv   [hashSize]byte // Rcv's ID
}

// takeCt opens the ciphertext of a Ct reply and makes its part. InitCtIdSnd
// brings the hash of Rcv's signing key behind the ciphertext, and its part
// binds it: one that differs from the hash known at the dial is not Rcv's.
func (h *handshake) takeCt(prvKey hpke.PrivateKey, pubKey, value []byte) ([]byte, error) {
	hashSig := value[ctSize:] // none in InitCtEp
	if len(hashSig) > 0 && h.hashSigRcv != nil && !bytes.Equal(hashSig, h.hashSigRcv) {
		return nil, errors.New("signing key hash differs from the one known")
	}
	secret, err := open(prvKey, value[:ctSize])
	if err != nil {
		return nil, err
	}
	if len(hashSig) > 0 {
		h.hashSigRcv = bytes.Clone(hashSig)
	}
	return part(secret, pubKey, value), nil
}

// takeIdRcv makes the ciphertext for Rcv's identity key once Rcv's ID is
// known, and returns Rcv's identity; nil while the ID is not known yet, or
// the part is made already
func (h *handshake) takeIdRcv(hashSigSnd []byte) ([]byte, error) {
	if h.partIdRcv != nil || h.keyIdRcv == nil || h.hashSigRcv == nil {
		return nil, nil
	}
	identity := append(bytes.Clone(h.keyIdRcv), h.hashSigRcv...)
	id := idOf(identity)
	if h.wantIdRcv != nil && !bytes.Equal(id[:], h.wantIdRcv) {
		return nil, errors.New("identity key does not have the expected hash")
	}
	ct, secret, err := seal(h.keyIdRcv)
	if err != nil {
		return nil, err
	}
	ctValue := append(ct, hashSigSnd...)
	h.partIdRcv, h.ctIdRcv, h.idRcv = part(secret, h.keyIdRcv, ctValue), ctValue, id
	return identity, nil
}

// complete reports whether all three parts of the session key are known
func (h *handshake) complete() bool {
	return h.partEp != nil && h.partIdSnd != nil && h.partIdRcv != nil
}

// halfOpen is all the dialed peer, Rcv, keeps of a handshake that is not
// finished: no connection, no key and no ciphertext, only the parts of the
// session key it has made. It is held for an address nobody has proven, so
// it is small, and the listener holds a limited number (see keepHalfOpen).
type halfOpen struct {
	remoteAddr netip.AddrPort // the handshake belongs to the address that started it
	lastNano   uint64         // when its last request arrived
	// One part for each reply sent: a repeated request draws a new
	// ciphertext, and Rcv cannot tell which of the replies Snd goes on with
	partsEp    [][]byte
	partsIdSnd []idPart
	// From the ciphertext InitReqIdRcv brings when Snd knew our identity
	// key, with the hash of Snd's signing key that comes with it; nil
	// otherwise
	partIdRcv, hashSigSnd []byte
}

// idPart is a part made from Snd's identity key, with the hash of that key:
// with the hash of Snd's signing key it gives Snd's ID
type idPart struct {
	part   []byte
	hashId [hashSize]byte
}

type connPhase int

const (
	phaseInit      connPhase = iota // the session key is not known yet
	phaseKeyed                      // Snd: session key derived, Rcv has yet to prove that it holds it
	phaseConfirmed                  // Snd: Rcv has proven it with its confirmation, and has yet to answer a packet of Snd's
	phaseReady                      // the peer has proven that it holds the session key
)

// ErrConnectionClosed is what Read and Write return on the streams of a
// connection that ended before they did: the handshake or a retransmit ran
// out of attempts, or nothing arrived for the read deadline. The error
// returned wraps it and the cause.
var ErrConnectionClosed = errors.New("connection closed")

// conn is a connection to one peer, multiplexing streams.
//
// All protocol state is owned by the event-loop goroutine and accessed
// without locks. Other goroutines may only touch the streams map (mu), the
// send/receive buffers (their own locks), the stream close flags and
// closeErr (atomic).
type Conn struct {
	connId     uint64
	remoteAddr netip.AddrPort
	// The address the peer sent to, so a wildcard-bound socket on a
	// multi-homed host replies from the right source. Zero when dialed.
	localAddr netip.Addr
	listener  *Listener

	snCrypto uint64
	hs       *handshake // the dialing peer's, nil once the handshake is over
	// The session key seals both directions. Each ratchets on its own when
	// its sequence numbers run out; the previous key still opens packets in
	// flight across the peer's ratchet.
	sndKey     []byte
	rcvKey     []byte
	rcvKeyPrev []byte
	// The peer's ID, the hash of its identity key, once the handshake has
	// proven it. Read by user goroutines.
	peerId atomic.Pointer[[hashSize]byte]
	// Why the connection ended before its streams did, once it has (see
	// Listener.dropConn). Read by user goroutines.
	closeErr atomic.Pointer[error]

	initiator bool // this side dialed
	phase     connPhase

	streams      *sharedLinkedMap[uint32, *Stream]
	peerStreams  int // how many of them the peer opened
	snd          *sender
	rcv          *receiver
	dataInFlight int
	rcvWndSize   uint64

	nextWriteTime uint64
	// The congestion window has held back new data since the last data
	// packet went out (see encodeAndWrite)
	heldByWindow bool

	// When the last receive-window probe went out; reset when the window
	// opens so a fresh block probes at once
	rwndProbeNano uint64
	// Retransmitted into the peer's free space while its window is closed,
	// over the current round trip (see readyToRetransmit)
	closedRetxBytes     int
	closedRetxStartNano uint64
	streamCursor        *uint32 // Flush: the stream that sent last
	// A packet was dropped for lack of space: the peer's view of our window
	// is stale, so announce it on the next flush instead of leaving the peer
	// to find out from a missing ACK after an RTO
	rwndAnnounceDue bool

	// The place, in the peer's sending order, of the newest packet a window
	// was taken from (see decode): the window is a snapshot of free space,
	// so an older packet arriving late carries a stale one. Reset with the
	// receive key, as the peer's sequence number restarts with it.
	rcvSnHigh uint64

	// Flush leaves the connection out until dueNano, unless a packet has come
	// for it or a user goroutine has queued something since
	dueNano uint64
	touched atomic.Bool

	lastReadTimeNano uint64
	// Since when the connection has had no streams, 0 while it has one (see
	// flushFinished)
	finishedNano uint64

	// Acked payload bytes in any order; unlike the contiguous acked offset
	// this does not freeze at head-of-line holes. Read by user goroutines.
	deliveredBytes atomic.Uint64

	mtu int // current max UDP payload
	// The largest UDP payload the path takes, once the socket has refused a
	// larger one (see limitMTU); 0 until then
	pathMaxPU int
	// True until the peer is known to have our maxPU: it has
	// acknowledged a packet that carried it, or, for Snd, answered
	// InitCtIdRcv. Until then every packet carries it, an ACK alone too, as
	// any of them may be the first to arrive. Only a packet with a stream
	// header is acknowledged, so while the value is due an ACK goes out
	// with one (see sendControlPacket), and the answer is never left open.
	maxPUDue bool
	// Largest wire size an ACK for a first transmission has proven; an ACK
	// for a retransmit could answer either send
	mtuConfirmed  int
	mtuDowngraded bool
	mtuProbeOut   bool // a probe is in flight (see observeMTU)
	mtuProbeFails uint

	// The dialing peer re-sends its handshake flight with backoff until the
	// peer answers
	initLastSentNano uint64
	initSendCount    uint

	measurements
	mu sync.Mutex // getOrCreateStream's finished check and insert, atomic against cleanupStream
}

// =============================================================================
// Public methods
// =============================================================================

func (c *Conn) Stream(streamID uint32) *Stream {
	return c.getOrCreateStream(streamID)
}

func (c *Conn) hasActiveStreams() bool {
	for _, s := range c.streams.values() {
		if !s.rcvClosed.Load() || !s.sndClosed.Load() {
			return true
		}
	}
	return false
}

// =============================================================================
// Connection lifecycle
// =============================================================================

// closeError is why the connection ended, nil while it has not
func (c *Conn) closeError() error {
	if err := c.closeErr.Load(); err != nil {
		return *err
	}
	return nil
}

// wakeLoop ends the loop's wait for a packet, so that Flush sends what a user
// goroutine has just queued. An error is a socket that is closed.
func (c *Conn) wakeLoop() error {
	c.touched.Store(true)
	return c.listener.localConn.TimeoutReadNow()
}

func (c *Conn) closeAllStreams() {
	for _, s := range c.streams.values() {
		s.Close()
	}
}

func (c *Conn) cleanupStream(s *Stream) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.streams.remove(s.streamID)
	c.snd.removeStream(s.streamID)
	c.rcv.removeStream(s.streamID)
	if s.fromPeer {
		c.peerStreams--
	}
}

// observeMTU moves the MTU only on evidence: an ACK for a first transmission
// proves a size traverses the path. Until the negotiated size has, data goes
// out at the size proven, and one packet at a time at the negotiated size:
// the probe (see flush). A probe is data, and its loss is not congestion.
func (c *Conn) observeMTU(pkt *sendPacket) {
	// A last attempt, cut down to conservativeMTU, got through where the
	// confirmed size failed three times: the path may have changed. The
	// size is unconfirmed, so data goes at the size proven and the
	// negotiated size is probed again.
	if pkt.shrunk && pkt.sentCount > maxRetry-mtuProbeLastAttempts && c.mtuConfirmed >= c.mtu {
		c.mtuConfirmed, c.mtuProbeFails = int(pkt.wireLen), 0
	}
	if pkt.sentCount != 0 {
		return // an ACK for a retransmit could answer either send
	}
	if pkt.mtuProbe && !pkt.shrunk {
		c.mtuProbeOut = false
	}
	c.mtuConfirmed = max(c.mtuConfirmed, int(pkt.wireLen))
}

// onProbeLost takes a lost probe. One that packets sent after it overtook
// failed where they got through; after maxRetry such probes the path is
// taken not to carry the negotiated size, for this connection.
func (c *Conn) onProbeLost(overtaken bool) {
	c.mtuProbeOut = false
	if !overtaken || c.mtuDowngraded || c.mtuConfirmed >= c.mtu {
		return
	}
	c.mtuProbeFails++
	if c.mtuProbeFails >= maxRetry {
		slog.Warn("path does not carry the negotiated MTU; downgraded for this connection",
			"was", c.mtu,
			"confirmed", c.mtuConfirmed,
			"now", conservativeMTU)
		c.mtu = conservativeMTU
		c.mtuDowngraded = true
	}
}

// negotiateMTU runs on every packet that carries the peer's maxPU; a
// downgrade is permanent because the path, not the peer's advertisement,
// decided it
func (c *Conn) negotiateMTU(remoteMaxPU uint16) {
	if c.mtuDowngraded {
		return
	}
	c.mtu = max(min(c.listener.maxPU, int(remoteMaxPU)), conservativeMTU)
	if c.pathMaxPU != 0 {
		c.mtu = min(c.mtu, c.pathMaxPU)
	}
}

// limitMTU lowers the MTU to what the path takes: the socket has refused a
// larger packet, which is certain, unlike a loss. maxPU is what the system
// says fits, 0 if it cannot tell. It knows the path only as far as routers
// have reported, so the size is probed like the negotiated one.
func (c *Conn) limitMTU(maxPU int) {
	c.pathMaxPU = max(maxPU, conservativeMTU)
	slog.Info("packet too big for the path; MTU lowered", "was", c.mtu, "now", min(c.mtu, c.pathMaxPU))
	c.mtu = min(c.mtu, c.pathMaxPU)
	c.mtuConfirmed = min(c.mtuConfirmed, conservativeMTU)
	c.mtuProbeFails = 0
}

// =============================================================================
// Stream management
// =============================================================================

// getOrCreateStream returns nil for a finished stream. Callable from any
// goroutine; c.mu keeps the finished check and the insert atomic against
// cleanupStream, or a concurrent cleanup could resurrect a finished stream.
func (c *Conn) getOrCreateStream(streamID uint32) *Stream {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.rcv.isFinished(streamID) {
		return nil
	}
	if s, ok := c.streams.get(streamID); ok {
		return s
	}
	s := &Stream{streamID: streamID, conn: c}
	s.gapTimeoutNano.Store(defaultGapTimeoutNano)
	c.streams.getOrPut(streamID, s)
	return s
}

// peerStream returns the stream that a packet of the peer names, nil for a
// finished one, and opens it if it is new. That is refused while the peer has
// maxPeerStreams open.
func (c *Conn) peerStream(streamID uint32) (s *Stream, refused bool) {
	_, open := c.streams.get(streamID)
	if !open && c.peerStreams >= maxPeerStreams && !c.rcv.isFinished(streamID) {
		return nil, true
	}
	s = c.getOrCreateStream(streamID)
	if !open && s != nil {
		s.fromPeer = true
		c.peerStreams++
	}
	return s, false
}

// =============================================================================
// Packet decoding (receive path)
// =============================================================================

// answerRequest is Rcv's side of the first flight: each request draws at most
// one reply and a confirmation, together smaller than the request, and Rcv
// sends nothing else until Snd has proven its address. The packet has passed
// the minSize check.
func (l *Listener) answerRequest(encData []byte, rAddr netip.AddrPort, msgType cryptoMsgType, nowNano uint64) ([][]byte, error) {
	connId := binary.LittleEndian.Uint64(encData[headerSize:])
	value := initValue(msgType, encData)

	// Our identity key is public: answered and forgotten
	if msgType == initReqIdRcv && bytes.Count(value, []byte{0}) == len(value) {
		return [][]byte{encodeInit(initKeyIdRcv, connId, l.identity[:pubKeySize])}, nil
	}
	// A late repeat for a handshake that is finished, or our own request
	// sent back to us
	if _, exists := l.connMap.get(connId); exists {
		return nil, nil
	}

	// A handshake belongs to the address that started it. The ciphertexts
	// then only ever go to that address, so whoever finishes the handshake
	// received them there: a forged source address cannot be made the
	// destination of a connection.
	h, exists := l.halfOpen.get(connId)
	if !exists {
		h = &halfOpen{remoteAddr: rAddr}
	}
	// Snd sends each of the two requests 2*maxRetry+1 times at most: once,
	// then twice on each retry (see the repeated flight in flushHandshake)
	if h.remoteAddr != rAddr || len(h.partsEp)+len(h.partsIdSnd) >= 2*(2*int(maxRetry)+1) {
		return nil, nil
	}

	var replies [][]byte
	if msgType == initReqIdRcv {
		// Snd knew our identity key and brings the ciphertext for it. Only
		// for a handshake under way: a ciphertext alone is not worth opening.
		if !exists {
			return nil, nil
		}
		if h.partIdRcv == nil {
			secret, err := open(l.prvKeyId, value[:ctSize])
			if err != nil {
				return nil, fmt.Errorf("InitReqIdRcv: %w", err)
			}
			h.partIdRcv = part(secret, l.identity[:pubKeySize], value)
			h.hashSigSnd = bytes.Clone(value[ctSize:])
		}
	} else {
		// The key and the ciphertext are needed here and never again: what
		// the session key takes of them is in the part. The ciphertext for
		// Snd's identity key goes with the hash of our signing key, which
		// Snd needs for our ID.
		ct, secret, err := seal(value)
		if err != nil {
			return nil, fmt.Errorf("handshake request %d: %w", msgType, err)
		}
		replyType := initCtEp
		if msgType == initKeyEp {
			h.partsEp = append(h.partsEp, part(secret, value, ct))
		} else {
			ct = append(ct, l.identity[pubKeySize:]...)
			h.partsIdSnd = append(h.partsIdSnd, idPart{part(secret, value, ct), sha3.Sum256(value)})
			replyType = initCtIdSnd
		}
		replies = append(replies, encodeInit(replyType, connId, ct))
	}
	h.lastNano = nowNano
	l.keepHalfOpen(connId, h)

	// With all three parts Rcv proves at once that it holds the session key,
	// with the newest reply of each kind, and Snd sends a round trip sooner.
	// Sequence number 0 is for this alone (see newConn); every confirmation
	// under one key is the same packet.
	if h.partIdRcv != nil && len(h.partsEp) > 0 && len(h.partsIdSnd) > 0 {
		key := sessionKey(h.partsEp[len(h.partsEp)-1], h.partsIdSnd[len(h.partsIdSnd)-1].part, h.partIdRcv)
		confirm, err := encryptPacket(data, connId, nil, key, 0, false, make([]byte, minProtoSize))
		if err != nil {
			return nil, err
		}
		replies = append(replies, confirm)
	}
	return replies, nil
}

// finishHandshake is Rcv's side of the third flight. InitCtIdRcv brings the
// last ciphertext, unless InitReqIdRcv brought it already; then Snd, once it
// has our confirmation, sends a Data packet instead. Either is sealed under
// the session key: if it opens, Snd holds both its private keys and received
// our ciphertexts at the address the handshake belongs to. Its identity and
// its address are real, and only now does it get a connection.
func (l *Listener) finishHandshake(encData []byte, rAddr netip.AddrPort, msgType cryptoMsgType, nowNano uint64) (*Conn, []byte, uint64, error) {
	connId := binary.LittleEndian.Uint64(encData[headerSize:])
	h, exists := l.halfOpen.get(connId)
	if !exists || h.remoteAddr != rAddr || msgType == data && h.partIdRcv == nil {
		return nil, nil, 0, fmt.Errorf("connection not found: %d", connId)
	}

	partIdRcv, hashSigSnd := h.partIdRcv, h.hashSigSnd
	if msgType == initCtIdRcv {
		value := initValue(initCtIdRcv, encData)
		secret, err := open(l.prvKeyId, value[:ctSize])
		if err != nil {
			return nil, nil, 0, fmt.Errorf("InitCtIdRcv: %w", err)
		}
		partIdRcv, hashSigSnd = part(secret, l.identity[:pubKeySize], value), value[ctSize:]
	}

	// Normally there is one part of each kind, and one key to try. A forged
	// packet opens under none and changes nothing: a ciphertext not made
	// for our key decapsulates to noise.
	for _, partEp := range h.partsEp {
		for _, idSnd := range h.partsIdSnd {
			key := sessionKey(partEp, idSnd.part, partIdRcv)
			payload, sn, err := decryptPacket(msgType, encData, false, key)
			if err != nil {
				continue
			}
			conn, err := l.newConn(connId, rAddr, nil)
			if err != nil {
				return nil, nil, 0, err
			}
			conn.setSessionKey(key)
			conn.ready(idFrom(idSnd.hashId, hashSigSnd))
			// From our reply to this packet is a round trip: the first RTT
			// sample, or a path slower than the default RTO never yields
			// one. Karn: not if a request was repeated.
			if len(h.partsEp) == 1 && len(h.partsIdSnd) == 1 && nowNano > h.lastNano {
				conn.updateRTT(nowNano - h.lastNano)
			}
			l.halfOpen.remove(connId)
			place := sn + 1
			if msgType == initCtIdRcv {
				place = 0 // no place in the order (see decode)
			}
			return conn, payload, place, nil
		}
	}
	return nil, nil, 0, errors.New("no session key opens it")
}

// decodePacket handles everything but the requests: it returns the payload
// of a sealed packet, nil if there is nothing further to process. The packet
// has passed the minSize check.
func (l *Listener) decodePacket(encData []byte, rAddr netip.AddrPort, msgType cryptoMsgType, nowNano uint64) (*Conn, []byte, uint64, error) {
	connId := binary.LittleEndian.Uint64(encData[headerSize:])
	conn, exists := l.connMap.get(connId)

	switch {
	case !exists && (msgType == initCtIdRcv || msgType == data):
		return l.finishHandshake(encData, rAddr, msgType, nowNano)
	case !exists:
		return nil, nil, 0, fmt.Errorf("connection not found: %d", connId)
	case msgType == initCtIdRcv || msgType == data:
		payload, sn, err := conn.decode(encData, msgType)
		return conn, payload, sn, err
	}
	return conn, nil, 0, conn.decodeReply(encData, msgType, nowNano)
}

// decodeReply is Snd's side of the second flight. The replies are not
// authenticated: a forged one leads to a session key Rcv does not share, and
// the handshake fails. With the last of the three the session key is known.
func (c *Conn) decodeReply(encData []byte, msgType cryptoMsgType, nowNano uint64) error {
	hs := c.hs
	if hs == nil {
		return nil // a straggler of a finished handshake, or not ours to take: we were dialed
	}

	// The first reply is the first RTT sample, so the timers of the rest of
	// the handshake fit the path. Karn: not if the requests were re-sent,
	// the reply could answer either send.
	if c.phase == phaseInit && c.initSendCount == 1 && c.srtt == 0 && nowNano > c.initLastSentNano {
		c.updateRTT(nowNano - c.initLastSentNano)
	}

	// A repeat changes nothing
	value := initValue(msgType, encData)
	switch {
	case msgType == initCtEp && hs.partEp == nil:
		p, err := hs.takeCt(hs.prvKeyEp, hs.pubKeyEp, value)
		if err != nil {
			return fmt.Errorf("InitCtEp: %w", err)
		}
		hs.partEp = p

	case msgType == initCtIdSnd && hs.partIdSnd == nil:
		p, err := hs.takeCt(c.listener.prvKeyId, c.listener.identity[:pubKeySize], value)
		if err != nil {
			return fmt.Errorf("InitCtIdSnd: %w", err)
		}
		hs.partIdSnd = p

	case msgType == initKeyIdRcv && hs.keyIdRcv == nil:
		if _, err := xwing.NewPublicKey(value); err != nil {
			return fmt.Errorf("InitKeyIdRcv: %w", err)
		}
		hs.keyIdRcv = bytes.Clone(value)
	}

	// Rcv's ID needs its identity key and the hash of its signing key,
	// which come in different replies
	identity, err := hs.takeIdRcv(c.listener.identity[pubKeySize:])
	if err != nil {
		hs.keyIdRcv = nil // a later InitKeyIdRcv may be Rcv's
		return fmt.Errorf("Rcv's identity: %w", err)
	}
	if identity != nil {
		c.listener.addPeer(identity) // the next dial to its ID takes a round trip less
	}

	if c.phase == phaseInit && hs.complete() {
		c.setSessionKey(sessionKey(hs.partEp, hs.partIdSnd, hs.partIdRcv))
		c.phase = phaseKeyed
		c.initSendCount = 0 // the next flight is due now, with its own retries
		if hs.ctSent {
			// Rcv has the last ciphertext from InitReqIdRcv and confirms
			// with its reply, so InitCtIdRcv would only bring it again. It
			// waits as a retry does, for a confirmation that does not come.
			c.initSendCount, c.initLastSentNano = 1, nowNano
		}
	}
	return nil
}

func (c *Conn) setSessionKey(key []byte) {
	c.sndKey, c.rcvKey = key, key // initially the same; each direction ratchets on its own
}

// ready ends the handshake: the peer has sealed a packet under the session
// key, which only the holder of its identity key could derive. What is left
// of the handshake goes, and with it the ephemeral key: forward secrecy from
// here on.
func (c *Conn) ready(peerId [hashSize]byte) {
	c.peerId.Store(&peerId)
	c.phase = phaseReady
	c.hs = nil
}

// decode opens a sealed packet. It returns the payload, nil for a packet
// that is dropped without being an error, and for a Data packet its place in
// the peer's sending order: one more than its sequence number, or 0 if it
// has none.
func (c *Conn) decode(encData []byte, msgType cryptoMsgType) ([]byte, uint64, error) {
	switch msgType {
	case initCtIdRcv:
		if c.initiator {
			return nil, 0, nil // not ours to take
		}
		// A repeat: the first one made this connection (see finishHandshake)
		payload, _, err := decryptPacket(initCtIdRcv, encData, false, c.rcvKey)
		return payload, 0, err

	case data:
		// Snd before its session key is known: nothing can be opened
		if c.rcvKey == nil {
			return nil, 0, nil
		}
		payload, sn, err := decryptPacket(data, encData, c.initiator, c.rcvKey)
		if err != nil {
			// Around a ratchet a packet may still be in flight under the
			// previous key. It is older than every packet under the current
			// key, whatever its sequence number: it has no place in the order.
			if payload, _, err = decryptPacket(data, encData, c.initiator, c.rcvKeyPrev); err == nil {
				return payload, 0, nil
			}
			// A ratchet is not announced: the first packet that opens under
			// the peer's next key is the announcement
			next := ratchet(c.rcvKey)
			if payload, sn, err = decryptPacket(data, encData, c.initiator, next); err != nil {
				return nil, 0, err
			}
			c.rcvKeyPrev, c.rcvKey = c.rcvKey, next
			c.rcvSnHigh = 0 // the peer's sequence number restarts with its key
		}
		// Sequence number 0 is no connection's (see newConn): it is Rcv's
		// confirmation, sealed before Rcv had a connection. It proves Rcv
		// and carries nothing else.
		if sn == 0 {
			if c.phase == phaseKeyed {
				c.phase = phaseConfirmed
			}
			return nil, 0, nil
		}
		if c.phase != phaseReady {
			if c.phase == phaseKeyed {
				// Rcv has opened InitCtIdRcv, which carried it and is not
				// acknowledged. After a confirmation Snd sends Data
				// packets, and their acknowledgement tells.
				c.maxPUDue = false
			}
			c.ready(c.hs.idRcv)
		}
		return payload, sn + 1, nil
	}
	return nil, 0, fmt.Errorf("unexpected message type: %v", msgType)
}

// =============================================================================
// Packet encoding (send path)
// =============================================================================

func (c *Conn) encode(p *payloadHeader, userData []byte, msgType cryptoMsgType) ([]byte, error) {
	var ct []byte
	if msgType == initCtIdRcv {
		ct = c.hs.ctIdRcv
	}
	encData, err := encryptPacket(msgType, c.connId, ct, c.sndKey, c.snCrypto, c.initiator, encodeProto(p, userData))
	if err != nil {
		return nil, err
	}

	// A nonce must not repeat under one key, so the key is ratcheted before
	// the sequence number can wrap. The peer follows by trying its next key
	// (see decode).
	c.snCrypto++
	if c.snCrypto == snRatchet {
		c.sndKey = ratchet(c.sndKey)
		c.snCrypto = 1 // 0 is no connection's (see newConn)
	}
	return encData, nil
}

// =============================================================================
// Payload handling
// =============================================================================

// checkRetransmit: an ACK, or a run, that comes sooner after a
// retransmission than the minimum round trip is for the original, so the
// packet had been overtaken, not lost (RACK, RFC 8985 6.2); a later one is
// taken to be for the retransmission, which was then needed. Only the
// packet's own ACK within half of it widens the reorder window: on a path
// that drops, a late ACK of the original, or a run, is not reordering worth
// waiting for
func (c *Conn) checkRetransmit(pkt *sendPacket, own bool, nowNano uint64) {
	if pkt.sentCount == 0 || c.rttMinNano == math.MaxUint64 {
		return
	}
	dt := nowNano - pkt.sentTimeNano
	if own && dt < c.rttMinNano/2 {
		c.onReorderShown()
	}
	if dt < c.rttMinNano {
		c.onSpuriousRetransmit()
	} else {
		c.onRetransmitNeeded()
	}
}

// processIncomingPayload applies a decoded payload. userData is nil for an
// ACK-only packet, empty for a ping, and the data otherwise.
func (c *Conn) processIncomingPayload(p *payloadHeader, userData []byte, sn uint64, nowNano uint64) *Stream {
	if p.maxPU > 0 {
		c.negotiateMTU(p.maxPU)
	}
	// Only the newest packet's window: an older one is a stale snapshot
	if sn >= c.rcvSnHigh {
		c.rcvSnHigh = sn
		c.rcvWndSize = p.rcvWnd
	}

	if p.ack != nil {
		rttMinNano := uint64(0)
		if c.rttMinNano != math.MaxUint64 {
			rttMinNano = c.rttMinNano
		}
		ackedPkt, lostCount, retired := c.snd.acknowledgeRange(p.ack, c.lossEpochNano, c.reorderWindowNano(), rttMinNano, nowNano)
		// Packets the run shows received, whose own ACK was lost or is late:
		// delivered, and growth, but no RTT and no rate sample
		for _, pkt := range retired {
			c.dataInFlight -= len(pkt.data)
			c.deliveredBytes.Add(uint64(len(pkt.data)))
			c.acked.bytes += uint64(pkt.wireLen)
			c.onAck(uint64(len(pkt.data)))
			c.observeMTU(pkt)
			c.checkRetransmit(pkt, false, nowNano)
		}
		if ackedPkt != nil {
			c.inFlight = uint64(max(c.dataInFlight, 0))
			c.dataInFlight -= int(p.ack.len)
			c.deliveredBytes.Add(uint64(p.ack.len))
			// The window answers every ACK, also one for retransmitted
			// data: a congestion loss reduces it, anything else grows it.
			// Before updateMeasurements, which may end the round this ACK
			// belongs to.
			if c.countLoss(uint64(lostCount), uint64(c.mtu)) {
				c.onLoss(uint64(c.mtu), nowNano)
			} else {
				c.onAck(uint64(p.ack.len))
			}
			c.checkRetransmit(ackedPkt, true, nowNano)
			// Karn: an ACK for retransmitted data is ambiguous, never measure it
			if ackedPkt.sentCount == 0 && nowNano > ackedPkt.sentTimeNano {
				c.updateMeasurements(nowNano-ackedPkt.sentTimeNano, ackedPkt, nowNano)
			}
			c.observeMTU(ackedPkt)
		}
		if ackedPkt != nil || len(retired) > 0 {
			// A packet of ours arrived: it has a stream header, and with it
			// our maxPU for as long as that was due
			c.maxPUDue = false
			if ackStream := c.getOrCreateStream(p.ack.streamId); ackStream != nil {
				c.closeSndIfAcked(ackStream)
			}
		}
	}

	if userData == nil { // ACK-only: no stream header
		return nil
	}

	s, refused := c.peerStream(p.streamId)
	if refused {
		// No ACK: the peer sends it again, and by then one may have finished
		slog.Debug("too many open streams", slog.Uint64("refused", uint64(p.streamId)))
		return nil
	}
	if s == nil {
		// Finished stream, peer still sending: ACK so it stops
		c.rcv.queueAck(p.streamId, p.streamOffset, uint16(len(userData)), p.isClose)
		return nil
	}

	if p.unreliable {
		c.rcv.markUnreliable(s.streamID)
	}

	if len(userData) > 0 {
		if !c.rcv.insert(s.streamID, p.streamOffset, userData, p.isClose) {
			c.rwndAnnounceDue = true
		}
		c.rcv.checkGap(s.streamID, nowNano, s.gapTimeoutNano.Load())
	} else { // ping or close: still ACKed
		c.rcv.queueAck(s.streamID, p.streamOffset, 0, p.isClose)
	}

	if p.isClose {
		c.rcv.close(s.streamID, p.streamOffset+uint64(len(userData)))
		c.rcv.checkGap(s.streamID, nowNano, s.gapTimeoutNano.Load())
	}

	if !s.rcvClosed.Load() && c.rcv.isReadyToClose(s.streamID) {
		s.rcvClosed.Store(true)
	}
	c.closeSndIfAcked(s)
	return s
}

// closeSndIfAcked marks the send direction done once the close and
// everything before it are acknowledged
func (c *Conn) closeSndIfAcked(s *Stream) {
	if !s.sndClosed.Load() && c.snd.checkStreamFullyAcked(s.streamID) {
		s.sndClosed.Store(true)
	}
}

// =============================================================================
// Send path
// =============================================================================

// flushStream sends at most one packet for the stream and returns the bytes
// of payload sent and how long until the next send is due. What may go out,
// in this order: the handshake alone; an ACK alone while pacing holds the
// rest; a retransmission; a probe or an ACK alone while the peer's window is
// closed; new data; an ACK alone; what the peer has to be told.
func (c *Conn) flushStream(s *Stream, nowNano uint64) (int, uint64, error) {
	// Until the handshake is over only Snd has a connection, and it sends
	// only the handshake. Rcv answered each request as it arrived (see
	// answerRequest) and sends nothing on a timer: it has no proof of the
	// peer's address, and a forged one must not draw more than was sent.
	// Snd sends no data before Rcv has proven that it holds the session key,
	// by its confirmation or its answer to InitCtIdRcv: the replies are
	// unsealed, so until then the key may be shared with an attacker who
	// replaced them, and data sealed under it would be read by whoever later
	// steals Rcv's identity key. After the confirmation Snd's Data packets
	// are its part of the handshake (see below).
	idleNano := minDeadline // how long to wait when there is nothing to send
	if c.phase < phaseConfirmed {
		dueNano, err := c.flushHandshake(s, nowNano)
		return 0, min(idleNano, dueNano), err
	}

	ack := c.rcv.getSndAck()

	// Expired best-effort packets are dropped, not retransmitted
	dropped, expiryNano := c.snd.drainExpiredBestEffort(s.streamID, c.rtoNano(), nowNano)
	c.dataInFlight -= dropped
	if dropped > 0 {
		expiryNano = 0 // the room they leave may be for another stream
	}

	// Also here, not only on arrival, for a sender that went silent mid-gap
	gapNano := c.rcv.checkGap(s.streamID, nowNano, s.gapTimeoutNano.Load())
	idleNano = min(idleNano, expiryNano, gapNano)

	isBlockedByRwnd := c.dataInFlight+c.mtu > int(c.rcvWndSize)
	if !isBlockedByRwnd {
		c.rwndProbeNano = 0
	}

	// Pacing blocks everything but ACKs
	if c.nextWriteTime > nowNano {
		if ack == nil {
			return 0, min(c.nextWriteTime-nowNano, idleNano), nil
		}
		return c.sendControlPacket(s, ack, nowNano)
	}

	// Retransmits are not blocked by the receive window: the data was counted
	// in dataInFlight when first sent, and the gap filler must get through or
	// the peer can never drain. While the window is closed the sender holds
	// everything except that one packet (see readyToRetransmit).
	sizes := c.packetSizes(s)
	r, err := c.snd.readyToRetransmit(s.streamID, ack, c.retxLimits(sizes, isBlockedByRwnd, nowNano), nowNano)
	if err != nil {
		return 0, 0, err
	}
	if r.pkt != nil {
		c.countRetransmission(r.retxCause, nowNano)
		if isBlockedByRwnd {
			if c.closedRetxBytes == 0 {
				c.closedRetxStartNano = nowNano
			}
			c.closedRetxBytes += len(r.pkt.data)
		}
		return c.encodeAndWrite(s, ack, r.pkt, r.offset, nowNano, false)
	}
	if r.dueNano > nowNano {
		idleNano = min(idleNano, r.dueNano-nowNano)
	}

	// The window is only learned from ACKs, and a peer with nothing to
	// acknowledge sends none, so a blocked sender that goes quiet would
	// deadlock. Probe once per RTO with a control packet: it carries a stream
	// header, the peer ACKs that, and every ACK carries the window. The peer
	// also announces a reopened window itself; the probe is the retry for a
	// lost announcement and the keepalive during a long block. It never gives
	// up: a peer refusing data is behaving correctly, and only silence (the
	// read deadline) ends the connection.
	if isBlockedByRwnd {
		if c.closedRetxBytes > 0 { // after a round trip more may go out (see retxLimits)
			idleNano = min(idleNano, c.closedRetxStartNano+c.srtt-nowNano)
		}
		if ack == nil {
			if waited := nowNano - c.rwndProbeNano; waited < c.rtoNano() {
				return 0, min(c.rtoNano()-waited, idleNano), nil
			}
			c.rwndProbeNano = nowNano
		}
		return c.sendControlPacket(s, ack, nowNano)
	}

	// New data waits for room in the congestion window; the ACK that makes
	// room wakes the loop.
	if c.dataInFlight+c.mtu > int(c.cwnd) && c.dataInFlight > 0 {
		c.heldByWindow = true // see encodeAndWrite
	} else if pkt, offset := c.snd.readyToSend(s.streamID, ack, sizes.newData, !s.unreliable.Load()); pkt != nil {
		n, waitNano, err := c.encodeAndWrite(s, ack, pkt, offset, nowNano, true)
		// An MTU probe: larger than the path has carried
		if err == nil && sizes.newData != sizes.resend && pkt.needsReTx && int(pkt.wireLen) > sizes.proven {
			pkt.mtuProbe, c.mtuProbeOut = true, true
		}
		return n, waitNano, err
	}

	if ack != nil {
		return c.sendControlPacket(s, ack, nowNano)
	}

	// Rcv has confirmed, so it holds the last ciphertext, and any packet
	// with a stream header proves Snd and finishes the handshake there, as
	// InitCtIdRcv would (see finishHandshake). With no data in flight a
	// probe does it, retransmitted like data until Rcv answers.
	if c.phase == phaseConfirmed && c.dataInFlight == 0 {
		if probe := c.snd.trackProbe(s.streamID); probe != nil {
			return c.encodeAndWrite(s, nil, probe, c.snd.getSendOffset(s.streamID), nowNano, false)
		}
	}

	// The peer's view of our window is stale: it is blocked on a value that
	// has since opened, or still sending into a buffer that is full. Any
	// packet carries the current window, so send one now.
	if c.rwndAnnounceDue || c.rcv.windowReopened(c.mtu) {
		return c.sendControlPacket(s, nil, nowNano)
	}

	return 0, idleNano, nil
}

// packetSizes is how large a packet may be, by what it is for: the UDP
// payload, less our maxPU while it still goes on every packet
type packetSizes struct {
	resend  int
	newData int
	lastTry int // of a packet close to giving up
	proven  int // what the path has carried, with everything in the packet
}

// packetSizes: until the path has carried the negotiated size, everything
// goes out at the size it has carried, but for one packet of new data at a
// time (see observeMTU). A best-effort packet is no probe: its loss would
// never be seen.
func (c *Conn) packetSizes(s *Stream) packetSizes {
	z := packetSizes{resend: c.mtu, newData: c.mtu, lastTry: conservativeMTU, proven: c.mtu}
	if c.mtuConfirmed < c.mtu {
		z.proven = max(conservativeMTU, c.mtuConfirmed)
		z.resend = z.proven
		if c.mtuProbeOut || s.unreliable.Load() {
			z.newData = z.proven
		}
	}
	if c.maxPUDue {
		z.resend, z.newData, z.lastTry = z.resend-maxPUSize, z.newData-maxPUSize, z.lastTry-maxPUSize
	}
	return z
}

// retxLimits is what a retransmission may be now
func (c *Conn) retxLimits(sizes packetSizes, windowClosed bool, nowNano uint64) retxLimits {
	l := retxLimits{
		mtu:          sizes.resend,
		probeMtu:     sizes.lastTry,
		rtoNano:      c.rtoNano(),
		rtoBackoff:   c.rtoBackoff,
		windowClosed: windowClosed,
	}
	if c.srtt > 0 {
		l.lossDelayNano = c.srtt + c.reorderWindowNano()
	}
	// The peer's reported free space holds the holes it waits for; what was
	// retransmitted into it within a round trip is not in that report yet
	if windowClosed {
		if nowNano-c.closedRetxStartNano >= c.srtt {
			c.closedRetxBytes = 0
		}
		l.closedBudget = max(int(c.rcvWndSize)-c.closedRetxBytes, 0)
	}
	return l
}

// countRetransmission takes what a retransmission says about the path: a
// probe that failed, an RTO that ran out, a loss that calls for a smaller
// window
func (c *Conn) countRetransmission(cause retxCause, nowNano uint64) {
	if cause.probeLost {
		c.onProbeLost(cause.probeOvertaken)
	}
	if cause.timeout {
		c.onRetransmitTimeout(nowNano)
	}
	// A timeout is a loss like one found by gap evidence, and the only
	// kind there is when nothing later gets through. One found by the
	// time threshold counts as one found by the count, and is no
	// timeout: the RTO stays.
	if cause.lossSentNano > c.lossEpochNano && c.countLoss(1, uint64(c.mtu)) {
		c.onLoss(uint64(c.mtu), nowNano)
	}
	c.onRetransmit(cause.timeout)
}

// flushFinished is flushStream for a connection whose streams have all
// finished. The last ACK may have been lost: the peer then sends its close
// again, and without an answer it would wait for its read deadline and report
// a failure. Nothing else is left to send. It returns how long until the next
// send is due, and an error once this has lasted readDeadline: a peer that is
// still sending by then does not keep the connection.
func (c *Conn) flushFinished(nowNano uint64) (uint64, error) {
	if c.finishedNano == 0 {
		c.finishedNano = nowNano
	}
	if nowNano > c.finishedNano+readDeadline {
		return 0, errors.New("no stream in use")
	}
	ack := c.rcv.getSndAck()
	if ack == nil {
		return minDeadline, nil
	}
	// An ACK alone names its stream itself: the packet belongs to none
	_, pacingNano, err := c.encodeAndWrite(&Stream{conn: c}, ack, nil, 0, nowNano, false)
	return pacingNano, err
}

// flushHandshake sends Snd's handshake flight when it is due: at once the
// first time, then with backoff until the peer answers. It returns how long
// until the flight is due again, 0 if it was sent now.
func (c *Conn) flushHandshake(s *Stream, nowNano uint64) (uint64, error) {
	if c.initSendCount > 0 {
		rto := c.rtoNano()
		if c.phase == phaseInit && c.srtt == 0 { // no reply yet
			rto = handshakeRTO
		}
		wait := backoff(rto, c.initSendCount-1)
		if waited := nowNano - c.initLastSentNano; waited < wait {
			return wait - waited, nil
		}
	}
	if c.initSendCount > maxRetry {
		return 0, errors.New("handshake: max retry attempts exceeded")
	}
	c.initSendCount++
	c.initLastSentNano = nowNano

	var flight [][]byte
	if hs := c.hs; c.phase == phaseInit {
		// The requests that are still unanswered
		if hs.partEp == nil {
			flight = append(flight, encodeInit(initKeyEp, c.connId, hs.pubKeyEp))
		}
		if hs.partIdSnd == nil {
			flight = append(flight, encodeInit(initKeyIdSnd, c.connId, c.listener.identity[:pubKeySize]))
		}
		// Asks for Rcv's identity key or, once Snd has it, brings the
		// ciphertext for it, and Rcv can prove itself a round trip sooner
		flight = append(flight, encodeInit(initReqIdRcv, c.connId, hs.ctIdRcv))
		hs.ctSent = hs.ctSent || hs.ctIdRcv != nil
	} else {
		// The last ciphertext, sealed under the session key. It carries no
		// stream data, only the header of the stream the peer answers on:
		// its first packet ends the handshake here.
		p := c.payloadHeader(s, nil, 0, false)
		encData, err := c.encode(p, nil, initCtIdRcv)
		if err != nil {
			return 0, err
		}
		flight = append(flight, encData)
	}

	// A flight sent again goes twice: the path loses packets
	if c.initSendCount > 1 {
		flight = append(flight, flight...)
	}
	for _, encData := range flight {
		if err := c.listener.localConn.WriteToUDPAddrPort(encData, c.remoteAddr, c.localAddr, nowNano); err != nil {
			return 0, err
		}
	}
	return 0, nil
}

func (c *Conn) payloadHeader(s *Stream, ack *ack, offset uint64, isClose bool) *payloadHeader {
	p := &payloadHeader{
		rcvWnd:       c.rcv.freeAdvertise(),
		isClose:      isClose,
		unreliable:   s.unreliable.Load(),
		ack:          ack,
		streamId:     s.streamID,
		streamOffset: offset,
	}
	if c.maxPUDue {
		p.maxPU = uint16(c.listener.maxPU)
	}
	return p
}

// encodeAndWrite sends one packet: pkt with its data, or without one an ACK or
// the window alone
func (c *Conn) encodeAndWrite(s *Stream, ack *ack, pkt *sendPacket, offset uint64, nowNano uint64, trackInFlight bool) (int, uint64, error) {
	var userData []byte
	var isClose bool
	if pkt != nil {
		userData, isClose = pkt.data, pkt.isClose
	}
	p := c.payloadHeader(s, ack, offset, isClose)
	encData, err := c.encode(p, userData, data)
	if err != nil {
		return 0, 0, err
	}
	err = c.listener.localConn.WriteToUDPAddrPort(encData, c.remoteAddr, c.localAddr, nowNano)
	// A packet too big for the path is sent again in smaller ones (see
	// below). One of conservativeMTU cannot be: QOTP needs a path that
	// carries that much.
	var tooBig *tooBigError
	refused := errors.As(err, &tooBig) && len(encData) > conservativeMTU
	if refused {
		c.limitMTU(tooBig.maxPU)
	} else if tooBig != nil || errors.Is(err, net.ErrClosed) {
		return 0, 0, err
	} else if err != nil {
		// No route, say, as the link is down for a moment: a lost packet,
		// and only silence for readDeadline ends the connection
		slog.Debug("packet not sent", slog.Any("error", err))
	}

	// Stamped with the time before the write: a stamp after it can date the
	// packet later than it left (a deschedule inside the syscall), which
	// makes an RTT sample short, and the min filter keeps a short sample
	// for its whole TTL. Erring early only inflates a sample, which the
	// filter discards.
	if pkt != nil {
		c.snd.markSent(pkt, len(encData), nowNano, c.acked)
	}
	if refused {
		// It never left: due again as soon as it is the oldest original,
		// split to the MTU as it is now, and no sign of congestion
		pkt.sentTimeNano, pkt.mtuProbe = 0, true
	}

	c.rwndAnnounceDue = false // every packet carries the window

	// Token-bucket pacing: the next send is scheduled from the previous
	// nextWriteTime, not from now. The loop sends one packet per wakeup and
	// wakeups quantize to about 1ms, so scheduling from now would discard
	// every slot a late wakeup skipped and cap throughput at one packet per
	// wakeup. Credit and debt are both capped at the bucket depth (see
	// maxBurstLen). A sender held by its window was not late: it is owed
	// the packet count only, or the window opening sends a burst that a
	// small shared buffer drops.
	//
	// A packet without stream data does not move the schedule or spend the
	// credit: ACKs go at the peer's data rate, and a side that mostly
	// receives has a send rate estimate from its own few packets, so
	// charging them would hold its data back for as long as the peer keeps
	// sending.
	pacingNano := c.calcPacing(uint64(len(encData)))
	dataLen := len(userData)
	if dataLen > 0 {
		burst := max(maxBurstLen*pacingNano, maxBurstNano)
		owed := burst
		if c.heldByWindow {
			owed = maxBurstLen * pacingNano
			c.heldByWindow = false
		}
		floor := nowNano - min(owed, nowNano)
		c.nextWriteTime = min(max(c.nextWriteTime, floor)+pacingNano, nowNano+burst)
		if trackInFlight {
			c.dataInFlight += dataLen
		}
	} else if c.rcv.hasPendingAcks() {
		pacingNano = 0 // ACKs are not paced: the next one is due now
	}
	return dataLen, pacingNano, nil
}

// sendControlPacket sends a packet without stream data (ACK, handshake
// re-send, window probe). It is not tracked in the send buffer: a
// tracked probe whose ACK was lost would hold the stream's one zero-payload
// slot for an RTO and block the next probe.
func (c *Conn) sendControlPacket(s *Stream, ack *ack, nowNano uint64) (int, uint64, error) {
	offset := c.snd.getSendOffset(s.streamID)

	// A receive-only connection never gets an RTT sample, so until the first
	// one, carry a stream header and track the packet: the peer ACKs any
	// packet with a stream header. Rides the ACK path because ACKs bypass
	// the pacing gate. The same while our maxPU is still due: only a
	// packet with a stream header is acknowledged, and so tells us that the
	// value arrived. An ACK that goes alone meanwhile carries it too.
	var probe *sendPacket
	if c.srtt == 0 || c.maxPUDue {
		probe = c.snd.trackProbe(s.streamID)
	}
	return c.encodeAndWrite(s, ack, probe, offset, nowNano, false)
}
