package qotp

import (
	"bytes"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha3"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
)

// =============================================================================
// Listener - the UDP socket and its connections
// =============================================================================

// socketBufferSize is what quic-go requests; the OS may cap it (Linux:
// net.core.rmem_max)
const socketBufferSize = 7 * 1024 * 1024

// The read buffer holds any datagram; a truncated one would fail its MAC
const maxUDPPayload = 65535

// A handshake that a peer has started and not finished is state held for an
// address nobody has proven yet. It is about 300 bytes, and there is a limit
// to how many are held (see keepHalfOpen).
const defaultMaxHalfOpen = 4096

// maxPeers is how many peers' identities a listener keeps (see
// AddPeerIdentity), about 1.2KB each
const maxPeers = 1024

type Listener struct {
	localConn NetworkConn
	prvKeyId  hpke.PrivateKey   // X-Wing
	prvKeySig *mldsa.PrivateKey // not used here: a protocol on top signs with it
	identity  []byte            // pubKeyId | hash of the signing key, as it goes on the wire
	connMap   *sharedLinkedMap[uint64, *Conn]
	connBuf   []*Conn   // Flush: the connections in walk order
	walkBuf   []*Stream // Flush: the streams of one connection in walk order
	maxPU     int

	// The unfinished handshakes of peers that dialed us, by connId, the one
	// whose last request is the oldest first. Owned by the event loop.
	halfOpen    *linkedMap[uint64, *halfOpen]
	maxHalfOpen int

	// Identities of peers, by ID: a dial to a known ID brings the
	// ciphertext for its key in the first flight (see AddPeerIdentity)
	peersMu sync.Mutex
	peers   map[[hashSize]byte][]byte

	currentConnID *uint64 // Flush: the connection that sent last

	// Streams of connections Flush ended, for Listen to return (see
	// dropConn). Owned by the event loop.
	dropped []*Stream

	readBuf []byte
}

// =============================================================================
// Functional options for Listen()
// =============================================================================

type listenOption struct {
	prvKeyId    hpke.PrivateKey
	prvKeySig   *mldsa.PrivateKey
	localConn   NetworkConn
	listenAddr  *net.UDPAddr
	maxPU       int
	maxHalfOpen int
}

type ListenFunc func(*listenOption) error

// WithMaxPU sets the maximum payload unit, the largest UDP payload this
// listener accepts and announces to its peers (default: the interface MTU
// less 48 bytes of IP and UDP header). Less than 1232 is taken as 1232, more
// than 65535, the largest there is, is an error.
func WithMaxPU(maxPU int) ListenFunc {
	return func(o *listenOption) error {
		if maxPU > maxUDPPayload {
			return fmt.Errorf("the maximum payload unit is %d at most, not %d", maxUDPPayload, maxPU)
		}
		o.maxPU = maxPU
		return nil
	}
}

// WithMaxHalfOpen sets how many handshakes that peers have started and not
// finished are held, 4096 by default. Above it the oldest is dropped.
func WithMaxHalfOpen(n int) ListenFunc {
	return func(o *listenOption) error {
		if n <= 0 {
			return errors.New("the number of half-open handshakes must be positive")
		}
		o.maxHalfOpen = n
		return nil
	}
}

func WithNetworkConn(c NetworkConn) ListenFunc {
	return func(o *listenOption) error { o.localConn = c; return nil }
}

// WithPrvKeyId sets the identity key, an X-Wing key
// (hpke.MLKEM768X25519). Without it, and without WithSeed, the listener
// makes a new one.
func WithPrvKeyId(k hpke.PrivateKey) ListenFunc {
	return func(o *listenOption) error {
		if k == nil || k.KEM().ID() != xwing.ID() {
			return errors.New("the identity key must be an X-Wing key")
		}
		o.prvKeyId = k
		return nil
	}
}

// WithPrvKeySig sets the ML-DSA-87 key that a protocol on top signs with.
// The listener's ID names it along with the identity key, so a signature can
// be traced to the ID by anyone (see PubKeyHash). Without it, and without
// WithSeed, the listener makes a new one.
func WithPrvKeySig(k *mldsa.PrivateKey) ListenFunc {
	return func(o *listenOption) error { o.prvKeySig = k; return nil }
}

func WithListenAddr(addr string) ListenFunc {
	return func(o *listenOption) error {
		a, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return err
		}
		o.listenAddr = a
		return nil
	}
}

// WithSeed derives both of the listener's keys, the identity key and the
// signing key, from one secret: the same seed gives the same ID
func WithSeed(seed [64]byte) ListenFunc {
	return func(o *listenOption) error {
		prvKeyId, err := newIdKey(seed)
		if err != nil {
			return err
		}
		prvKeySig, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), kdf("qotp0 sig seed", seed[:]))
		if err != nil {
			return err
		}
		o.prvKeyId, o.prvKeySig = prvKeyId, prvKeySig
		return nil
	}
}

// =============================================================================
// Constructor
// =============================================================================

func Listen(options ...ListenFunc) (*Listener, error) {
	o := &listenOption{maxHalfOpen: defaultMaxHalfOpen}
	for _, opt := range options {
		if err := opt(o); err != nil {
			return nil, err
		}
	}

	// A listener that is given no keys makes new ones: an ID nobody knows
	if o.prvKeyId == nil {
		k, err := xwing.GenerateKey()
		if err != nil {
			return nil, err
		}
		o.prvKeyId = k
	}
	if o.prvKeySig == nil {
		k, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			return nil, err
		}
		o.prvKeySig = k
	}
	identity, err := newIdentity(o.prvKeyId, o.prvKeySig)
	if err != nil {
		return nil, err
	}

	if o.localConn == nil {
		conn, err := net.ListenUDP("udp", o.listenAddr)
		if err != nil {
			return nil, err
		}
		if err := setDontFragment(conn); err != nil {
			return nil, err
		}
		// The default socket buffer (about 200KB on Linux) is a few ms of
		// headroom at high rates; a longer event-loop pause drops packets
		if err := conn.SetReadBuffer(socketBufferSize); err != nil {
			slog.Info("could not request UDP read buffer", "size", socketBufferSize, "err", err)
		}
		if err := conn.SetWriteBuffer(socketBufferSize); err != nil {
			slog.Info("could not request UDP write buffer", "size", socketBufferSize, "err", err)
		}
		o.localConn = NewUDPNetworkConn(conn)
	}

	var interfaceMTU int
	if udpConn, ok := o.localConn.(*udpNetworkConn); ok {
		interfaceMTU = getInterfaceMTU(udpConn.conn)
	} else {
		interfaceMTU = 1500
	}

	maxPU := o.maxPU
	if maxPU == 0 {
		maxPU = interfaceMTU - ipOverhead
	}
	maxPU = max(maxPU, conservativeMTU)

	l := &Listener{
		localConn: o.localConn,
		prvKeyId:  o.prvKeyId,
		prvKeySig: o.prvKeySig,
		identity:  identity,
		maxPU:     maxPU,
		connMap:   newSharedLinkedMap[uint64, *Conn](),
		readBuf:   make([]byte, maxUDPPayload),

		halfOpen:    newLinkedMap[uint64, *halfOpen](),
		maxHalfOpen: o.maxHalfOpen,
		peers:       make(map[[hashSize]byte][]byte),
	}
	slog.Info("Listen", slog.String("listenAddr", o.localConn.LocalAddrString()))
	return l, nil
}

// =============================================================================
// Public methods
// =============================================================================

func (l *Listener) Close() error {
	for _, conn := range l.connMap.iterator(nil) {
		conn.closeAllStreams()
	}
	return l.localConn.Close() // ends a read that is waiting
}

// PubKeyHash is the listener's ID: a hash over its identity key and its
// signing key (see idOf). The keys are too large for a DNS record; the ID is
// not, and DialWithHash accepts only the peer that has it.
func (l *Listener) PubKeyHash() [hashSize]byte {
	return idOf(l.identity)
}

// PubKeyIdHash is the hash of the listener's identity key. Together with the
// signing key it lets anyone check a signature against the listener's ID
// (see PubKeyHash), so a protocol on top hands it out with what it signs.
func (l *Listener) PubKeyIdHash() [hashSize]byte {
	return sha3.Sum256(l.identity[:pubKeySize])
}

// Identity is what the listener shows of itself in a handshake: its identity
// key followed by the hash of its signing key, 1248 bytes. Given to
// AddPeerIdentity on another listener, it saves a round trip when that one
// dials this one.
func (l *Listener) Identity() []byte {
	return bytes.Clone(l.identity)
}

// AddPeerIdentity makes a peer's identity known (see Identity), as a
// handshake with it does, and returns the peer's ID. A DialWithHash to that
// ID then sends data after one round trip instead of two. The identity may
// come from anywhere: it is only used for the ID it hashes to.
// The listener keeps up to 1024; above that an arbitrary one goes.
func (l *Listener) AddPeerIdentity(identity []byte) ([hashSize]byte, error) {
	if len(identity) != identitySize {
		return [hashSize]byte{}, fmt.Errorf("an identity is %d bytes, not %d", identitySize, len(identity))
	}
	if _, err := xwing.NewPublicKey(identity[:pubKeySize]); err != nil {
		return [hashSize]byte{}, err
	}
	return l.addPeer(identity), nil
}

func (l *Listener) addPeer(identity []byte) [hashSize]byte {
	id := idOf(identity)
	l.peersMu.Lock()
	defer l.peersMu.Unlock()
	if _, known := l.peers[id]; !known && len(l.peers) >= maxPeers {
		for old := range l.peers {
			delete(l.peers, old)
			break
		}
	}
	l.peers[id] = bytes.Clone(identity)
	return id
}

// peer is the identity of the peer with this ID, nil if it is not known or
// there is no ID
func (l *Listener) peer(id []byte) []byte {
	if len(id) != hashSize {
		return nil
	}
	l.peersMu.Lock()
	defer l.peersMu.Unlock()
	return l.peers[[hashSize]byte(id)]
}

// PrvKeySig is the listener's signing key, for the protocol on top. The
// handshake does not use it and never sends its public key: only the hash,
// inside the ID.
func (l *Listener) PrvKeySig() *mldsa.PrivateKey {
	return l.prvKeySig
}

func (l *Listener) HasActiveStreams() bool {
	for _, conn := range l.connMap.iterator(nil) {
		if conn.HasActiveStreams() || conn.rcv.hasPendingAcks() {
			return true
		}
	}
	return false
}

// =============================================================================
// Connection management (internal)
// =============================================================================

func (l *Listener) newConn(connId uint64, remoteAddr netip.AddrPort, initiator bool, hs *handshake) (*Conn, error) {
	conn := &Conn{
		connId:       connId,
		streams:      newSharedLinkedMap[uint32, *Stream](),
		remoteAddr:   remoteAddr,
		hs:           hs,
		listener:     l,
		initiator:    initiator,
		snd:          newSendBuffer(sndBufferCapacity),
		rcv:          newReceiveBuffer(rcvBufferCapacity),
		measurements: newMeasurements(),
		rcvWndSize:   rcvBufferCapacity,
		mtu:          conservativeMTU,

		maxPUDue: true,
		// Sequence number 0 is the dialed peer's confirmation, sealed
		// before it has a connection (see answerRequest)
		snCrypto: 1,
	}

	if _, loaded := l.connMap.getOrPut(connId, conn); loaded {
		return nil, errors.New("conn already exists")
	}
	return conn, nil
}

// newIdentity is what a peer with these two keys shows of itself (see idOf)
func newIdentity(prvKeyId hpke.PrivateKey, prvKeySig *mldsa.PrivateKey) ([]byte, error) {
	pubKeySig := prvKeySig.PublicKey().Bytes()
	if len(pubKeySig) != mldsa.MLDSA87PublicKeySize {
		return nil, errors.New("the signing key must be an ML-DSA-87 key")
	}
	hashSig := sha3.Sum256(pubKeySig)
	return append(prvKeyId.PublicKey().Bytes(), hashSig[:]...), nil
}

// keepHalfOpen stores an unfinished handshake as the newest. When there are
// too many, the oldest goes: nobody is refused, and a handshake only has to
// outlast the round trip it takes to finish.
func (l *Listener) keepHalfOpen(connId uint64, h *halfOpen) {
	l.halfOpen.remove(connId)
	l.halfOpen.put(connId, h)
	if l.halfOpen.size() > l.maxHalfOpen {
		oldest, _, _ := l.halfOpen.first()
		l.halfOpen.remove(oldest)
	}
}

// expireHalfOpen drops the handshakes that Snd has given up: no request for
// halfOpenDeadline. The first is the one whose last request is the oldest.
func (l *Listener) expireHalfOpen(nowNano uint64) {
	for {
		connId, h, ok := l.halfOpen.first()
		if !ok || nowNano <= h.lastNano+halfOpenDeadline {
			return
		}
		l.halfOpen.remove(connId)
	}
}
