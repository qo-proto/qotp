package qotp

import (
	"bytes"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha3"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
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

// maxEarly is how many Data packets that overtook their InitCtIdRcv are
// kept, over all unfinished handshakes
const maxEarly = 256

type Listener struct {
	localConn    NetworkConn
	prvKeyId     *mlkem.DecapsulationKey768
	prvKeySig    *mldsa.PrivateKey // not used here: a protocol on top signs with it
	identity     []byte            // pubKeyId | hash of the signing key, as it goes on the wire
	connMap      *sharedLinkedMap[uint64, *Conn]
	keyLogWriter io.Writer
	maxPayload   int

	// The unfinished handshakes of peers that dialed us, by connId, the one
	// whose last request is the oldest first; and the Data packets that
	// arrived before their InitCtIdRcv. Owned by the event loop.
	halfOpen    *linkedMap[uint64, *halfOpen]
	early       *linkedMap[uint64, []byte]
	maxHalfOpen int

	// Round-robin cursors for Flush
	currentConnID   *uint64
	currentStreamID *uint32

	readBuf []byte
}

// =============================================================================
// Functional options for Listen()
// =============================================================================

type listenOption struct {
	prvKeyId     *mlkem.DecapsulationKey768
	prvKeySig    *mldsa.PrivateKey
	localConn    NetworkConn
	listenAddr   *net.UDPAddr
	maxPayload   int
	keyLogWriter io.Writer
	maxHalfOpen  int
}

type ListenFunc func(*listenOption) error

func WithMaxPayload(maxPayload int) ListenFunc {
	return func(o *listenOption) error { o.maxPayload = maxPayload; return nil }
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

func WithKeyLogWriter(w io.Writer) ListenFunc {
	return func(o *listenOption) error { o.keyLogWriter = w; return nil }
}

func WithNetworkConn(c NetworkConn) ListenFunc {
	return func(o *listenOption) error { o.localConn = c; return nil }
}

func WithPrvKeyId(k *mlkem.DecapsulationKey768) ListenFunc {
	return func(o *listenOption) error { o.prvKeyId = k; return nil }
}

// WithPrvKeySig sets the ML-DSA-65 key that a protocol on top signs with.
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
func WithSeed(seed [mlkem.SeedSize]byte) ListenFunc {
	return func(o *listenOption) error {
		prvKeyId, err := mlkem.NewDecapsulationKey768(seed[:])
		if err != nil {
			return err
		}
		prvKeySig, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), kdf("qotp1 sig seed", seed[:]))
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
		k, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		o.prvKeyId = k
	}
	if o.prvKeySig == nil {
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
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

	maxPayload := o.maxPayload
	if maxPayload == 0 {
		maxPayload = interfaceMTU - ipOverhead
	}
	maxPayload = max(maxPayload, conservativeMTU)

	l := &Listener{
		localConn:    o.localConn,
		prvKeyId:     o.prvKeyId,
		prvKeySig:    o.prvKeySig,
		identity:     identity,
		maxPayload:   maxPayload,
		keyLogWriter: o.keyLogWriter,
		connMap:      newSharedLinkedMap[uint64, *Conn](),
		readBuf:      make([]byte, maxUDPPayload),

		halfOpen:    newLinkedMap[uint64, *halfOpen](),
		early:       newLinkedMap[uint64, []byte](),
		maxHalfOpen: o.maxHalfOpen,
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
	if err := l.localConn.TimeoutReadNow(); err != nil {
		return err
	}
	return l.localConn.Close()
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

		maxPayloadDue: true,
	}

	if _, loaded := l.connMap.getOrPut(connId, conn); loaded {
		return nil, errors.New("conn already exists")
	}
	return conn, nil
}

// newIdentity is what a peer with these two keys shows of itself (see idOf)
func newIdentity(prvKeyId *mlkem.DecapsulationKey768, prvKeySig *mldsa.PrivateKey) ([]byte, error) {
	pubKeySig := prvKeySig.PublicKey().Bytes()
	if len(pubKeySig) != mldsa.MLDSA65PublicKeySize {
		return nil, errors.New("the signing key must be an ML-DSA-65 key")
	}
	hashSig := sha3.Sum256(pubKeySig)
	return append(prvKeyId.EncapsulationKey().Bytes(), hashSig[:]...), nil
}

// keepHalfOpen stores an unfinished handshake as the newest. When there are
// too many, the oldest goes: nobody is refused, and a handshake only has to
// outlast the round trip it takes to finish.
func (l *Listener) keepHalfOpen(connId uint64, h *halfOpen) {
	l.halfOpen.remove(connId)
	l.halfOpen.put(connId, h)
	if l.halfOpen.size() > l.maxHalfOpen {
		oldest, _, _ := l.halfOpen.first()
		l.dropHalfOpen(oldest)
	}
}

// dropHalfOpen forgets an unfinished handshake and the Data packet kept for it
func (l *Listener) dropHalfOpen(connId uint64) {
	l.halfOpen.remove(connId)
	l.early.remove(connId)
}

// expireHalfOpen drops the handshakes that Snd has given up: no request for
// halfOpenDeadline. The first is the one whose last request is the oldest.
func (l *Listener) expireHalfOpen(nowNano uint64) {
	for {
		connId, h, ok := l.halfOpen.first()
		if !ok || nowNano <= h.lastNano+halfOpenDeadline {
			return
		}
		l.dropHalfOpen(connId)
	}
}

// keepEarly keeps a Data packet that has overtaken InitCtIdRcv until it can
// be opened: one for an unfinished handshake, from its address, of the size
// Snd sends then. When there are too many, the oldest goes; it comes again
// by retransmission, as every packet would without this.
func (l *Listener) keepEarly(connId uint64, encData []byte, rAddr netip.AddrPort) bool {
	h, exists := l.halfOpen.get(connId)
	if !exists || h.remoteAddr != rAddr || len(encData) > conservativeMTU {
		return false
	}
	if _, kept := l.early.get(connId); !kept {
		l.early.put(connId, bytes.Clone(encData))
		if l.early.size() > maxEarly {
			oldest, _, _ := l.early.first()
			l.early.remove(oldest)
		}
	}
	return true
}

// logSecret writes a line of the key log DecryptWithSecrets reads
func (l *Listener) logSecret(label string, connId uint64, secret []byte) {
	if l.keyLogWriter != nil {
		fmt.Fprintf(l.keyLogWriter, "%s %x %x\n", label, connId, secret)
	}
}
