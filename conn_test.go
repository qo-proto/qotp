package qotp

import (
	"bytes"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha3"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

const testMaxPU = 1400 // fixed test value for maxPU

// =============================================================================
// TEST HELPERS
// =============================================================================

var (
	seed1 = [64]byte{1}
	seed2 = [64]byte{2}
	seed3 = [64]byte{3}
	seed4 = [64]byte{4}

	// The identity keys, as WithSeed derives them
	prvIdAlice = testIdKey(seed1)
	prvIdBob   = testIdKey(seed2)
	prvEpAlice = testIdKey(seed3)
	prvIdCarol = testIdKey(seed4)

	// The signing keys, as WithSeed derives them
	prvSigAlice = testSigKey(seed1)
	prvSigBob   = testSigKey(seed2)
	prvSigCarol = testSigKey(seed4)

	identityAlice = testIdentity(prvIdAlice, prvSigAlice)
	identityBob   = testIdentity(prvIdBob, prvSigBob)
	identityCarol = testIdentity(prvIdCarol, prvSigCarol)

	idAlice = idOf(identityAlice)
	idBob   = idOf(identityBob)
)

func testIdKey(seed [64]byte) hpke.PrivateKey {
	prvKeyId, err := newIdKey(seed)
	if err != nil {
		panic(err)
	}
	return prvKeyId
}

func testSigKey(seed [64]byte) *mldsa.PrivateKey {
	prvKeySig, err := newSigKey(seed)
	if err != nil {
		panic(err)
	}
	return prvKeySig
}

func testIdentity(prvKeyId hpke.PrivateKey, prvKeySig *mldsa.PrivateKey) []byte {
	identity, err := newIdentity(prvKeyId, prvKeySig)
	if err != nil {
		panic(err)
	}
	return identity
}

// testSocket keeps what a listener writes, or fails each write with err, and
// counts how often it was woken
type testSocket struct {
	sent  [][]byte
	err   error
	wakes int
}

func (w *testSocket) ReadFromUDPAddrPort([]byte, uint64, uint64) (int, netip.AddrPort, netip.Addr, uint64, error) {
	return 0, netip.AddrPort{}, netip.Addr{}, 0, nil
}

func (w *testSocket) WriteToUDPAddrPort(b []byte, _ netip.AddrPort, _ netip.Addr, _ uint64) error {
	if w.err != nil {
		return w.err
	}
	w.sent = append(w.sent, bytes.Clone(b))
	return nil
}
func (w *testSocket) TimeoutReadNow() error   { w.wakes++; return nil }
func (w *testSocket) Close() error            { return nil }
func (w *testSocket) LocalAddrString() string { return "test" }

func newTestListener(prvKeyId hpke.PrivateKey, prvKeySig *mldsa.PrivateKey) *Listener {
	return &Listener{
		connMap:   newSharedLinkedMap[uint64, *Conn](),
		localConn: &testSocket{},
		prvKeyId:  prvKeyId,
		prvKeySig: prvKeySig,
		identity:  testIdentity(prvKeyId, prvKeySig),
		maxPU:     testMaxPU,

		halfOpen: newLinkedMap[uint64, *halfOpen](),
		peers:    make(map[[hashSize]byte][]byte),
	}
}

func createTestListeners() (*Listener, *Listener) {
	return newTestListener(prvIdAlice, prvSigAlice), newTestListener(prvIdBob, prvSigBob)
}

// sent returns what a test listener wrote since the last call
func sent(l *Listener) [][]byte {
	socket := l.localConn.(*testSocket)
	pkts := socket.sent
	socket.sent = nil
	return pkts
}

// receive feeds packets to a listener as Listen does, from the test address
func receive(t *testing.T, l *Listener, pkts ...[]byte) {
	t.Helper()
	for _, encData := range pkts {
		_, err := l.receive(encData, getTestRemoteAddr(), netip.Addr{}, 0)
		assert.NoError(t, err)
	}
}

func msgTypeOf(encData []byte) cryptoMsgType {
	return cryptoMsgType(encData[0] >> 5)
}

func msgTypes(pkts [][]byte) []cryptoMsgType {
	types := make([]cryptoMsgType, len(pkts))
	for i, encData := range pkts {
		types[i] = msgTypeOf(encData)
	}
	return types
}

// testHandshake runs the whole handshake between Alice, who dials, and Bob,
// packet by packet: three requests, three replies, InitCtIdRcv, and the
// acknowledgement that ends it
func testHandshake(t *testing.T) (lAlice, lBob *Listener, connAlice, connBob *Conn) {
	t.Helper()
	lAlice, lBob = createTestListeners()
	connAlice, connBob = runTestHandshake(t, lAlice, lBob)
	return lAlice, lBob, connAlice, connBob
}

func runTestHandshake(t *testing.T, lAlice, lBob *Listener) (connAlice, connBob *Conn) {
	t.Helper()
	connAlice, err := lAlice.dial(getTestRemoteAddr(), idBob[:])
	assert.NoError(t, err)
	now := uint64(secondNano)

	_, _, err = connAlice.flushStream(connAlice.Stream(0), now)
	assert.NoError(t, err)
	receive(t, lBob, sent(lAlice)...)
	receive(t, lAlice, sent(lBob)...)
	// Confirmed already when Alice knew Bob's identity from an earlier handshake
	assert.Contains(t, []connPhase{phaseKeyed, phaseConfirmed}, connAlice.phase)

	_, _, err = connAlice.flushStream(connAlice.Stream(0), now)
	assert.NoError(t, err)
	receive(t, lBob, sent(lAlice)...)
	connBob, _ = lBob.connMap.get(connAlice.connId)
	assert.Equal(t, phaseReady, connBob.phase)

	_, _, err = connBob.flushStream(connBob.Stream(0), now)
	assert.NoError(t, err)
	receive(t, lAlice, sent(lBob)...)
	assert.Equal(t, phaseReady, connAlice.phase)
	return connAlice, connBob
}

// createTestConn is Alice's end of a connection to Bob, or with !isSender
// Bob's end of it. Before the handshake is done only Alice has one: she has
// just dialed.
func createTestConn(isSender, handshakeDone bool) *Conn {
	sharedSecret := bytes.Repeat([]byte{1}, 32)
	pubKeyEp := prvEpAlice.PublicKey().Bytes()

	c := &Conn{
		connId:    binary.LittleEndian.Uint64(pubKeyEp),
		initiator: isSender,
		listener:  newTestListener(prvIdAlice, prvSigAlice),
		snd:       newSendBuffer(sndBufferCapacity),
		rcv:       newReceiveBuffer(1000),
		streams:   newSharedLinkedMap[uint32, *Stream](),
	}
	if handshakeDone {
		c.phase = phaseReady
		c.sndKey, c.rcvKey = sharedSecret, sharedSecret
	} else {
		c.hs = &handshake{prvKeyEp: prvEpAlice, pubKeyEp: pubKeyEp}
	}
	return c
}

func createTestData(size int) []byte {
	testData := make([]byte, size)
	for i := range testData {
		testData[i] = byte(i % 256)
	}
	return testData
}

func getTestRemoteAddr() netip.AddrPort {
	a, _ := netip.ParseAddr("127.0.0.1")
	return netip.AddrPortFrom(a, 8080)
}

// =============================================================================
// ENCODE TESTS
// =============================================================================

func TestConnEncode_UnknownMsgType(t *testing.T) {
	c := createTestConn(true, true)

	p := &payloadHeader{streamId: 1}
	_, err := c.encode(p, []byte("test"), cryptoMsgType(99))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported message type")
}

// =============================================================================
// SEQUENCE NUMBER TESTS
// =============================================================================

func TestConnSequenceNumber_RatchetsBeforeOverflow(t *testing.T) {
	c := createTestConn(true, true)
	c.snCrypto = snRatchet - 2
	key := c.sndKey

	p := &payloadHeader{streamId: 1}
	_, err := c.encode(p, []byte("test"), data)
	assert.NoError(t, err)
	assert.Equal(t, uint64(snRatchet-1), c.snCrypto)
	assert.Equal(t, key, c.sndKey, "the last sequence number still belongs to the old key")

	_, err = c.encode(p, []byte("test"), data)
	assert.NoError(t, err)
	assert.Equal(t, uint64(1), c.snCrypto, "snCrypto restarts under the new key, at 1: 0 is no connection's")
	assert.Equal(t, ratchet(key), c.sndKey)
	assert.Equal(t, key, c.rcvKey, "the peer's direction is not ours to ratchet")
}

// =============================================================================
// KEY RATCHET TESTS
// =============================================================================

// newDataPair is both ends of a connection past its handshake
func newDataPair() (alice, bob *Conn) {
	return createTestConn(true, true), createTestConn(false, true)
}

func TestConnRatchet_ReceiverFollows(t *testing.T) {
	alice, bob := newDataPair()
	p := &payloadHeader{streamId: 1}
	key := alice.sndKey

	// The last packet under the old key and the first under the new one
	alice.snCrypto = snRatchet - 1
	last, err := alice.encode(p, []byte("old"), data)
	assert.NoError(t, err)
	first, err := alice.encode(p, []byte("new"), data)
	assert.NoError(t, err)

	bob.rcvSnHigh = snRatchet - 2
	_, order, err := bob.decode(first, data)
	assert.NoError(t, err)
	assert.Equal(t, uint64(2), order, "sequence number 1 under the new key")
	assert.Equal(t, ratchet(key), bob.rcvKey, "the receiver follows without being told")
	assert.Equal(t, key, bob.rcvKeyPrev)
	assert.Equal(t, uint64(0), bob.rcvSnHigh, "the peer's sequence number restarts with its key")
	assert.Equal(t, key, bob.sndKey, "its own direction does not move")

	// A packet still in flight across the ratchet opens under the previous
	// key. Its sequence number is the highest there is, yet it is older than
	// every packet under the new key: it has no place in the order.
	payload, order, err := bob.decode(last, data)
	assert.NoError(t, err)
	assert.Equal(t, encodeProto(p, []byte("old")), payload)
	assert.Equal(t, uint64(0), order)
	assert.Equal(t, ratchet(key), bob.rcvKey, "and does not move the key back")
}

// The receive window is taken from the newest packet only. A packet that was
// overtaken by the peer's ratchet is not the newest, although its sequence
// number is higher than any that follows for the next 2^47 packets: taking
// its window would freeze the window at that value.
func TestConnRatchet_OvertakenPacketDoesNotFreezeTheWindow(t *testing.T) {
	_, lBob, connAlice, connBob := testHandshake(t)
	packet := func(rcvWnd uint64) []byte {
		pkt, err := connAlice.encode(&payloadHeader{rcvWnd: rcvWnd}, nil, data)
		assert.NoError(t, err)
		return pkt
	}
	connAlice.snCrypto = snRatchet - 1
	last := packet(64 << 10)   // the last under the old key
	first := packet(128 << 10) // the first under the new key
	next := packet(256 << 10)

	receive(t, lBob, first)
	assert.Equal(t, uint64(128<<10), connBob.rcvWndSize)
	receive(t, lBob, last)
	assert.Equal(t, uint64(128<<10), connBob.rcvWndSize, "overtaken: not the newest")
	receive(t, lBob, next)
	assert.Equal(t, uint64(256<<10), connBob.rcvWndSize, "and what follows still counts")
}

// Each direction ratchets on its own, when its own sequence numbers run out,
// and the connection goes on in both directions through both ratchets
func TestConnRatchet_BothDirections(t *testing.T) {
	lAlice, lBob, connAlice, connBob := testHandshake(t)
	key := connAlice.sndKey
	exchange := func() {
		for _, side := range []struct {
			from *Conn
			to   *Listener
		}{{connAlice, lBob}, {connBob, lAlice}} {
			pkt, err := side.from.encode(&payloadHeader{streamId: 0}, []byte("x"), data)
			assert.NoError(t, err)
			s, err := side.to.receive(pkt, getTestRemoteAddr(), netip.Addr{}, 1)
			assert.NoError(t, err)
			assert.NotNil(t, s)
		}
	}

	connAlice.snCrypto = snRatchet - 1
	exchange() // Alice's last packet under the first key
	exchange() // her first under the next: only her direction has moved
	assert.Equal(t, ratchet(key), connAlice.sndKey)
	assert.Equal(t, ratchet(key), connBob.rcvKey)
	assert.Equal(t, key, connBob.sndKey)
	assert.Equal(t, key, connAlice.rcvKey)

	connBob.snCrypto = snRatchet - 1
	exchange()
	exchange()
	assert.Equal(t, ratchet(key), connBob.sndKey)
	assert.Equal(t, ratchet(key), connAlice.rcvKey)

	// A second ratchet of the same direction
	connAlice.snCrypto = snRatchet - 1
	exchange()
	exchange()
	assert.Equal(t, ratchet(ratchet(key)), connBob.rcvKey)
	assert.Equal(t, ratchet(key), connBob.rcvKeyPrev)
}

// Data that is lost under the old key is sent again under the new one: a
// retransmission is sealed when it is sent, like any packet
func TestConnRatchet_RetransmissionAcrossTheRatchet(t *testing.T) {
	lAlice, lBob, connAlice, connBob := testHandshake(t)
	key := connAlice.sndKey
	s := connAlice.Stream(0)
	now := uint64(secondNano)
	sent(lAlice)

	connAlice.snCrypto = snRatchet - 1
	_, err := s.Write([]byte("lost once"))
	assert.NoError(t, err)
	_, _, err = connAlice.flushStream(s, now)
	assert.NoError(t, err)
	lost := sent(lAlice)
	assert.Len(t, lost, 1)
	assert.Equal(t, ratchet(key), connAlice.sndKey, "that was the last packet under the old key")

	now += connAlice.rtoNano() + 1
	_, _, err = connAlice.flushStream(s, now)
	assert.NoError(t, err)
	again := sent(lAlice)
	assert.Len(t, again, 1)

	receive(t, lBob, again...)
	assert.Equal(t, ratchet(key), connBob.rcvKey)
	assert.Equal(t, []byte("lost once"), connBob.rcv.removeOldestInOrder(0))
}

// A packet that opens under no key the receiver can reach moves nothing
func TestConnRatchet_UnknownKeyIsRejected(t *testing.T) {
	alice, bob := newDataPair()
	key := bob.rcvKey
	alice.sndKey = ratchet(ratchet(key)) // two steps ahead: one ratchet is 2^47 packets

	pkt, err := alice.encode(&payloadHeader{streamId: 1}, []byte("x"), data)
	assert.NoError(t, err)
	_, _, err = bob.decode(pkt, data)
	assert.Error(t, err)
	assert.Equal(t, key, bob.rcvKey)
	assert.Nil(t, bob.rcvKeyPrev)
}

// Before the session key exists there is no next key either: the ratchet of
// nothing is public, and must not open a Data packet
func TestConnRatchet_NoSessionKeyNoRatchet(t *testing.T) {
	alice := createTestConn(true, false)

	packetData := encodeProto(&payloadHeader{streamId: 1}, []byte("x"))
	for _, key := range [][]byte{ratchet(nil), ratchet(ratchet(nil))} {
		pkt, err := encryptPacket(data, alice.connId, nil, key, 0, false, packetData)
		assert.NoError(t, err)
		payload, _, err := alice.decode(pkt, data)
		assert.NoError(t, err)
		assert.Nil(t, payload, "dropped")
	}
	assert.Nil(t, alice.rcvKey)
	assert.Equal(t, phaseInit, alice.phase)
}

// =============================================================================
// ENCODE/DECODE ROUNDTRIP TESTS
// =============================================================================

func TestConnEncodeDecodeRoundtrip(t *testing.T) {
	for _, testData := range [][]byte{{}, {0xFF}, createTestData(1190)} {
		_, lBob, connAlice, connBob := testHandshake(t)

		encoded, err := connAlice.encode(&payloadHeader{streamId: 0}, testData, data)
		assert.NoError(t, err)

		s, err := lBob.receive(encoded, getTestRemoteAddr(), netip.Addr{}, 0)
		assert.NoError(t, err)
		assert.Equal(t, connBob, s.conn)
		if len(testData) > 0 {
			assert.Equal(t, testData, connBob.rcv.removeOldestInOrder(s.streamID))
		}
	}
}

// =============================================================================
// HANDSHAKE TESTS
// =============================================================================

func TestConnFullHandshake(t *testing.T) {
	_, lBob, connAlice, connBob := testHandshake(t)

	assert.Equal(t, connAlice.sndKey, connBob.rcvKey)
	assert.Equal(t, connAlice.rcvKey, connBob.sndKey)
	assert.Len(t, connAlice.sndKey, hashSize)
	assert.True(t, connAlice.initiator)
	assert.False(t, connBob.initiator)

	// Each side knows who the other is, and has forgotten the handshake
	id, proven := peerIdOf(connAlice)
	assert.True(t, proven)
	assert.Equal(t, idBob, id)
	id, proven = peerIdOf(connBob)
	assert.True(t, proven)
	assert.Equal(t, idAlice, id)
	assert.Nil(t, connAlice.hs)
	assert.Nil(t, connBob.hs)
	assert.Equal(t, 0, lBob.halfOpen.size())
}

// The three requests are independent: whatever order they and their replies
// arrive in, the two sides end up with the same key
func TestConnHandshake_AnyOrder(t *testing.T) {
	for _, order := range [][]int{{0, 1, 2}, {2, 1, 0}, {1, 0, 2}, {1, 2, 0}} {
		lAlice, lBob := createTestListeners()
		connAlice, err := lAlice.dial(getTestRemoteAddr(), nil)
		assert.NoError(t, err)
		_, _, err = connAlice.flushStream(connAlice.Stream(0), uint64(secondNano))
		assert.NoError(t, err)

		requests := sent(lAlice)
		assert.Equal(t, []cryptoMsgType{initKeyEp, initKeyIdSnd, initReqIdRcv}, msgTypes(requests))
		for _, i := range order {
			assert.Len(t, requests[i], conservativeMTU)
			receive(t, lBob, requests[i])
		}
		replies := sent(lBob)
		assert.Len(t, replies, 3)
		for _, i := range order {
			assert.Equal(t, phaseInit, connAlice.phase)
			assert.Less(t, len(replies[i]), conservativeMTU, "a reply is smaller than its request")
			receive(t, lAlice, replies[i])
		}
		assert.Equal(t, phaseKeyed, connAlice.phase)

		_, _, err = connAlice.flushStream(connAlice.Stream(0), uint64(secondNano))
		assert.NoError(t, err)
		receive(t, lBob, sent(lAlice)...)
		connBob, _ := lBob.connMap.get(connAlice.connId)
		assert.Equal(t, phaseReady, connBob.phase)
		assert.Equal(t, connAlice.sndKey, connBob.rcvKey)
	}
}

// Until the peer has sealed a packet under the session key its identity is
// not proven, and not reported
func TestConnHandshake_IdentityProvenOnlyAtTheEnd(t *testing.T) {
	lAlice, lBob := createTestListeners()
	connAlice, _ := lAlice.dial(getTestRemoteAddr(), nil)
	now := uint64(secondNano)

	connAlice.flushStream(connAlice.Stream(0), now)
	receive(t, lBob, sent(lAlice)...)
	assert.Equal(t, 0, lBob.connMap.size(), "Bob has a key Alice claims, not proof of it: no connection")

	receive(t, lAlice, sent(lBob)...)
	_, proven := peerIdOf(connAlice)
	assert.False(t, proven, "Alice has a key Bob sent, not proof of it")

	connAlice.flushStream(connAlice.Stream(0), now)
	receive(t, lBob, sent(lAlice)...)
	connBob, _ := lBob.connMap.get(connAlice.connId)
	_, proven = peerIdOf(connBob)
	assert.True(t, proven)
	_, proven = peerIdOf(connAlice)
	assert.False(t, proven)

	connBob.flushStream(connBob.Stream(0), now)
	receive(t, lAlice, sent(lBob)...)
	_, proven = peerIdOf(connAlice)
	assert.True(t, proven)
}

// DialWithHash: a key without the expected hash is not taken, and the right
// one still is
func TestConnHandshake_WrongIdentityKeyRejected(t *testing.T) {
	lAlice, _ := createTestListeners()
	connAlice, err := lAlice.dial(getTestRemoteAddr(), idBob[:])
	assert.NoError(t, err)
	// The hash of Bob's signing key comes with InitCtIdSnd
	receive(t, lAlice, testCtIdSnd(t, connAlice, identityBob))

	mallory := encodeInit(initKeyIdRcv, connAlice.connId, identityCarol[:pubKeySize])
	_, err = lAlice.receive(mallory, getTestRemoteAddr(), netip.Addr{}, 0)
	assert.ErrorContains(t, err, "expected hash")
	assert.Nil(t, connAlice.hs.partIdRcv)
	assert.Nil(t, lAlice.peer(idBob[:]))

	bob := encodeInit(initKeyIdRcv, connAlice.connId, identityBob[:pubKeySize])
	receive(t, lAlice, bob)
	assert.Len(t, connAlice.hs.partIdRcv, hashSize)
	assert.Len(t, connAlice.hs.ctIdRcv, ctValueSize)
	assert.Equal(t, identityAlice[pubKeySize:], connAlice.hs.ctIdRcv[ctSize:], "with the hash of Alice's signing key")
	assert.Equal(t, idBob, connAlice.hs.idRcv)
	assert.Equal(t, identityBob, lAlice.peer(idBob[:]), "known for the next dial")

	// A repeat, or another key, changes nothing now
	ct := connAlice.hs.ctIdRcv
	receive(t, lAlice, bob, mallory)
	assert.Equal(t, ct, connAlice.hs.ctIdRcv)

	// Without a hash, whatever comes first is taken
	connAny, err := lAlice.dial(getTestRemoteAddr(), nil)
	assert.NoError(t, err)
	receive(t, lAlice, encodeInit(initKeyIdRcv, connAny.connId, identityCarol[:pubKeySize]))
	assert.Nil(t, connAny.hs.partIdRcv, "no ID without the hash of the signing key")
	receive(t, lAlice, testCtIdSnd(t, connAny, identityCarol))
	assert.Equal(t, idOf(identityCarol), connAny.hs.idRcv)
}

// testCtIdSnd is an InitCtIdSnd for a dialing peer's identity key, from the
// peer with this identity: the reply that brings the hash of its signing key
func testCtIdSnd(t *testing.T, c *Conn, identity []byte) []byte {
	t.Helper()
	ct, _, err := seal(c.listener.identity[:pubKeySize])
	assert.NoError(t, err)
	return encodeInit(initCtIdSnd, c.connId, append(ct, identity[pubKeySize:]...))
}

// Only InitCtIdSnd brings the hash of Rcv's signing key; InitCtEp is the
// ciphertext alone. A Snd that knew the hash at the dial drops a reply that
// brings another.
func TestConnHandshake_HashOfTheSigningKeyOnce(t *testing.T) {
	lAlice, lBob := createTestListeners()
	_, err := lAlice.AddPeerIdentity(identityBob)
	assert.NoError(t, err)
	connAlice, _ := lAlice.dial(getTestRemoteAddr(), idBob[:])
	connAlice.flushStream(connAlice.Stream(0), secondNano)
	receive(t, lBob, sent(lAlice)...)
	replies := sent(lBob)
	assert.Equal(t, []cryptoMsgType{initCtEp, initCtIdSnd, data}, msgTypes(replies))
	assert.Len(t, replies[0], minDataSizeHdr+ctSize)
	assert.Len(t, replies[1], minDataSizeHdr+ctSize+hashSize)
	assert.Equal(t, identityBob[pubKeySize:], replies[1][minDataSizeHdr+ctSize:])

	receive(t, lAlice, replies[0])
	other := bytes.Clone(replies[1])
	other[len(other)-1] ^= 1
	_, err = lAlice.receive(other, getTestRemoteAddr(), netip.Addr{}, 0)
	assert.ErrorContains(t, err, "signing key hash differs")
	assert.Nil(t, connAlice.hs.partIdSnd)

	receive(t, lAlice, replies[1])
	assert.Equal(t, phaseKeyed, connAlice.phase)
	assert.Equal(t, idBob, connAlice.hs.idRcv)
}

// The replies are not authenticated. A forged ciphertext is taken, but leads
// to a key Bob does not share: Bob rejects InitCtIdRcv and nothing changes.
func TestConnHandshake_ForgedReplyFailsTheHandshake(t *testing.T) {
	lAlice, lBob := createTestListeners()
	connAlice, _ := lAlice.dial(getTestRemoteAddr(), nil)
	now := uint64(secondNano)

	connAlice.flushStream(connAlice.Stream(0), now)
	receive(t, lBob, sent(lAlice)...)
	replies := sent(lBob)

	forgedCt, _, err := seal(connAlice.hs.pubKeyEp)
	assert.NoError(t, err)
	receive(t, lAlice, encodeInit(initCtEp, connAlice.connId, forgedCt))
	receive(t, lAlice, replies...)
	assert.Equal(t, phaseKeyed, connAlice.phase)

	connAlice.flushStream(connAlice.Stream(0), now)
	_, err = lBob.receive(sent(lAlice)[0], getTestRemoteAddr(), netip.Addr{}, 0)
	assert.ErrorContains(t, err, "no session key opens it")
	assert.Equal(t, 0, lBob.connMap.size(), "no connection")
	assert.Equal(t, 1, lBob.halfOpen.size(), "and the handshake is as it was")
}

// A peer that presents an identity key it does not hold cannot open the
// ciphertext made for that key, and never has the session key
func TestConnHandshake_ImpostorCannotComplete(t *testing.T) {
	lMallory, lBob := createTestListeners()
	lMallory.identity = identityCarol // claims to be Carol
	connMallory, _ := lMallory.dial(getTestRemoteAddr(), nil)
	now := uint64(secondNano)

	connMallory.flushStream(connMallory.Stream(0), now)
	receive(t, lBob, sent(lMallory)...)
	receive(t, lMallory, sent(lBob)...)
	connMallory.flushStream(connMallory.Stream(0), now)

	_, err := lBob.receive(sent(lMallory)[0], getTestRemoteAddr(), netip.Addr{}, 0)
	assert.ErrorContains(t, err, "no session key opens it")
	assert.Equal(t, 0, lBob.connMap.size(), "no connection")
}

// A repeated request is answered again, with a new ciphertext. Alice goes on
// with whichever replies arrive first, and Bob finds the session key among
// the parts he has made.
func TestConnHandshake_Repeats(t *testing.T) {
	lAlice, lBob := createTestListeners()
	connAlice, _ := lAlice.dial(getTestRemoteAddr(), nil)
	now := uint64(secondNano)

	connAlice.flushStream(connAlice.Stream(0), now)
	requests := sent(lAlice)
	receive(t, lBob, requests...)
	replies := sent(lBob)

	// Requests again: new ciphertexts, the same identity key, and still one
	// handshake and no connection
	receive(t, lBob, requests...)
	again := sent(lBob)
	assert.Equal(t, msgTypes(replies), msgTypes(again))
	assert.NotEqual(t, replies[0], again[0])
	assert.NotEqual(t, replies[1], again[1])
	assert.Equal(t, replies[2], again[2])
	assert.Equal(t, 1, lBob.halfOpen.size())
	assert.Equal(t, 0, lBob.connMap.size())

	// The replies that arrive later change nothing
	receive(t, lAlice, replies...)
	key := connAlice.sndKey
	receive(t, lAlice, again...)
	assert.Equal(t, key, connAlice.sndKey)
	assert.Equal(t, phaseKeyed, connAlice.phase)

	// InitCtIdRcv twice: the first makes the connection, the second is a
	// duplicate under the same key
	connAlice.flushStream(connAlice.Stream(0), now)
	initCtIdRcvPkt := sent(lAlice)[0]
	receive(t, lBob, initCtIdRcvPkt)
	connBob, _ := lBob.connMap.get(connAlice.connId)
	assert.Equal(t, key, connBob.rcvKey)
	assert.Equal(t, 0, lBob.halfOpen.size())
	receive(t, lBob, initCtIdRcvPkt)
	assert.Equal(t, key, connBob.rcvKey)
	assert.Equal(t, phaseReady, connBob.phase)
	assert.Equal(t, 1, lBob.connMap.size())

	// Requests after the handshake: stragglers, not answered, and no new
	// handshake. The identity key is still handed out, as it is to anyone.
	receive(t, lBob, requests...)
	assert.Equal(t, []cryptoMsgType{initKeyIdRcv}, msgTypes(sent(lBob)))
	assert.Equal(t, 0, lBob.halfOpen.size())
	assert.Equal(t, key, connBob.rcvKey)

	// Replies after the handshake, to either side: stragglers too
	connBob.flushStream(connBob.Stream(0), now)
	receive(t, lAlice, sent(lBob)...)
	assert.Equal(t, phaseReady, connAlice.phase)
	receive(t, lAlice, again...)
	receive(t, lBob, again...)
	assert.Equal(t, key, connAlice.sndKey)
	assert.Equal(t, key, connBob.rcvKey)
}

// Whichever of the replies to a repeated request Alice takes, of either
// kind, the handshake completes
func TestConnHandshake_AnyReplyOfARepeat(t *testing.T) {
	for _, tc := range []struct{ ep, idSnd int }{{0, 0}, {0, 1}, {1, 0}, {1, 1}} {
		lAlice, lBob := createTestListeners()
		connAlice, _ := lAlice.dial(getTestRemoteAddr(), nil)
		now := uint64(secondNano)

		connAlice.flushStream(connAlice.Stream(0), now)
		requests := sent(lAlice)
		receive(t, lBob, requests...)
		replies := [][][]byte{sent(lBob)}
		receive(t, lBob, requests...)
		replies = append(replies, sent(lBob))

		receive(t, lAlice, replies[tc.ep][0], replies[tc.idSnd][1], replies[0][2])
		assert.Equal(t, phaseKeyed, connAlice.phase)
		connAlice.flushStream(connAlice.Stream(0), now)
		receive(t, lBob, sent(lAlice)...)

		connBob, exists := lBob.connMap.get(connAlice.connId)
		assert.True(t, exists, "replies %v", tc)
		assert.Equal(t, connAlice.sndKey, connBob.rcvKey)
		id, _ := peerIdOf(connBob)
		assert.Equal(t, idAlice, id)
	}
}

// Alice sends each request maxRetry+1 times at most, so Bob makes no more
// parts than that for one handshake
func TestConnHandshake_RepeatsAreLimited(t *testing.T) {
	lAlice, lBob := createTestListeners()
	connAlice, _ := lAlice.dial(getTestRemoteAddr(), nil)
	connAlice.flushStream(connAlice.Stream(0), uint64(secondNano))
	requests := sent(lAlice)

	// Alice sends each request once, then twice on each retry
	for range 2*maxRetry + 1 {
		receive(t, lBob, requests[0], requests[1])
		assert.Len(t, sent(lBob), 2)
	}
	receive(t, lBob, requests[0], requests[1])
	assert.Empty(t, sent(lBob))
	h, _ := lBob.halfOpen.get(connAlice.connId)
	assert.Len(t, h.partsEp, 2*int(maxRetry)+1)
	assert.Len(t, h.partsIdSnd, 2*int(maxRetry)+1)
}

// A handshake belongs to the address that started it: a request for it from
// elsewhere draws no ciphertext, and an InitCtIdRcv from elsewhere does not
// finish it. So no one can collect the ciphertexts for a connection whose
// data would go to someone else's address.
func TestConnHandshake_FromAnotherAddressIgnored(t *testing.T) {
	lAlice, lBob := createTestListeners()
	connAlice, _ := lAlice.dial(getTestRemoteAddr(), nil)
	now := uint64(secondNano)
	connAlice.flushStream(connAlice.Stream(0), now)
	requests := sent(lAlice)

	victim := netip.MustParseAddrPort("192.0.2.1:9")
	_, err := lBob.receive(requests[0], victim, netip.Addr{}, 0)
	assert.NoError(t, err)
	h, _ := lBob.halfOpen.get(connAlice.connId)
	assert.Equal(t, victim, h.remoteAddr)
	replies := sent(lBob)
	assert.Equal(t, []cryptoMsgType{initCtEp}, msgTypes(replies))

	// The same request and the other key, from the attacker's own address
	receive(t, lBob, requests[0], requests[1])
	assert.Empty(t, sent(lBob), "no ciphertext leaves for another address")
	assert.Len(t, h.partsEp, 1)
	assert.Empty(t, h.partsIdSnd)

	// From the owning address the handshake goes on
	_, err = lBob.receive(requests[1], victim, netip.Addr{}, 0)
	assert.NoError(t, err)
	_, err = lBob.receive(requests[2], victim, netip.Addr{}, 0)
	assert.NoError(t, err)
	replies = append(replies, sent(lBob)...)
	assert.Equal(t, []cryptoMsgType{initCtEp, initCtIdSnd, initKeyIdRcv}, msgTypes(replies))

	// Even with the replies in hand, the handshake is only finished from
	// the address they were sent to
	receive(t, lAlice, replies...)
	connAlice.flushStream(connAlice.Stream(0), now)
	initCtIdRcvPkt := sent(lAlice)[0]
	_, err = lBob.receive(initCtIdRcvPkt, getTestRemoteAddr(), netip.Addr{}, 0)
	assert.ErrorContains(t, err, "connection not found")
	assert.Equal(t, 0, lBob.connMap.size())

	_, err = lBob.receive(initCtIdRcvPkt, victim, netip.Addr{}, 0)
	assert.NoError(t, err)
	connBob, _ := lBob.connMap.get(connAlice.connId)
	assert.Equal(t, victim, connBob.remoteAddr)
}

// The identity key is public: the request for it is answered to anyone, and
// leaves nothing behind
func TestConnHandshake_IdentityKeyRequestIsStateless(t *testing.T) {
	_, lBob := createTestListeners()
	receive(t, lBob, encodeInit(initReqIdRcv, 42, nil))

	replies := sent(lBob)
	assert.Equal(t, []cryptoMsgType{initKeyIdRcv}, msgTypes(replies))
	assert.Equal(t, encodeInit(initKeyIdRcv, 42, identityBob[:pubKeySize]), replies[0])
	assert.Equal(t, 0, lBob.connMap.size())
	assert.Equal(t, 0, lBob.halfOpen.size())
}

// A dialed connection is not ours to answer for: requests that carry its
// connId are ignored, and so is an InitCtIdRcv
func TestConnHandshake_RequestForDialedConnIgnored(t *testing.T) {
	lAlice, _ := createTestListeners()
	connAlice, _ := lAlice.dial(getTestRemoteAddr(), nil)
	connAlice.flushStream(connAlice.Stream(0), uint64(secondNano))
	requests := sent(lAlice)

	receive(t, lAlice, requests[0], requests[1])
	assert.Empty(t, sent(lAlice))
	assert.Nil(t, connAlice.hs.partEp)
	assert.Equal(t, 1, lAlice.connMap.size())
	assert.Equal(t, 0, lAlice.halfOpen.size())

	pkt, err := encryptPacket(initCtIdRcv, connAlice.connId, randomBytes(ctValueSize), randomBytes(32), 0, true, make([]byte, minProtoSize))
	assert.NoError(t, err)
	receive(t, lAlice, pkt)
	assert.Equal(t, phaseInit, connAlice.phase)
}

// The replies and InitCtIdRcv each belong to one side. Sent to the other
// they are ignored, whatever state its handshake is in.
func TestConnHandshake_WrongSideIgnored(t *testing.T) {
	lAlice, lBob := createTestListeners()
	connAlice, _ := lAlice.dial(getTestRemoteAddr(), nil)
	now := uint64(secondNano)
	connAlice.flushStream(connAlice.Stream(0), now)
	requests := sent(lAlice)

	// Bob has one of the two keys: replies meant for a dialing peer find no
	// connection, and change nothing of his unfinished handshake
	receive(t, lBob, requests[1])
	h, _ := lBob.halfOpen.get(connAlice.connId)
	before := *h
	replies := sent(lBob)
	for _, msgType := range []cryptoMsgType{initCtEp, initCtIdSnd, initKeyIdRcv} {
		value := randomBytes(valueSize(msgType))
		if msgType == initKeyIdRcv {
			value = identityCarol[:pubKeySize]
		}
		_, err := lBob.receive(encodeInit(msgType, connAlice.connId, value), getTestRemoteAddr(), netip.Addr{}, 0)
		assert.ErrorContains(t, err, "connection not found")
	}
	assert.Equal(t, before, *h)
	assert.Empty(t, sent(lBob))

	// Alice has the session key. An InitCtIdRcv sealed under that very key,
	// as her own would be, is still not hers to take.
	receive(t, lBob, requests[0], requests[2])
	receive(t, lAlice, append(replies, sent(lBob)...)...)
	assert.Equal(t, phaseKeyed, connAlice.phase)
	key := connAlice.sndKey

	ct, _, err := seal(lAlice.identity[:pubKeySize])
	assert.NoError(t, err)
	p := &payloadHeader{streamId: 5}
	pkt, err := encryptPacket(initCtIdRcv, connAlice.connId, append(ct, lBob.identity[pubKeySize:]...), key, 0, true, encodeProto(p, nil))
	assert.NoError(t, err)
	receive(t, lAlice, pkt)

	assert.Equal(t, phaseKeyed, connAlice.phase)
	assert.Equal(t, key, connAlice.sndKey)
	assert.Equal(t, 1, connAlice.streams.size(), "no stream of the packet's choosing")
	assert.False(t, connAlice.rwndAnnounceDue)
	_, proven := peerIdOf(connAlice)
	assert.False(t, proven)
}

func TestConnHandshake_InvalidPublicKey(t *testing.T) {
	_, lBob := createTestListeners()
	notAKey := bytes.Repeat([]byte{0xFF}, pubKeySize) // coefficients out of range

	for _, msgType := range []cryptoMsgType{initKeyEp, initKeyIdSnd} {
		_, err := lBob.receive(encodeInit(msgType, 7, notAKey), getTestRemoteAddr(), netip.Addr{}, 0)
		assert.Error(t, err)
		assert.Empty(t, sent(lBob))
		assert.Equal(t, 0, lBob.halfOpen.size(), "no handshake for a key that is none")
	}

	// The same from the other side: a dialing peer does not take it either
	lAlice, _ := createTestListeners()
	connAlice, _ := lAlice.dial(getTestRemoteAddr(), nil)
	_, err := lAlice.receive(encodeInit(initKeyIdRcv, connAlice.connId, notAKey), getTestRemoteAddr(), netip.Addr{}, 0)
	assert.ErrorContains(t, err, "InitKeyIdRcv")
	assert.Nil(t, connAlice.hs.keyIdRcv)
	assert.Nil(t, connAlice.hs.partIdRcv)
}

// An InitCtIdRcv that arrives before both requests opens under no key
func TestConnHandshake_TooEarly(t *testing.T) {
	lAlice, lBob := createTestListeners()
	connAlice, _ := lAlice.dial(getTestRemoteAddr(), nil)
	now := uint64(secondNano)

	connAlice.flushStream(connAlice.Stream(0), now)
	requests := sent(lAlice)
	receive(t, lBob, requests[0]) // only the ephemeral key so far

	early, err := encryptPacket(initCtIdRcv, connAlice.connId, randomBytes(ctValueSize), randomBytes(32), 0, true, make([]byte, minProtoSize))
	assert.NoError(t, err)
	_, err = lBob.receive(early, getTestRemoteAddr(), netip.Addr{}, 0)
	assert.ErrorContains(t, err, "no session key opens it")
	assert.Equal(t, 0, lBob.connMap.size())
}

// Snd sends no Data before Rcv has answered, so a Data packet for an
// unfinished handshake is not Snd's: it is dropped, not kept
func TestConnHandshake_DataBeforeTheAnswer(t *testing.T) {
	l := newTestListener(prvIdBob, prvSigBob)
	host := netip.MustParseAddrPort("192.0.2.1:1000")
	request := newHandshakeRequest()
	_, err := l.receive(request, host, netip.Addr{}, secondNano)
	assert.NoError(t, err)

	pkt, err := encryptPacket(data, binary.LittleEndian.Uint64(request[headerSize:]), nil, randomBytes(32), 0, true, make([]byte, minProtoSize))
	assert.NoError(t, err)
	_, err = l.receive(pkt, host, netip.Addr{}, secondNano)
	assert.ErrorContains(t, err, "connection not found")
	assert.Equal(t, 0, l.connMap.size())
}

// =============================================================================
// IDENTITY: THE IDENTITY KEY AND THE HASH OF THE SIGNING KEY
// =============================================================================

// AddPeerIdentity takes a whole identity with a valid key, and gives the ID
// it hashes to. The listener keeps maxPeers of them.
func TestListener_AddPeerIdentity(t *testing.T) {
	l := newTestListener(prvIdBob, prvSigBob)
	_, err := l.AddPeerIdentity(identityAlice[:pubKeySize])
	assert.Error(t, err, "too short")
	_, err = l.AddPeerIdentity(append(bytes.Repeat([]byte{0xff}, pubKeySize), make([]byte, hashSize)...))
	assert.Error(t, err, "not a key")

	id, err := l.AddPeerIdentity(identityAlice)
	assert.NoError(t, err)
	assert.Equal(t, idAlice, id)
	assert.Equal(t, identityAlice, l.peer(id[:]))
	assert.Nil(t, l.peer(nil))
	assert.Equal(t, identityBob, l.Identity())

	for range maxPeers {
		l.addPeer(randomBytes(identitySize))
	}
	assert.Equal(t, maxPeers, len(l.peers))
}

// A peer shows its identity key followed by the hash of its signing key, and
// its ID is a hash over both: change either key and the ID is another
func TestIdentity_ID(t *testing.T) {
	pubKeyId := prvIdAlice.PublicKey().Bytes()
	pubKeySig := prvSigAlice.PublicKey().Bytes()
	hashId, hashSig := sha3.Sum256(pubKeyId), sha3.Sum256(pubKeySig)

	assert.Len(t, identityAlice, identitySize)
	assert.Equal(t, pubKeyId, identityAlice[:pubKeySize])
	assert.Equal(t, hashSig[:], identityAlice[pubKeySize:])

	assert.Equal(t, [hashSize]byte(kdf("qotp0 id", hashId[:], hashSig[:])), idAlice)
	assert.Equal(t, idAlice, PubKeyHash(hashId, pubKeySig), "what anyone can compute who has the two")

	assert.NotEqual(t, idAlice, idOf(testIdentity(prvIdAlice, prvSigBob)), "another signing key")
	assert.NotEqual(t, idAlice, idOf(testIdentity(prvIdBob, prvSigAlice)), "another identity key")
	assert.NotEqual(t, idAlice, PubKeyHash(hashId, prvSigBob.PublicKey().Bytes()))
	assert.NotEqual(t, idAlice, PubKeyHash(sha3.Sum256(prvIdBob.PublicKey().Bytes()), pubKeySig))
}

// The hash of the signing key is part of what the session key is made of.
// Changed on the way, in either direction, it would give the peer another
// ID: instead the two sides derive different keys, and what one seals does
// not open at the other.
func TestConnHandshake_SigningKeyHashIsBound(t *testing.T) {
	changeHash := func(encData []byte) []byte {
		changed := bytes.Clone(encData)
		changed[minDataSizeHdr+ctSize] ^= 1 // the first byte of the hash
		return changed
	}
	now := uint64(secondNano)

	// Bob's, in InitCtIdSnd: Alice takes it, and her InitCtIdRcv opens under
	// no key of Bob's
	lAlice, lBob := createTestListeners()
	connAlice, _ := lAlice.dial(getTestRemoteAddr(), nil)
	connAlice.flushStream(connAlice.Stream(0), now)
	receive(t, lBob, sent(lAlice)...)
	replies := sent(lBob)
	replies[1] = changeHash(replies[1])
	receive(t, lAlice, replies...)
	assert.Equal(t, phaseKeyed, connAlice.phase)
	assert.NotEqual(t, idBob, connAlice.hs.idRcv)

	connAlice.flushStream(connAlice.Stream(0), now)
	_, err := lBob.receive(sent(lAlice)[0], getTestRemoteAddr(), netip.Addr{}, now)
	assert.ErrorContains(t, err, "no session key opens it")
	assert.Equal(t, 0, lBob.connMap.size())

	// Alice's, in InitReqIdRcv when she knew Bob's identity: Bob's
	// confirmation does not open at Alice
	lAlice, lBob = createTestListeners()
	_, err = lAlice.AddPeerIdentity(identityBob)
	assert.NoError(t, err)
	connAlice, _ = lAlice.dial(getTestRemoteAddr(), idBob[:])
	connAlice.flushStream(connAlice.Stream(0), now)
	requests := sent(lAlice)
	requests[2] = changeHash(requests[2])
	receive(t, lBob, requests...)
	replies = sent(lBob)
	assert.Equal(t, []cryptoMsgType{initCtEp, initCtIdSnd, data}, msgTypes(replies))
	receive(t, lAlice, replies[:2]...)
	assert.Equal(t, phaseKeyed, connAlice.phase)
	_, err = lAlice.receive(replies[2], getTestRemoteAddr(), netip.Addr{}, now)
	assert.Error(t, err)
	assert.Equal(t, phaseKeyed, connAlice.phase, "not confirmed")
}

// DialWithHash takes only the peer with the ID: the right identity key with
// another signing key is another peer
func TestConnHandshake_WrongSigningKeyRejected(t *testing.T) {
	lAlice, _ := createTestListeners()
	connAlice, err := lAlice.dial(getTestRemoteAddr(), idBob[:])
	assert.NoError(t, err)

	receive(t, lAlice, testCtIdSnd(t, connAlice, testIdentity(prvIdBob, prvSigCarol)))
	_, err = lAlice.receive(encodeInit(initKeyIdRcv, connAlice.connId, identityBob[:pubKeySize]), getTestRemoteAddr(), netip.Addr{}, 0)
	assert.ErrorContains(t, err, "expected hash")
	assert.Nil(t, connAlice.hs.partIdRcv)
	assert.Nil(t, lAlice.peer(idBob[:]))
}

// =============================================================================
// UNFINISHED HANDSHAKES
// =============================================================================

// newHandshakeRequest is an InitKeyEp with a new key: a handshake of its own
func newHandshakeRequest() []byte {
	prvKeyEp, _ := xwing.GenerateKey()
	return encodeInit(initKeyEp, 0, prvKeyEp.PublicKey().Bytes())
}

// Of an unfinished handshake Bob keeps the address and one part of the
// session key for each reply, with the hash of Alice's identity key: no key,
// no ciphertext and no connection
func TestListenerHalfOpen_WhatIsKept(t *testing.T) {
	lAlice, lBob := createTestListeners()
	connAlice, _ := lAlice.dial(getTestRemoteAddr(), nil)
	now := uint64(secondNano)
	connAlice.flushStream(connAlice.Stream(0), now)
	for _, request := range sent(lAlice) {
		_, err := lBob.receive(request, getTestRemoteAddr(), netip.Addr{}, now)
		assert.NoError(t, err)
	}

	assert.Equal(t, 0, lBob.connMap.size())
	assert.Equal(t, 1, lBob.halfOpen.size())
	h, _ := lBob.halfOpen.get(connAlice.connId)
	assert.Equal(t, getTestRemoteAddr(), h.remoteAddr)
	assert.Equal(t, now, h.lastNano)
	assert.Len(t, h.partsEp, 1)
	assert.Len(t, h.partsEp[0], hashSize)
	assert.Len(t, h.partsIdSnd, 1)
	assert.Len(t, h.partsIdSnd[0].part, hashSize)
	assert.Equal(t, sha3.Sum256(identityAlice[:pubKeySize]), h.partsIdSnd[0].hashId)
	assert.Nil(t, h.hashSigSnd, "the hash of her signing key comes with ctIdRcv")
}

func limitHalfOpen(t *testing.T, n int) {
	before := maxHalfOpen
	maxHalfOpen = n
	t.Cleanup(func() { maxHalfOpen = before })
}

// Nobody is refused: when there are too many unfinished handshakes, the one
// whose last request is the oldest goes
func TestListenerHalfOpen_OldestGoes(t *testing.T) {
	l := newTestListener(prvIdBob, prvSigBob)
	limitHalfOpen(t, 3)
	now := uint64(secondNano)
	host := netip.MustParseAddrPort("192.0.2.1:1000")
	connIdOf := func(request []byte) uint64 { return binary.LittleEndian.Uint64(request[headerSize:]) }
	has := func(request []byte) bool { _, exists := l.halfOpen.get(connIdOf(request)); return exists }

	var requests [][]byte
	for i := range 4 {
		requests = append(requests, newHandshakeRequest())
		_, err := l.receive(requests[i], host, netip.Addr{}, now+uint64(i))
		assert.NoError(t, err)
		assert.Len(t, sent(l), 1, "every request is answered")
	}
	assert.Equal(t, 3, l.halfOpen.size())
	assert.False(t, has(requests[0]))

	// A repeat makes its handshake the newest: the next to go is the third
	_, err := l.receive(requests[1], host, netip.Addr{}, now+10)
	assert.NoError(t, err)
	_, err = l.receive(newHandshakeRequest(), host, netip.Addr{}, now+11)
	assert.NoError(t, err)
	assert.Equal(t, 3, l.halfOpen.size())
	assert.True(t, has(requests[1]))
	assert.False(t, has(requests[2]))
	assert.True(t, has(requests[3]))
}

// A finished handshake leaves nothing behind but its connection
func TestListenerHalfOpen_FinishedLeavesNothing(t *testing.T) {
	lAlice, lBob := createTestListeners()
	limitHalfOpen(t, 1)

	for range 3 {
		_, connBob := runTestHandshake(t, lAlice, lBob)
		assert.Equal(t, phaseReady, connBob.phase)
		assert.Equal(t, 0, lBob.halfOpen.size())
	}
	assert.Equal(t, 3, lBob.connMap.size())
}

// An unfinished handshake is dropped when Alice has given it up:
// halfOpenDeadline after its last request
func TestListenerHalfOpen_GivenUp(t *testing.T) {
	l := newTestListener(prvIdBob, prvSigBob)
	now := uint64(secondNano)
	host := netip.MustParseAddrPort("192.0.2.1:1000")

	stale, request := newHandshakeRequest(), newHandshakeRequest()
	for _, r := range [][]byte{stale, request} {
		_, err := l.receive(r, host, netip.Addr{}, now)
		assert.NoError(t, err)
	}

	// A repeat of the request restarts the wait
	_, err := l.receive(request, host, netip.Addr{}, now+halfOpenDeadline/2)
	assert.NoError(t, err)

	l.Flush(now + halfOpenDeadline)
	assert.Equal(t, 2, l.halfOpen.size())
	l.Flush(now + halfOpenDeadline + 1)
	assert.Equal(t, 1, l.halfOpen.size(), "the one without a repeat went")

	l.Flush(now + halfOpenDeadline/2 + halfOpenDeadline)
	assert.Equal(t, 1, l.halfOpen.size())
	l.Flush(now + halfOpenDeadline/2 + halfOpenDeadline + 1)
	assert.Equal(t, 0, l.halfOpen.size())
}

// =============================================================================
// DECODE ERROR TESTS
// =============================================================================

func TestConnDecode_UnknownMsgType(t *testing.T) {
	c := createTestConn(true, true)

	_, _, err := c.decode([]byte{}, cryptoMsgType(99))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected message type")
}

func TestConnReceive_UnsupportedVersion(t *testing.T) {
	l, _ := createTestListeners()

	badVersionPacket := make([]byte, minPacketSize)
	badVersionPacket[0] = uint8(data)<<5 | 0x1F // version 31, not cryptoVersion

	_, err := l.receive(badVersionPacket, getTestRemoteAddr(), netip.Addr{}, 0)
	assert.ErrorContains(t, err, "unsupported version")
}

// Every message is rejected one byte below its minimum, before anything is
// read from it. For the requests that is the padded size: a shorter one
// could draw a reply larger than itself.
func TestConnReceive_TooSmall(t *testing.T) {
	l, _ := createTestListeners()

	for msgType := initKeyEp; msgType <= data; msgType++ {
		for _, size := range []int{1, minSize(msgType) - 1} {
			smallPacket := make([]byte, size)
			smallPacket[0] = uint8(msgType)<<5 | cryptoVersion

			_, err := l.receive(smallPacket, getTestRemoteAddr(), netip.Addr{}, 0)
			assert.ErrorContains(t, err, "too small", "msgType=%d", msgType)
			assert.Equal(t, 0, l.connMap.size())
			assert.Empty(t, sent(l))
		}
	}
}

// A packet for a connection that does not exist
func TestConnReceive_UnknownConnection(t *testing.T) {
	l, _ := createTestListeners()

	for _, msgType := range []cryptoMsgType{initCtEp, initCtIdSnd, initKeyIdRcv, initCtIdRcv, data} {
		pkt := make([]byte, minSize(msgType))
		pkt[0] = uint8(msgType)<<5 | cryptoVersion
		_, err := l.receive(pkt, getTestRemoteAddr(), netip.Addr{}, 0)
		assert.ErrorContains(t, err, "connection not found", "msgType=%d", msgType)
	}
	assert.Empty(t, sent(l))
}

// =============================================================================
// PROCESS INCOMING PAYLOAD TESTS
// =============================================================================

func TestConnProcessIncomingPayload_Basic(t *testing.T) {
	c := createTestConn(false, true)
	c.rcv = newReceiveBuffer(1000)

	p := &payloadHeader{
		streamId:     1,
		streamOffset: 0,
	}

	s := c.processIncomingPayload(p, []byte("test data"), 0, 0)
	assert.NotNil(t, s)
	assert.Equal(t, uint32(1), s.streamID)
}

func TestConnProcessIncomingPayload_WithAck(t *testing.T) {
	c := createTestConn(false, true)
	c.rcv = newReceiveBuffer(1000)
	c.snd = newSendBuffer(1000)

	// Setup: queue data that will be acked
	c.snd.queueData(1, []byte("data to ack"))

	p := &payloadHeader{
		streamId:     1,
		streamOffset: 0,
		ack:          &ack{streamId: 1, offset: 0, len: 11},
	}

	s := c.processIncomingPayload(p, []byte("response"), 0, 0)
	assert.NotNil(t, s)
}

func TestConnProcessIncomingPayload_FinishedStream(t *testing.T) {
	c := createTestConn(false, true)
	c.rcv = newReceiveBuffer(1000)

	// Mark stream as finished
	c.rcv.close(1, 0, 0)
	c.rcv.removeStream(1)

	p := &payloadHeader{
		streamId:     1,
		streamOffset: 0,
		ack:          nil,
	}

	s := c.processIncomingPayload(p, []byte("late data"), 0, 0)
	assert.Nil(t, s, "should return nil for finished stream")
}

// =============================================================================
// STREAM MANAGEMENT TESTS
// =============================================================================

func TestConnStream_GetOrCreate(t *testing.T) {
	c := createTestConn(true, true)

	s1 := c.Stream(1)
	assert.NotNil(t, s1)
	assert.Equal(t, uint32(1), s1.streamID)

	s1Again := c.Stream(1)
	assert.Equal(t, s1, s1Again, "should return same stream instance")
}

func TestConnStream_MultipleStreams(t *testing.T) {
	c := createTestConn(true, true)

	s1 := c.Stream(1)
	s2 := c.Stream(2)
	s3 := c.Stream(3)

	assert.NotEqual(t, s1, s2)
	assert.NotEqual(t, s2, s3)
	assert.Equal(t, uint32(1), s1.streamID)
	assert.Equal(t, uint32(2), s2.streamID)
	assert.Equal(t, uint32(3), s3.streamID)
}

func TestConnStream_FinishedStreamReturnsNil(t *testing.T) {
	c := createTestConn(true, true)

	// Create and finish stream
	c.Stream(1)
	c.rcv.close(1, 0, 0)
	c.rcv.removeStream(1)

	s := c.Stream(1)
	assert.Nil(t, s, "should return nil for finished stream")
}

func TestConnHasActiveStreams_NoStreams(t *testing.T) {
	c := createTestConn(true, true)

	assert.False(t, c.hasActiveStreams())
}

func TestConnHasActiveStreams_WithActiveStream(t *testing.T) {
	c := createTestConn(true, true)
	c.Stream(1)

	assert.True(t, c.hasActiveStreams())
}

func TestConnHasActiveStreams_AllClosed(t *testing.T) {
	c := createTestConn(true, true)
	s := c.Stream(1)
	s.rcvClosed.Store(true)
	s.sndClosed.Store(true)

	assert.False(t, c.hasActiveStreams())
}

func TestConnHasActiveStreams_PartiallyClosed(t *testing.T) {
	c := createTestConn(true, true)
	s := c.Stream(1)
	s.rcvClosed.Store(true)
	s.sndClosed.Store(false)

	assert.True(t, c.hasActiveStreams(), "stream with only rcv closed should still be active")
}

// After Listener.Close nothing more is sent, and the streams say so
func TestListenerClose_StreamsReportIt(t *testing.T) {
	c := createTestConn(true, true)
	c.listener.connMap.getOrPut(c.connId, c)
	s := c.Stream(1)
	c.rcv.insert(1, 0, []byte("read"), false, 0)

	assert.NoError(t, c.listener.Close())

	data, err := s.Read()
	assert.NoError(t, err, "what has arrived still comes")
	assert.Equal(t, []byte("read"), data)
	_, err = s.Read()
	assert.ErrorIs(t, err, ErrConnectionClosed)
	n, err := s.Write([]byte("late"))
	assert.ErrorIs(t, err, ErrConnectionClosed)
	assert.Equal(t, 0, n)
}

func TestConnCleanupStream(t *testing.T) {
	c := createTestConn(true, true)
	s := c.Stream(1)
	c.Stream(2)

	c.cleanupStream(s)

	_, exists := c.streams.get(1)
	assert.False(t, exists, "stream 1 should be removed")

	_, exists = c.streams.get(2)
	assert.True(t, exists, "stream 2 should still exist")
}

// A peer may have maxPeerStreams open. A packet for one more is not
// acknowledged, so that the peer sends it again.
func TestConn_PeerStreams_Limited(t *testing.T) {
	c := createTestConn(true, true)
	open := func(id uint32) *Stream {
		return c.processIncomingPayload(&payloadHeader{streamId: id}, []byte{}, 1, secondNano)
	}
	for id := range uint32(maxPeerStreams) {
		assert.NotNil(t, open(id))
	}
	for c.rcv.getSndAck() != nil {
	}

	const extra = maxPeerStreams
	assert.Nil(t, open(extra))
	assert.False(t, c.rcv.hasPendingAcks(), "refused, not acknowledged")
	assert.Equal(t, maxPeerStreams, c.streams.size())
	assert.NotNil(t, open(0), "an open stream goes on")
	assert.NotNil(t, c.Stream(extra+1), "our own streams do not count")

	first, _ := c.streams.get(0)
	c.cleanupStream(first)
	for c.rcv.getSndAck() != nil {
	}
	assert.NotNil(t, open(extra), "a finished stream makes room")
	assert.Nil(t, open(0), "finished")
	assert.Equal(t, 2, len(c.rcv.ackList), "a finished stream is still acknowledged")
}

// =============================================================================
// EDGE CASE TESTS
// =============================================================================

func TestConnEncode_NilSharedSecretForData(t *testing.T) {
	c := createTestConn(true, true)
	c.sndKey = nil

	p := &payloadHeader{streamId: 0}
	_, err := c.encode(p, []byte("test"), data)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "nil")
}

func TestConnDecode_Data_TooSmall(t *testing.T) {
	c := createTestConn(true, true)

	// Packet smaller than MinDataSizeHdr + FooterDataSize
	smallPacket := make([]byte, minDataSizeHdr-1)

	_, _, err := c.decode(smallPacket, data)
	assert.Error(t, err)
}

// =============================================================================
// MAXPU: SENT UNTIL THE PEER HAS IT
// =============================================================================

// headerOf opens a Data packet and returns its payload header
func headerOf(t *testing.T, from *Conn, pkt []byte) *payloadHeader {
	t.Helper()
	payload, _, err := decryptPacket(data, pkt, !from.initiator, from.sndKey)
	assert.NoError(t, err)
	p, _, err := decodeProto(payload)
	assert.NoError(t, err)
	return p
}

// The dialed peer puts its maxPU on every packet until one of them has
// been acknowledged: any of them may be the first to arrive. After that the
// two bytes carry stream data. Either way a full packet is exactly the MTU.
// The dialing peer is done sooner: the answer to its InitCtIdRcv tells it.
func TestConn_MaxPU_UntilAcknowledged(t *testing.T) {
	lAlice, lBob, connAlice, connBob := testHandshake(t)
	s := connBob.Stream(0)
	now := uint64(secondNano)
	sent(lAlice)
	sent(lBob)
	assert.Equal(t, testMaxPU, connBob.mtu, "InitCtIdRcv carried Alice's")
	assert.Equal(t, testMaxPU, connAlice.mtu, "and Bob's answer his")
	assert.False(t, connAlice.maxPUDue, "Bob answered, so he has Alice's")
	assert.True(t, connBob.maxPUDue, "nothing of Bob's has been acknowledged")

	// Bob's first packet is lost; the retransmission carries maxPU too
	_, err := s.Write(createTestData(3 * testMaxPU))
	assert.NoError(t, err)
	connBob.flushStream(s, now)
	lost := sent(lBob)[0]
	assert.Len(t, lost, testMaxPU)
	assert.Equal(t, uint16(testMaxPU), headerOf(t, connBob, lost).maxPU)

	now += connBob.rtoNano() + 1
	connBob.flushStream(s, now)
	again := sent(lBob)[0]
	assert.LessOrEqual(t, len(again), testMaxPU)
	assert.Equal(t, uint16(testMaxPU), headerOf(t, connBob, again).maxPU)

	// Alice acknowledges it, without her own maxPU. (Her first
	// acknowledgement is for Bob's handshake answer, which he no longer
	// tracks; the second is for the data.)
	receive(t, lAlice, again)
	for range 2 {
		connAlice.flushStream(connAlice.Stream(0), now)
	}
	acks := sent(lAlice)
	assert.Len(t, acks, 2)
	for _, ackPkt := range acks {
		assert.Equal(t, uint16(0), headerOf(t, connAlice, ackPkt).maxPU)
	}
	receive(t, lBob, acks...)
	assert.False(t, connBob.maxPUDue)

	// From here Bob's packets are without it. What the retransmit left of
	// the lost packet goes first; then new data, as large as before: the
	// path has not carried that size yet, so the packet is the probe (see
	// observeMTU). Alice keeps the MTU she has.
	connBob.nextWriteTime = 0
	connBob.flushStream(s, now)
	rest := sent(lBob)[0]
	assert.Less(t, len(rest), testMaxPU)
	assert.Equal(t, uint16(0), headerOf(t, connBob, rest).maxPU)
	connBob.nextWriteTime = 0
	connBob.flushStream(s, now)
	next := sent(lBob)[0]
	assert.Len(t, next, testMaxPU)
	assert.Equal(t, uint16(0), headerOf(t, connBob, next).maxPU)
	assert.True(t, connBob.mtuProbeOut)
	receive(t, lAlice, next)
	assert.Equal(t, testMaxPU, connAlice.mtu)
}

// A close carries maxPU like any packet with a stream header. If the
// close is the first thing Bob sends, Alice has his value with it, and its
// acknowledgement tells him so. A peer that closes its only stream and then
// only receives does not leave the connection at the floor: nothing more is
// owed, and his acknowledgements are plain ACKs on every stream.
func TestConn_MaxPU_OnAClose(t *testing.T) {
	lAlice, lBob := createTestListeners()
	connAlice, _ := lAlice.dial(getTestRemoteAddr(), nil)
	now := uint64(secondNano)
	connAlice.flushStream(connAlice.Stream(0), now)
	receive(t, lBob, sent(lAlice)...)
	receive(t, lAlice, sent(lBob)...)
	connAlice.flushStream(connAlice.Stream(0), now)
	receive(t, lBob, sent(lAlice)...)
	connBob, _ := lBob.connMap.get(connAlice.connId)

	// exchange: Alice sends on a stream, Bob answers on it, Alice answers
	// that. It returns Bob's packet and whether it had a stream header.
	exchange := func(streamID uint32, msg string) (*payloadHeader, bool) {
		sA, sB := connAlice.Stream(streamID), connBob.Stream(streamID)
		if msg != "" {
			_, err := sA.Write([]byte(msg))
			assert.NoError(t, err)
		}
		connAlice.nextWriteTime = 0
		connAlice.flushStream(sA, now)
		receive(t, lBob, sent(lAlice)...)
		connBob.nextWriteTime = 0
		connBob.flushStream(sB, now)
		fromBob := sent(lBob)
		assert.Len(t, fromBob, 1)
		payload, _, err := decryptPacket(data, fromBob[0], true, connBob.sndKey)
		assert.NoError(t, err)
		p, userData, err := decodeProto(payload)
		assert.NoError(t, err)
		receive(t, lAlice, fromBob...)
		connAlice.nextWriteTime = 0
		connAlice.flushStream(sA, now)
		receive(t, lBob, sent(lAlice)...)
		return p, userData != nil
	}

	// Bob has nothing to say: his first packet closes his side of stream 0
	connBob.Stream(0).Close()
	p, hasStream := exchange(0, "")
	assert.True(t, hasStream)
	assert.True(t, p.isClose)
	assert.Equal(t, uint16(testMaxPU), p.maxPU)
	assert.Equal(t, phaseReady, connAlice.phase)
	assert.Equal(t, testMaxPU, connAlice.mtu, "Alice has Bob's maxPU from the close")
	assert.False(t, connBob.maxPUDue, "Alice acknowledged the close")
	connBob.srtt = 10 * msNano // as the acknowledgement of the close gives him: no probes for that reason

	// Alice sends on stream 0, whose sending side Bob has closed: he
	// answers with an ACK, and no longer has a value to bring
	p, hasStream = exchange(0, "upload")
	assert.False(t, hasStream)
	assert.Equal(t, uint16(0), p.maxPU)
	assert.Equal(t, testMaxPU, connAlice.mtu)

	// On another stream too his acknowledgement is a plain ACK, not a probe
	p, hasStream = exchange(1, "upload")
	assert.False(t, hasStream)
	assert.NotNil(t, p.ack)
	assert.Equal(t, uint16(0), p.maxPU)
	assert.False(t, connBob.maxPUDue)
}

// =============================================================================
// MTU NEGOTIATION TESTS
// =============================================================================

func TestConn_NegotiateMTU_Symmetric(t *testing.T) {
	c := createTestConn(true, false)
	c.mtu = conservativeMTU // starts conservative

	c.negotiateMTU(uint16(testMaxPU))

	assert.Equal(t, testMaxPU, c.mtu)
}

func TestConn_NegotiateMTU_RemoteSmaller(t *testing.T) {
	c := createTestConn(true, false)
	c.listener.maxPU = 1400

	c.negotiateMTU(1300)

	assert.Equal(t, 1300, c.mtu)
}

func TestConn_NegotiateMTU_LocalSmaller(t *testing.T) {
	c := createTestConn(true, false)
	c.listener.maxPU = 1300

	c.negotiateMTU(1400)

	assert.Equal(t, 1300, c.mtu)
}

func TestConn_NegotiateMTU_BelowFloor(t *testing.T) {
	c := createTestConn(true, false)
	c.listener.maxPU = 1400

	c.negotiateMTU(500) // below conservativeMTU

	assert.Equal(t, conservativeMTU, c.mtu)
}

func TestConn_NegotiateMTU_JumboFrames(t *testing.T) {
	c := createTestConn(true, false)
	c.listener.maxPU = 8952 // jumbo frame: 9000 - 48

	c.negotiateMTU(8952)

	assert.Equal(t, 8952, c.mtu)
}

func TestConn_InitialMTU_StartsAtConservativeMTU(t *testing.T) {
	lAlice, lBob := createTestListeners()
	rAddr := netip.MustParseAddrPort("127.0.0.1:12345")

	// New conn starts at conservativeMTU; negotiateMTU upgrades it after handshake
	conn, err := lAlice.newConn(123, rAddr, &handshake{})
	assert.NoError(t, err)
	assert.Equal(t, conservativeMTU, conn.mtu)
	_ = lBob // suppress unused
}

// Ordinary congestion loss must not move the MTU. Inferring an MTU problem
// from loss made it oscillate many times a second on a lossy path.
func TestConn_MTU_LossAloneDoesNotLowerIt(t *testing.T) {
	c := createTestConn(true, true)
	c.mtu = 1400

	// A full-size packet gets through: that is what confirms the path.
	c.observeMTU(&sendPacket{wireLen: 1400, sentCount: 0})
	assert.Equal(t, 1400, c.mtuConfirmed)
	assert.Equal(t, 1400, c.mtu)

	// Retransmits that still carry the working size say nothing about the MTU,
	// however many there are.
	for i := uint(1); i < maxRetry; i++ {
		c.observeMTU(&sendPacket{wireLen: 1400, sentCount: i})
	}
	assert.Equal(t, 1400, c.mtu, "loss at the working size must not downgrade")
	assert.False(t, c.mtuDowngraded)
}

// Until the path has carried the negotiated size, data goes out at the size
// it has carried, and one packet at a time at the negotiated size: the probe.
// Its ACK confirms the size, and from then on every packet is that large.
func TestConn_MTU_ProbeOneAtATime(t *testing.T) {
	lAlice, lBob, connAlice, connBob := testHandshake(t)
	s := connBob.Stream(0)
	now := uint64(secondNano)
	sent(lAlice)
	sent(lBob)
	assert.Equal(t, testMaxPU, connBob.mtu)
	assert.Less(t, connBob.mtuConfirmed, connBob.mtu, "the handshake proves no size")

	_, err := s.Write(createTestData(4 * testMaxPU))
	assert.NoError(t, err)
	var pkts [][]byte
	for range 3 {
		connBob.nextWriteTime = 0
		connBob.flushStream(s, now)
		pkts = append(pkts, sent(lBob)...)
	}
	assert.Len(t, pkts, 3)
	assert.Len(t, pkts[0], testMaxPU, "the probe")
	assert.True(t, connBob.mtuProbeOut)
	assert.Len(t, pkts[1], conservativeMTU, "the rest at the size proven, the floor")
	assert.Len(t, pkts[2], conservativeMTU)

	// The probe's ACK confirms the size. (Alice's first acknowledgement is
	// for Bob's handshake answer, the second for the probe.)
	receive(t, lAlice, pkts[0])
	for range 2 {
		connAlice.flushStream(connAlice.Stream(0), now)
	}
	receive(t, lBob, sent(lAlice)...)
	assert.Equal(t, testMaxPU, connBob.mtuConfirmed)
	assert.False(t, connBob.mtuProbeOut)
	connBob.nextWriteTime = 0
	connBob.flushStream(s, now)
	assert.Len(t, sent(lBob)[0], testMaxPU)
}

// A connection that times out with data Bob has not read yet: Listen hands
// him the stream twice, so reading once per call gets the data, then the
// error
func TestConn_DroppedStreamDeliversDataThenError(t *testing.T) {
	lAlice, lBob, connAlice, connBob := testHandshake(t)
	sent(lAlice)
	sent(lBob)
	now := uint64(secondNano)

	_, err := connAlice.Stream(0).Write([]byte("last words"))
	assert.NoError(t, err)
	connAlice.flushStream(connAlice.Stream(0), now)
	for _, pkt := range sent(lAlice) {
		_, err := lBob.receive(pkt, getTestRemoteAddr(), netip.Addr{}, now)
		assert.NoError(t, err)
	}
	s := connBob.Stream(0)

	lBob.Flush(now + readDeadline + 1)
	assert.Equal(t, 0, lBob.connMap.size())

	got, err := lBob.Listen(0, 0)
	assert.NoError(t, err)
	assert.Same(t, s, got)
	data, err := got.Read()
	assert.NoError(t, err)
	assert.Equal(t, []byte("last words"), data)

	got, err = lBob.Listen(0, 0)
	assert.NoError(t, err)
	assert.Same(t, s, got)
	_, err = got.Read()
	assert.ErrorIs(t, err, ErrConnectionClosed)
	assert.ErrorContains(t, err, "nothing received")
	assert.Empty(t, lBob.ready)
}

// A best-effort packet is no probe: its loss would never be seen, and it
// goes out at the size proven
func TestConn_MTU_UnreliableIsNoProbe(t *testing.T) {
	lAlice, lBob, _, connBob := testHandshake(t)
	s := connBob.Stream(0)
	s.SetReliable(false)
	sent(lAlice)
	sent(lBob)

	_, err := s.Write(createTestData(2 * testMaxPU))
	assert.NoError(t, err)
	connBob.flushStream(s, uint64(secondNano))
	pkts := sent(lBob)
	assert.Len(t, pkts, 1)
	assert.Len(t, pkts[0], conservativeMTU)
	assert.False(t, connBob.mtuProbeOut)
}

// A packet no larger than the size proven is no probe: its loss says nothing
// about the MTU, and it does not hold back the next probe
func TestConn_MTU_SmallPacketIsNoProbe(t *testing.T) {
	lAlice, lBob, _, connBob := testHandshake(t)
	s := connBob.Stream(0)
	sent(lAlice)
	sent(lBob)

	_, err := s.Write([]byte("small"))
	assert.NoError(t, err)
	connBob.flushStream(s, uint64(secondNano))
	assert.Len(t, sent(lBob), 1)
	assert.False(t, connBob.mtuProbeOut)
}

// A probe that later packets overtook failed where they got through. After
// maxRetry of them the path is taken not to carry the size. A probe lost to a
// timeout is no such evidence: everything else may have been lost with it.
func TestConn_MTU_DowngradesAfterOvertakenProbes(t *testing.T) {
	c := createTestConn(true, true)
	c.mtu = 1400 // raised on the peer's word, unconfirmed

	for range 2 * maxRetry {
		c.onProbeLost(false)
	}
	assert.Equal(t, 1400, c.mtu, "timeouts are no evidence")

	for range maxRetry - 1 {
		c.onProbeLost(true)
	}
	assert.Equal(t, 1400, c.mtu)
	c.onProbeLost(true)
	assert.Equal(t, conservativeMTU, c.mtu)
	assert.True(t, c.mtuDowngraded)
}

// Once the size is confirmed, a lost probe is just loss. Without this a burst
// of losses downgrades a path already proven to carry the larger size.
func TestConn_MTU_ConfirmedSizeSurvivesProbeLoss(t *testing.T) {
	c := createTestConn(true, true)
	c.mtu = 1400
	c.observeMTU(&sendPacket{wireLen: 1400, sentCount: 0}) // proven to work

	for range 2 * maxRetry {
		c.onProbeLost(true)
	}
	assert.Equal(t, 1400, c.mtu, "a confirmed size must survive loss")
	assert.False(t, c.mtuDowngraded)
}

// The path changes after the size was confirmed: a last attempt, cut down to
// conservativeMTU, gets through where the confirmed size failed. The size is
// unconfirmed, data goes at the size proven, and the negotiated size is probed
// again; maxRetry lost probes then downgrade.
func TestConn_MTU_ShrunkLastAttemptUnconfirms(t *testing.T) {
	c := createTestConn(true, true)
	c.mtu = 1400
	c.observeMTU(&sendPacket{wireLen: 1400, sentCount: 0})
	assert.Equal(t, 1400, c.mtuConfirmed)

	c.observeMTU(&sendPacket{wireLen: conservativeMTU, sentCount: maxRetry - mtuProbeLastAttempts, shrunk: true})
	assert.Equal(t, 1400, c.mtuConfirmed, "the first cut-down send: it could be loss")

	c.observeMTU(&sendPacket{wireLen: conservativeMTU, sentCount: maxRetry - mtuProbeLastAttempts + 1, shrunk: true})
	assert.Equal(t, conservativeMTU, c.mtuConfirmed, "unconfirmed")
	assert.Equal(t, 1400, c.mtu, "the negotiated size is probed again")

	for range maxRetry {
		c.onProbeLost(true)
	}
	assert.True(t, c.mtuDowngraded)
	assert.Equal(t, conservativeMTU, c.mtu)
}

// The downgrade lasts for the life of the connection: the peer re-advertising
// its interface MTU on every packet says nothing about the path in between.
func TestConn_MTU_DowngradeIsSticky(t *testing.T) {
	c := createTestConn(true, true)
	c.listener.maxPU = 1400
	c.mtu = 1400
	for range maxRetry {
		c.onProbeLost(true)
	}
	assert.True(t, c.mtuDowngraded)

	for i := 0; i < 10; i++ {
		c.negotiateMTU(1400)
	}
	assert.Equal(t, conservativeMTU, c.mtu, "advertisements must not undo a downgrade")
}

func TestConn_MtuUpdate_ViaPayload(t *testing.T) {
	c := createTestConn(true, true)
	c.mtu = 1400
	c.listener.maxPU = 1400

	// Simulate receiving a the MTU update field with a smaller value
	p := &payloadHeader{
		maxPU:        1300,
		streamId:     1,
		streamOffset: 0,
	}

	s := c.getOrCreateStream(1)
	c.processIncomingPayload(p, []byte{}, 0, 1000)
	assert.Equal(t, 1300, c.mtu)
	_ = s
}

// =============================================================================
// MTU NEGOTIATION HANDSHAKE ROUND-TRIP TESTS
// =============================================================================

// =============================================================================
// WILL INJECT MTU TESTS
// =============================================================================

// A local interface change now reaches the peer, because every packet carries
// the current value instead of a once-only announcement.
func TestConn_MaxPU_ChangePropagates(t *testing.T) {
	c := createTestConn(true, true)
	connPair := NewConnPair("a", "b")
	c.listener.localConn = connPair.Conn1
	c.remoteAddr = getTestRemoteAddr()
	c.mtu = testMaxPU
	c.measurements = newMeasurements()
	c.rcvWndSize = rcvBufferCapacity

	s := c.Stream(0)
	_, _, err := c.encodeAndWrite(s, nil, &sendPacket{data: []byte("one")}, 1000)
	assert.NoError(t, err)

	// A changed maxPU is advertised on the very next packet; there is
	// no latch to reset.
	c.listener.maxPU = 1300
	_, _, err = c.encodeAndWrite(s, nil, &sendPacket{offset: 3, data: []byte("two")}, 2000)
	assert.NoError(t, err)
	assert.Equal(t, 2, connPair.nrOutgoingPacketsSender())
}

func TestConn_ProcessIncomingPayload_AckOnlyNoPhantomStream(t *testing.T) {
	c := createTestConn(true, true)
	c.rcvWndSize = rcvBufferCapacity

	// Send something so the ACK references a real send stream (7)
	s := c.getOrCreateStream(7)
	c.snd.queueData(7, []byte("data"))
	pkt := c.snd.readyToSend(7, nil, 1000, true)
	c.snd.markSent(pkt, 44, 1_000_000_000, ackState{})

	// An ACK-only packet: no stream header, so streamId defaults to 0
	p := &payloadHeader{ack: &ack{streamId: 7, offset: 0, len: 4}}
	got := c.processIncomingPayload(p, nil, 0, 2_000_000_000)
	assert.Nil(t, got, "ack-only packet returns no stream")

	// Stream 0 must not have been conjured into existence
	_, exists := c.streams.get(0)
	assert.False(t, exists, "ack-only packet must not create a phantom stream 0")
	_ = s
}

// The handshake runs at the floor. Each side learns the other's maxPU
// from the first sealed packet: Bob from InitCtIdRcv, Alice from his answer.
func TestConn_MtuNegotiation_Handshake(t *testing.T) {
	lAlice, lBob := createTestListeners()
	lAlice.maxPU = 8952 // jumbo frames
	lBob.maxPU = 1452   // standard Ethernet
	connAlice, err := lAlice.dial(getTestRemoteAddr(), nil)
	assert.NoError(t, err)
	now := uint64(secondNano)

	connAlice.flushStream(connAlice.Stream(0), now)
	receive(t, lBob, sent(lAlice)...)
	receive(t, lAlice, sent(lBob)...)
	assert.Equal(t, conservativeMTU, connAlice.mtu, "the replies carry no maxPU")

	connAlice.flushStream(connAlice.Stream(0), now)
	receive(t, lBob, sent(lAlice)...)
	connBob, _ := lBob.connMap.get(connAlice.connId)
	assert.Equal(t, 1452, connBob.mtu) // min(8952, 1452)

	connBob.flushStream(connBob.Stream(0), now)
	receive(t, lAlice, sent(lBob)...)
	assert.Equal(t, 1452, connAlice.mtu)
}

// =============================================================================
// FLUSHSTREAM HANDSHAKE TESTS
// =============================================================================

// newKeyedTestConn is Alice after the first two flights: she has the session
// key, Bob has yet to hear of it
func newKeyedTestConn(t *testing.T) (lAlice, lBob *Listener, connAlice *Conn) {
	lAlice, lBob = createTestListeners()
	connAlice, err := lAlice.dial(getTestRemoteAddr(), nil)
	assert.NoError(t, err)
	_, _, err = connAlice.flushStream(connAlice.Stream(0), uint64(secondNano))
	assert.NoError(t, err)
	receive(t, lBob, sent(lAlice)...)
	receive(t, lAlice, sent(lBob)...)
	assert.Equal(t, phaseKeyed, connAlice.phase)
	return lAlice, lBob, connAlice
}

// The three requests leave together on the first flush, padded, and nothing
// else does: stream data waits for the session key
func TestConn_FlushStream_Requests_SentAtOnce(t *testing.T) {
	lAlice, _ := createTestListeners()
	c, _ := lAlice.dial(getTestRemoteAddr(), nil)
	s := c.Stream(0)
	c.snd.queueData(s.streamID, []byte("waits for the key"))

	n, _, err := c.flushStream(s, 0) // a clock at zero must not delay the first flight
	assert.NoError(t, err)
	assert.Equal(t, 0, n)
	flight := sent(lAlice)
	assert.Equal(t, []cryptoMsgType{initKeyEp, initKeyIdSnd, initReqIdRcv}, msgTypes(flight))
	for _, encData := range flight {
		assert.Len(t, encData, conservativeMTU)
	}
	assert.Equal(t, c.hs.pubKeyEp, initValue(initKeyEp, flight[0]))
	assert.Equal(t, identityAlice[:pubKeySize], initValue(initKeyIdSnd, flight[1]))

	// Within the RTO: nothing
	_, _, err = c.flushStream(s, 50*msNano)
	assert.NoError(t, err)
	assert.Empty(t, sent(lAlice))
	assert.Equal(t, phaseInit, c.phase)
}

// On a timeout only the requests that are still unanswered go out again
func TestConn_FlushStream_Requests_ResendsWhatIsUnanswered(t *testing.T) {
	lAlice, lBob := createTestListeners()
	c, _ := lAlice.dial(getTestRemoteAddr(), nil)
	s := c.Stream(0)
	now := uint64(secondNano)

	c.flushStream(s, now)
	requests := sent(lAlice)
	receive(t, lBob, requests[1]) // only the identity key arrives
	receive(t, lAlice, sent(lBob)...)

	// Not before handshakeRTO, and the flush says exactly how long is left
	now += 950 * msNano
	_, wait, err := c.flushStream(s, now)
	assert.NoError(t, err)
	assert.Empty(t, sent(lAlice))
	assert.Equal(t, handshakeRTO-950*msNano, wait)

	// A flight sent again goes twice
	now += wait
	_, _, err = c.flushStream(s, now)
	assert.NoError(t, err)
	assert.Equal(t, []cryptoMsgType{initKeyEp, initReqIdRcv, initKeyEp, initReqIdRcv}, msgTypes(sent(lAlice)))

	receive(t, lBob, requests[0])
	receive(t, lAlice, sent(lBob)...)
	now += 2 * handshakeRTO // the second wait is twice the first
	_, _, err = c.flushStream(s, now)
	assert.NoError(t, err)
	assert.Equal(t, []cryptoMsgType{initReqIdRcv, initReqIdRcv}, msgTypes(sent(lAlice)))
}

func TestConn_FlushStream_Requests_GiveUp(t *testing.T) {
	lAlice, _ := createTestListeners()
	c, _ := lAlice.dial(getTestRemoteAddr(), nil)
	s := c.Stream(0)

	now := uint64(secondNano)
	_, _, err := c.flushStream(s, now)
	assert.NoError(t, err)

	// Five sends in all: the wait starts at handshakeRTO and doubles up to
	// maxRTO. Just before a wait is over nothing goes out. The first flight
	// is 3 packets, each one sent again goes twice: 6.
	socket := lAlice.localConn.(*testSocket)
	for i, waitSec := range []uint64{1, 2, 2, 2} {
		now += waitSec*secondNano - 1
		_, _, err = c.flushStream(s, now)
		assert.NoError(t, err)
		assert.Equal(t, 3+6*i, len(socket.sent), "too early")
		now++
		_, _, err = c.flushStream(s, now)
		assert.NoError(t, err)
		assert.Equal(t, 3+6*(i+1), len(socket.sent))
	}

	// After 9 seconds without a reply the handshake is given up
	start := uint64(secondNano)
	now += 2*secondNano - 1
	_, _, err = c.flushStream(s, now)
	assert.NoError(t, err)
	_, _, err = c.flushStream(s, now+1)
	assert.ErrorContains(t, err, "handshake")
	assert.Equal(t, 9*secondNano, int(now+1-start))
	assert.Equal(t, 3+6*4, len(socket.sent))
}

// With the session key Alice sends InitCtIdRcv, which carries no stream
// data, and nothing behind it, even with data waiting: she waits for Bob
func TestConn_FlushStream_Keyed_NoDataBeforeTheAnswer(t *testing.T) {
	lAlice, lBob, c := newKeyedTestConn(t)
	s := c.Stream(0)
	testData := createTestData(3000)
	c.snd.queueData(s.streamID, testData)
	now := uint64(secondNano)

	for range 5 {
		_, _, err := c.flushStream(s, now)
		assert.NoError(t, err)
	}
	flight := sent(lAlice)
	assert.Equal(t, []cryptoMsgType{initCtIdRcv}, msgTypes(flight))
	assert.Len(t, flight[0], minSize(initCtIdRcv)+maxPUSize, "no stream data in the handshake packet, only its header with maxPU")
	assert.Equal(t, phaseKeyed, c.phase)

	// Bob takes it, and his answer ends the handshake for Alice
	receive(t, lBob, flight...)
	connBob, _ := lBob.connMap.get(c.connId)
	for range 2 {
		connBob.flushStream(connBob.Stream(0), now)
	}
	receive(t, lAlice, sent(lBob)...)
	assert.Equal(t, phaseReady, c.phase)

	// Now the data flows
	for range 2 {
		_, _, err := c.flushStream(s, now)
		assert.NoError(t, err)
	}
	flight = sent(lAlice)
	assert.Equal(t, []cryptoMsgType{data, data}, msgTypes(flight))
	receive(t, lBob, flight...)
	assert.Equal(t, testData[:1190], connBob.rcv.removeOldestInOrder(0)[:1190])
}

// Nothing to send: InitCtIdRcv alone, and Bob's acknowledgement of it
func TestConn_FlushStream_Keyed_NoData(t *testing.T) {
	lAlice, lBob, c := newKeyedTestConn(t)
	now := uint64(secondNano)

	for range 3 {
		_, _, err := c.flushStream(c.Stream(0), now)
		assert.NoError(t, err)
	}
	flight := sent(lAlice)
	assert.Equal(t, []cryptoMsgType{initCtIdRcv}, msgTypes(flight))

	receive(t, lBob, flight...)
	connBob, _ := lBob.connMap.get(c.connId)
	connBob.flushStream(connBob.Stream(0), now)
	answer := sent(lBob)
	assert.Equal(t, []cryptoMsgType{data}, msgTypes(answer))
	receive(t, lAlice, answer...)
	assert.Equal(t, phaseReady, c.phase)
}

// Bob does not answer: on the timeout InitCtIdRcv goes again, alone, with
// the same ciphertext
func TestConn_FlushStream_Keyed_ResendsInitCtIdRcv(t *testing.T) {
	lAlice, _, c := newKeyedTestConn(t)
	s := c.Stream(0)
	c.snd.queueData(s.streamID, createTestData(3000))
	now := uint64(secondNano)

	for range 3 {
		c.flushStream(s, now)
	}
	first := sent(lAlice)
	assert.Equal(t, []cryptoMsgType{initCtIdRcv}, msgTypes(first))

	now += 150 * msNano
	_, wait, _ := c.flushStream(s, now)
	assert.Empty(t, sent(lAlice), "within the RTO: nothing")
	assert.Equal(t, defaultRTO-150*msNano, wait, "and the flush says how long is left")

	now += 100 * msNano
	for range 3 {
		_, _, err := c.flushStream(s, now)
		assert.NoError(t, err)
	}
	again := sent(lAlice)
	assert.Equal(t, []cryptoMsgType{initCtIdRcv, initCtIdRcv}, msgTypes(again), "sent again, twice")
	assert.Equal(t, initValue(initCtIdRcv, first[0]), initValue(initCtIdRcv, again[0]), "the same ciphertext")
}

func TestConn_FlushStream_Keyed_GivesUp(t *testing.T) {
	lAlice, _, c := newKeyedTestConn(t)
	s := c.Stream(0)

	now := uint64(secondNano)
	var err error
	for range maxRetry + 1 {
		_, _, err = c.flushStream(s, now)
		assert.NoError(t, err)
		now += 2500 * msNano
	}
	assert.Equal(t, 1+2*int(maxRetry), len(sent(lAlice)), "once, then twice per retry")

	_, _, err = c.flushStream(s, now)
	assert.ErrorContains(t, err, "handshake")
}

// Under the old scheme the FIN of a best-effort stream advertised "reliable"
// (needsReTx was OR'd with isClose), so a stream whose only packet was a FIN
// left the receiver unmarked. Now the FIN carries the stream's own property.
func TestUnreliableMarkerOnCloseOnlyStream(t *testing.T) {
	c := createTestConn(true, true)
	s := c.Stream(3)
	s.SetReliable(false)

	p := &payloadHeader{streamId: 3, streamOffset: 0, isClose: true, unreliable: !!s.unreliable.Load()}
	c.processIncomingPayload(p, []byte{}, 0, 1000)

	c.rcv.mu.Lock()
	marked := c.rcv.streams[3] != nil && c.rcv.streams[3].unreliable
	c.rcv.mu.Unlock()
	assert.True(t, marked, "a FIN-only best-effort stream must still be marked")
}

// Packets that bypass the pacing gate (ACKs) must not push nextWriteTime
// arbitrarily far out. Before the cap, acknowledging a bulk transfer ran the
// receiver's next send seconds into the future and stalled its own data.
func TestConn_PacingDebtIsBounded(t *testing.T) {
	c := createTestConn(true, true)
	connPair := NewConnPair("a", "b")
	c.listener.localConn = connPair.Conn1
	c.remoteAddr = getTestRemoteAddr()
	c.mtu = testMaxPU
	c.measurements = newMeasurements()
	c.rcvWndSize = rcvBufferCapacity
	s := c.Stream(0)

	nowNano := uint64(1000)
	for i := 0; i < 2000; i++ {
		a := &ack{streamId: 0, offset: uint64(i), len: 1}
		_, _, err := c.sendControlPacket(s, a, nowNano)
		assert.NoError(t, err)
	}

	debt := uint64(0)
	if c.nextWriteTime > nowNano {
		debt = c.nextWriteTime - nowNano
	}
	limit := maxBurstLen * c.calcPacing(uint64(c.mtu))
	assert.LessOrEqual(t, debt, limit,
		"2000 bypassing ACKs pushed nextWriteTime %dms into the future", debt/uint64(msNano))
	assert.Less(t, debt, uint64(secondNano), "debt must not reach seconds")
}

// A receiver-only connection gets no RTT sample on its own, because nothing it
// sends is ever ACKed. The first control packet carries a stream header and is
// tracked so the peer's ACK for it becomes that sample.
func TestConn_AckProbe_YieldsRttSample(t *testing.T) {
	c := createTestConn(true, true)
	connPair := NewConnPair("a", "b")
	c.listener.localConn = connPair.Conn1
	c.remoteAddr = getTestRemoteAddr()
	c.mtu = testMaxPU
	c.measurements = newMeasurements()
	c.rcvWndSize = rcvBufferCapacity
	s := c.Stream(0)

	assert.Equal(t, uint64(0), c.srtt, "receiver-only: no sample yet")
	_, _, err := c.sendControlPacket(s, &ack{streamId: 0, offset: 0, len: 1}, 1000)
	assert.NoError(t, err)

	// The probe is tracked, so the peer's ACK for it can be matched.
	c.snd.mu.Lock()
	_, tracked := c.snd.streams[0].byOffset.get(createPacketKey(0, 0))
	c.snd.mu.Unlock()
	assert.True(t, tracked, "probe must be recorded in flight")

	// Peer ACKs the probe: that is the RTT sample.
	c.processIncomingPayload(&payloadHeader{ack: &ack{streamId: 0, offset: 0, len: 0}}, nil, 0, 1000+5*uint64(msNano))
	assert.Positive(t, c.srtt, "the probe's ACK must produce an RTT sample")

	// Once a sample exists the probe stops: no more stream headers on ACKs.
	_, _, err = c.sendControlPacket(s, &ack{streamId: 0, offset: 1, len: 1}, 2000)
	assert.NoError(t, err)
	c.snd.mu.Lock()
	_, again := c.snd.streams[0].byOffset.get(createPacketKey(0, 0))
	c.snd.mu.Unlock()
	assert.False(t, again, "probe must not repeat once srtt is known")
}

// packetKey is offset+length, so every zero-payload packet at one offset shares
// a key. A pending FIN or ping owns it; the probe must stand down for both, or
// their ACKs get misattributed to each other.
func TestConn_AckProbe_StandsDownOnKeyCollision(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(c *Conn)
	}{
		{"close pending", func(c *Conn) { c.snd.close(0) }},
		{"ping pending", func(c *Conn) { c.snd.queuePing(0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := createTestConn(true, true)
			connPair := NewConnPair("a", "b")
			c.listener.localConn = connPair.Conn1
			c.remoteAddr = getTestRemoteAddr()
			c.mtu = testMaxPU
			c.measurements = newMeasurements()
			c.rcvWndSize = rcvBufferCapacity
			s := c.Stream(0)
			tc.setup(c)

			assert.Nil(t, c.snd.trackProbe(0), "probe must not claim an occupied key")
			_, _, err := c.sendControlPacket(s, &ack{streamId: 0, offset: 0, len: 1}, 1000)
			assert.NoError(t, err)
		})
	}
}

// Only one probe may be outstanding, for the same key-collision reason.
func TestConn_AckProbe_OnlyOneOutstanding(t *testing.T) {
	c := createTestConn(true, true)
	assert.NotNil(t, c.snd.trackProbe(0), "first probe is recorded")
	assert.Nil(t, c.snd.trackProbe(0), "second probe must not overwrite the first")
}

// =============================================================================
// RECEIVE-WINDOW PROBE
// =============================================================================

// countingConn records how many datagrams were written.
type countingConn struct {
	writes int
}

func (w *countingConn) ReadFromUDPAddrPort([]byte, uint64, uint64) (int, netip.AddrPort, netip.Addr, uint64, error) {
	return 0, netip.AddrPort{}, netip.Addr{}, 0, nil
}

func (w *countingConn) WriteToUDPAddrPort(b []byte, _ netip.AddrPort, _ netip.Addr, _ uint64) error {
	w.writes++
	return nil
}
func (w *countingConn) TimeoutReadNow() error   { return nil }
func (w *countingConn) Close() error            { return nil }
func (w *countingConn) LocalAddrString() string { return "counting" }

// A sender blocked on the receive window has nothing to send, so the peer has
// nothing to acknowledge, so no ACK arrives -- and the window is only ever
// learned from an ACK. Without a probe the connection is deadlocked until some
// unrelated packet times out. Measured on a real path: 200ms with sent=0,
// acksIn=0 and pacing idle, escaped only by a third-generation retransmit.
func TestConn_FlushStream_RwndBlocked_ProbesForWindowUpdate(t *testing.T) {
	c := createTestConn(true, true)
	w := &countingConn{}
	c.listener.localConn = w
	s := c.getOrCreateStream(1)

	c.snd.queueData(1, make([]byte, 64*1024)) // plenty to send
	c.srtt, c.rttvar = 100*msNano, msNano     // established RTT, past the initial window
	c.rcvWndSize = 1000                       // peer's buffer is nearly full
	c.dataInFlight = 5000                     // + mtu exceeds it: blocked

	nowNano := uint64(10 * secondNano)
	for range 10 {
		nowNano += c.rtoNano()
		n, _, err := c.flushStream(s, nowNano)
		assert.NoError(t, err)
		assert.Equal(t, 0, n, "a window probe carries no payload")
	}

	assert.Greater(t, w.writes, 0,
		"blocked on the receive window: the peer is never asked for an update")
	assert.LessOrEqual(t, w.writes, 10, "probe should be rate-limited to about one per RTO")
}

// The probe only works if the peer answers it. A control packet with no ACK of
// our own carries a stream header, and a stream header with no data is
// acknowledged like any other packet -- that ACK is what reopens the window.
func TestConn_RwndProbe_IsAcknowledgedByPeer(t *testing.T) {
	enc := encodeProto(&payloadHeader{maxPU: 1452, streamId: 7}, nil)
	ph, userData, err := decodeProto(enc)
	assert.NoError(t, err)
	assert.NotNil(t, userData, "probe must carry a stream header")
	assert.Empty(t, userData)

	peer := createTestConn(false, true)
	peer.rcv = newReceiveBuffer(1000)
	peer.processIncomingPayload(ph, userData, 0, 1)
	assert.True(t, peer.rcv.hasPendingAcks(), "peer must acknowledge the probe")

	// And that ACK carries the window, which is what the sender was missing.
	queued := peer.rcv.getSndAck()
	assert.NotNil(t, queued)
	assert.Equal(t, uint32(7), queued.streamId)

	// An ACK-only packet, by contrast, is not acknowledged back -- which is why
	// a blocked uploader cannot rely on one to learn the window.
	encAck := encodeProto(&payloadHeader{maxPU: 1452, ack: &ack{streamId: 7}}, nil)
	phAck, dataAck, err := decodeProto(encAck)
	assert.NoError(t, err)
	assert.Nil(t, dataAck, "ack-only packet carries no stream header")
	assert.NotNil(t, phAck.ack)
}

// The window rides the fixed header, so any packet updates it -- a peer that
// drained its buffer does not need something to acknowledge in order to say so.
func TestConn_RcvWnd_TravelsOnEveryPacket(t *testing.T) {
	c := createTestConn(true, true)
	c.rcvWndSize = 1234

	// No ACK block at all, yet the window arrives.
	p, userData, err := decodeProto(mustEncode(&payloadHeader{maxPU: 1452, rcvWnd: 1 << 20, streamId: 1}, nil))
	assert.NoError(t, err)
	assert.Nil(t, p.ack)
	c.processIncomingPayload(p, userData, 0, 1)
	assert.Equal(t, decodeRcvWindow(encodeRcvWindow(1<<20)), c.rcvWndSize,
		"window must update from a packet carrying no ACK")
}

func mustEncode(p *payloadHeader, userData []byte) []byte {
	enc := encodeProto(p, userData)
	return enc
}

// A receiver whose buffer drained well past what it last advertised sends an
// unsolicited update rather than leaving a blocked peer to wait out its probe.
func TestConn_WindowReopened_PushesUpdate(t *testing.T) {
	c := createTestConn(true, true)
	w := &countingConn{}
	c.listener.localConn = w
	c.rcv = newReceiveBuffer(64 * 1024)
	c.mtu = conservativeMTU
	c.rcvWndSize = rcvBufferCapacity // our own sending is not blocked
	s := c.getOrCreateStream(1)

	// Buffer nearly full, and that is what the peer was told.
	c.rcv.insert(1, 0, make([]byte, 63*1024), false, 0)
	assert.Equal(t, uint64(1024), c.rcv.freeAdvertise())
	assert.False(t, c.rcv.windowReopened(c.mtu), "no change yet, nothing to announce")

	nowNano := uint64(10 * secondNano)
	_, _, err := c.flushStream(s, nowNano)
	assert.NoError(t, err)
	before := w.writes

	// The application reads: the buffer drains and the peer's view is stale.
	c.rcv.removeOldestInOrder(1)
	assert.True(t, c.rcv.windowReopened(c.mtu))

	_, _, err = c.flushStream(s, nowNano+secondNano)
	assert.NoError(t, err)
	assert.Greater(t, w.writes, before, "reopened window must be announced")
	assert.False(t, c.rcv.windowReopened(c.mtu), "and only announced once")
}

// A peer whose view of the window is stale-large keeps sending into a full
// buffer, and a dropped packet is not ACKed, so without an announcement it
// would only learn the truth after an RTO.
func TestConn_WindowClosed_PushesUpdate(t *testing.T) {
	c := createTestConn(true, true)
	w := &countingConn{}
	c.listener.localConn = w
	c.rcv = newReceiveBuffer(4 * 1024)
	c.mtu = conservativeMTU
	c.rcvWndSize = rcvBufferCapacity
	s := c.getOrCreateStream(1)

	nowNano := uint64(10 * secondNano)
	c.rcv.freeAdvertise()
	_, _, err := c.flushStream(s, nowNano)
	assert.NoError(t, err)
	before := w.writes

	// Out-of-order data that does not fit is dropped, and the peer must hear
	// about the window now rather than after its RTO.
	p, u, err := decodeProto(mustEncode(&payloadHeader{
		maxPU: 1452, rcvWnd: 1 << 20, streamId: 1, streamOffset: 100,
	}, make([]byte, 5*1024)))
	assert.NoError(t, err)
	c.processIncomingPayload(p, u, 1, nowNano)
	assert.True(t, c.rwndAnnounceDue)

	_, _, err = c.flushStream(s, nowNano+secondNano)
	assert.NoError(t, err)
	assert.Greater(t, w.writes, before, "a full buffer must be announced")
	assert.False(t, c.rwndAnnounceDue, "and only once")
}

// The window is free space, so it means nothing except as of the moment it was
// built. A reordered older packet carries a smaller, stale value; applying it
// would block the sender until its next probe for no reason at all.
func TestConn_RcvWnd_StalePacketDoesNotShrinkWindow(t *testing.T) {
	c := createTestConn(true, true)
	hdr := func(wnd uint64) (*payloadHeader, []byte) {
		p, u, err := decodeProto(mustEncode(&payloadHeader{maxPU: 1452, rcvWnd: wnd, streamId: 1}, nil))
		assert.NoError(t, err)
		return p, u
	}
	wnd := func(v uint64) uint64 { return decodeRcvWindow(encodeRcvWindow(v)) }

	// Newest packet: the peer has drained and has room again.
	p, u := hdr(1 << 20)
	c.processIncomingPayload(p, u, 100, 1)
	assert.Equal(t, wnd(1<<20), c.rcvWndSize)

	// An older packet arrives late, built when the buffer was nearly full.
	p, u = hdr(4096)
	c.processIncomingPayload(p, u, 99, 2)
	assert.Equal(t, wnd(1<<20), c.rcvWndSize, "stale window must be ignored")

	// A newer one is applied, even when it shrinks: that is real backpressure.
	p, u = hdr(4096)
	c.processIncomingPayload(p, u, 101, 3)
	assert.Equal(t, wnd(4096), c.rcvWndSize)

	// The peer's sequence number restarts when it ratchets its key, so the
	// high-water mark must not lock out everything that follows.
	peer := createTestConn(!c.initiator, true)
	peer.sndKey = ratchet(c.rcvKey)
	pkt, err := peer.encode(&payloadHeader{}, nil, data)
	assert.NoError(t, err)
	_, _, err = c.decode(pkt, data)
	assert.NoError(t, err)
	assert.Equal(t, uint64(0), c.rcvSnHigh)

	p, u = hdr(1 << 20)
	c.processIncomingPayload(p, u, 0, 4)
	assert.Equal(t, wnd(1<<20), c.rcvWndSize, "window must work again after rotation")
}

// Empty packets are acknowledged on every arrival, not once per offset. That
// is what lets the same window probe be re-sent while the window stays shut:
// each one draws a fresh reply carrying the current window.
func TestConn_EmptyPacket_AckedOnEveryArrival(t *testing.T) {
	c := createTestConn(false, true)
	c.rcv = newReceiveBuffer(1000)
	p, u, err := decodeProto(mustEncode(&payloadHeader{maxPU: 1452, streamId: 1}, nil))
	assert.NoError(t, err)

	for i := range 3 {
		c.processIncomingPayload(p, u, uint64(i+1), uint64(i+1))
	}

	acked := 0
	for c.rcv.getSndAck() != nil {
		acked++
	}
	assert.Equal(t, 3, acked, "one acknowledgement per arrival")
}

// On the sending side the opposite holds: only the first acknowledgement of a
// packet counts. Later copies are duplicates and must not be counted twice --
// but they still carry a usable window, which is the point of putting it in
// the header rather than in the ACK block.
func TestConn_DuplicateAck_CountedOnce_StillCarriesWindow(t *testing.T) {
	c := createTestConn(true, true)
	c.snd.queueData(1, []byte("hello"))
	pkt := c.snd.readyToSend(1, nil, 1200, true)
	assert.Len(t, pkt.data, 5)
	c.snd.markSent(pkt, 60, 1, ackState{})
	c.dataInFlight = 5

	mk := func(wnd uint64) (*payloadHeader, []byte) {
		p, u, err := decodeProto(mustEncode(&payloadHeader{
			maxPU: 1452, rcvWnd: wnd, streamId: 1,
			ack: &ack{streamId: 1, offset: pkt.offset, len: 5},
		}, nil))
		assert.NoError(t, err)
		return p, u
	}

	p, u := mk(1 << 20)
	c.processIncomingPayload(p, u, 10, 100)
	assert.Equal(t, 0, c.dataInFlight)
	assert.Equal(t, uint64(5), c.deliveredBytes.Load())

	// Same ACK again, from a newer packet: not counted, window still applied.
	p, u = mk(4096)
	c.processIncomingPayload(p, u, 11, 101)
	assert.Equal(t, 0, c.dataInFlight, "duplicate must not double-count")
	assert.Equal(t, uint64(5), c.deliveredBytes.Load())
	assert.Equal(t, decodeRcvWindow(encodeRcvWindow(4096)), c.rcvWndSize,
		"a duplicate ACK still carries a usable window")
}

// The probe repeats once per RTO for as long as the block lasts and never
// gives up: a peer refusing data is behaving correctly, so only silence may
// end the connection.
func TestConn_RwndProbe_OncePerRTONeverGivesUp(t *testing.T) {
	c := createTestConn(true, true)
	w := &countingConn{}
	c.listener.localConn = w
	c.mtu = conservativeMTU
	s := c.getOrCreateStream(1)
	c.snd.queueData(1, make([]byte, 64*1024))
	c.srtt, c.rttvar = 100*msNano, msNano
	c.rcvWndSize, c.dataInFlight = 1000, 5000

	rto := c.rtoNano()
	nowNano := uint64(10 * secondNano)

	// Probe, then wait as told, at most minDeadline at a time, until the next
	// one is due.
	probe := func() (waited uint64) {
		before := w.writes
		_, _, err := c.flushStream(s, nowNano)
		assert.NoError(t, err)
		assert.Equal(t, before+1, w.writes, "a probe goes out when due")

		for waited < rto {
			_, wait, err := c.flushStream(s, nowNano)
			assert.NoError(t, err)
			assert.Equal(t, before+1, w.writes, "and not a second time before it is")
			nowNano += wait
			waited += wait
		}
		return waited
	}

	for range 8 {
		assert.Equal(t, rto, probe(), "every probe is one RTO after the last")
	}

	// The window opening resets it, so a later block probes at once again.
	c.rcvWndSize = rcvBufferCapacity
	_, _, err := c.flushStream(s, nowNano)
	assert.NoError(t, err)
	assert.Equal(t, uint64(0), c.rwndProbeNano)
}

// A peer that has genuinely gone away stops the probing: nothing it sends
// updates lastReadTimeNano, so the read deadline tears the connection down.
// The probe must not keep it alive -- it reports zero bytes sent, so Flush
// still reaches the deadline check below.
func TestConn_RwndProbe_DeadPeerIsTornDown(t *testing.T) {
	w := &countingConn{}
	c := createTestConn(true, true)
	c.connId, c.mtu = 42, conservativeMTU
	c.listener = newTestListener(prvIdAlice, prvSigAlice)
	c.listener.localConn = w
	c.listener.connMap.getOrPut(c.connId, c)

	s := c.getOrCreateStream(1)
	c.snd.queueData(s.streamID, make([]byte, 4096))
	c.srtt, c.rttvar = 100*msNano, msNano
	c.rcvWndSize, c.dataInFlight = 1000, 5000

	nowNano := uint64(10 * secondNano)
	c.lastReadTimeNano = nowNano // last heard from the peer here

	c.listener.Flush(nowNano)
	assert.Greater(t, w.writes, 0, "blocked, so it probes")
	_, stillThere := c.listener.connMap.get(c.connId)
	assert.True(t, stillThere, "peer only just went quiet")

	c.listener.Flush(nowNano + readDeadline + 1)
	_, stillThere = c.listener.connMap.get(c.connId)
	assert.False(t, stillThere, "read deadline must end a connection whose peer is gone")
}

// At a rate where maxBurstLen packets take less than a wakeup to send, a late
// wakeup must be able to catch up maxBurstNano of sending. With a bucket of
// maxBurstLen packets alone the rate is capped at maxBurstLen per wakeup.
func TestConn_PacingBucket_ScalesWithRate(t *testing.T) {
	c := createTestConn(true, true)
	connPair := NewConnPair("a", "b")
	c.listener.localConn = connPair.Conn1
	c.remoteAddr = getTestRemoteAddr()
	c.mtu = testMaxPU
	c.measurements = newMeasurements()
	c.rcvWndSize = rcvBufferCapacity
	c.state = ccAvoidance
	c.srtt = 10 * msNano
	c.cwnd = 300_000 // paced at 125% over 10ms: 300 Mbit/s
	s := c.Stream(0)

	_, err := s.Write(make([]byte, 1<<20))
	assert.NoError(t, err)

	nowNano := uint64(secondNano) // nextWriteTime is 0: a very late wakeup
	sent := uint64(0)
	for c.nextWriteTime <= nowNano && sent < 10_000 {
		n, _, err := c.flushStream(s, nowNano)
		assert.NoError(t, err)
		if n == 0 {
			break
		}
		sent++
	}

	assert.Greater(t, sent, 2*maxBurstLen, "bucket did not grow with the rate")
	assert.LessOrEqual(t, c.nextWriteTime-nowNano, maxBurstNano, "debt is capped at the bucket depth")
}

// An ACK sent while the window holds the data back leaves the credit alone:
// when the window opens, the data still goes out maxBurstLen packets at once
func TestConn_PacingBucket_AckKeepsTheCredit(t *testing.T) {
	c := createTestConn(true, true)
	connPair := NewConnPair("a", "b")
	c.listener.localConn = connPair.Conn1
	c.remoteAddr = getTestRemoteAddr()
	c.mtu = testMaxPU
	c.measurements = newMeasurements()
	c.rcvWndSize = rcvBufferCapacity
	s := c.Stream(0)
	_, err := s.Write(make([]byte, 100*c.mtu))
	assert.NoError(t, err)

	nowNano := uint64(secondNano)
	c.heldByWindow = true
	_, _, err = c.sendControlPacket(s, &ack{streamId: 0, offset: 0, len: 1}, nowNano)
	assert.NoError(t, err)

	sent := uint64(0)
	for c.nextWriteTime <= nowNano && sent < 100 {
		n, _, err := c.flushStream(s, nowNano)
		assert.NoError(t, err)
		if n == 0 {
			break
		}
		sent++
	}
	assert.GreaterOrEqual(t, sent, maxBurstLen)
}

// New data waits for room in the congestion window; a retransmission and an
// ACK do not, and a connection with nothing in flight can always send.
func TestConn_FlushStream_CwndBlocksNewData(t *testing.T) {
	c := createTestConn(true, true)
	connPair := NewConnPair("a", "b")
	c.listener.localConn = connPair.Conn1
	c.remoteAddr = getTestRemoteAddr()
	c.mtu = testMaxPU
	c.measurements = newMeasurements()
	c.rcvWndSize = rcvBufferCapacity
	c.cwnd = uint64(2 * c.mtu)
	s := c.Stream(0)
	_, err := s.Write(make([]byte, 10*c.mtu))
	assert.NoError(t, err)

	// Steps longer than the pacing interval and, together, shorter than the
	// RTO: neither pacing nor a retransmission is what happens here
	nowNano := uint64(secondNano)
	sent := 0
	for range 5 {
		n, _, err := c.flushStream(s, nowNano)
		assert.NoError(t, err)
		sent += n
		nowNano += 30 * msNano
	}
	assert.Positive(t, sent)
	assert.LessOrEqual(t, sent, int(c.cwnd), "no more in flight than the window")
	assert.LessOrEqual(t, c.dataInFlight, int(c.cwnd))
}

// A sender held by its window is not late: when the window opens it sends
// maxBurstLen packets at once, not the 2ms of sending a late wakeup may
// catch up
func TestConn_FlushStream_HeldByWindowIsNotLate(t *testing.T) {
	burstAfter2ms := func(held bool) int {
		c := createTestConn(true, true)
		connPair := NewConnPair("a", "b")
		c.listener.localConn = connPair.Conn1
		c.remoteAddr = getTestRemoteAddr()
		c.mtu = testMaxPU
		c.measurements = newMeasurements()
		c.rcvWndSize = rcvBufferCapacity
		c.updateRTT(10 * msNano)
		c.state = ccAvoidance
		c.bwMax = 100_000_000 / 8 // 100 Mbit/s: 17 full packets in 2ms
		c.cwnd = uint64(100 * c.mtu)
		if held {
			c.cwnd = uint64(2 * c.mtu)
		}
		s := c.Stream(0)
		_, err := s.Write(make([]byte, 100*c.mtu))
		assert.NoError(t, err)

		// Two packets go out. Then the loop is away for 2ms, or it comes
		// back every half millisecond and finds the window full.
		nowNano := uint64(secondNano)
		for range 2 {
			_, _, err := c.flushStream(s, nowNano)
			assert.NoError(t, err)
		}
		for range 4 {
			nowNano += msNano / 2
			if held {
				n, _, err := c.flushStream(s, nowNano)
				assert.NoError(t, err)
				assert.Zero(t, n)
			}
		}
		c.cwnd = uint64(100 * c.mtu)
		burst := 0
		for range 50 {
			n, _, err := c.flushStream(s, nowNano)
			assert.NoError(t, err)
			if n > 0 {
				burst++
			}
		}
		return burst
	}

	assert.Greater(t, burstAfter2ms(false), 2*int(maxBurstLen), "late: it catches up on the time")
	assert.LessOrEqual(t, burstAfter2ms(true), int(maxBurstLen)+1, "held by the window: the packet count only")
}

// A timeout with nothing queued at the bottleneck leaves the window alone;
// the RTO still backs off
func TestConn_FlushStream_TimeoutWithoutQueueKeepsWindow(t *testing.T) {
	c := createTestConn(true, true)
	connPair := NewConnPair("a", "b")
	c.listener.localConn = connPair.Conn1
	c.remoteAddr = getTestRemoteAddr()
	c.mtu, c.mtuConfirmed = testMaxPU, testMaxPU
	c.measurements = newMeasurements()
	c.floorCur, c.floorEver, c.srtt = 10*msNano, 10*msNano, 10*msNano
	c.rcvWndSize = rcvBufferCapacity
	s := c.Stream(0)
	_, err := s.Write(make([]byte, c.mtu))
	assert.NoError(t, err)

	nowNano := uint64(secondNano)
	n, _, err := c.flushStream(s, nowNano)
	assert.NoError(t, err)
	assert.Positive(t, n)
	cwnd := c.cwnd

	nowNano += c.rtoNano() + msNano
	n, _, err = c.flushStream(s, nowNano)
	assert.NoError(t, err)
	assert.Positive(t, n, "retransmitted")
	assert.Equal(t, cwnd, c.cwnd)
	assert.Equal(t, uint(1), c.rtoBackoff)
}

// A timeout reduces the window like any other congestion loss, once per
// episode, and doubles the RTO for what is sent next
func TestConn_FlushStream_TimeoutIsALossEpisode(t *testing.T) {
	c := createTestConn(true, true)
	connPair := NewConnPair("a", "b")
	c.listener.localConn = connPair.Conn1
	c.remoteAddr = getTestRemoteAddr()
	c.mtu, c.mtuConfirmed = testMaxPU, testMaxPU
	c.measurements = newMeasurements()
	// Half of the round trip is queue
	c.floorCur, c.floorEver, c.srtt = 10*msNano, 10*msNano, 20*msNano
	c.rcvWndSize = rcvBufferCapacity
	s := c.Stream(0)
	_, err := s.Write(make([]byte, 3*c.mtu))
	assert.NoError(t, err)

	// Four packets, the last one with the remainder
	nowNano := uint64(secondNano)
	for range 4 {
		n, _, err := c.flushStream(s, nowNano)
		assert.NoError(t, err)
		assert.Positive(t, n)
		nowNano += 30 * msNano
	}
	rto := c.rtoNano()
	c.inFlight = uint64(9 * c.mtu) // more than the test sent: most of the window

	// Nothing comes back
	nowNano += rto
	n, _, err := c.flushStream(s, nowNano)
	assert.NoError(t, err)
	assert.Positive(t, n, "retransmitted")
	assert.Equal(t, uint64(9*c.mtu)*inflightBetaPct/100*headroomPct/100, c.cwnd)
	assert.Equal(t, ccAvoidance, c.state)
	assert.Equal(t, uint(1), c.rtoBackoff)

	// The next ones were due as well, and now wait twice as long
	nowNano += 30 * msNano
	n, _, err = c.flushStream(s, nowNano)
	assert.NoError(t, err)
	assert.Zero(t, n)

	nowNano += rto
	n, _, err = c.flushStream(s, nowNano)
	assert.NoError(t, err)
	assert.Positive(t, n)
	assert.Equal(t, uint64(9*c.mtu)*inflightBetaPct/100*headroomPct/100, c.cwnd, "sent before the reduction: the same episode")
}

// =============================================================================
// WHAT A PACKET FROM ANYONE CAN CHANGE
// =============================================================================

// Only the peer's newest packet says that it is alive and which of our
// addresses it uses. An attacker who has seen the connection can forge a
// handshake reply, which is not sealed, and send a packet of the peer again.
func TestReceive_OnlyTheNewestPacketMovesTheConnection(t *testing.T) {
	lAlice, lBob, connAlice, connBob := testHandshake(t)
	ours, other := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.99")
	attacker := netip.MustParseAddrPort("203.0.113.66:666")
	streamAlice := connAlice.Stream(0)
	packet := func(text string) []byte {
		_, err := streamAlice.Write([]byte(text))
		assert.NoError(t, err)
		connAlice.nextWriteTime = 0
		_, _, err = connAlice.flushStream(streamAlice, 2*secondNano)
		assert.NoError(t, err)
		pkts := sent(lAlice)
		assert.Len(t, pkts, 1)
		return pkts[0]
	}
	state := func() (netip.Addr, uint64) { return connBob.localAddr, connBob.lastReadTimeNano }

	first, second := packet("one"), packet("two")
	_, err := lBob.receive(second, getTestRemoteAddr(), ours, 100)
	assert.NoError(t, err)
	addr, last := state()
	assert.Equal(t, ours, addr)
	assert.Equal(t, uint64(100), last)

	for name, pkt := range map[string][]byte{
		"forged InitCtEp":     encodeInit(initCtEp, connAlice.connId, make([]byte, ctSize)),
		"forged InitCtIdSnd":  encodeInit(initCtIdSnd, connAlice.connId, make([]byte, ctValueSize)),
		"forged InitKeyIdRcv": encodeInit(initKeyIdRcv, connAlice.connId, make([]byte, pubKeySize)),
		"sent again":          second,
		"held back":           first,
	} {
		_, err := lBob.receive(pkt, attacker, other, 200)
		assert.NoError(t, err, name)
		addr, last = state()
		assert.Equal(t, ours, addr, name)
		assert.Equal(t, uint64(100), last, name)
	}

	// The peer itself may come in by another of our addresses
	_, err = lBob.receive(packet("three"), getTestRemoteAddr(), other, 300)
	assert.NoError(t, err)
	addr, last = state()
	assert.Equal(t, other, addr)
	assert.Equal(t, uint64(300), last)
}
