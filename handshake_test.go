package qotp

import (
	"bytes"
	"crypto/mldsa"
	"encoding/binary"
	"math"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

// =============================================================================
// End-to-end handshake tests: Alice and Bob on the mock network, driven
// through Listen and Flush as an application drives them
// =============================================================================

type hsNet struct {
	t            *testing.T
	a, b         *Listener
	pair         *ConnPair
	sentA, sentB [][]byte // everything put on the wire, lost or not
	rxB, txB     int      // bytes Bob received and sent
	gotB         []byte   // stream data Bob's application read
	copies       int      // how often a packet that is not lost arrives
}

func newHsNet(t *testing.T) *hsNet {
	pair := NewConnPair("alice", "bob")
	pair.Conn1.bandwidth, pair.Conn2.bandwidth = 0, 0 // time moves only in step
	pair.Conn1.localTime, pair.Conn2.localTime = secondNano, secondNano
	a, err := Listen(WithNetworkConn(pair.Conn1), WithPrvKeyId(testPrvKey1))
	assert.NoError(t, err)
	b, err := Listen(WithNetworkConn(pair.Conn2), WithPrvKeyId(testPrvKey2))
	assert.NoError(t, err)
	return &hsNet{t: t, a: a, b: b, pair: pair, copies: 1}
}

// nthOf loses the n-th packet of a type, counted from 0, and nothing else
func nthOf(msgType cryptoMsgType, n int) func([]byte) bool {
	seen := 0
	return func(encData []byte) bool {
		if msgTypeOf(encData) != msgType {
			return false
		}
		seen++
		return seen == n+1
	}
}

// bobValidated reports whether a Data packet has proven Alice's address to Bob
func (n *hsNet) bobValidated() bool {
	for _, c := range n.b.connMap.iterator(nil) {
		if c.phase == phaseReady {
			return true
		}
	}
	return false
}

// step lets each side read what arrived and send what is due, 10ms apart,
// and carries the packets across unless lost says otherwise. Bob's
// application reads whatever stream data arrives.
func (n *hsNet) step(lostAB, lostBA func([]byte) bool) {
	n.t.Helper()
	sides := []struct {
		l    *Listener
		c    *PairedConn
		lost func([]byte) bool
		sent *[][]byte
	}{{n.a, n.pair.Conn1, lostAB, &n.sentA}, {n.b, n.pair.Conn2, lostBA, &n.sentB}}

	for _, side := range sides {
		for len(side.c.readQueue) > 0 {
			s, err := side.l.Listen(minDeadline, side.c.localTime)
			assert.NoError(n.t, err)
			if s != nil && side.l == n.b {
				if d, _ := s.Read(); len(d) > 0 {
					n.gotB = append(n.gotB, d...)
				}
			}
		}
		for range 4 {
			side.l.Flush(side.c.localTime)
		}
		side.c.localTime += 10 * msNano

		var carried []int
		for i, pkt := range side.c.writeQueue {
			*side.sent = append(*side.sent, pkt.data)
			if side.l == n.b {
				n.txB += len(pkt.data)
			}
			if side.lost != nil && side.lost(pkt.data) {
				continue
			}
			for range n.copies {
				carried = append(carried, i)
				if side.l == n.a {
					n.rxB += len(pkt.data)
				}
			}
		}
		if len(carried) > 0 {
			_, err := side.c.copyData(carried...)
			assert.NoError(n.t, err)
		}
		assert.NoError(n.t, side.c.dropData())

		// The reflection bound: an unproven address draws no more than it sent
		if !n.bobValidated() {
			assert.LessOrEqual(n.t, n.txB, n.rxB, "Bob must not send more than he received before Alice's address is proven")
		}
	}
}

func (n *hsNet) types(sent [][]byte) []cryptoMsgType {
	types := make([]cryptoMsgType, len(sent))
	for i, encData := range sent {
		types[i] = msgTypeOf(encData)
	}
	return types
}

// run steps until Bob's application has read want bytes
func (n *hsNet) run(want int, lostAB, lostBA func([]byte) bool) {
	n.t.Helper()
	for i := 0; i < 2000 && len(n.gotB) < want; i++ {
		n.step(lostAB, lostBA)
	}
	assert.Equal(n.t, want, len(n.gotB), "transfer did not complete")
}

// =============================================================================
// The flow
// =============================================================================

// Three requests, three replies, then InitCtIdRcv alone, even with data
// waiting. After Bob's answer both sides send normally.
func TestHandshake_Flow(t *testing.T) {
	n := newHsNet(t)
	connA, err := n.a.dial(netip.AddrPort{}, nil)
	assert.NoError(t, err)
	testData := createTestData(5000)
	_, err = connA.Stream(0).Write(testData)
	assert.NoError(t, err)

	// Flights 1 and 2
	n.step(nil, nil)
	assert.Equal(t, []cryptoMsgType{initKeyEp, initKeyIdSnd, initReqIdRcv}, n.types(n.sentA))
	assert.Equal(t, []cryptoMsgType{initCtEp, initCtIdSnd, initKeyIdRcv}, n.types(n.sentB))
	for _, encData := range n.sentA {
		assert.Equal(t, conservativeMTU, len(encData), "requests are padded")
	}
	for i, size := range []int{1129, 1161, 1225} {
		assert.Equal(t, size, len(n.sentB[i]))
	}
	assert.Empty(t, n.gotB)

	// Flights 3 and 4: no stream data before Bob has answered
	n.step(nil, nil)
	assert.Equal(t, []cryptoMsgType{initCtIdRcv}, n.types(n.sentA[3:]), "no Data packet until Bob answers")
	assert.Equal(t, 1194, len(n.sentA[3]))
	assert.Empty(t, n.gotB)
	connB, _ := n.b.connMap.get(connA.connId)
	assert.Equal(t, phaseReady, connB.phase, "InitCtIdRcv proves Alice to Bob")
	assert.Equal(t, phaseKeyed, connA.phase, "Bob's answer is still on its way")
	for _, encData := range n.sentB[3:] {
		assert.Equal(t, data, msgTypeOf(encData))
	}
	assert.NotEmpty(t, n.sentB[3:])

	// The first stream data, two round trips after the dial. From here on:
	// Data only
	n.run(len(testData), nil, nil)
	assert.Equal(t, testData, n.gotB)
	assert.Equal(t, phaseReady, connA.phase)
	for _, encData := range n.sentA[4:] {
		assert.Equal(t, data, msgTypeOf(encData), "no handshake packet is sent again")
	}

	assert.Equal(t, phaseReady, connA.phase)
	assert.Nil(t, connA.hs)
	assert.Nil(t, connB.hs)
	assert.Equal(t, connA.sndKey, connB.rcvKey)
	assert.Equal(t, 1, n.b.connMap.size())

	// Each knows who the other is
	id, proven := connA.PeerPubKeyHash()
	assert.True(t, proven)
	assert.Equal(t, n.b.PubKeyHash(), id)
	id, proven = connB.PeerPubKeyHash()
	assert.True(t, proven)
	assert.Equal(t, n.a.PubKeyHash(), id)
	id, proven = connB.Stream(0).PeerPubKeyHash()
	assert.True(t, proven, "a stream tells it too")
	assert.Equal(t, n.a.PubKeyHash(), id)
}

// What the signing key is for: Bob signs something, and anyone who is given
// his signing key and the hash of his identity key can tell that it was
// signed by the peer with the ID Alice's handshake has proven. The handshake
// itself never carries the signing key.
func TestHandshake_SignatureTracedToID(t *testing.T) {
	n := newHsNet(t)
	connA, err := n.a.dial(netip.AddrPort{}, nil)
	assert.NoError(t, err)
	_, err = connA.Stream(0).Write(createTestData(100))
	assert.NoError(t, err)
	n.run(100, nil, nil)
	n.step(nil, nil)
	idB, proven := connA.PeerPubKeyHash()
	assert.True(t, proven)

	// Bob, in the protocol on top
	msg := []byte("a response")
	sig, err := n.b.PrvKeySig().Sign(nil, msg, &mldsa.Options{})
	assert.NoError(t, err)
	pubKeySig, pubKeyIdHash := n.b.PrvKeySig().PublicKey().Bytes(), n.b.PubKeyIdHash()

	// Anyone, later
	assert.Equal(t, idB, PubKeyHash(pubKeyIdHash, pubKeySig))
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pubKeySig)
	assert.NoError(t, err)
	assert.NoError(t, mldsa.Verify(pk, msg, sig, &mldsa.Options{}))

	// Alice's signing key is not Bob's: it does not give his ID
	assert.NotEqual(t, idB, PubKeyHash(pubKeyIdHash, n.a.PrvKeySig().PublicKey().Bytes()))
	for _, encData := range append(n.sentA, n.sentB...) {
		assert.False(t, bytes.Contains(encData, pubKeySig[:64]), "the signing key is not on the wire")
	}
}

// A peer sends its maxPU until it knows the other side has it, and not
// longer, also when it only receives: its ACK-only packets are never
// acknowledged, so they can never be what ends it. The dialing peer knows
// from the answer to InitCtIdRcv, the dialed peer from the acknowledgement
// of its first packet.
func TestHandshake_MaxPU_StopsWhenThePeerHasIt(t *testing.T) {
	for _, receiver := range []string{"the dialing peer", "the dialed peer"} {
		n := newHsNet(t)
		connA, err := n.a.dial(netip.AddrPort{}, nil)
		assert.NoError(t, err)
		connA.Stream(0)
		n.step(nil, nil)
		n.step(nil, nil)
		connB, _ := n.b.connMap.get(connA.connId)

		// One side sends, the other only acknowledges
		sender, rcv, sentRcv := connB, connA, &n.sentA
		if receiver == "the dialed peer" {
			sender, rcv, sentRcv = connA, connB, &n.sentB
		}
		_, err = sender.Stream(0).Write(createTestData(20000))
		assert.NoError(t, err)
		for range 12 {
			n.step(nil, nil)
		}

		assert.False(t, rcv.maxPUDue, receiver)
		assert.False(t, sender.maxPUDue, receiver)
		assert.Equal(t, n.a.maxPU, rcv.mtu, "and both have the other's")
		assert.Equal(t, n.a.maxPU, sender.mtu)

		ackOnly := 0
		last := (*sentRcv)[len(*sentRcv)-6:]
		for _, encData := range last {
			payload, _, err := decryptPacket(data, encData, !rcv.initiator, rcv.sndKey)
			assert.NoError(t, err)
			p, userData, err := decodeProto(payload)
			assert.NoError(t, err)
			assert.Equal(t, uint16(0), p.maxPU, receiver)
			if userData == nil {
				ackOnly++
			}
		}
		assert.Greater(t, ackOnly, 0, "packets that are never acknowledged themselves")
	}
}

// A lost packet does not hold maxPU back. After a handshake of one round
// trip Bob's first packet is his ACK, with a stream header so that it is
// acknowledged. When it is lost his next ACKs go alone, until that one has
// timed out: they carry the value too, and Alice has it with the first of
// them. It stays due, as an ACK alone is never acknowledged, until Bob's next
// packet with a stream header is.
func TestHandshake_MaxPU_OnAnAckAlone(t *testing.T) {
	n := newHsNet(t)
	idB, err := n.a.AddPeerIdentity(n.b.Identity())
	assert.NoError(t, err)
	connA, err := n.a.dial(netip.AddrPort{}, idB[:])
	assert.NoError(t, err)
	_, err = connA.Stream(0).Write(createTestData(20000))
	assert.NoError(t, err)

	// fromBob opens Bob's Data packets from the given one on
	var connB *Conn
	fromBob := func(from int) (headers []*payloadHeader, hasStream []bool) {
		for _, encData := range n.sentB[from:] {
			payload, _, err := decryptPacket(data, encData, !connB.initiator, connB.sndKey)
			assert.NoError(t, err)
			p, userData, err := decodeProto(payload)
			assert.NoError(t, err)
			headers, hasStream = append(headers, p), append(hasStream, userData != nil)
		}
		return headers, hasStream
	}

	// Two replies and the confirmation, then Bob's first packet, which is lost
	lost := nthOf(data, 1)
	n.step(nil, lost)
	n.step(nil, lost)
	connB, _ = n.b.connMap.get(connA.connId)
	assert.Equal(t, []cryptoMsgType{initCtEp, initCtIdSnd, data}, n.types(n.sentB[:3]))
	headers, hasStream := fromBob(3)
	assert.Greater(t, len(headers), 1)
	assert.True(t, hasStream[0], "the lost packet: an ACK with a stream header")
	assert.Equal(t, uint16(n.b.maxPU), headers[0].maxPU)
	for i, p := range headers[1:] {
		assert.False(t, hasStream[i+1], "then ACKs alone")
		assert.NotNil(t, p.ack)
		assert.Equal(t, uint16(n.b.maxPU), p.maxPU, "which carry it too")
	}

	n.step(nil, lost)
	assert.Equal(t, n.b.maxPU, connA.mtu, "Alice has Bob's maxPU from an ACK alone")
	assert.True(t, connB.maxPUDue, "which is never acknowledged")

	// Once the lost packet has timed out, Bob's next ACK has a stream header
	// again; Alice acknowledges it, and his ACKs are plain from then on
	n.run(20000, nil, lost)
	for range 30 {
		n.step(nil, lost)
	}
	for _, wantStream := range []bool{true, false} {
		before := len(n.sentB)
		_, err = connA.Stream(0).Write(createTestData(100))
		assert.NoError(t, err)
		for range 3 {
			n.step(nil, lost)
		}
		headers, hasStream = fromBob(before)
		assert.Len(t, headers, 1)
		assert.Equal(t, wantStream, hasStream[0])
		assert.Equal(t, wantStream, headers[0].maxPU != 0)
		assert.False(t, connB.maxPUDue)
	}
}

// With nothing to send the handshake still completes: InitCtIdRcv goes alone
// and Bob answers it. Bob may then speak first.
func TestHandshake_NothingToSend(t *testing.T) {
	n := newHsNet(t)
	connA, err := n.a.dial(netip.AddrPort{}, nil)
	assert.NoError(t, err)
	streamA := connA.Stream(0)

	n.step(nil, nil)
	n.step(nil, nil)
	assert.Equal(t, []cryptoMsgType{initCtIdRcv}, n.types(n.sentA[3:]))
	connB, _ := n.b.connMap.get(connA.connId)
	assert.Equal(t, phaseReady, connB.phase)

	// Bob speaks first, two round trips after the dial
	_, err = connB.Stream(0).Write([]byte("welcome"))
	assert.NoError(t, err)
	n.step(nil, nil)
	n.step(nil, nil)
	assert.Equal(t, phaseReady, connA.phase)
	got, err := streamA.Read()
	assert.NoError(t, err)
	assert.Equal(t, []byte("welcome"), got)
}

// The first reply is Alice's first RTT sample, so the timers of the third
// flight fit the path instead of assuming the default. Not after a re-send:
// the reply could answer either send, and the wait would count as round trip.
func TestHandshake_FirstReplyIsRttSample(t *testing.T) {
	n := newHsNet(t)
	connA, err := n.a.dial(netip.AddrPort{}, nil)
	assert.NoError(t, err)
	connA.Stream(0)

	n.step(nil, nil)
	assert.Equal(t, uint64(0), connA.srtt)
	n.step(nil, nil)
	assert.Equal(t, phaseKeyed, connA.phase)
	assert.Equal(t, uint64(10*msNano), connA.srtt)

	// Bob has one as well, from his replies to InitCtIdRcv. Without it a
	// path slower than the default RTO would have him retransmit every
	// packet, and a retransmitted packet never gives a sample.
	connB, _ := n.b.connMap.get(connA.connId)
	assert.Equal(t, uint64(10*msNano), connB.srtt)

	// The first flight is lost and re-sent after the default RTO
	n = newHsNet(t)
	connA, err = n.a.dial(netip.AddrPort{}, nil)
	assert.NoError(t, err)
	connA.Stream(0)
	n.step(func([]byte) bool { return true }, nil)
	for connA.phase == phaseInit {
		n.step(nil, nil)
	}
	assert.Equal(t, phaseKeyed, connA.phase)
	assert.Equal(t, uint64(0), connA.srtt)

	// Bob's replies are lost: he answers the requests twice, and cannot
	// tell which answer InitCtIdRcv follows
	n = newHsNet(t)
	connA, err = n.a.dial(netip.AddrPort{}, nil)
	assert.NoError(t, err)
	connA.Stream(0)
	n.step(nil, func([]byte) bool { return true })
	for n.b.connMap.size() == 0 {
		n.step(nil, nil)
	}
	connB, _ = n.b.connMap.get(connA.connId)
	assert.Equal(t, phaseReady, connB.phase)
	assert.Equal(t, uint64(0), connB.srtt)
}

// =============================================================================
// The peer's ID
// =============================================================================

func TestHandshake_Hash(t *testing.T) {
	n := newHsNet(t)
	hash := n.b.PubKeyHash()
	connA, err := n.a.dial(netip.AddrPort{}, hash[:])
	assert.NoError(t, err)
	testData := createTestData(500)
	_, err = connA.Stream(0).Write(testData)
	assert.NoError(t, err)

	n.run(len(testData), nil, nil)
	assert.Equal(t, testData, n.gotB)
}

// The peer that answers is not the one whose ID Alice has: she never sends
// it a ciphertext, let alone data, and gives up
func TestHandshake_Hash_Mismatch(t *testing.T) {
	n := newHsNet(t)
	hash := n.a.PubKeyHash() // not Bob's
	connA, err := n.a.dial(netip.AddrPort{}, hash[:])
	assert.NoError(t, err)
	_, err = connA.Stream(0).Write(createTestData(500))
	assert.NoError(t, err)

	for range 6000 { // a minute
		n.step(nil, nil)
	}
	assert.Equal(t, phaseInit, connA.phase)
	assert.Empty(t, n.gotB)
	for i, msgType := range n.types(n.sentA) {
		if i >= 3 {
			assert.Equal(t, initReqIdRcv, msgType, "only the unanswered request is repeated")
		}
	}
	assert.Equal(t, 3+2*int(maxRetry), len(n.sentA), "each retry goes twice")
	assert.Equal(t, 0, n.a.connMap.size(), "the dial is given up")
	assertNothingKept(t, n.b)
}

// =============================================================================
// Loss, duplication, reordering
// =============================================================================

// Any one handshake packet may be lost: Alice's timers repair it, and Bob
// stays within the reflection bound throughout (checked in step)
func TestHandshake_AnyPacketLost(t *testing.T) {
	for _, tc := range []struct {
		name    string
		fromBob bool
		msgType cryptoMsgType
	}{
		{"InitKeyEp", false, initKeyEp},
		{"InitKeyIdSnd", false, initKeyIdSnd},
		{"InitReqIdRcv", false, initReqIdRcv},
		{"InitCtEp", true, initCtEp},
		{"InitCtIdSnd", true, initCtIdSnd},
		{"InitKeyIdRcv", true, initKeyIdRcv},
		{"InitCtIdRcv", false, initCtIdRcv},
		{"first Data from Alice", false, data},
		{"first Data from Bob", true, data},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newHsNet(t)
			connA, err := n.a.dial(netip.AddrPort{}, nil)
			assert.NoError(t, err)
			testData := createTestData(5000)
			_, err = connA.Stream(0).Write(testData)
			assert.NoError(t, err)

			var lostAB, lostBA func([]byte) bool
			if tc.fromBob {
				lostBA = nthOf(tc.msgType, 0)
			} else {
				lostAB = nthOf(tc.msgType, 0)
			}
			n.run(len(testData), lostAB, lostBA)
			assert.Equal(t, testData, n.gotB)
			assert.Equal(t, 1, n.b.connMap.size())
			assert.Equal(t, 1, n.a.connMap.size())
		})
	}
}

// A whole flight is lost, each in turn
func TestHandshake_WholeFlightLost(t *testing.T) {
	for flight := range 4 {
		n := newHsNet(t)
		connA, err := n.a.dial(netip.AddrPort{}, nil)
		assert.NoError(t, err)
		testData := createTestData(5000)
		_, err = connA.Stream(0).Write(testData)
		assert.NoError(t, err)

		for i := range flight {
			n.step(nil, nil)
			_ = i
		}
		all := func([]byte) bool { return true }
		if flight%2 == 0 { // Alice's flights 1 and 3
			n.step(all, nil)
		} else { // Bob's flights 2 and 4
			n.step(nil, all)
		}
		n.run(len(testData), nil, nil)
		assert.Equal(t, testData, n.gotB, "flight %d", flight+1)
	}
}

// Every packet arrives twice: nothing errors, the keys still agree, and Bob
// stays within the reflection bound
func TestHandshake_EveryPacketDuplicated(t *testing.T) {
	n := newHsNet(t)
	n.copies = 2
	connA, err := n.a.dial(netip.AddrPort{}, nil)
	assert.NoError(t, err)
	testData := createTestData(5000)
	_, err = connA.Stream(0).Write(testData)
	assert.NoError(t, err)

	n.run(len(testData), nil, nil)
	assert.Equal(t, testData, n.gotB)
	connB, _ := n.b.connMap.get(connA.connId)
	assert.Equal(t, connA.sndKey, connB.rcvKey)
	assert.Equal(t, 1, n.b.connMap.size())
}

// A close without data is a Data packet of its own. When it is lost, Bob's
// answer to InitCtIdRcv must not pass for its acknowledgement: Alice has to
// send the close again.
func TestHandshake_CloseWithoutData_Lost(t *testing.T) {
	n := newHsNet(t)
	connA, err := n.a.dial(netip.AddrPort{}, nil)
	assert.NoError(t, err)
	connA.Stream(0).Close()

	lost := nthOf(data, 0)
	for range 200 {
		n.step(lost, nil)
	}
	connB, _ := n.b.connMap.get(connA.connId)
	streamB, exists := connB.streams.get(0)
	assert.True(t, exists)
	assert.True(t, streamB.rcvClosed.Load(), "the close arrived")
}

// =============================================================================
// A known key: one round trip
// =============================================================================

// Alice knows Bob's identity: InitReqIdRcv brings the ciphertext for his key,
// Bob confirms along with his replies, and the first stream data leaves one
// round trip after the dial. Bob holds the ciphertext already, so there is no
// InitCtIdRcv: the Data packet gives him the connection.
func TestHandshake_KnownKey_OneRoundTrip(t *testing.T) {
	n := newHsNet(t)
	idB, err := n.a.AddPeerIdentity(n.b.Identity())
	assert.NoError(t, err)
	assert.Equal(t, n.b.PubKeyHash(), idB)
	connA, err := n.a.dial(netip.AddrPort{}, idB[:])
	assert.NoError(t, err)
	testData := createTestData(5000)
	_, err = connA.Stream(0).Write(testData)
	assert.NoError(t, err)

	// Flights 1 and 2: no key comes back, a confirmation does
	n.step(nil, nil)
	assert.Equal(t, []cryptoMsgType{initKeyEp, initKeyIdSnd, initReqIdRcv}, n.types(n.sentA))
	assert.Equal(t, connA.hs.ctIdRcv, initValue(initReqIdRcv, n.sentA[2]))
	assert.Equal(t, []cryptoMsgType{initCtEp, initCtIdSnd, data}, n.types(n.sentB))
	assert.Equal(t, minPacketSize, len(n.sentB[2]), "the confirmation carries nothing")

	// Flight 3: stream data, and nothing else
	n.step(nil, nil)
	assert.Equal(t, data, msgTypeOf(n.sentA[3]))
	assert.NotEmpty(t, n.gotB, "data one round trip after the dial")
	assert.Equal(t, phaseConfirmed, connA.phase, "Bob's answer is on its way")
	connB, _ := n.b.connMap.get(connA.connId)
	assert.Equal(t, phaseReady, connB.phase, "the Data packet proves Alice to Bob")

	n.run(len(testData), nil, nil)
	assert.Equal(t, testData, n.gotB)
	assert.Equal(t, phaseReady, connA.phase)
	for _, encData := range n.sentA[3:] {
		assert.Equal(t, data, msgTypeOf(encData), "InitCtIdRcv is never sent")
	}
	peer, ok := connA.PeerPubKeyHash()
	assert.True(t, ok)
	assert.Equal(t, idB, peer)
}

// A handshake teaches Alice Bob's identity: the next dial to his ID brings
// the ciphertext at once. A dial without an ID does not use it.
func TestHandshake_KnownKey_LearnedFromAHandshake(t *testing.T) {
	n := newHsNet(t)
	idB := n.b.PubKeyHash()
	connA, err := n.a.dial(netip.AddrPort{}, idB[:])
	assert.NoError(t, err)
	assert.Nil(t, connA.hs.ctIdRcv, "not known yet")
	connA.Stream(0) // Flush drives a connection through its streams
	for range 3 {
		n.step(nil, nil)
	}
	assert.Equal(t, phaseReady, connA.phase)

	again, err := n.a.dial(netip.AddrPort{}, idB[:])
	assert.NoError(t, err)
	assert.NotNil(t, again.hs.ctIdRcv)
	anyone, err := n.a.dial(netip.AddrPort{}, nil)
	assert.NoError(t, err)
	assert.Nil(t, anyone.hs.ctIdRcv)
}

// With nothing to send Alice still proves herself after the confirmation:
// with a probe, a Data packet that has a stream header and no data. It is
// retransmitted like data, and Bob may then speak first.
func TestHandshake_KnownKey_NothingToSend(t *testing.T) {
	for _, lost := range []func([]byte) bool{nil, nthOf(data, 0)} {
		n := newHsNet(t)
		idB, err := n.a.AddPeerIdentity(n.b.Identity())
		assert.NoError(t, err)
		connA, err := n.a.dial(netip.AddrPort{}, idB[:])
		assert.NoError(t, err)
		streamA := connA.Stream(0)

		n.step(lost, nil)
		n.step(lost, nil)
		assert.Equal(t, []cryptoMsgType{data}, n.types(n.sentA[3:]), "one probe")
		assert.Equal(t, minPacketSize+maxPUSize, len(n.sentA[3]), "which carries Alice's maxPU")
		for range 100 {
			n.step(lost, nil)
		}
		assert.Equal(t, phaseReady, connA.phase)
		assert.False(t, connA.maxPUDue, "Bob acknowledged the probe")
		for _, encData := range n.sentA[3:] {
			assert.Equal(t, data, msgTypeOf(encData), "InitCtIdRcv is never sent")
		}

		// Bob speaks first
		connB, exists := n.b.connMap.get(connA.connId)
		assert.True(t, exists)
		_, err = connB.Stream(0).Write([]byte("welcome"))
		assert.NoError(t, err)
		n.step(nil, nil)
		n.step(nil, nil)
		got, err := streamA.Read()
		assert.NoError(t, err)
		assert.Equal(t, []byte("welcome"), got)
	}
}

// A close without data right after the dial is Alice's first Data packet.
// When it is lost, it is sent again: no probe takes its place, whose
// acknowledgement would pass for that of the close.
func TestHandshake_KnownKey_CloseWithoutData_Lost(t *testing.T) {
	n := newHsNet(t)
	idB, err := n.a.AddPeerIdentity(n.b.Identity())
	assert.NoError(t, err)
	connA, err := n.a.dial(netip.AddrPort{}, idB[:])
	assert.NoError(t, err)
	connA.Stream(0).Close()

	lost := nthOf(data, 0)
	for range 200 {
		n.step(lost, nil)
	}
	connB, exists := n.b.connMap.get(connA.connId)
	assert.True(t, exists)
	streamB, exists := connB.streams.get(0)
	assert.True(t, exists)
	assert.True(t, streamB.rcvClosed.Load(), "the close arrived")
}

// Any one packet of the short handshake may be lost
func TestHandshake_KnownKey_AnyPacketLost(t *testing.T) {
	for _, tc := range []struct {
		name    string
		fromBob bool
		msgType cryptoMsgType
	}{
		{"InitKeyEp", false, initKeyEp},
		{"InitKeyIdSnd", false, initKeyIdSnd},
		{"InitReqIdRcv", false, initReqIdRcv},
		{"InitCtEp", true, initCtEp},
		{"InitCtIdSnd", true, initCtIdSnd},
		{"confirmation", true, data},
		{"first Data from Alice", false, data},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newHsNet(t)
			idB, err := n.a.AddPeerIdentity(n.b.Identity())
			assert.NoError(t, err)
			connA, err := n.a.dial(netip.AddrPort{}, idB[:])
			assert.NoError(t, err)
			testData := createTestData(5000)
			_, err = connA.Stream(0).Write(testData)
			assert.NoError(t, err)

			var lostAB, lostBA func([]byte) bool
			if tc.fromBob {
				lostBA = nthOf(tc.msgType, 0)
			} else {
				lostAB = nthOf(tc.msgType, 0)
			}
			n.run(len(testData), lostAB, lostBA)
			assert.Equal(t, testData, n.gotB)
			assert.Equal(t, 1, n.b.connMap.size())
			assert.Equal(t, 1, n.a.connMap.size())
		})
	}
}

// Without the confirmation the handshake goes on as for an unknown key, an
// RTO later: InitCtIdRcv alone, data after Bob's answer
func TestHandshake_KnownKey_ConfirmationLost(t *testing.T) {
	n := newHsNet(t)
	idB, err := n.a.AddPeerIdentity(n.b.Identity())
	assert.NoError(t, err)
	connA, err := n.a.dial(netip.AddrPort{}, idB[:])
	assert.NoError(t, err)
	testData := createTestData(5000)
	_, err = connA.Stream(0).Write(testData)
	assert.NoError(t, err)

	lost := nthOf(data, 0)
	n.step(nil, lost)
	n.step(nil, lost)
	assert.Empty(t, n.sentA[3:], "Alice waits for the confirmation")
	assert.Equal(t, phaseKeyed, connA.phase)

	for len(n.sentA) == 3 {
		n.step(nil, lost)
	}
	assert.Equal(t, initCtIdRcv, msgTypeOf(n.sentA[3]), "no data without the confirmation")
	assert.GreaterOrEqual(t, n.pair.Conn1.localTime-secondNano, minRTO, "an RTO after the replies")
	assert.Empty(t, n.gotB)

	n.run(len(testData), nil, lost)
	assert.Equal(t, testData, n.gotB)
	assert.Equal(t, phaseReady, connA.phase)
}

// Alice's first Data packet lost: the next one, sealed under the same key,
// gives Bob the connection, and the lost data is sent again
func TestHandshake_KnownKey_FirstDataLost(t *testing.T) {
	n := newHsNet(t)
	idB, err := n.a.AddPeerIdentity(n.b.Identity())
	assert.NoError(t, err)
	connA, err := n.a.dial(netip.AddrPort{}, idB[:])
	assert.NoError(t, err)
	testData := createTestData(5000)
	_, err = connA.Stream(0).Write(testData)
	assert.NoError(t, err)

	lost := nthOf(data, 0)
	n.step(lost, nil)
	n.step(lost, nil)
	assert.Greater(t, len(n.sentA), 4, "more than one Data packet")
	connB, exists := n.b.connMap.get(connA.connId)
	assert.True(t, exists, "the second Data packet made Bob's connection")
	assert.Equal(t, phaseReady, connB.phase)
	assert.Empty(t, n.gotB, "what it carried waits for the first")

	n.run(len(testData), lost, nil)
	assert.Equal(t, testData, n.gotB)
}

// =============================================================================
// Reflection: packets with a forged source address, never followed up
// =============================================================================

// forged builds what anyone can: the three requests, with keys of the
// attacker's own
func forged() [][]byte {
	prvKeyEp, _ := xwing.GenerateKey()
	prvKeyId, _ := xwing.GenerateKey()
	pubKeyEp := prvKeyEp.PublicKey().Bytes()
	connId := binary.LittleEndian.Uint64(pubKeyEp)
	return [][]byte{
		encodeInit(initKeyEp, connId, pubKeyEp),
		encodeInit(initKeyIdSnd, connId, prvKeyId.PublicKey().Bytes()),
		encodeInit(initReqIdRcv, connId, nil),
	}
}

// victim counts what Bob sends to the forged address over a minute in which
// nothing more arrives, with an application that answers every request with
// far more than a packet
func victim(t *testing.T, bob *Listener, wire *PairedConn, packets ...[]byte) (sent [][]byte) {
	t.Helper()
	for _, encData := range packets {
		wire.readQueue = append(wire.readQueue, packetData{data: encData})
	}
	now := uint64(secondNano)
	for range 600 {
		for len(wire.readQueue) > 0 {
			wire.localTime = now
			s, err := bob.Listen(minDeadline, now)
			assert.NoError(t, err)
			if s != nil {
				s.Read()
				s.Write(make([]byte, 100_000))
			}
		}
		for range 4 {
			bob.Flush(now)
		}
		now += 100 * msNano
	}
	for _, pkt := range wire.writeQueue {
		sent = append(sent, pkt.data)
	}
	return sent
}

// assertNothingKept: Bob holds no connection and no unfinished handshake for
// a peer that never proved its address
func assertNothingKept(t *testing.T, bob *Listener) {
	t.Helper()
	assert.Equal(t, 0, bob.connMap.size())
	assert.Equal(t, 0, bob.halfOpen.size())
}

func size(packets [][]byte) (total int) {
	for _, encData := range packets {
		total += len(encData)
	}
	return total
}

// Each request draws one reply, smaller than itself, and never a second one:
// Bob has no timer before the address is proven
func TestHandshake_Reflection_EachRequestOneReply(t *testing.T) {
	replyTo := map[cryptoMsgType]cryptoMsgType{initKeyEp: initCtEp, initKeyIdSnd: initCtIdSnd, initReqIdRcv: initKeyIdRcv}
	for _, request := range forged() {
		n := newHsNet(t)
		sent := victim(t, n.b, n.pair.Conn2, request)
		assert.Equal(t, 1, len(sent), "one answer, never repeated")
		assert.Equal(t, replyTo[msgTypeOf(request)], msgTypeOf(sent[0]))
		assert.Less(t, len(sent[0]), len(request))
		assertNothingKept(t, n.b)
	}
}

// A request shorter than the padded size could draw more than it cost
func TestHandshake_Reflection_ShortRequest(t *testing.T) {
	for _, request := range forged() {
		n := newHsNet(t)
		sent := victim(t, n.b, n.pair.Conn2, request[:minSize(initKeyIdRcv)], request[:conservativeMTU-1])
		assert.Empty(t, sent)
		assertNothingKept(t, n.b)
	}
}

// The whole first flight, forged: three replies for three requests. Without
// the replies there is no session key, so nothing an attacker sends after
// them makes Bob send more: not a guessed InitCtIdRcv, not Data.
func TestHandshake_Reflection_WholeFlight(t *testing.T) {
	n := newHsNet(t)
	requests := forged()
	connId := binary.LittleEndian.Uint64(requests[0][headerSize:])
	p := encodeProto(&payloadHeader{maxPU: 9000, rcvWnd: 1 << 30}, []byte("GET /big"))
	guess, _ := encryptPacket(initCtIdRcv, connId, randomBytes(ctValueSize), randomBytes(32), 0, true, p)
	early, _ := encryptPacket(data, connId, nil, randomBytes(32), 1, true, p)

	sent := victim(t, n.b, n.pair.Conn2, append(requests, guess, early, guess)...)
	assert.Equal(t, []cryptoMsgType{initCtEp, initCtIdSnd, initKeyIdRcv}, n.types(sent))
	assert.Less(t, size(sent), size(requests))
	assertNothingKept(t, n.b)
}

// A ciphertext in InitReqIdRcv is opened only for a handshake under way
// from that address: alone it draws nothing
func TestHandshake_Reflection_CiphertextAlone(t *testing.T) {
	n := newHsNet(t)
	ct, _, err := seal(n.b.Identity()[:pubKeySize])
	assert.NoError(t, err)
	_, err = n.b.receive(encodeInit(initReqIdRcv, 7, append(ct, identityCarol[pubKeySize:]...)), netip.MustParseAddrPort("192.0.2.1:1000"), netip.Addr{}, secondNano)
	assert.NoError(t, err)
	assert.Empty(t, n.pair.Conn2.writeQueue)
	assert.Equal(t, 0, n.b.halfOpen.size(), "and keeps nothing")
}

// The whole first flight, forged with a ciphertext for Bob's key: the
// replies and the confirmation together are still less than the requests
func TestHandshake_Reflection_WholeFlightWithCiphertext(t *testing.T) {
	n := newHsNet(t)
	requests := forged()
	connId := binary.LittleEndian.Uint64(requests[0][headerSize:])
	ct, _, err := seal(n.b.Identity()[:pubKeySize])
	assert.NoError(t, err)
	requests[2] = encodeInit(initReqIdRcv, connId, append(ct, identityCarol[pubKeySize:]...))

	sent := victim(t, n.b, n.pair.Conn2, requests...)
	assert.Equal(t, []cryptoMsgType{initCtEp, initCtIdSnd, data}, n.types(sent))
	assert.Less(t, size(sent), size(requests))
	assertNothingKept(t, n.b)
}

// Replaying the forged flight buys one reply per request, no more
func TestHandshake_Reflection_Replayed(t *testing.T) {
	n := newHsNet(t)
	requests := forged()
	const replays = 5

	var packets [][]byte
	for range replays {
		packets = append(packets, requests...)
	}
	sent := victim(t, n.b, n.pair.Conn2, packets...)
	assert.Equal(t, replays*len(requests), len(sent))
	assert.Less(t, size(sent), size(packets))
	assertNothingKept(t, n.b)
}

// =============================================================================
// A path that takes less than the negotiated size
// =============================================================================

// narrowConn refuses a packet larger than limit, as a socket does that must
// not fragment
type narrowConn struct {
	*PairedConn
	limit   int
	known   bool // it can tell the limit
	refused int
}

func (n *narrowConn) WriteToUDPAddrPort(b []byte, remoteAddr netip.AddrPort, localAddr netip.Addr, nowNano uint64) error {
	if len(b) <= n.limit {
		return n.PairedConn.WriteToUDPAddrPort(b, remoteAddr, localAddr, nowNano)
	}
	n.refused++
	e := &tooBigError{err: errMsgSize}
	if n.known {
		e.maxPU = n.limit
	}
	return e
}

// The interface or a router takes less than both peers' maxPU (a VPN, PPPoE):
// one packet is refused, and the connection goes on at the size that fits
func TestPacketTooBig(t *testing.T) {
	const size = 200_000
	for _, tt := range []struct {
		name      string
		limit     int
		known     bool
		narrowsAt int // bytes received when the path narrows
		want      int
	}{
		{"from the start", 1392, true, 0, 1392},
		{"from the start, size unknown", 1392, false, 0, conservativeMTU},
		{"later", 1300, true, size / 2, 1300},
		{"later, size unknown", 1300, false, size / 2, conservativeMTU},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := newHsNet(t)
			socket := &narrowConn{PairedConn: n.pair.Conn1, limit: maxUDPPayload, known: tt.known}
			n.a.localConn = socket
			connA, err := n.a.dial(netip.AddrPort{}, nil)
			assert.NoError(t, err)
			message := createTestData(size)
			_, err = connA.Stream(0).Write(message)
			assert.NoError(t, err)

			if tt.narrowsAt > 0 {
				for i := 0; i < 2000 && len(n.gotB) < tt.narrowsAt; i++ {
					n.step(nil, nil)
				}
				assert.Equal(t, n.a.maxPU, connA.mtuConfirmed, "the full size was in use")
			}
			socket.limit = tt.limit
			n.run(size, nil, nil)

			assert.Equal(t, message, n.gotB)
			assert.Equal(t, 1, socket.refused, "one packet is enough to learn it")
			assert.Equal(t, tt.want, connA.mtu)
			assert.Equal(t, tt.want, connA.mtuConfirmed)
			assert.Equal(t, uint64(math.MaxUint64), connA.inflightHi, "no sign of congestion")
			assert.NoError(t, connA.closeError())
		})
	}
}

// A path that does not even take conservativeMTU is no path for QOTP
func TestPacketTooBig_BelowMinimum(t *testing.T) {
	n := newHsNet(t)
	n.a.localConn = &narrowConn{PairedConn: n.pair.Conn1, limit: 1000, known: true}
	connA, err := n.a.dial(netip.AddrPort{}, nil)
	assert.NoError(t, err)
	streamA := connA.Stream(0)
	n.step(nil, nil)
	_, err = streamA.Read()
	assert.ErrorIs(t, err, ErrConnectionClosed)
	assert.ErrorIs(t, err, errMsgSize)
	assert.ErrorContains(t, err, "1000", "it says what the path takes")
}

func TestSmallerMaxPU(t *testing.T) {
	v4, v6 := netip.MustParseAddrPort("192.0.2.1:1"), netip.MustParseAddrPort("[2001:db8::1]:1")
	mapped := netip.MustParseAddrPort("[::ffff:192.0.2.1]:1")
	assert.Equal(t, 1392, smallerMaxPU(1420, v4, 1452))
	assert.Equal(t, 1392, smallerMaxPU(1420, mapped, 1452))
	assert.Equal(t, 1372, smallerMaxPU(1420, v6, 1452))
	assert.Equal(t, 0, smallerMaxPU(0, v4, 1452), "unknown")
	assert.Equal(t, 0, smallerMaxPU(1500, v4, 1452), "does not explain the refusal")
}

// =============================================================================
// A connection whose streams have all finished
// =============================================================================

// finishedPair has Bob done with the only stream, and his last ACK lost
func finishedPair(t *testing.T) (n *hsNet, streamA *Stream, connB *Conn) {
	n = newHsNet(t)
	connA, err := n.a.dial(netip.AddrPort{}, nil)
	assert.NoError(t, err)
	streamA = connA.Stream(0)
	_, err = streamA.Write([]byte("hi"))
	assert.NoError(t, err)
	n.run(2, nil, nil)
	connB, _ = n.b.connMap.get(connA.connId)
	connB.Stream(0).Close()
	for range 20 {
		n.step(nil, nil)
	}
	streamA.Close()
	lost := false
	for i := 0; i < 100 && !connB.rcv.isFinished(0); i++ {
		n.step(nil, func([]byte) bool { lost = true; return true })
	}
	assert.True(t, lost)
	assert.True(t, connB.rcv.isFinished(0))
	assert.Equal(t, 0, connB.streams.size())
	assert.False(t, streamA.sndClosed.Load())
	return n, streamA, connB
}

// The peer sends its close again, and is answered although no stream is left
func TestFinishedConnection_LastAckLost(t *testing.T) {
	n, streamA, _ := finishedPair(t)
	for range 100 { // one second
		n.step(nil, nil)
	}
	assert.True(t, streamA.sndClosed.Load(), "Alice's close is acknowledged")
	assert.NoError(t, streamA.conn.closeError())
	assert.False(t, n.b.HasActiveStreams(), "and Bob owes no ACK")
}

// Whatever a peer goes on sending, it does not keep the connection for longer
// than readDeadline after its last stream
func TestFinishedConnection_EndsAfterReadDeadline(t *testing.T) {
	n, _, connB := finishedPair(t)
	start := n.pair.Conn2.localTime
	answers := 0
	now := start
	for ; now < start+2*readDeadline && n.b.connMap.size() > 0; now += secondNano {
		connB.lastReadTimeNano = now // a packet has just arrived
		connB.rcv.queueAck(0, 2, 0, false)
		n.pair.Conn2.writeQueue = nil
		n.b.Flush(now)
		answers += len(n.pair.Conn2.writeQueue)
	}
	assert.InDelta(t, readDeadline/secondNano, (now-start)/secondNano, 2)
	assert.InDelta(t, readDeadline/secondNano, answers, 2, "each was answered until then")
}

// =============================================================================
// FIN_ACK
// =============================================================================

// Alice announces her window, which is answered, and then closes at the same
// offset. The close is lost: the answer to the announcement is not for it, and
// she sends it again.
func TestClose_LostBehindWindowAnnouncement(t *testing.T) {
	n := newHsNet(t)
	connA, err := n.a.dial(netip.AddrPort{}, nil)
	assert.NoError(t, err)
	streamA := connA.Stream(0)
	_, err = streamA.Write([]byte("hi"))
	assert.NoError(t, err)
	n.run(2, nil, nil)
	for range 20 {
		n.step(nil, nil)
	}
	connB, _ := n.b.connMap.get(connA.connId)
	_, err = connB.Stream(0).Write(make([]byte, 8000))
	assert.NoError(t, err)
	for range 50 {
		n.step(nil, nil)
	}

	d, err := streamA.Read() // her buffer drains
	assert.NoError(t, err)
	assert.Len(t, d, 8000)
	n.a.Flush(n.pair.Conn1.localTime)
	assert.Len(t, n.pair.Conn1.writeQueue, 1, "the announcement")
	streamA.Close()
	n.a.Flush(n.pair.Conn1.localTime + 1)
	assert.Len(t, n.pair.Conn1.writeQueue, 2, "and the close")
	assert.NoError(t, n.pair.Conn1.dropData(1))

	closedAt := func() *uint64 { return connB.rcv.getOffsetClosedAt(0) }
	for i := 0; i < 500 && !streamA.sndClosed.Load(); i++ {
		n.step(nil, nil)
		if closedAt() == nil {
			assert.False(t, streamA.sndClosed.Load(), "Bob has not seen the close")
		}
	}
	assert.True(t, streamA.sndClosed.Load())
	assert.NotNil(t, closedAt(), "the close arrived")
}
