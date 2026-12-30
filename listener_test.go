package qotp

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha3"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

var (
	testPrvSeed1 = [64]byte{1, 31: 1}
	testPrvSeed2 = [64]byte{2, 31: 2}
	testPrvKey1  = testIdKey(testPrvSeed1)
	testPrvKey2  = testIdKey(testPrvSeed2)
)

// =============================================================================
// TEST HELPER
// =============================================================================

func getTestRemoteAddrPort() netip.AddrPort {
	addr, _ := netip.ParseAddr("127.0.0.1")
	return netip.AddrPortFrom(addr, 8080)
}

// =============================================================================
// LISTEN OPTION TESTS
// =============================================================================

func TestListen_DefaultOptions(t *testing.T) {
	listener, err := Listen()
	assert.NoError(t, err)
	assert.NotNil(t, listener)
	assert.NotNil(t, listener.prvKeyId)
	assert.NotNil(t, listener.connMap)
	assert.GreaterOrEqual(t, listener.maxPU, conservativeMTU)
	defer listener.Close()
}

func TestListen_WithListenAddr_Valid(t *testing.T) {
	listener, err := Listen(WithListenAddr("127.0.0.1:8080"), WithSeed(testPrvSeed1))
	assert.NoError(t, err)
	assert.NotNil(t, listener)
	defer listener.Close()
}

func TestListen_WithListenAddr_InvalidPort(t *testing.T) {
	_, err := Listen(WithListenAddr("127.0.0.1:99999"), WithSeed(testPrvSeed1))
	assert.Error(t, err)
}

func TestListen_WithListenAddr_InvalidAddress(t *testing.T) {
	_, err := Listen(WithListenAddr("not-an-address"), WithSeed(testPrvSeed1))
	assert.Error(t, err)
}

func TestListen_WithSeed(t *testing.T) {
	listener, err := Listen(WithSeed(testPrvSeed1))
	assert.NoError(t, err)
	assert.NotNil(t, listener)
	assert.Equal(t, testPrvKey1.PublicKey().Bytes(), listener.prvKeyId.PublicKey().Bytes())
	defer listener.Close()
}

// One seed gives both keys, and so the same ID every time
func TestListen_WithSeed_BothKeys(t *testing.T) {
	l1, err := Listen(WithNetworkConn(&testSocket{}), WithSeed(testPrvSeed1))
	assert.NoError(t, err)
	l2, err := Listen(WithNetworkConn(&testSocket{}), WithSeed(testPrvSeed1))
	assert.NoError(t, err)
	other, err := Listen(WithNetworkConn(&testSocket{}), WithSeed(testPrvSeed2))
	assert.NoError(t, err)

	assert.Equal(t, l1.PubKeyHash(), l2.PubKeyHash())
	assert.Equal(t, l1.PrvKeySig().Bytes(), l2.PrvKeySig().Bytes())
	assert.NotEqual(t, l1.PubKeyHash(), other.PubKeyHash())
	assert.NotEqual(t, l1.PrvKeySig().Bytes(), other.PrvKeySig().Bytes())
	assert.Len(t, l1.PrvKeySig().PublicKey().Bytes(), mldsa.MLDSA87PublicKeySize)
}

// The signing key is given, or the listener makes a new one. Either way the
// ID names it, and what the listener hands out lets anyone compute that ID.
func TestListen_SigningKey(t *testing.T) {
	prvKeySig, err := mldsa.GenerateKey(mldsa.MLDSA87())
	assert.NoError(t, err)
	given, err := Listen(WithNetworkConn(&testSocket{}), WithPrvKeyId(testPrvKey1), WithPrvKeySig(prvKeySig))
	assert.NoError(t, err)
	assert.Equal(t, prvKeySig, given.PrvKeySig())

	random1, err := Listen(WithNetworkConn(&testSocket{}), WithPrvKeyId(testPrvKey1))
	assert.NoError(t, err)
	random2, err := Listen(WithNetworkConn(&testSocket{}), WithPrvKeyId(testPrvKey1))
	assert.NoError(t, err)
	assert.NotEqual(t, random1.PrvKeySig().Bytes(), random2.PrvKeySig().Bytes())
	assert.NotEqual(t, random1.PubKeyHash(), random2.PubKeyHash(), "the same identity key, another signing key: another ID")
	assert.Equal(t, random1.PubKeyIdHash(), random2.PubKeyIdHash())

	for _, l := range []*Listener{given, random1, random2} {
		assert.Equal(t, sha3.Sum256(testPrvKey1.PublicKey().Bytes()), l.PubKeyIdHash())
		assert.Equal(t, l.PubKeyHash(), PubKeyHash(l.PubKeyIdHash(), l.PrvKeySig().PublicKey().Bytes()))
	}

	notMLDSA87, err := mldsa.GenerateKey(mldsa.MLDSA44())
	assert.NoError(t, err)
	_, err = Listen(WithNetworkConn(&testSocket{}), WithPrvKeySig(notMLDSA87))
	assert.ErrorContains(t, err, "ML-DSA-87")
}

func TestListen_WithPrvKeyId(t *testing.T) {
	listener, err := Listen(WithPrvKeyId(testPrvKey1))
	assert.NoError(t, err)
	assert.NotNil(t, listener)
	assert.Equal(t, testPrvKey1, listener.prvKeyId)
	defer listener.Close()

	// Only an X-Wing key: an identity key of another KEM would not fit
	// the handshake
	p256, err := hpke.DHKEM(ecdh.P256()).GenerateKey()
	assert.NoError(t, err)
	_, err = Listen(WithNetworkConn(&testSocket{}), WithPrvKeyId(p256))
	assert.ErrorContains(t, err, "X-Wing")
	_, err = Listen(WithNetworkConn(&testSocket{}), WithPrvKeyId(nil))
	assert.ErrorContains(t, err, "X-Wing")
}

func TestListen_WithMaxPU(t *testing.T) {
	listener, err := Listen(WithMaxPU(1300))
	assert.NoError(t, err)
	assert.NotNil(t, listener)
	assert.Equal(t, 1300, listener.maxPU)
	defer listener.Close()
}

// The value goes out in 16 bits: 70000 would arrive as 4464
func TestListen_WithMaxPU_TooLarge(t *testing.T) {
	_, err := Listen(WithMaxPU(65536))
	assert.ErrorContains(t, err, "65535")

	listener, err := Listen(WithMaxPU(65535))
	assert.NoError(t, err)
	defer listener.Close()
	assert.Equal(t, 65535, listener.maxPU)
}

func TestListen_WithMaxPU_BelowFloor(t *testing.T) {
	listener, err := Listen(WithMaxPU(1000))
	assert.NoError(t, err)
	assert.NotNil(t, listener)
	assert.Equal(t, conservativeMTU, listener.maxPU)
	defer listener.Close()
}

func TestListen_WithNetworkConn(t *testing.T) {
	mockConn := NewConnPair("addr1", "addr2")
	listener, err := Listen(WithNetworkConn(mockConn.Conn1))
	assert.NoError(t, err)
	assert.NotNil(t, listener)
	assert.Equal(t, mockConn.Conn1, listener.localConn)
}

func TestListen_MultipleOptions(t *testing.T) {
	listener, err := Listen(
		WithSeed(testPrvSeed1),
		WithMaxPU(1300),
	)
	assert.NoError(t, err)
	assert.NotNil(t, listener)
	assert.Equal(t, testPrvKey1.PublicKey().Bytes(), listener.prvKeyId.PublicKey().Bytes())
	assert.Equal(t, 1300, listener.maxPU)
	defer listener.Close()
}

// =============================================================================
// LISTENER LIFECYCLE TESTS
// =============================================================================

func TestListener_Close_Empty(t *testing.T) {
	listener, err := Listen(WithSeed(testPrvSeed1))
	assert.NoError(t, err)

	err = listener.Close()
	assert.NoError(t, err)
}

func TestListener_HasActiveStreams_Empty(t *testing.T) {
	listener, err := Listen(WithSeed(testPrvSeed1))
	assert.NoError(t, err)
	defer listener.Close()

	assert.False(t, listener.HasActiveStreams())
}

func TestListener_HasActiveStreams_WithConnection(t *testing.T) {
	listener, err := Listen(WithSeed(testPrvSeed1))
	assert.NoError(t, err)
	defer listener.Close()

	conn, err := listener.Dial("127.0.0.1:9000")
	assert.NoError(t, err)

	// Create a stream
	conn.Stream(0)
	assert.True(t, listener.HasActiveStreams())
}

// =============================================================================
// DIAL FROM LISTENER TESTS
// =============================================================================

func TestListener_newConn_DuplicateConnId(t *testing.T) {
	listener, err := Listen(WithSeed(testPrvSeed1))
	assert.NoError(t, err)
	defer listener.Close()

	// First dial creates a connection
	conn1, err := listener.Dial("127.0.0.1:9000")
	assert.NoError(t, err)
	assert.NotNil(t, conn1)

	// Try to create connection with same connId - should fail
	_, err = listener.newConn(conn1.connId, getTestRemoteAddrPort(), true, &handshake{})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "already exists")
}

// =============================================================================
// CLEANUP TESTS
// =============================================================================

func TestListener_cleanupConn(t *testing.T) {
	listener, err := Listen(WithSeed(testPrvSeed1))
	assert.NoError(t, err)
	defer listener.Close()

	conn, err := listener.Dial("127.0.0.1:9000")
	assert.NoError(t, err)
	connId := conn.connId

	_, ok := listener.connMap.get(connId)
	assert.True(t, ok)

	listener.connMap.remove(connId)

	_, ok = listener.connMap.get(connId)
	assert.False(t, ok)
}

func TestListener_cleanupConn_StaleCursorFallsBack(t *testing.T) {
	listener, err := Listen(WithSeed(testPrvSeed1))
	assert.NoError(t, err)
	defer listener.Close()

	conn1, _ := listener.Dial("127.0.0.1:9000")
	conn2, _ := listener.Dial("127.0.0.1:9001")

	// Cursor points at the connection being removed; the iterator's fallback
	// (unknown start key -> begin from the front) makes this safe.
	listener.currentConnID = &conn1.connId
	listener.connMap.remove(conn1.connId)

	var seen []uint64
	for id := range listener.connMap.iterator(listener.currentConnID) {
		seen = append(seen, id)
	}
	assert.Equal(t, []uint64{conn2.connId}, seen)
}

// =============================================================================
// BAD PACKET TESTS
// =============================================================================

// Whatever arrives on the socket, Listen reports no error: on an open port
// anyone can send anything, and a packet that cannot be processed must not
// stop the loop. It is dropped, and the listener goes on serving.
func TestListener_Listen_DropsBadPackets(t *testing.T) {
	connPair := NewConnPair("alice", "bob")
	connPair.Conn1.bandwidth = 0 // packets arrive at once
	l, err := Listen(WithNetworkConn(connPair.Conn2), WithPrvKeyId(testPrvKey2))
	assert.NoError(t, err)

	packet := func(msgType cryptoMsgType, version uint8, size int) []byte {
		pkt := bytes.Repeat([]byte{0xFF}, size)
		pkt[0] = uint8(msgType)<<5 | version
		return pkt
	}
	bad := map[string][]byte{
		"one byte":                   {0x00},
		"stray datagram":             bytes.Repeat([]byte{0x42}, 50),
		"another version":            packet(data, cryptoVersion+1, 100),
		"request not padded":         packet(initReqIdRcv, cryptoVersion, conservativeMTU-1),
		"key that is none":           packet(initKeyEp, cryptoVersion, conservativeMTU),
		"identity key that is none":  packet(initKeyIdSnd, cryptoVersion, conservativeMTU),
		"reply, no connection":       packet(initCtEp, cryptoVersion, minSize(initCtEp)),
		"InitCtIdRcv, no connection": packet(initCtIdRcv, cryptoVersion, conservativeMTU),
		"Data, no connection":        packet(data, cryptoVersion, 100),
	}
	for name, pkt := range bad {
		assert.NoError(t, connPair.Conn1.WriteToUDPAddrPort(pkt, netip.AddrPort{}, netip.Addr{}, 0))
		_, err := connPair.senderToRecipientAll()
		assert.NoError(t, err)

		s, err := l.Listen(minDeadline, connPair.Conn2.localTime)
		assert.NoError(t, err, name)
		assert.Nil(t, s, name)
		assert.Equal(t, 0, l.connMap.size(), name)
		assert.Equal(t, 0, connPair.nrOutgoingPacketsReceiver(), name)
	}

	// Still serving: a request for the identity key is answered
	assert.NoError(t, connPair.Conn1.WriteToUDPAddrPort(encodeInit(initReqIdRcv, 7, nil), netip.AddrPort{}, netip.Addr{}, 0))
	_, err = connPair.senderToRecipientAll()
	assert.NoError(t, err)
	_, err = l.Listen(minDeadline, connPair.Conn2.localTime)
	assert.NoError(t, err)
	assert.Equal(t, 1, connPair.nrOutgoingPacketsReceiver())
}

// =============================================================================
// DATA TRANSFER HELPER
// =============================================================================

func runDataTransferTest(t *testing.T, testDataSize int, maxIterations int,
	dataLossFunc func(int) bool, ackLossFunc func(int) bool,
	latencyNano uint64, testName string) {

	connA, listenerB, connPair := setupDialTest(t) // the handshake is part of the transfer

	connPair.Conn1.latencyNano = latencyNano
	connPair.Conn2.latencyNano = latencyNano

	streamA := connA.Stream(0)

	testData := make([]byte, testDataSize)
	_, err := rand.Read(testData)
	assert.NoError(t, err)

	n, err := streamA.Write(testData)
	assert.NoError(t, err)
	assert.Equal(t, testDataSize, n)

	var streamB *Stream
	receivedData := []byte{}
	dropCounterSender := 0
	dropCounterReceiver := 0

	for i := 0; i < maxIterations; i++ {
		// Sender flushes
		_, err = connA.listener.Listen(minDeadline, connPair.Conn1.localTime)
		assert.NoError(t, err)
		minPacing := connA.listener.Flush(connPair.Conn1.localTime)
		connPair.Conn1.localTime += max(minPacing, 10*msNano)

		// Transfer data packets with loss
		if connPair.nrOutgoingPacketsSender() > 0 {
			nPackets := connPair.nrOutgoingPacketsSender()
			toDrop := make([]int, 0)
			toSend := make([]int, 0, nPackets)

			for j := 0; j < nPackets; j++ {
				dropCounterSender++
				if dataLossFunc(dropCounterSender) {
					toDrop = append(toDrop, j)
				} else {
					toSend = append(toSend, j)
				}
			}

			// Deliver first: dropping renumbers what is left in the queue
			if len(toSend) > 0 {
				_, err = connPair.senderToRecipient(toSend...)
				assert.NoError(t, err)
			}
			if len(toDrop) > 0 {
				err = connPair.dropSender()
				assert.NoError(t, err)
			}
		}

		// Receiver processes incoming data
		s, err := listenerB.Listen(minDeadline, connPair.Conn2.localTime)
		assert.NoError(t, err)
		if s != nil {
			streamB = s
		}

		// Read available data
		if streamB != nil {
			data, err := streamB.Read()
			if err == nil && len(data) > 0 {
				receivedData = append(receivedData, data...)
			}
		}

		// Receiver flushes ACKs
		minPacing = listenerB.Flush(connPair.Conn2.localTime)
		connPair.Conn2.localTime += max(minPacing, 10*msNano)

		// Transfer ACKs with loss
		if connPair.nrOutgoingPacketsReceiver() > 0 {
			nPackets := connPair.nrOutgoingPacketsReceiver()
			toDrop := make([]int, 0)
			toSend := make([]int, 0, nPackets)

			for j := 0; j < nPackets; j++ {
				dropCounterReceiver++
				if ackLossFunc(dropCounterReceiver) {
					toDrop = append(toDrop, j)
				} else {
					toSend = append(toSend, j)
				}
			}

			if len(toSend) > 0 {
				_, err = connPair.recipientToSender(toSend...)
				assert.NoError(t, err)
			}
			if len(toDrop) > 0 {
				err = connPair.dropReceiver()
				assert.NoError(t, err)
			}
		}

		// Check completion
		if len(receivedData) >= testDataSize {
			t.Logf("%s: Transfer completed in %d iterations", testName, i+1)

			assert.Equal(t, testDataSize, len(receivedData), "should receive all data")
			assert.Equal(t, testData, receivedData, "received data should match sent data")
			return
		}
	}

	t.Errorf("%s: Failed to complete transfer in %d iterations (received %d/%d bytes)",
		testName, maxIterations, len(receivedData), testDataSize)
}

// =============================================================================
// DATA TRANSFER TESTS
// =============================================================================

// Each block of a packet has its own offset width. Alice sends more than
// 16 MB and Bob answers every second read with a few bytes, so past 16 MB a
// packet with both blocks has one offset of each width: Alice's a 48-bit
// stream offset behind a 24-bit ACK, Bob's the reverse. Both directions
// arrive whole.
func TestListener_DataTransfer_Past16MB(t *testing.T) {
	connA, listenerB, connPair := setupDialTest(t)
	connPair.Conn1.bandwidth, connPair.Conn2.bandwidth = 0, 0
	streamA := connA.Stream(0)

	const size = 17 << 20
	fromAlice := make([]byte, size)
	_, err := rand.Read(fromAlice)
	assert.NoError(t, err)

	// What is on the wire: the flags of every Data packet, by sender
	flagsA, flagsB := map[uint8]int{}, map[uint8]int{}
	count := func(from *Conn, queue []packetData, flags map[uint8]int) {
		for _, pkt := range queue {
			if from == nil || msgTypeOf(pkt.data) != data {
				continue
			}
			payload, _, err := decryptPacket(data, pkt.data, !from.initiator, from.sndKey)
			if assert.NoError(t, err) {
				flags[payload[0]]++
			}
		}
	}

	var streamB *Stream
	var connB *Conn
	var atBob, atAlice, fromBob []byte
	written, reads := 0, 0
	for i := 0; i < 100000 && (len(atBob) < size || len(atAlice) < len(fromBob)); i++ {
		n, err := streamA.Write(fromAlice[written:])
		assert.NoError(t, err)
		written += n

		_, err = connA.listener.Listen(minDeadline, connPair.Conn1.localTime)
		assert.NoError(t, err)
		if d, err := streamA.Read(); err == nil {
			atAlice = append(atAlice, d...)
		}
		minPacing := connA.listener.Flush(connPair.Conn1.localTime)
		connPair.Conn1.localTime += max(minPacing, msNano)
		count(connA, connPair.Conn1.writeQueue, flagsA)
		_, err = connPair.senderToRecipientAll()
		assert.NoError(t, err)

		s, err := listenerB.Listen(minDeadline, connPair.Conn2.localTime)
		assert.NoError(t, err)
		if s != nil {
			streamB = s
			connB = s.conn
		}
		if streamB != nil {
			if d, err := streamB.Read(); err == nil && len(d) > 0 {
				atBob = append(atBob, d...)
				if reads++; reads%2 == 0 {
					answer := []byte(fmt.Sprintf("%08d", len(atBob)))
					n, err := streamB.Write(answer)
					assert.NoError(t, err)
					fromBob = append(fromBob, answer[:n]...)
				}
			}
		}
		minPacing = listenerB.Flush(connPair.Conn2.localTime)
		connPair.Conn2.localTime += max(minPacing, msNano)
		count(connB, connPair.Conn2.writeQueue, flagsB)
		_, err = connPair.recipientToSenderAll()
		assert.NoError(t, err)
	}

	assert.True(t, bytes.Equal(fromAlice, atBob), "Alice's %d bytes arrive whole (%d did)", size, len(atBob))
	assert.NotEmpty(t, fromBob)
	assert.Equal(t, fromBob, atAlice, "and Bob's answers")

	assert.Positive(t, flagsA[flagAck|flagStream|flagExtendData], "Alice: 48-bit stream offset, 24-bit ACK: %v", flagsA)
	assert.Positive(t, flagsA[flagStream|flagExtendData], "Alice: 48-bit stream offset, no ACK: %v", flagsA)
	assert.Positive(t, flagsB[flagAck|flagExtendAck|flagStream], "Bob: 48-bit ACK, 24-bit stream offset: %v", flagsB)
	assert.Positive(t, flagsB[flagAck|flagExtendAck], "Bob: 48-bit ACK alone: %v", flagsB)
	t.Logf("flags of Alice's packets: %v, of Bob's: %v", flagsA, flagsB)
	for flags := range flagsA {
		assert.Zero(t, flags&flagExtendAck, "Bob never passed 16 MB: %08b", flags)
	}
	for flags := range flagsB {
		assert.Zero(t, flags&flagExtendData, "Bob never passed 16 MB: %08b", flags)
	}
}

func TestListener_DataTransfer_50PercentLoss(t *testing.T) {
	defer func(was uint) { maxRetry = was }(maxRetry)
	maxRetry = 10

	// A seeded coin, not every second packet: a strict alternation would lose
	// the same handshake packet forever. At 50% each way a handshake try gets
	// through one time in four; with each retry sent twice about one seed in
	// twenty runs out of tries (one in four with single retries); this one
	// does not.
	coin := mrand.New(mrand.NewPCG(4, 2))
	lose := func(int) bool { return coin.IntN(2) == 0 }

	runDataTransferTest(t, 10*1024, 1000, lose, lose, 50*msNano, "50% Loss")
}

func TestListener_DataTransfer_10PercentLoss(t *testing.T) {
	runDataTransferTest(t, 10*1024, 500,
		func(counter int) bool { return counter%10 == 0 },
		func(counter int) bool { return counter%10 == 0 },
		50*msNano,
		"10% Loss")
}

func TestListener_DataTransfer_AsymmetricLoss(t *testing.T) {
	runDataTransferTest(t, 10*1024, 1000,
		func(counter int) bool { return counter%5 == 0 },
		func(counter int) bool { return counter%2 == 0 },
		50*msNano,
		"Asymmetric Loss (20% data, 50% ack)")
}

func TestListener_DataTransfer_NoLoss(t *testing.T) {
	runDataTransferTest(t, 10*1024, 100,
		func(counter int) bool { return false },
		func(counter int) bool { return false },
		10*msNano,
		"No Loss")
}

func TestListener_DataTransfer_Reordering(t *testing.T) {
	connA, listenerB, connPair := setupStreamTest(t)

	connPair.Conn1.latencyNano = 50 * msNano
	connPair.Conn2.latencyNano = 50 * msNano

	streamA := connA.Stream(0)

	testDataSize := 10 * 1024
	testData := make([]byte, testDataSize)
	_, err := rand.Read(testData)
	assert.NoError(t, err)

	n, err := streamA.Write(testData)
	assert.NoError(t, err)
	assert.Equal(t, testDataSize, n)

	var streamB *Stream
	receivedData := []byte{}
	maxIterations := 1000

	for i := 0; i < maxIterations; i++ {
		// Sender flushes
		_, err = connA.listener.Listen(minDeadline, connPair.Conn1.localTime)
		assert.NoError(t, err)
		minPacing := connA.listener.Flush(connPair.Conn1.localTime)
		connPair.Conn1.localTime += max(minPacing, 10*msNano)

		// Reorder and deliver packets if we have multiple
		if connPair.nrOutgoingPacketsSender() >= 3 {
			nPackets := connPair.nrOutgoingPacketsSender()
			indices := make([]int, nPackets)
			indices[0] = 2
			indices[1] = 1
			indices[2] = 0
			for j := 3; j < nPackets; j++ {
				indices[j] = j
			}
			_, err = connPair.senderToRecipient(indices...)
			assert.NoError(t, err)
		} else if connPair.nrOutgoingPacketsSender() > 0 {
			_, err = connPair.senderToRecipientAll()
			assert.NoError(t, err)
		}

		// Receiver processes
		s, err := listenerB.Listen(minDeadline, connPair.Conn2.localTime)
		assert.NoError(t, err)
		if s != nil {
			streamB = s
		}

		if streamB != nil {
			data, err := streamB.Read()
			if err == nil && len(data) > 0 {
				receivedData = append(receivedData, data...)
			}
		}

		// Receiver flushes ACKs
		minPacing = listenerB.Flush(connPair.Conn2.localTime)
		connPair.Conn2.localTime += max(minPacing, 10*msNano)

		if connPair.nrOutgoingPacketsReceiver() > 0 {
			_, err = connPair.recipientToSenderAll()
			assert.NoError(t, err)
		}

		// Check completion
		if len(receivedData) >= testDataSize {
			t.Logf("Reordering: Transfer completed in %d iterations", i+1)
			assert.Equal(t, testData, receivedData)
			return
		}
	}

	t.Errorf("Reordering: Failed to complete transfer (received %d/%d bytes)",
		len(receivedData), testDataSize)
}

func TestListener_DataTransfer_ExtremeConditions(t *testing.T) {
	defer func(retry uint, deadline uint64) { maxRetry, readDeadline = retry, deadline }(maxRetry, readDeadline)
	maxRetry = 20
	readDeadline = uint64(300 * secondNano)

	runDataTransferTest(t, 2*1024, 2000,
		func(counter int) bool { return (counter-1)%5 < 3 },
		func(counter int) bool { return (counter-1)%7 < 3 },
		100*msNano,
		"Extreme Conditions")
}

// =============================================================================
// BIDIRECTIONAL TEST
// =============================================================================

func TestListener_Bidirectional_MultipleStreams(t *testing.T) {
	listenerAlice, err := Listen(WithListenAddr("127.0.0.1:0"), WithSeed(testPrvSeed1))
	assert.NoError(t, err)
	defer listenerAlice.Close()

	listenerBob, err := Listen(WithListenAddr("127.0.0.1:0"), WithSeed(testPrvSeed2))
	assert.NoError(t, err)
	defer listenerBob.Close()

	connAlice, err := listenerAlice.DialWithHash(listenerBob.localConn.LocalAddrString(), listenerBob.PubKeyHash())
	assert.NoError(t, err)

	numStreams := 20
	dataSize := 20000

	type StreamState struct {
		stream *Stream
		data   []byte
		sent   int
	}

	aliceStreams := make([]*StreamState, numStreams)
	for i := 0; i < numStreams; i++ {
		data := make([]byte, dataSize)
		for j := range data {
			data[j] = byte(i)
		}
		aliceStreams[i] = &StreamState{
			stream: connAlice.Stream(uint32(i)),
			data:   data,
			sent:   0,
		}
	}

	aliceReceived := make(map[uint32][]byte)
	for i := 0; i < numStreams; i++ {
		aliceReceived[uint32(i)] = []byte{}
	}

	bobReceived := make(map[uint32]int)
	bobResponded := make(map[uint32]bool)

	ctxAlice, cancelAlice := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelAlice()

	ctxBob, cancelBob := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelBob()

	// Bob goroutine - server side
	bobDone := make(chan struct{})
	go func() {
		defer close(bobDone)
		listenerBob.Loop(ctxBob, func(ctx context.Context, s *Stream) error {
			if s != nil {
				slog.Debug("bob-callback", "streamID", s.streamID,
					"connID", s.ConnID(),
					"received", bobReceived[s.streamID],
					"responded", bobResponded[s.streamID])
				data, err := s.Read()
				slog.Debug("bob-received", "stream", s.streamID, "len", len(data), "total", bobReceived[s.streamID], "err", err)
				if err == nil && len(data) > 0 {
					bobReceived[s.streamID] += len(data)
				} else if err != nil && err != io.EOF {
					s.Close()
					return nil
				}

				if bobReceived[s.streamID] >= dataSize && !bobResponded[s.streamID] {
					bobResponded[s.streamID] = true
					slog.Debug("bob-writing", "stream", s.streamID, "connID", s.ConnID())

					responseData := make([]byte, dataSize)
					for j := range responseData {
						responseData[j] = byte(s.streamID + 100)
					}
					for len(responseData) > 0 {
						n, err := s.Write(responseData)
						if err != nil {
							return err
						}
						if n > 0 {
							responseData = responseData[n:]
						}
					}
					s.Close()
				}
			}

			slog.Debug("bob-state-all",
				"responded", bobResponded,
				"received-lens", len(bobReceived))

			allStreamsStarted := len(bobReceived) >= numStreams
			if allStreamsStarted && !listenerBob.HasActiveStreams() {
				slog.Debug("Bob exiting", "allStreamsStarted", allStreamsStarted)
				cancelBob()
			}

			slog.Debug("bob-state", "stream0-received", bobReceived[0], "stream0-responded", bobResponded[0])
			return nil
		})
	}()

	// Alice goroutine - client side
	aliceDone := make(chan struct{})
	go func() {
		defer close(aliceDone)
		listenerAlice.Loop(ctxAlice, func(ctx context.Context, s *Stream) error {
			// Write phase
			for _, ss := range aliceStreams {
				if ss.sent < len(ss.data) {
					remaining := ss.data[ss.sent:]
					n, err := ss.stream.Write(remaining)
					if err != nil {
						return err
					}
					if n > 0 {
						ss.sent += n
					}
				}
				if ss.sent >= len(ss.data) && !ss.stream.IsClosing() {
					ss.stream.Close()
				}
			}

			// Read phase
			if s != nil {
				data, err := s.Read()
				if err == nil && len(data) > 0 {
					aliceReceived[s.streamID] = append(aliceReceived[s.streamID], data...)
				}
			}

			// Check completion
			allSent := true
			for _, ss := range aliceStreams {
				if ss.sent < len(ss.data) {
					allSent = false
					break
				}
			}

			allReceived := true
			for i := 0; i < numStreams; i++ {
				if len(aliceReceived[uint32(i)]) < dataSize {
					allReceived = false
					break
				}
			}

			allClosed := true
			for i := 0; i < numStreams; i++ {
				stream, exists := connAlice.streams.get(uint32(i))
				if exists && stream != nil && !stream.sndClosed.Load() {
					allClosed = false
					break
				}
			}

			slog.Debug("Alice check", "allSent", allSent, "allReceived", allReceived, "allClosed", allClosed, "pendingAcks", connAlice.rcv.hasPendingAcks(), "activeStreams", listenerAlice.HasActiveStreams())
			if allSent && allReceived && allClosed && !connAlice.rcv.hasPendingAcks() && !listenerAlice.HasActiveStreams() {
				slog.Debug("Alice exiting", "allSent", allSent, "allReceived", allReceived, "allClosed", allClosed, "pendingAcks", connAlice.rcv.hasPendingAcks())
				cancelAlice()
			}
			return nil
		})
	}()

	<-aliceDone
	<-bobDone

	// Verify Alice received all responses
	for i := 0; i < numStreams; i++ {
		assert.Equal(t, dataSize, len(aliceReceived[uint32(i)]),
			"Alice should receive full response on stream %d", i)
	}

	// Verify Bob received all data
	for i := 0; i < numStreams; i++ {
		assert.Equal(t, dataSize, bobReceived[uint32(i)],
			"Bob should receive all data on stream %d", i)
	}
}
