package qotp

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

// =============================================================================
// DIAL STRING TESTS
// =============================================================================

func TestDialString_InvalidAddress(t *testing.T) {
	l, err := Listen(WithSeed(seed1))
	assert.NoError(t, err)
	defer l.Close()

	_, err = l.Dial("not-valid-address")
	assert.Error(t, err)
}

func TestDialString_MissingPort(t *testing.T) {
	l, err := Listen(WithSeed(seed1))
	assert.NoError(t, err)
	defer l.Close()

	_, err = l.Dial("127.0.0.1")
	assert.Error(t, err)
}

func TestDialString_InvalidPort(t *testing.T) {
	l, err := Listen(WithSeed(seed1))
	assert.NoError(t, err)
	defer l.Close()

	_, err = l.Dial("127.0.0.1:99999")
	assert.Error(t, err)
}

func TestDialString_EmptyAddress(t *testing.T) {
	l, err := Listen(WithSeed(seed1))
	assert.NoError(t, err)
	defer l.Close()

	_, err = l.Dial("")
	assert.Error(t, err)
}

func TestDialString_ValidIPv4(t *testing.T) {
	l, err := Listen(WithSeed(seed1))
	assert.NoError(t, err)
	defer l.Close()

	conn, err := l.Dial("127.0.0.1:9000")
	assert.NoError(t, err)
	assert.NotNil(t, conn)
	assert.True(t, conn.initiator)
}

func TestDialString_ValidIPv6(t *testing.T) {
	l, err := Listen(WithSeed(seed1))
	assert.NoError(t, err)
	defer l.Close()

	conn, err := l.Dial("[::1]:9000")
	assert.NoError(t, err)
	assert.NotNil(t, conn)
	assert.True(t, conn.remoteAddr.Addr().Is6())
}

// =============================================================================
// DIAL WITH NETIP.ADDRPORT TESTS
// =============================================================================

func TestDial_ValidAddrPort(t *testing.T) {
	l, err := Listen(WithSeed(seed1))
	assert.NoError(t, err)
	defer l.Close()

	conn, err := l.Dial("127.0.0.1:9000")
	assert.NoError(t, err)
	assert.NotNil(t, conn)
	assert.Equal(t, netip.MustParseAddrPort("127.0.0.1:9000"), conn.remoteAddr)
}

func TestDial_ZeroPort(t *testing.T) {
	l, err := Listen(WithSeed(seed1))
	assert.NoError(t, err)
	defer l.Close()

	conn, err := l.Dial("127.0.0.1:0")
	assert.NoError(t, err)
	assert.NotNil(t, conn)
}

func TestDial_MaxPort(t *testing.T) {
	l, err := Listen(WithSeed(seed1))
	assert.NoError(t, err)
	defer l.Close()

	conn, err := l.Dial("127.0.0.1:65535")
	assert.NoError(t, err)
	assert.NotNil(t, conn)
}

func TestDial_AddsToConnMap(t *testing.T) {
	l, err := Listen(WithSeed(seed1))
	assert.NoError(t, err)
	defer l.Close()

	assert.Equal(t, 0, l.connMap.size())

	_, err = l.Dial("127.0.0.1:9000")
	assert.NoError(t, err)
	assert.Equal(t, 1, l.connMap.size())

	_, err = l.Dial("127.0.0.1:9001")
	assert.NoError(t, err)
	assert.Equal(t, 2, l.connMap.size())
}

// =============================================================================
// DIAL STATE TESTS
// =============================================================================

func TestDial_SetsCorrectState(t *testing.T) {
	l, err := Listen(WithSeed(seed1))
	assert.NoError(t, err)
	defer l.Close()

	conn, err := l.Dial("127.0.0.1:9000")
	assert.NoError(t, err)

	assert.True(t, conn.initiator)
	assert.Equal(t, phaseInit, conn.phase)
	assert.NotNil(t, conn.hs.prvKeyEp, "dial should generate ephemeral key")
	assert.Equal(t, conn.hs.prvKeyEp.EncapsulationKey().Bytes(), conn.hs.pubKeyEp)
	assert.Equal(t, binary.LittleEndian.Uint64(conn.hs.pubKeyEp), conn.connId, "the connId is the start of the ephemeral key")
	assert.Nil(t, conn.hs.partIdRcv, "the peer's identity key is not known yet")
	assert.Nil(t, conn.hs.wantIdRcv, "any identity key is accepted")
	assert.False(t, conn.hs.complete())
	_, proven := conn.PeerPubKeyHash()
	assert.False(t, proven)
	assert.NotNil(t, conn.snd, "dial should create send buffer")
	assert.NotNil(t, conn.rcv, "dial should create receive buffer")
	assert.NotNil(t, conn.streams, "dial should create streams map")
	assert.Equal(t, l, conn.listener, "connection should reference listener")
}

func TestDialWithHash_SetsCorrectState(t *testing.T) {
	l, err := Listen(WithSeed(seed1))
	assert.NoError(t, err)
	defer l.Close()
	lBob, err := Listen(WithSeed(seed2))
	assert.NoError(t, err)
	defer lBob.Close()

	conn, err := l.DialWithHash("127.0.0.1:9000", lBob.PubKeyHash())
	assert.NoError(t, err)

	hash := idBob
	assert.Equal(t, hash, lBob.PubKeyHash())
	assert.Equal(t, hash[:], conn.hs.wantIdRcv, "the peer's key must have this hash")
	assert.Nil(t, conn.hs.partIdRcv, "and is still to be asked for")
}

func TestDial_GeneratesUniqueConnId(t *testing.T) {
	l, err := Listen(WithSeed(seed1))
	assert.NoError(t, err)
	defer l.Close()

	conn1, err := l.Dial("127.0.0.1:9000")
	assert.NoError(t, err)

	conn2, err := l.Dial("127.0.0.1:9001")
	assert.NoError(t, err)

	assert.NotEqual(t, conn1.connId, conn2.connId, "each dial should generate unique connId")
}
