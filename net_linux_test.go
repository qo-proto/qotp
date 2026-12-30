//go:build linux

package qotp

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// A wait of less than a millisecond ends on time: the runtime alone would
// round it up to 1ms (see preciseWait)
func TestNet_ReadWaitsLessThanAMillisecond(t *testing.T) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	assert.NoError(t, err)
	defer udp.Close()
	c := newUDPNetworkConn(udp)
	buf := make([]byte, 100)

	const wait = 200 * 1000
	var total uint64
	for range 20 {
		_, _, _, elapsed, err := c.ReadFromUDPAddrPort(buf, wait, Now())
		assert.True(t, isTimeout(err))
		assert.GreaterOrEqual(t, elapsed, uint64(wait))
		total += elapsed
	}
	assert.Less(t, total/20, uint64(600*1000), "0.2ms asked for, 0.25ms expected; the runtime's 1ms would give 1.1ms")

	// A longer wait: the runtime has all but the last millisecond
	_, _, _, elapsed, err := c.ReadFromUDPAddrPort(buf, 5*msNano, Now())
	assert.True(t, isTimeout(err))
	assert.GreaterOrEqual(t, elapsed, uint64(5*msNano))
	assert.Less(t, elapsed, uint64(6*msNano))

	// A packet that is there is read without waiting, one that arrives ends the wait
	peer, err := net.DialUDP("udp", nil, udp.LocalAddr().(*net.UDPAddr))
	assert.NoError(t, err)
	defer peer.Close()
	_, err = peer.Write([]byte("one"))
	assert.NoError(t, err)
	time.Sleep(10 * time.Millisecond)
	n, addr, _, elapsed, err := c.ReadFromUDPAddrPort(buf, wait, Now())
	assert.NoError(t, err)
	assert.Equal(t, "one", string(buf[:n]))
	assert.Equal(t, peer.LocalAddr().(*net.UDPAddr).AddrPort(), addr)
	assert.Less(t, elapsed, uint64(wait))

	go func() {
		for start := time.Now(); time.Since(start) < 300*time.Microsecond; { // a sleep would take 1ms
		}
		peer.Write([]byte("two"))
	}()
	n, _, _, elapsed, err = c.ReadFromUDPAddrPort(buf, msNano, Now())
	assert.NoError(t, err)
	assert.Equal(t, "two", string(buf[:n]))
	assert.Less(t, elapsed, uint64(msNano))

	// TimeoutReadNow still ends a long wait
	go func() {
		time.Sleep(5 * time.Millisecond)
		c.TimeoutReadNow()
	}()
	_, _, _, elapsed, err = c.ReadFromUDPAddrPort(buf, 500*msNano, Now())
	assert.True(t, isTimeout(err))
	assert.Less(t, elapsed, uint64(100*msNano))
}

// The kernel says what the path takes: for loopback, the interface's MTU
func TestPathMTU(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	assert.NoError(t, err)
	mtu4 := min(lo.MTU, 65535) // the most an IPv4 packet has
	assert.Equal(t, mtu4, pathMTU(netip.MustParseAddrPort("127.0.0.1:9"), netip.Addr{}))
	assert.Equal(t, mtu4, pathMTU(netip.MustParseAddrPort("[::ffff:127.0.0.1]:9"), netip.MustParseAddr("127.0.0.1")))
	assert.Equal(t, 0, pathMTU(netip.MustParseAddrPort("127.0.0.1:9"), netip.MustParseAddr("192.0.2.1")), "not our address: no answer")
	if c, err := net.ListenPacket("udp6", "[::1]:0"); err == nil {
		c.Close()
		assert.Equal(t, lo.MTU, pathMTU(netip.MustParseAddrPort("[::1]:9"), netip.Addr{}))
	}
}
