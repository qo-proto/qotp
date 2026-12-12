//go:build linux

package qotp

import (
	"net"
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
	c := NewUDPNetworkConn(udp)
	buf := make([]byte, 100)

	const wait = 200 * 1000
	var total uint64
	for range 20 {
		_, _, _, elapsed, err := c.ReadFromUDPAddrPort(buf, wait, uint64(time.Now().UnixNano()))
		assert.True(t, isTimeout(err))
		assert.GreaterOrEqual(t, elapsed, uint64(wait))
		total += elapsed
	}
	assert.Less(t, total/20, uint64(600*1000), "0.2ms asked for, 0.25ms expected; the runtime's 1ms would give 1.1ms")

	// A longer wait: the runtime has all but the last millisecond
	_, _, _, elapsed, err := c.ReadFromUDPAddrPort(buf, 5*msNano, uint64(time.Now().UnixNano()))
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
	n, addr, _, elapsed, err := c.ReadFromUDPAddrPort(buf, wait, uint64(time.Now().UnixNano()))
	assert.NoError(t, err)
	assert.Equal(t, "one", string(buf[:n]))
	assert.Equal(t, peer.LocalAddr().(*net.UDPAddr).AddrPort(), addr)
	assert.Less(t, elapsed, uint64(wait))

	go func() {
		for start := time.Now(); time.Since(start) < 300*time.Microsecond; { // a sleep would take 1ms
		}
		peer.Write([]byte("two"))
	}()
	n, _, _, elapsed, err = c.ReadFromUDPAddrPort(buf, msNano, uint64(time.Now().UnixNano()))
	assert.NoError(t, err)
	assert.Equal(t, "two", string(buf[:n]))
	assert.Less(t, elapsed, uint64(msNano))

	// TimeoutReadNow still ends a long wait
	go func() {
		time.Sleep(5 * time.Millisecond)
		c.TimeoutReadNow()
	}()
	_, _, _, elapsed, err = c.ReadFromUDPAddrPort(buf, 500*msNano, uint64(time.Now().UnixNano()))
	assert.True(t, isTimeout(err))
	assert.Less(t, elapsed, uint64(100*msNano))
}
