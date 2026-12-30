//go:build !linux

package qotp

import "net/netip"

// The runtime's poller ends a wait on time here (kevent takes nanoseconds on
// Darwin, a high-resolution timer wakes the poller on Windows): see
// net_linux.go
const preciseWait = false

// pathMTU is not known here: see net_linux.go
func pathMTU(netip.AddrPort, netip.Addr) int { return 0 }

func (c *udpNetworkConn) readPrecise(p []byte, timeoutNano, nowNano uint64) (int, netip.AddrPort, netip.Addr, uint64, error) {
	return c.readUntil(p, timeoutNano, nowNano)
}
