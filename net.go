package qotp

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"time"
)

// NetworkConn abstracts the UDP socket so tests can inject a mock.
//
// Time is the caller's: nowNano is its stamp, and a read returns elapsedNano
// measured from that stamp, so the arrival time is nowNano+elapsedNano.
// Measuring from any later point would date arrivals early and shorten RTT
// samples.
//
// localAddr is the address the peer sent to. A wildcard-bound socket on a
// multi-homed host would otherwise reply from whatever source the kernel
// picks, which a stateful firewall on the peer's side drops. The zero Addr
// leaves the choice to the kernel.
type NetworkConn interface {
	ReadFromUDPAddrPort(p []byte, timeoutNano uint64, nowNano uint64) (n int, remoteAddr netip.AddrPort, localAddr netip.Addr, elapsedNano uint64, err error)
	WriteToUDPAddrPort(p []byte, remoteAddr netip.AddrPort, localAddr netip.Addr, nowNano uint64) error
	TimeoutReadNow() error
	Close() error
	LocalAddrString() string
}

type udpNetworkConn struct {
	conn *net.UDPConn
	// Scratch buffer for the destination-address control message; nil when
	// the platform cannot report it or the socket is bound to one address
	oob []byte
}

func NewUDPNetworkConn(conn *net.UDPConn) NetworkConn {
	c := &udpNetworkConn{conn: conn}
	if a, ok := conn.LocalAddr().(*net.UDPAddr); ok && (a.IP == nil || a.IP.IsUnspecified()) {
		if err := enablePktInfo(conn); err == nil {
			c.oob = make([]byte, pktInfoOobSize)
		} else {
			slog.Info("cannot track the local address of inbound packets; "+
				"replies may use the wrong source on a multi-homed host", "err", err)
		}
	}
	return c
}

func (c *udpNetworkConn) ReadFromUDPAddrPort(p []byte, timeoutNano, nowNano uint64) (int, netip.AddrPort, netip.Addr, uint64, error) {
	if !preciseWait {
		return c.readUntil(p, timeoutNano, nowNano)
	}
	// The wait is how the sender paces: it sleeps until the next send slot.
	// Where the runtime cannot end a wait on time (see preciseWait), it has
	// the wait up to the last millisecond, which it ends early, and the
	// platform's own wait has the rest. A wait the runtime ended before
	// that was cut short by TimeoutReadNow.
	if timeoutNano >= 2*msNano {
		n, addr, local, elapsed, err := c.readUntil(p, timeoutNano-msNano, nowNano)
		if err == nil || !isTimeout(err) || elapsed < timeoutNano-msNano {
			return n, addr, local, elapsed, err
		}
	}
	return c.readPrecise(p, timeoutNano, nowNano)
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// readUntil is a read with the runtime's deadline
func (c *udpNetworkConn) readUntil(p []byte, timeoutNano, nowNano uint64) (int, netip.AddrPort, netip.Addr, uint64, error) {
	deadline := time.Unix(0, int64(nowNano+timeoutNano))
	if err := c.conn.SetReadDeadline(deadline); err != nil {
		return 0, netip.AddrPort{}, netip.Addr{}, 0, err
	}

	if c.oob == nil {
		n, addr, err := c.conn.ReadFromUDPAddrPort(p)
		return n, addr, netip.Addr{}, sinceNano(nowNano), err
	}
	n, oobn, _, addr, err := c.conn.ReadMsgUDPAddrPort(p, c.oob)
	return n, addr, parseLocalAddr(c.oob[:oobn]), sinceNano(nowNano), err
}

// sinceNano clamps at zero so a clock stepped backwards cannot wrap it
func sinceNano(nowNano uint64) uint64 {
	if n := uint64(time.Now().UnixNano()); n > nowNano {
		return n - nowNano
	}
	return 0
}

// TimeoutReadNow unblocks a pending read
func (c *udpNetworkConn) TimeoutReadNow() error {
	return c.conn.SetReadDeadline(time.Unix(0, 1))
}

func (c *udpNetworkConn) WriteToUDPAddrPort(b []byte, remoteAddr netip.AddrPort, localAddr netip.Addr, _ uint64) error {
	var n int
	var err error
	if oob := srcControlMessage(localAddr); oob != nil {
		n, _, err = c.conn.WriteMsgUDPAddrPort(b, oob, remoteAddr)
	} else {
		n, err = c.conn.WriteToUDPAddrPort(b, remoteAddr)
	}
	if err != nil {
		return err
	}
	if n != len(b) {
		return errors.New("short write")
	}
	return nil
}

func (c *udpNetworkConn) Close() error {
	return c.conn.Close()
}

func (c *udpNetworkConn) LocalAddrString() string {
	return c.conn.LocalAddr().String()
}

func getInterfaceMTU(conn *net.UDPConn) int {
	localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return 1500
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return 1500
	}

	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok && ipnet.IP.Equal(localAddr.IP) {
				return iface.MTU
			}
		}
	}
	return 1500
}

func logDFResult(errIPv4, errIPv6 error) {
	switch {
	case errIPv4 == nil && errIPv6 == nil:
		slog.Info("setting DF for IPv4 and IPv6")
	case errIPv4 == nil && errIPv6 != nil:
		slog.Info("setting DF for IPv4 only")
	case errIPv4 != nil && errIPv6 == nil:
		slog.Info("setting DF for IPv6 only")
	case errIPv4 != nil && errIPv6 != nil:
		slog.Error("setting DF failed for both IPv4 and IPv6")
	}
}

// setBoth sets a socket option for IPv4 and for IPv6, each {level, option,
// value}. A socket of one family rejects the other's option, so the two
// results are separate; err is a failure to reach the socket at all.
func setBoth(conn *net.UDPConn, v4, v6 [3]int) (errV4, errV6, err error) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return nil, nil, err
	}
	err = rawConn.Control(func(fd uintptr) {
		errV4 = setsockoptInt(fd, v4[0], v4[1], v4[2])
		errV6 = setsockoptInt(fd, v6[0], v6[1], v6[2])
	})
	return errV4, errV6, err
}

func setDontFragment(conn *net.UDPConn) error {
	errV4, errV6, err := setBoth(conn, dfV4, dfV6)
	if err == nil {
		logDFResult(errV4, errV6)
	}
	return err
}

// enablePktInfo asks the kernel to report, with every datagram, the address it
// was actually sent to. Without it a wildcard-bound socket cannot know which
// of the host's addresses a peer used. One family working is enough.
func enablePktInfo(conn *net.UDPConn) error {
	errV4, errV6, err := setBoth(conn, pktInfoV4, pktInfoV6)
	if err == nil && errV4 != nil && errV6 != nil {
		return errV4
	}
	return err
}
