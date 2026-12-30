package qotp

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"time"
)

// NetworkConn abstracts the UDP socket so tests can inject a mock.
//
// Time is the caller's: nowNano is its stamp, and a read returns elapsedNano
// measured from that stamp, so the arrival time is nowNano+elapsedNano.
// Measuring from any later point would date arrivals early and shorten RTT
// samples. The stamps are those of Now.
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

// clockStart anchors Now
var clockStart = time.Now()

// Now is the clock of this package, in nanoseconds: what Listen and Flush
// take as nowNano. It starts at the wall clock's time and then runs on the
// monotonic clock, so setting the system's clock (NTP, a resumed VM) neither
// holds back what is due nor lets a connection time out.
// time.Now().UnixNano() is the wall clock alone: do not mix the two.
func Now() uint64 {
	return uint64(clockStart.UnixNano()) + uint64(time.Since(clockStart))
}

// timeOf is the moment that Now gave as nano. It keeps the monotonic
// reading, which time.Unix has not, so a deadline does not move with the
// system's clock either.
func timeOf(nano uint64) time.Time {
	return clockStart.Add(time.Duration(int64(nano) - clockStart.UnixNano()))
}

type udpNetworkConn struct {
	conn *net.UDPConn
	// Scratch buffer for the destination-address control message; nil when
	// the platform cannot report it or the socket is bound to one address
	oob []byte
	// TimeoutReadNow was called and no read has ended since. Its deadline
	// alone is not enough: a read that is about to begin sets its own over it.
	wake atomic.Bool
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

// readUntil is a read with the runtime's deadline. A wake-up that came since
// the last read ends it at once: the caller has decided how long to wait
// without knowing of what it is woken for. The flag is looked at after the
// deadline is set, so a later wake-up moves that deadline; and it is taken
// back after the read, as the caller then looks for work anyway.
func (c *udpNetworkConn) readUntil(p []byte, timeoutNano, nowNano uint64) (int, netip.AddrPort, netip.Addr, uint64, error) {
	if err := c.conn.SetReadDeadline(timeOf(nowNano + timeoutNano)); err != nil {
		return 0, netip.AddrPort{}, netip.Addr{}, 0, err
	}
	defer c.wake.Store(false)
	if c.wake.Load() {
		return 0, netip.AddrPort{}, netip.Addr{}, sinceNano(nowNano), os.ErrDeadlineExceeded
	}

	if c.oob == nil {
		n, addr, err := c.conn.ReadFromUDPAddrPort(p)
		return n, addr, netip.Addr{}, sinceNano(nowNano), err
	}
	n, oobn, _, addr, err := c.conn.ReadMsgUDPAddrPort(p, c.oob)
	return n, addr, parseLocalAddr(c.oob[:oobn]), sinceNano(nowNano), err
}

// sinceNano clamps at zero: a stamp ahead of Now, from another clock, must
// not wrap it
func sinceNano(nowNano uint64) uint64 {
	if n := Now(); n > nowNano {
		return n - nowNano
	}
	return 0
}

// TimeoutReadNow ends a pending read, or the next one if none is pending
func (c *udpNetworkConn) TimeoutReadNow() error {
	c.wake.Store(true) // before the deadline: see readUntil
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
	if errors.Is(err, errMsgSize) {
		return &tooBigError{maxPU: smallerMaxPU(pathMTU(remoteAddr, localAddr), remoteAddr, len(b)), err: err}
	}
	if err != nil {
		return err
	}
	if n != len(b) {
		return errors.New("short write")
	}
	return nil
}

// tooBigError is a packet that the socket refused: it is larger than the
// interface it would leave by takes, or than a router has said the path does.
// The error of the system does not say by how much; maxPU is the largest UDP
// payload that fits, 0 if the system cannot tell.
type tooBigError struct {
	maxPU int
	err   error
}

func (e *tooBigError) Error() string {
	return fmt.Sprintf("%v (largest payload the path takes: %d, 0 = unknown)", e.err, e.maxPU)
}

func (e *tooBigError) Unwrap() error { return e.err }

// smallerMaxPU is the UDP payload that fits a path MTU, 0 for one that is
// unknown or, as a route may have changed since, does not explain why size
// bytes were refused
func smallerMaxPU(mtu int, remoteAddr netip.AddrPort, size int) int {
	maxPU := mtu - ipOverhead
	if remoteAddr.Addr().Unmap().Is4() {
		maxPU = mtu - ipv4Overhead
	}
	if maxPU <= 0 || maxPU >= size {
		return 0
	}
	return maxPU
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
		slog.Info("setting DF", "ipv4", errV4 == nil, "ipv6", errV6 == nil)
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
