//go:build linux

package qotp

import (
	"net"
	"net/netip"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// A goroutine blocked in a read waits in the runtime's poller, and on Linux
// that is epoll_wait, whose timeout is in milliseconds: the runtime rounds a
// wait of less than 1ms up to 1ms (runtime/netpoll_epoll.go). A sender that
// sleeps until its next send slot then sends a millisecond's worth of
// packets at once, 8 at 100 Mbit/s. ppoll takes nanoseconds and is on time
// to within the kernel's timer slack, 50us by default.
const preciseWait = true

// readPrecise reads a packet that is there, or waits for one in ppoll until
// the deadline. For waits of up to 2ms: it blocks a thread, and
// TimeoutReadNow does not end it.
func (c *udpNetworkConn) readPrecise(p []byte, timeoutNano, nowNano uint64) (int, netip.AddrPort, netip.Addr, uint64, error) {
	rc, err := c.conn.SyscallConn()
	if err != nil {
		return 0, netip.AddrPort{}, netip.Addr{}, 0, err
	}
	// The runtime's deadline may have passed, and it would refuse the read
	if err := c.conn.SetReadDeadline(time.Time{}); err != nil {
		return 0, netip.AddrPort{}, netip.Addr{}, 0, err
	}

	deadline := nowNano + timeoutNano
	var n, oobn int
	var from unix.Sockaddr
	var rerr error
	if err := rc.Read(func(fd uintptr) bool {
		for {
			n, oobn, _, from, rerr = unix.Recvmsg(int(fd), p, c.oob, unix.MSG_DONTWAIT)
			if rerr != unix.EAGAIN && rerr != unix.EINTR {
				return true
			}
			now := uint64(time.Now().UnixNano())
			if now >= deadline {
				return true
			}
			c.pollFd[0] = unix.PollFd{Fd: int32(fd), Events: unix.POLLIN}
			ts := unix.NsecToTimespec(int64(deadline - now))
			unix.Ppoll(c.pollFd[:], &ts, nil) // whatever it says, the read is tried again
		}
	}); err != nil {
		return 0, netip.AddrPort{}, netip.Addr{}, sinceNano(nowNano), err
	}
	if rerr == unix.EAGAIN || rerr == unix.EINTR {
		return 0, netip.AddrPort{}, netip.Addr{}, sinceNano(nowNano), os.ErrDeadlineExceeded
	}
	if rerr != nil {
		return 0, netip.AddrPort{}, netip.Addr{}, sinceNano(nowNano), rerr
	}

	var addr netip.AddrPort
	switch sa := from.(type) {
	case *unix.SockaddrInet4:
		addr = netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), uint16(sa.Port))
	case *unix.SockaddrInet6:
		addr = netip.AddrPortFrom(netip.AddrFrom16(sa.Addr).WithZone(zoneName(sa.ZoneId)), uint16(sa.Port))
	}
	var local netip.Addr
	if c.oob != nil {
		local = parseLocalAddr(c.oob[:oobn])
	}
	return n, addr, local, sinceNano(nowNano), nil
}

// zoneName is the scope of a link-local IPv6 address as netip names it
func zoneName(id uint32) string {
	if id == 0 {
		return ""
	}
	if ifi, err := net.InterfaceByIndex(int(id)); err == nil {
		return ifi.Name
	}
	return ""
}

// Turns on destination-address reporting (see net_unix.go).
const ipv4RecvPktInfo = unix.IP_PKTINFO

// based on: https://github.com/quic-go/quic-go/blob/d540f545b0b70217220eb0fbd5278ece436a7a20/sys_conn_df_linux.go#L15
func setDontFragment(conn *net.UDPConn) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}

	var errDFIPv4, errDFIPv6 error
	if err := rawConn.Control(func(fd uintptr) {
		errDFIPv4 = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
		errDFIPv6 = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO)
	}); err != nil {
		return err
	}

	logDFResult(errDFIPv4, errDFIPv6)
	return nil
}

type pollFd = unix.PollFd
