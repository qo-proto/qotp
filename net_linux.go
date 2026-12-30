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
			now := Now()
			if now >= deadline {
				return true
			}
			fds := [1]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			ts := unix.NsecToTimespec(int64(deadline - now))
			unix.Ppoll(fds[:], &ts, nil) // whatever it says, the read is tried again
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

// pathMTU is the IP packet size that the kernel takes for the path to a peer,
// 0 if it cannot tell: the interface's MTU, or less once a router has
// reported a smaller link. Only a connected socket can be asked, and ours is
// not, so one is connected for the question; that sends nothing.
func pathMTU(remoteAddr netip.AddrPort, localAddr netip.Addr) int {
	var from *net.UDPAddr
	if localAddr.IsValid() {
		from = net.UDPAddrFromAddrPort(netip.AddrPortFrom(localAddr, 0))
	}
	conn, err := net.DialUDP("udp", from, net.UDPAddrFromAddrPort(remoteAddr))
	if err != nil {
		return 0
	}
	defer conn.Close()
	rc, err := conn.SyscallConn()
	if err != nil {
		return 0
	}
	level, opt := unix.IPPROTO_IPV6, unix.IPV6_MTU
	if remoteAddr.Addr().Unmap().Is4() {
		level, opt = unix.IPPROTO_IP, unix.IP_MTU
	}
	mtu := 0
	if err := rc.Control(func(fd uintptr) { mtu, err = unix.GetsockoptInt(int(fd), level, opt) }); err != nil {
		return 0
	}
	if err != nil {
		return 0
	}
	return mtu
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

// Don't Fragment, and destination-address reporting (see net_unix.go)
var (
	dfV4      = [3]int{unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO}
	dfV6      = [3]int{unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO}
	pktInfoV4 = [3]int{unix.IPPROTO_IP, unix.IP_PKTINFO, 1}
)
