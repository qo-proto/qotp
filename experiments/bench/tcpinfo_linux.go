//go:build linux

package main

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// setCongestion makes a socket use a congestion control of the kernel. It fails
// if the kernel does not have it loaded (cat /proc/sys/net/ipv4/tcp_available_congestion_control).
func setCongestion(name string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, name)
		}); err != nil {
			return err
		}
		return serr
	}
}

// tcpBytesAcked reads tcpi_bytes_acked from the kernel: bytes the peer has
// acknowledged — true wire delivery, the TCP analogue of qotp's
// BytesDelivered. Returns false if the socket info is unavailable (e.g.,
// connection already closed).
func tcpBytesAcked(conn *net.TCPConn) (uint64, bool) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, false
	}
	var info *unix.TCPInfo
	var serr error
	if err := raw.Control(func(fd uintptr) {
		info, serr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); err != nil || serr != nil || info == nil {
		return 0, false
	}
	return info.Bytes_acked, true
}
