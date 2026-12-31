//go:build !linux

package main

import (
	"errors"
	"net"
	"syscall"
)

// setCongestion is Linux only
func setCongestion(name string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, _ syscall.RawConn) error {
		return errors.New("choosing the congestion control " + name + " needs Linux")
	}
}

// tcpBytesAcked is unavailable off Linux; callers fall back to the
// write-side counter (kernel-buffer skew).
func tcpBytesAcked(conn *net.TCPConn) (uint64, bool) {
	return 0, false
}
