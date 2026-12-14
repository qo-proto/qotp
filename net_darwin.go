//go:build darwin

package qotp

import (
	"golang.org/x/sys/unix"
)

// Don't Fragment, and destination-address reporting (see net_unix.go).
// Darwin separates the "report it" option from the control-message type;
// Linux uses one value.
var (
	dfV4      = [3]int{unix.IPPROTO_IP, unix.IP_DONTFRAG, 1}
	dfV6      = [3]int{unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1}
	pktInfoV4 = [3]int{unix.IPPROTO_IP, unix.IP_RECVPKTINFO, 1}
)
