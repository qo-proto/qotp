//go:build windows

package qotp

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// IP_DONTFRAGMENT (14) controls the DF bit, the same code point for IPv4 and
// IPv6; x/sys/windows does not define it. The pktinfo options both enable
// reporting and tag the control message.
var (
	dfV4      = [3]int{windows.IPPROTO_IP, 14, 1}
	dfV6      = [3]int{windows.IPPROTO_IPV6, 14, 1}
	pktInfoV4 = [3]int{windows.IPPROTO_IP, windows.IP_PKTINFO, 1}
	pktInfoV6 = [3]int{windows.IPPROTO_IPV6, windows.IPV6_PKTINFO, 1}
)

// errMsgSize is a packet the socket refuses as too big (see tooBigError)
const errMsgSize = windows.WSAEMSGSIZE

func setsockoptInt(fd uintptr, level, opt, value int) error {
	return windows.SetsockoptInt(windows.Handle(fd), level, opt, value)
}

// =============================================================================
// Destination-address reporting (IP_PKTINFO)
//
// Same idea as net_unix.go. WSA control messages have the POSIX layout but are
// aligned to the pointer size, and x/sys/windows offers no helpers for them,
// so the three CMSG macros are spelled out here.
// =============================================================================

const cmsgAlignTo = int(unsafe.Sizeof(uintptr(0)))

func cmsgAlign(n int) int { return (n + cmsgAlignTo - 1) &^ (cmsgAlignTo - 1) }

var cmsgHdrLen = cmsgAlign(int(unsafe.Sizeof(windows.WSACMSGHDR{})))

func cmsgLen(dataLen int) int   { return cmsgHdrLen + dataLen }
func cmsgSpace(dataLen int) int { return cmsgHdrLen + cmsgAlign(dataLen) }

const (
	sizeofInPktinfo  = int(unsafe.Sizeof(windows.IN_PKTINFO{}))
	sizeofIn6Pktinfo = int(unsafe.Sizeof(windows.IN6_PKTINFO{}))
)

// Room for one IPv6 pktinfo control message, which is the larger of the two.
var pktInfoOobSize = cmsgSpace(sizeofIn6Pktinfo)

// parseLocalAddr pulls the datagram's destination address out of the control
// messages. Returns the zero Addr if it is not there, which leaves the reply's
// source to the stack.
func parseLocalAddr(oob []byte) netip.Addr {
	for len(oob) >= cmsgHdrLen {
		h := (*windows.WSACMSGHDR)(unsafe.Pointer(&oob[0]))
		n := int(h.Len)
		if n < cmsgHdrLen || n > len(oob) {
			break
		}
		data := oob[cmsgHdrLen:n]
		switch {
		case h.Level == windows.IPPROTO_IP && h.Type == windows.IP_PKTINFO && len(data) >= sizeofInPktinfo:
			pi := (*windows.IN_PKTINFO)(unsafe.Pointer(&data[0]))
			return netip.AddrFrom4(pi.Addr)
		case h.Level == windows.IPPROTO_IPV6 && h.Type == windows.IPV6_PKTINFO && len(data) >= sizeofIn6Pktinfo:
			pi := (*windows.IN6_PKTINFO)(unsafe.Pointer(&data[0]))
			return netip.AddrFrom16(pi.Addr).Unmap()
		}
		next := cmsgAlign(n)
		if next > len(oob) {
			break
		}
		oob = oob[next:]
	}
	return netip.Addr{}
}

// srcControlMessage builds the control message that pins a reply's source
// address. Returns nil for the zero Addr, leaving the choice to the stack. An
// interface index of zero lets the routing table pick the interface.
func srcControlMessage(src netip.Addr) []byte {
	src = src.Unmap()
	switch {
	case !src.IsValid():
		return nil

	case src.Is4():
		b := make([]byte, cmsgSpace(sizeofInPktinfo))
		h := (*windows.WSACMSGHDR)(unsafe.Pointer(&b[0]))
		h.Len, h.Level, h.Type = uintptr(cmsgLen(sizeofInPktinfo)), windows.IPPROTO_IP, windows.IP_PKTINFO
		pi := (*windows.IN_PKTINFO)(unsafe.Pointer(&b[cmsgHdrLen]))
		pi.Addr = src.As4()
		return b

	default:
		b := make([]byte, cmsgSpace(sizeofIn6Pktinfo))
		h := (*windows.WSACMSGHDR)(unsafe.Pointer(&b[0]))
		h.Len, h.Level, h.Type = uintptr(cmsgLen(sizeofIn6Pktinfo)), windows.IPPROTO_IPV6, windows.IPV6_PKTINFO
		pi := (*windows.IN6_PKTINFO)(unsafe.Pointer(&b[cmsgHdrLen]))
		pi.Addr = src.As16()
		return b
	}
}
