package qotp

import (
	"crypto/mlkem"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
)

// Dial opens a connection to addr ("host:port") and accepts whatever
// identity key the peer presents: nothing ties the key to the peer that was
// meant. Conn.PeerPubKeyHash tells afterwards who answered.
func (l *Listener) Dial(addr string) (*Conn, error) {
	remoteAddr, err := resolve(addr)
	if err != nil {
		return nil, err
	}
	return l.dial(remoteAddr, nil)
}

// DialWithHash is Dial for a peer whose ID is known, from DNS for instance
// (see Listener.PubKeyHash): the connection is made only with the peer whose
// identity key has this hash
func (l *Listener) DialWithHash(addr string, pubKeyHash [hashSize]byte) (*Conn, error) {
	remoteAddr, err := resolve(addr)
	if err != nil {
		return nil, err
	}
	return l.dial(remoteAddr, pubKeyHash[:])
}

func resolve(addr string) (netip.AddrPort, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return netip.AddrPort{}, err
	}
	ap := udpAddr.AddrPort()
	if !ap.IsValid() {
		return netip.AddrPort{}, errors.New("invalid address: " + addr)
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}

// dial creates the connection with a new ephemeral key, whose first 8 bytes
// are the connId. Nothing is sent before the first Flush.
func (l *Listener) dial(remoteAddr netip.AddrPort, wantIdRcv []byte) (*Conn, error) {
	prvKeyEp, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	hs := &handshake{
		prvKeyEp:  prvKeyEp,
		pubKeyEp:  prvKeyEp.EncapsulationKey().Bytes(),
		wantIdRcv: wantIdRcv,
	}
	return l.newConn(binary.LittleEndian.Uint64(hs.pubKeyEp), remoteAddr, true, hs)
}
