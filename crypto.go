package qotp

import (
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
)

type cryptoMsgType int8

// The handshake messages are named for what they carry: a public key (Key),
// the ciphertext made from one (Ct), or a request for a key (Req), and for
// the key pair it belongs to: the dialing peer's ephemeral key (Ep), its
// identity key (IdSnd), or the dialed peer's identity key (IdRcv). A key
// travels alone; a ciphertext travels with the hash of its sender's signing
// key (hashSig, see idOf), which is how each side learns the other's.
const (
	initKeyEp    cryptoMsgType = iota // Snd -> Rcv, [pubKeyEp], padded
	initKeyIdSnd                      // Snd -> Rcv, [connId, pubKeyIdSnd], padded
	initReqIdRcv                      // Snd -> Rcv, [connId], padded; or [connId, ctIdRcv, hashSigSnd] once Snd has Rcv's key
	initCtEp                          // Rcv -> Snd, [connId, ctEp]
	initCtIdSnd                       // Rcv -> Snd, [connId, ctIdSnd, hashSigRcv]
	initKeyIdRcv                      // Rcv -> Snd, [connId, pubKeyIdRcv]
	initCtIdRcv                       // Snd -> Rcv, [connId, ctIdRcv, hashSigSnd], then sealed like data
	data
)

const (
	cryptoVersion = 0
	macSize       = 16 // Poly1305 tag size
	snSize        = 6  // 48-bit sequence number

	// X-Wing: an ML-KEM-768 key or ciphertext, then an X25519 key
	x25519Size = 32
	pubKeySize = mlkem.EncapsulationKeySize768 + x25519Size // 1216 bytes
	ctSize     = mlkem.CiphertextSize768 + x25519Size       // 1120 bytes
	hashSize   = 32                                         // SHA3-256: every key, and a peer's ID
	// What a Ct message for an identity key carries: the ciphertext, followed
	// by the hash of its sender's signing key. InitCtEp has the ciphertext
	// alone.
	ctValueSize = ctSize + hashSize // 1152 bytes
	// What a peer is known by: its identity key, followed by the hash of
	// its signing key (see Listener.Identity)
	identitySize = pubKeySize + hashSize // 1248 bytes
	headerSize   = 1                     // Message type + version
	connIdSize   = 8

	// Plaintext header sizes
	minDataSizeHdr = headerSize + connIdSize      // 9 bytes
	initCtSizeHdr  = minDataSizeHdr + ctValueSize // 1161 bytes, InitCtIdRcv

	footerDataSize = snSize + macSize // 22 bytes

	minPacketSize = minDataSizeHdr + footerDataSize + minProtoSize // 40 bytes

	// A sender ratchets its key when its sequence number reaches this
	snRatchet = 1 << 47
)

// =============================================================================
// Keys
//
// Three key pairs make a session, each the same way: the public key travels
// one way, a ciphertext made from it travels back, and both sides hold the
// secret inside. The ephemeral pair gives forward secrecy; each identity pair
// proves its owner, as only the owner can open the ciphertext.
//
// Every pair is X-Wing, the hybrid of ML-KEM-768 and X25519: the secret
// holds as long as either does, so neither a quantum computer nor a flaw
// found in ML-KEM alone opens it.
// =============================================================================

// xwing is the KEM of every key pair. HPKE in export-only mode is used as
// the bare KEM: the sender's enc is the ciphertext, the exported value the
// secret.
var xwing = hpke.MLKEM768X25519()

const secretLabel = "qotp0 secret"

// newIdKey is the identity key a seed gives (see WithSeed)
func newIdKey(seed [64]byte) (hpke.PrivateKey, error) {
	return xwing.NewPrivateKey(kdf("qotp0 id seed", seed[:]))
}

// kdf hashes its parts, all of fixed length, under a label
func kdf(label string, parts ...[]byte) []byte {
	h := sha3.New256()
	h.Write([]byte(label))
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// ratchet is a direction's next key. It is one-way: the new key does not
// reveal the old one.
func ratchet(key []byte) []byte {
	return kdf("qotp0 ratchet", key)
}

// part is what one key pair gives the session key: its secret, hashed over
// the public key and the value of the message that carried the ciphertext,
// with the sender's hashSig where it has one. A peer makes it the moment it
// has the three, and needs none of them afterwards.
func part(secret, pubKey, ctValue []byte) []byte {
	return kdf("qotp0 part", secret, pubKey, ctValue)
}

// sessionKey mixes the three parts, and through them everything the
// handshake put on the wire: both sides must have seen the same handshake
// to agree on it
func sessionKey(partEp, partIdSnd, partIdRcv []byte) []byte {
	return kdf("qotp0 session", partEp, partIdSnd, partIdRcv)
}

// idOf is the ID of the peer that shows this identity: a hash over its
// identity key and the hash of its signing key, so that one ID names both.
// The handshake proves that the peer holds the identity key. The signing key
// is not used here: a protocol on top signs with it, and whoever has the
// signing key and the hash of the identity key can check it against the ID
// (see PubKeyHash).
func idOf(identity []byte) [hashSize]byte {
	hashId := sha3.Sum256(identity[:pubKeySize])
	return idFrom(hashId, identity[pubKeySize:])
}

// idFrom is the ID for the hash of an identity key and the hash of a
// signing key
func idFrom(hashId [hashSize]byte, hashSig []byte) [hashSize]byte {
	return [hashSize]byte(kdf("qotp0 id", hashId[:], hashSig))
}

// PubKeyHash is the ID of the peer whose identity key has the hash
// pubKeyIdHash and whose signing key is pubKeySig. With it, anyone who is
// given the two can tell whether a signature was made by the peer with a
// certain ID, long after the connection, or without ever having had one.
func PubKeyHash(pubKeyIdHash [hashSize]byte, pubKeySig []byte) [hashSize]byte {
	hashSig := sha3.Sum256(pubKeySig)
	return idFrom(pubKeyIdHash, hashSig[:])
}

// seal makes the ciphertext for a public key, and the secret inside it
func seal(pubKey []byte) (ct, secret []byte, err error) {
	pk, err := xwing.NewPublicKey(pubKey)
	if err != nil {
		return nil, nil, err
	}
	ct, s, err := hpke.NewSender(pk, hpke.SHAKE256(), hpke.ExportOnly(), nil)
	if err != nil {
		return nil, nil, err
	}
	secret, err = s.Export(secretLabel, hashSize)
	return ct, secret, err
}

// open is the secret inside a ciphertext made for prvKey's public key. A
// ciphertext made for another key opens to noise, as ML-KEM rejects
// implicitly; one that is not even well formed is an error.
func open(prvKey hpke.PrivateKey, ct []byte) ([]byte, error) {
	r, err := hpke.NewRecipient(ct, prvKey, hpke.SHAKE256(), hpke.ExportOnly(), nil)
	if err != nil {
		return nil, err
	}
	return r.Export(secretLabel, hashSize)
}

// =============================================================================
// Encoding and encryption
// =============================================================================

// valueSize is the size of what a handshake message carries: a key, a
// ciphertext, or a ciphertext followed by its sender's hashSig
func valueSize(msgType cryptoMsgType) int {
	switch msgType {
	case initKeyEp, initKeyIdSnd, initKeyIdRcv:
		return pubKeySize
	case initCtEp:
		return ctSize
	case initCtIdSnd, initCtIdRcv, initReqIdRcv:
		return ctValueSize
	}
	return 0
}

// valueOffset is where that value starts. InitKeyEp has no connId field: the
// connId is the first 8 bytes of the key, at the offset every other message
// has it.
func valueOffset(msgType cryptoMsgType) int {
	if msgType == initKeyEp {
		return headerSize
	}
	return minDataSizeHdr
}

// isRequest reports whether a message is one of the three that open a
// handshake. They are padded to conservativeMTU, and each draws one reply.
func isRequest(msgType cryptoMsgType) bool {
	return msgType <= initReqIdRcv
}

// encodeInit builds an unencrypted handshake message
func encodeInit(msgType cryptoMsgType, connId uint64, value []byte) []byte {
	size := valueOffset(msgType) + len(value)
	if isRequest(msgType) {
		size = conservativeMTU
	}
	encData := make([]byte, size)
	encData[0] = (uint8(msgType) << 5) | cryptoVersion
	binary.LittleEndian.PutUint64(encData[headerSize:], connId)
	copy(encData[valueOffset(msgType):], value)
	return encData
}

// initValue is the value of a handshake message (see valueSize) that has
// passed the minSize check
func initValue(msgType cryptoMsgType, encData []byte) []byte {
	offset := valueOffset(msgType)
	return encData[offset : offset+valueSize(msgType)]
}

// encryptPacket seals InitCtIdRcv and Data. The plaintext header is
// [type][connId], followed in InitCtIdRcv by ct: ctIdRcv and the hash of
// Snd's signing key.
func encryptPacket(
	msgType cryptoMsgType,
	connId uint64,
	ct, key []byte,
	snCrypto uint64,
	isInitiator bool,
	packetData []byte,
) ([]byte, error) {
	// An unencrypted type's -1 matches no ciphertext length
	hdrLen := aadLen(msgType)
	if key == nil || len(ct) != hdrLen-minDataSizeHdr {
		return nil, errors.New("unsupported message type, or nil key")
	}

	header := make([]byte, hdrLen)
	header[0] = (uint8(msgType) << 5) | cryptoVersion
	binary.LittleEndian.PutUint64(header[headerSize:], connId)
	copy(header[minDataSizeHdr:], ct)
	return chainedEncrypt(snCrypto, isInitiator, key, header, packetData)
}

// chainedEncrypt seals the payload with ChaCha20-Poly1305 under a nonce made
// of the sequence number and a direction bit, then hides the sequence number
// with XChaCha20 keyed by the first bytes of the ciphertext. Ratcheting the
// key before the sequence number overflows prevents nonce reuse.
func chainedEncrypt(snCrypt uint64, isInitiator bool, key []byte, header, packetData []byte) ([]byte, error) {
	nonceDet := make([]byte, chacha20poly1305.NonceSize)
	binary.LittleEndian.PutUint32(nonceDet[6:], uint32(snCrypt)) // 48 bits
	binary.LittleEndian.PutUint16(nonceDet[10:], uint16(snCrypt>>32))
	if isInitiator {
		nonceDet[0] |= 0x80
	}

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	sealed := aead.Seal(nil, nonceDet, packetData, header)

	aeadSn, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}

	// [header][encrypted sn][sealed payload + MAC]
	encData := make([]byte, len(header)+snSize+len(sealed))
	copy(encData, header)

	encSn := aeadSn.Seal(nil, sealed[:chacha20poly1305.NonceSizeX], nonceDet[6:12], nil)
	copy(encData[len(header):], encSn[:snSize])
	copy(encData[len(header)+snSize:], sealed)

	return encData, nil
}

// =============================================================================
// Decryption
// =============================================================================

// aadLen is the plaintext header length of an encrypted message, the AEAD's
// additional data; -1 for the unencrypted handshake messages
func aadLen(msgType cryptoMsgType) int {
	switch msgType {
	case initCtIdRcv:
		return initCtSizeHdr
	case data:
		return minDataSizeHdr
	}
	return -1
}

// minSize is the smallest valid packet of a type. The requests are padded to
// conservativeMTU: a peer that answered a shorter one could be made to send
// a forged source address more than it was sent.
func minSize(msgType cryptoMsgType) int {
	switch {
	case isRequest(msgType):
		return conservativeMTU
	case msgType == initCtIdRcv:
		return initCtSizeHdr + footerDataSize + minProtoSize
	case msgType == data:
		return minPacketSize
	}
	return minDataSizeHdr + valueSize(msgType)
}

// decryptPacket opens InitCtIdRcv and Data. A key that does not fit, nil
// included, is an error. The sequence number is returned as the only
// ordering the receiver has (see Conn.decode).
func decryptPacket(msgType cryptoMsgType, encData []byte, isInitiator bool, key []byte) ([]byte, uint64, error) {
	hdrLen := aadLen(msgType)
	if hdrLen < 0 {
		return nil, 0, errors.New("unsupported message type")
	}
	if len(encData) < minSize(msgType) {
		return nil, 0, fmt.Errorf("packet too small: need %d bytes, got %d", minSize(msgType), len(encData))
	}
	return chainedDecrypt(isInitiator, key, encData[:hdrLen], encData[hdrLen:])
}

// chainedDecrypt reverses chainedEncrypt
func chainedDecrypt(isInitiator bool, key, header, encData []byte) ([]byte, uint64, error) {
	if minEnc := snSize + chacha20poly1305.NonceSizeX; len(encData) < minEnc {
		return nil, 0, fmt.Errorf("encrypted payload too small: need %d bytes, got %d", minEnc, len(encData))
	}

	encSn := encData[:snSize]
	encData = encData[snSize:]
	nonceRand := encData[:chacha20poly1305.NonceSizeX]

	// A wrong key yields a wrong sequence number, not an error; Open
	// rejects it below
	snConn, err := decryptSnWithoutMAC(key, nonceRand, encSn)
	if err != nil {
		return nil, 0, err
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, 0, err
	}

	nonceDet := make([]byte, chacha20poly1305.NonceSize)
	binary.LittleEndian.PutUint32(nonceDet[6:], uint32(snConn)) // 48 bits
	binary.LittleEndian.PutUint16(nonceDet[10:], uint16(snConn>>32))
	if !isInitiator { // the peer's direction bit
		nonceDet[0] |= 0x80
	}

	packetData, err := aead.Open(nil, nonceDet, encData, header)
	if err != nil {
		return nil, 0, err
	}
	return packetData, snConn, nil
}

// =============================================================================
// Helpers
// =============================================================================

// decryptSnWithoutMAC: the payload's MAC covers the sequence number too
func decryptSnWithoutMAC(key, nonce, encoded []byte) (uint64, error) {
	s, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return 0, err
	}
	s.SetCounter(1)   // block 0 is the Poly1305 key in the AEAD
	var snSer [8]byte // 48 bits, the rest zero
	s.XORKeyStream(snSer[:snSize], encoded)
	return binary.LittleEndian.Uint64(snSer[:]), nil
}

// calcDataOverhead is the crypto plus proto overhead of a Data packet
// carrying stream data
func calcDataOverhead(ack *ack, offset uint64) int {
	return calcProtoOverhead(blockFlags(ack, true, offset)) + minDataSizeHdr + footerDataSize
}
