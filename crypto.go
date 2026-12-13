package qotp

import (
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
// identity key (IdSnd), or the dialed peer's identity key (IdRcv). An
// identity key travels with the hash of its owner's signing key (see idOf).
const (
	initKeyEp    cryptoMsgType = iota // Snd -> Rcv, [pubKeyEp], padded
	initKeyIdSnd                      // Snd -> Rcv, [connId, pubKeyIdSnd, hashSigSnd], padded
	initReqIdRcv                      // Snd -> Rcv, [connId], padded; or [connId, ctIdRcv] once Snd has Rcv's key
	initCtEp                          // Rcv -> Snd, [connId, ctEp]
	initCtIdSnd                       // Rcv -> Snd, [connId, ctIdSnd]
	initKeyIdRcv                      // Rcv -> Snd, [connId, pubKeyIdRcv, hashSigRcv]
	initCtIdRcv                       // Snd -> Rcv, [connId, ctIdRcv], then sealed like data
	data
)

const (
	cryptoVersion = 1
	macSize       = 16 // Poly1305 tag size
	snSize        = 6  // 48-bit sequence number

	pubKeySize = mlkem.EncapsulationKeySize768 // 1184 bytes
	ctSize     = mlkem.CiphertextSize768       // 1088 bytes
	hashSize   = 32                            // SHA3-256: every key, and a peer's ID
	// What a peer shows of itself: its identity key, followed by the hash
	// of its signing key
	identitySize = pubKeySize + hashSize // 1216 bytes
	headerSize   = 1                     // Message type + version
	connIdSize   = 8

	// Plaintext header sizes
	minDataSizeHdr = headerSize + connIdSize // 9 bytes
	initCtSizeHdr  = minDataSizeHdr + ctSize // 1097 bytes, InitCtIdRcv

	footerDataSize = snSize + macSize // 22 bytes

	minPacketSize = minDataSizeHdr + footerDataSize + minProtoSize // 40 bytes

	// A sender ratchets its key when its sequence number reaches this
	snRatchet = 1 << 47
)

// =============================================================================
// Keys
//
// Three ML-KEM-768 key pairs make a session, each the same way: the public
// key travels one way, a ciphertext made from it travels back, and both
// sides hold the secret inside. The ephemeral pair gives forward secrecy;
// each identity pair proves its owner, as only the owner can open the
// ciphertext.
// =============================================================================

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
	return kdf("qotp1 ratchet", key)
}

// part is what one key pair gives the session key: its secret, hashed over
// the public key and the ciphertext that carried the secret. A peer makes it
// the moment it has the three, and needs none of them afterwards.
func part(secret, pubKey, ct []byte) []byte {
	return kdf("qotp1 part", secret, pubKey, ct)
}

// sessionKey mixes the three parts, and through them everything the
// handshake put on the wire: both sides must have seen the same handshake
// to agree on it
func sessionKey(partEp, partIdSnd, partIdRcv []byte) []byte {
	return kdf("qotp1 session", partEp, partIdSnd, partIdRcv)
}

// idOf is the ID of the peer that shows this identity: a hash over its
// identity key and the hash of its signing key, so that one ID names both.
// The handshake proves that the peer holds the identity key. The signing key
// is not used here: a protocol on top signs with it, and whoever has the
// signing key and the hash of the identity key can check it against the ID
// (see PubKeyHash).
func idOf(identity []byte) [hashSize]byte {
	hashId := sha3.Sum256(identity[:pubKeySize])
	return [hashSize]byte(kdf("qotp1 id", hashId[:], identity[pubKeySize:]))
}

// PubKeyHash is the ID of the peer whose identity key has the hash
// pubKeyIdHash and whose signing key is pubKeySig. With it, anyone who is
// given the two can tell whether a signature was made by the peer with a
// certain ID, long after the connection, or without ever having had one.
func PubKeyHash(pubKeyIdHash [hashSize]byte, pubKeySig []byte) [hashSize]byte {
	hashSig := sha3.Sum256(pubKeySig)
	return [hashSize]byte(kdf("qotp1 id", pubKeyIdHash[:], hashSig[:]))
}

// seal makes the ciphertext for a public key, and the secret inside it
func seal(pubKey []byte) (ct, secret []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(pubKey)
	if err != nil {
		return nil, nil, err
	}
	secret, ct = ek.Encapsulate()
	return ct, secret, nil
}

// =============================================================================
// Encoding and encryption
// =============================================================================

// valueSize is the size of the key or ciphertext a handshake message carries
func valueSize(msgType cryptoMsgType) int {
	switch msgType {
	case initKeyEp:
		return pubKeySize
	case initKeyIdSnd, initKeyIdRcv:
		return identitySize
	case initCtEp, initCtIdSnd, initCtIdRcv, initReqIdRcv:
		return ctSize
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

// initValue is the key or ciphertext of a handshake message that has passed
// the minSize check
func initValue(msgType cryptoMsgType, encData []byte) []byte {
	offset := valueOffset(msgType)
	return encData[offset : offset+valueSize(msgType)]
}

// encryptPacket seals InitCtIdRcv and Data. The plaintext header is
// [type][connId], followed in InitCtIdRcv by the ciphertext ct.
func encryptPacket(
	msgType cryptoMsgType,
	connId uint64,
	ct, key []byte,
	snCrypto uint64,
	isInitiator bool,
	packetData []byte,
) ([]byte, error) {
	hdrLen := aadLen(msgType)
	if hdrLen < 0 {
		return nil, errors.New("unsupported message type")
	}
	if key == nil || len(ct) != hdrLen-minDataSizeHdr {
		return nil, errors.New("handshake keys cannot be nil")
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
	putUint48(nonceDet[6:], snCrypt)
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
	putUint48(nonceDet[6:], snConn)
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
	s.SetCounter(1) // block 0 is the Poly1305 key in the AEAD
	var snSer [snSize]byte
	s.XORKeyStream(snSer[:], encoded)
	return getUint48(snSer[:]), nil
}

// calcDataOverhead is the crypto plus proto overhead of a Data packet
// carrying stream data
func calcDataOverhead(ack *ack, offset uint64) int {
	isExtend := (ack != nil && ack.offset > 0xFFFFFF) || offset > 0xFFFFFF
	return calcProtoOverhead(ack != nil, true, isExtend, false) + minDataSizeHdr + footerDataSize
}

// DecryptWithSecrets decrypts one captured packet with the session key from
// a WithKeyLogWriter key log. isInitiator is the side the packet was sent
// to. The unencrypted handshake messages yield an empty payload. Debugging
// only.
func DecryptWithSecrets(encData []byte, isInitiator bool, sharedSecret []byte) ([]byte, error) {
	if len(encData) < minPacketSize {
		return nil, fmt.Errorf("packet too small: need %d bytes, got %d", minPacketSize, len(encData))
	}

	header := encData[0]
	if version := header & 0x1F; version != cryptoVersion {
		return nil, fmt.Errorf("unsupported protocol version: %d", version)
	}
	msgType := cryptoMsgType(header >> 5)

	switch msgType {
	case initCtIdRcv: // only ever sent to the dialed peer
		isInitiator = false
	case data:
	default: // key material only, in the clear
		return []byte{}, nil
	}
	if sharedSecret == nil {
		return nil, fmt.Errorf("no secret given for message type %d", msgType)
	}

	packetData, _, err := decryptPacket(msgType, encData, isInitiator, sharedSecret)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: %w", err)
	}
	return packetData, nil
}
