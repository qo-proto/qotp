package qotp

import (
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
)

// =============================================================================
// TEST HELPERS
// =============================================================================

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func generateTestKey(t *testing.T) *mlkem.DecapsulationKey768 {
	privKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	return privKey
}

// =============================================================================
// CHAINED ENCRYPT/DECRYPT TESTS
// =============================================================================

func TestCryptoChainedEncryptDecrypt_ShortData(t *testing.T) {
	sharedSecret := randomBytes(32)
	data := randomBytes(minProtoSize)
	aad := []byte("AAD")

	buf, err := chainedEncrypt(1234567890, true, sharedSecret, aad, data)
	assert.NoError(t, err)
	assert.NotEmpty(t, buf)

	decrypted, _, err := chainedDecrypt(false, sharedSecret, buf[:len(aad)], buf[len(aad):])
	assert.NoError(t, err)
	assert.Equal(t, data, decrypted)
}

func TestCryptoChainedEncryptDecrypt_LongData(t *testing.T) {
	sharedSecret := randomBytes(32)
	data := randomBytes(1000)
	aad := randomBytes(100)

	buf, err := chainedEncrypt(987654321, true, sharedSecret, aad, data)
	assert.NoError(t, err)

	decrypted, _, err := chainedDecrypt(false, sharedSecret, buf[:len(aad)], buf[len(aad):])
	assert.NoError(t, err)
	assert.Equal(t, data, decrypted)
}

func TestCryptoChainedEncryptDecrypt_EmptyAAD(t *testing.T) {
	sharedSecret := randomBytes(32)
	data := randomBytes(minProtoSize)
	aad := []byte{}

	buf, err := chainedEncrypt(1, true, sharedSecret, aad, data)
	assert.NoError(t, err)

	decrypted, _, err := chainedDecrypt(false, sharedSecret, buf[:0], buf)
	assert.NoError(t, err)
	assert.Equal(t, data, decrypted)
}

func TestCryptoChainedEncryptDecrypt_MaxSequenceNumber(t *testing.T) {
	sharedSecret := randomBytes(32)
	data := randomBytes(minProtoSize)
	aad := []byte("AAD")
	maxSn := uint64(0xffffffffffff) // 48-bit max

	buf, err := chainedEncrypt(maxSn, true, sharedSecret, aad, data)
	assert.NoError(t, err)

	decrypted, _, err := chainedDecrypt(false, sharedSecret, buf[:len(aad)], buf[len(aad):])
	assert.NoError(t, err)
	assert.Equal(t, data, decrypted)
}

func TestCryptoChainedEncryptDecrypt_ZeroSequenceNumber(t *testing.T) {
	sharedSecret := randomBytes(32)
	data := randomBytes(minProtoSize)
	aad := []byte("AAD")

	buf, err := chainedEncrypt(0, true, sharedSecret, aad, data)
	assert.NoError(t, err)

	decrypted, _, err := chainedDecrypt(false, sharedSecret, buf[:len(aad)], buf[len(aad):])
	assert.NoError(t, err)
	assert.Equal(t, data, decrypted)
}

func TestCryptoChainedDecrypt_WrongSharedSecret(t *testing.T) {
	sharedSecret := randomBytes(32)
	wrongSecret := randomBytes(32)
	data := randomBytes(minProtoSize)
	aad := []byte("AAD")

	buf, err := chainedEncrypt(100, true, sharedSecret, aad, data)
	assert.NoError(t, err)

	_, _, err = chainedDecrypt(false, wrongSecret, buf[:len(aad)], buf[len(aad):])
	assert.Error(t, err)
}

func TestCryptoChainedDecrypt_WrongDirection(t *testing.T) {
	sharedSecret := randomBytes(32)
	data := randomBytes(minProtoSize)
	aad := []byte("AAD")

	// Encrypt as sender (isSender=true)
	buf, err := chainedEncrypt(100, true, sharedSecret, aad, data)
	assert.NoError(t, err)

	// Decrypt as sender instead of receiver - should fail due to direction bit
	_, _, err = chainedDecrypt(true, sharedSecret, buf[:len(aad)], buf[len(aad):])
	assert.Error(t, err)
}

func TestCryptoChainedDecrypt_CorruptedMAC(t *testing.T) {
	sharedSecret := randomBytes(32)
	data := randomBytes(minProtoSize)
	aad := []byte("AAD")

	buf, err := chainedEncrypt(100, true, sharedSecret, aad, data)
	assert.NoError(t, err)

	// Corrupt the last byte (MAC)
	buf[len(buf)-1] ^= 0xFF

	_, _, err = chainedDecrypt(false, sharedSecret, buf[:len(aad)], buf[len(aad):])
	assert.Error(t, err)
}

// =============================================================================
// MULTI-KEY DECRYPTION TESTS (Key Rotation Support)
// =============================================================================

// =============================================================================
// KEYS
// =============================================================================

// testExchange is what one key pair puts into a handshake: the public key
// goes one way, the ciphertext made from it comes back, and both sides hold
// the secret inside
type testExchange struct {
	pubKey, ct, secret []byte
}

func newTestExchange(t *testing.T, prvKey *mlkem.DecapsulationKey768) testExchange {
	pubKey := prvKey.EncapsulationKey().Bytes()
	ct, secret, err := seal(pubKey)
	assert.NoError(t, err)
	opened, err := prvKey.Decapsulate(ct)
	assert.NoError(t, err)
	assert.Equal(t, secret, opened, "both sides hold the secret")
	return testExchange{pubKey, ct, secret}
}

func (e testExchange) part() []byte {
	return part(e.secret, e.pubKey, e.ct)
}

// testExchanges are the three of a handshake: Snd's ephemeral key, Snd's
// identity key and Rcv's identity key
func testExchanges(t *testing.T) (ep, idSnd, idRcv testExchange) {
	return newTestExchange(t, generateTestKey(t)), newTestExchange(t, generateTestKey(t)), newTestExchange(t, generateTestKey(t))
}

func TestCryptoKdf_LabelsSeparateKeys(t *testing.T) {
	secret := randomBytes(32)
	assert.Len(t, kdf("a", secret), hashSize)
	assert.Equal(t, kdf("a", secret), kdf("a", secret))
	assert.NotEqual(t, kdf("a", secret), kdf("b", secret))
	assert.NotEqual(t, ratchet(secret), secret)
	assert.Equal(t, ratchet(secret), ratchet(secret))
}

func TestCryptoSeal(t *testing.T) {
	prvKey := generateTestKey(t)
	ct, secret, err := seal(prvKey.EncapsulationKey().Bytes())
	assert.NoError(t, err)
	assert.Len(t, ct, ctSize)
	assert.Len(t, secret, 32)

	opened, err := prvKey.Decapsulate(ct)
	assert.NoError(t, err)
	assert.Equal(t, secret, opened)

	// A ciphertext for another key opens to noise, without an error
	other, err := generateTestKey(t).Decapsulate(ct)
	assert.NoError(t, err)
	assert.NotEqual(t, secret, other)

	_, _, err = seal(make([]byte, pubKeySize-1))
	assert.Error(t, err, "not a public key")
}

// The session key depends on every secret and on everything that was on the
// wire: change any one of the nine and the key is another
func TestCryptoSessionKey_BindsTranscript(t *testing.T) {
	ep, idSnd, idRcv := testExchanges(t)
	keyOf := func() []byte { return sessionKey(ep.part(), idSnd.part(), idRcv.part()) }
	key := keyOf()
	assert.Len(t, key, hashSize)
	assert.Len(t, ep.part(), hashSize)

	for _, exchange := range []*testExchange{&ep, &idSnd, &idRcv} {
		for _, value := range []*[]byte{&exchange.pubKey, &exchange.ct, &exchange.secret} {
			original := *value
			changed := append([]byte{}, original...)
			changed[0] ^= 1
			*value = changed
			assert.NotEqual(t, key, keyOf())
			*value = original
		}
	}
	assert.Equal(t, key, keyOf())

	// A part counts for the key pair it was made from, and no other
	assert.NotEqual(t, key, sessionKey(idSnd.part(), ep.part(), idRcv.part()))
	assert.NotEqual(t, key, sessionKey(ep.part(), idRcv.part(), idSnd.part()))
}

// =============================================================================
// UNENCRYPTED HANDSHAKE MESSAGES
// =============================================================================

func TestCryptoInit_Layout(t *testing.T) {
	const connId = uint64(0x1122334455667788)
	tests := []struct {
		msgType cryptoMsgType
		valLen  int
		size    int
	}{
		{initKeyIdSnd, identitySize, conservativeMTU},
		{initReqIdRcv, ctSize, conservativeMTU}, // the ciphertext, once Snd has Rcv's key; zeros otherwise
		{initCtEp, ctSize, 1097},
		{initCtIdSnd, ctSize, 1097},
		{initKeyIdRcv, identitySize, 1225},
	}
	for _, tt := range tests {
		value := randomBytes(tt.valLen)
		encData := encodeInit(tt.msgType, connId, value)

		assert.Equal(t, tt.size, len(encData), "type %d", tt.msgType)
		assert.Equal(t, tt.size, minSize(tt.msgType), "type %d", tt.msgType)
		assert.Equal(t, uint8(tt.msgType)<<5|cryptoVersion, encData[0])
		assert.Equal(t, connId, binary.LittleEndian.Uint64(encData[headerSize:]))
		assert.Equal(t, value, append([]byte{}, initValue(tt.msgType, encData)...))
		assert.Equal(t, make([]byte, tt.size-minDataSizeHdr-tt.valLen), encData[minDataSizeHdr+tt.valLen:], "padding is zero")
	}
}

// InitKeyEp has no connId field: the connId is the first 8 bytes of the key
func TestCryptoInitKeyEp_Layout(t *testing.T) {
	pubKeyEp := generateTestKey(t).EncapsulationKey().Bytes()
	connId := binary.LittleEndian.Uint64(pubKeyEp)
	encData := encodeInit(initKeyEp, connId, pubKeyEp)

	assert.Equal(t, conservativeMTU, len(encData))
	assert.Equal(t, conservativeMTU, minSize(initKeyEp))
	assert.Equal(t, uint8(initKeyEp)<<5|cryptoVersion, encData[0])
	assert.Equal(t, pubKeyEp, encData[headerSize:headerSize+pubKeySize])
	assert.Equal(t, pubKeyEp, initValue(initKeyEp, encData))
	assert.Equal(t, connId, binary.LittleEndian.Uint64(encData[headerSize:]), "where every message has it")
	assert.Equal(t, make([]byte, conservativeMTU-headerSize-pubKeySize), encData[headerSize+pubKeySize:])
}

// Each request is at least as large as the reply it draws
func TestCryptoInit_RepliesSmallerThanRequests(t *testing.T) {
	for _, msgType := range []cryptoMsgType{initKeyEp, initKeyIdSnd, initReqIdRcv} {
		assert.True(t, isRequest(msgType))
		assert.Equal(t, conservativeMTU, minSize(msgType))
	}
	for _, msgType := range []cryptoMsgType{initCtEp, initCtIdSnd, initKeyIdRcv, initCtIdRcv, data} {
		assert.False(t, isRequest(msgType))
	}
	for _, msgType := range []cryptoMsgType{initCtEp, initCtIdSnd, initKeyIdRcv} {
		assert.Less(t, minSize(msgType), conservativeMTU)
	}
}

// =============================================================================
// INIT CT ID RCV TESTS
// =============================================================================

func TestCryptoInitCtIdRcv_BasicFlow(t *testing.T) {
	key, ct := randomBytes(32), randomBytes(ctSize)
	payload := make([]byte, minProtoSize)

	encData, err := encryptPacket(initCtIdRcv, 12345, ct, key, 0, true, payload)
	assert.NoError(t, err)
	assert.Equal(t, 1128, len(encData))
	assert.Equal(t, 1128, minSize(initCtIdRcv))
	assert.Equal(t, uint64(12345), binary.LittleEndian.Uint64(encData[headerSize:]))
	assert.Equal(t, ct, initValue(initCtIdRcv, encData))

	msg, sn, err := decryptPacket(initCtIdRcv, encData, false, key)
	assert.NoError(t, err)
	assert.Equal(t, payload, msg)
	assert.Equal(t, uint64(0), sn)
}

func TestCryptoInitCtIdRcv_NilKeys(t *testing.T) {
	_, err := encryptPacket(initCtIdRcv, 12345, nil, randomBytes(32), 0, true, []byte("test1234"))
	assert.Error(t, err, "no ciphertext")
	_, err = encryptPacket(initCtIdRcv, 12345, randomBytes(ctSize), nil, 0, true, []byte("test1234"))
	assert.Error(t, err, "no key")
	_, err = encryptPacket(data, 12345, randomBytes(ctSize), randomBytes(32), 0, true, []byte("test1234"))
	assert.Error(t, err, "a Data packet carries no ciphertext")
}

// The ciphertext is the AEAD's additional data: readable, not modifiable
func TestCryptoInitCtIdRcv_TamperedCiphertext(t *testing.T) {
	key := randomBytes(32)
	encData, err := encryptPacket(initCtIdRcv, 12345, randomBytes(ctSize), key, 0, true, make([]byte, minProtoSize))
	assert.NoError(t, err)

	encData[minDataSizeHdr+100] ^= 1
	_, _, err = decryptPacket(initCtIdRcv, encData, false, key)
	assert.Error(t, err)
}

func TestCryptoDecryptInitCtIdRcv_TooSmall(t *testing.T) {
	_, _, err := decryptPacket(initCtIdRcv, make([]byte, minSize(initCtIdRcv)-1), false, randomBytes(32))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "too small")
}

// =============================================================================
// DATA PACKET TESTS
// =============================================================================

func TestCryptoData_BasicFlow(t *testing.T) {
	key := randomBytes(32)
	payload := []byte("test data payload")

	encData, err := encryptPacket(data, 12345, nil, key, 0, true, payload)
	assert.NoError(t, err)
	assert.Equal(t, minDataSizeHdr+footerDataSize+len(payload), len(encData))

	msg, _, err := decryptPacket(data, encData, false, key)
	assert.NoError(t, err)
	assert.Equal(t, payload, msg)
}

func TestCryptoData_NilKey(t *testing.T) {
	_, err := encryptPacket(data, 12345, nil, nil, 0, true, []byte("test"))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "nil")
}

func TestCryptoDecryptData_TooSmall(t *testing.T) {
	buffer := make([]byte, minPacketSize-1)
	_, _, err := decryptPacket(data, buffer, false, randomBytes(32))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "too small")
}

func TestCryptoDecryptData_WrongKey(t *testing.T) {
	encData, err := encryptPacket(data, 12345, nil, randomBytes(32), 0, true, []byte("test data"))
	assert.NoError(t, err)

	_, _, err = decryptPacket(data, encData, false, randomBytes(32))
	assert.Error(t, err)

	_, _, err = decryptPacket(data, encData, false, nil)
	assert.Error(t, err, "no key at all")
}

// =============================================================================
// ENCRYPT/DECRYPT PACKET ERROR TESTS
// =============================================================================

func TestCryptoPacket_UnsupportedMsgType(t *testing.T) {
	// The first six messages are not encrypted, the rest does not exist
	for _, msgType := range []cryptoMsgType{initKeyEp, initKeyIdSnd, initReqIdRcv, initCtEp, initCtIdSnd, initKeyIdRcv, cryptoMsgType(99)} {
		_, err := encryptPacket(msgType, 0, nil, randomBytes(32), 0, false, []byte("test1234"))
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "unsupported")

		_, _, err = decryptPacket(msgType, make([]byte, conservativeMTU), false, randomBytes(32))
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "unsupported")
	}
}

// =============================================================================
// FULL HANDSHAKE, AT THE CRYPTO LEVEL
// =============================================================================

func TestCryptoFullHandshake(t *testing.T) {
	ep, idSnd, idRcv := testExchanges(t)
	connId := binary.LittleEndian.Uint64(ep.pubKey)
	key := sessionKey(ep.part(), idSnd.part(), idRcv.part())

	// Flight 3: Snd's last ciphertext, sealed under the session key
	payload := make([]byte, minProtoSize)
	encData, err := encryptPacket(initCtIdRcv, connId, idRcv.ct, key, 0, true, payload)
	assert.NoError(t, err)
	msg, _, err := decryptPacket(initCtIdRcv, encData, false, key)
	assert.NoError(t, err)
	assert.Equal(t, payload, msg)

	// Data, both ways, under the same key: the direction bit keeps the
	// nonces apart
	encData, err = encryptPacket(data, connId, nil, key, 1, true, []byte("from the dialing peer"))
	assert.NoError(t, err)
	msg, sn, err := decryptPacket(data, encData, false, key)
	assert.NoError(t, err)
	assert.Equal(t, []byte("from the dialing peer"), msg)
	assert.Equal(t, uint64(1), sn)

	encData, err = encryptPacket(data, connId, nil, key, 0, false, []byte("from the dialed peer"))
	assert.NoError(t, err)
	msg, _, err = decryptPacket(data, encData, true, key)
	assert.NoError(t, err)
	assert.Equal(t, []byte("from the dialed peer"), msg)

	// A peer that sent someone else's identity key cannot open the
	// ciphertext made for it, and so never has the session key
	impostor := idSnd
	impostor.secret, err = generateTestKey(t).Decapsulate(idSnd.ct)
	assert.NoError(t, err)
	assert.NotEqual(t, key, sessionKey(ep.part(), impostor.part(), idRcv.part()))
}

// =============================================================================
// SIZES
// =============================================================================

// The sizes on the wire, as the specification gives them. A full Data packet
// at the IPv6 minimum carries 1192 bytes of stream data, two less while it
// still carries maxPayload.
func TestCryptoSizes_OnTheWire(t *testing.T) {
	assert.Equal(t, 40, minSize(data))
	assert.Equal(t, 1097, minSize(initCtEp))
	assert.Equal(t, 1097, minSize(initCtIdSnd))
	assert.Equal(t, 1225, minSize(initKeyIdRcv))
	assert.Equal(t, 1128, minSize(initCtIdRcv))
	assert.Equal(t, 1192, conservativeMTU-calcDataOverhead(nil, 0))
}

// =============================================================================
// OVERHEAD
// =============================================================================

// What a Data packet costs besides its stream data: the crypto header and
// footer, and the payload header with its stream header
func TestCryptoOverhead_Data(t *testing.T) {
	const cryptoOverhead = minDataSizeHdr + footerDataSize
	assert.Equal(t, cryptoOverhead+9, calcDataOverhead(nil, 100))
	assert.Equal(t, cryptoOverhead+18+2, calcDataOverhead(&ack{offset: 1000}, 100))
	assert.Equal(t, cryptoOverhead+12, calcDataOverhead(nil, 0xFFFFFF+1), "48-bit offsets")
	assert.Equal(t, cryptoOverhead+24+2, calcDataOverhead(&ack{offset: 0xFFFFFF + 1}, 100), "also when it is the ACK's that is large")
}

// =============================================================================
// DECRYPT WITH SECRETS / HOSTILE INPUT TESTS
// =============================================================================

// DecryptWithSecrets is the offline/debugging entry point: round-trip every
// message type through it
func TestCryptoDecryptWithSecrets_RoundTrip(t *testing.T) {
	key := randomBytes(32)
	payload := []byte("a payload of some length")

	// The unencrypted handshake messages have no payload
	for _, msgType := range []cryptoMsgType{initKeyEp, initKeyIdSnd, initReqIdRcv, initCtEp, initCtIdSnd, initKeyIdRcv} {
		msg, err := DecryptWithSecrets(encodeInit(msgType, 1, randomBytes(valueSize(msgType))), false, nil)
		assert.NoError(t, err)
		assert.Empty(t, msg)
	}

	// InitCtIdRcv only ever goes to the dialed peer, whatever the caller says
	encData, err := encryptPacket(initCtIdRcv, 1, randomBytes(ctSize), key, 0, true, payload)
	assert.NoError(t, err)
	for _, isInitiator := range []bool{false, true} {
		msg, err := DecryptWithSecrets(encData, isInitiator, key)
		assert.NoError(t, err)
		assert.Equal(t, payload, msg)
	}

	// Data, sent by the dialing peer, read by the dialed one
	encData, err = encryptPacket(data, 1, nil, key, 7, true, payload)
	assert.NoError(t, err)
	msg, err := DecryptWithSecrets(encData, false, key)
	assert.NoError(t, err)
	assert.Equal(t, payload, msg)

	_, err = DecryptWithSecrets(encData, true, key)
	assert.Error(t, err, "wrong direction")
	_, err = DecryptWithSecrets(encData, false, randomBytes(32))
	assert.Error(t, err, "wrong key")
	_, err = DecryptWithSecrets(encData, false, nil)
	assert.Error(t, err, "no key")

	encData[0] = uint8(data)<<5 | (cryptoVersion + 1)
	_, err = DecryptWithSecrets(encData, false, key)
	assert.Error(t, err, "another version")
}

// chainedDecrypt takes its XChaCha20 nonce from the first 24 bytes of the
// sealed payload, so it needs snSize+24 bytes, not the snSize+macSize the
// per-type guards used to promise. Exactly-sized buffers (no spare capacity to
// mask the reslice) across the boundary must error, never panic.
func TestCryptoDecrypt_ShortEncryptedPayload(t *testing.T) {
	minEnc := snSize + 24

	for _, msgType := range []cryptoMsgType{initCtIdRcv, data} {
		for _, encLen := range []int{0, 1, footerDataSize, minEnc - 1, minEnc} {
			size := aadLen(msgType) + encLen
			buf := make([]byte, size, size) // exact capacity: no reslice slack
			buf[0] = (uint8(msgType) << 5) | cryptoVersion

			_, _, err := decryptPacket(msgType, buf, false, make([]byte, 32))
			assert.Error(t, err, "msgType=%d encLen=%d must be rejected", msgType, encLen)
		}
	}
}

// DecryptWithSecrets is handed caller-allocated (exactly sized) buffers, so it
// has no spare capacity to hide a short read behind.
func TestCryptoDecryptWithSecrets_ShortPacket(t *testing.T) {
	for _, encLen := range []int{footerDataSize, snSize + 23} {
		size := aadLen(initCtIdRcv) + encLen
		buf := make([]byte, size, size)
		buf[0] = (uint8(initCtIdRcv) << 5) | cryptoVersion

		_, err := DecryptWithSecrets(buf, false, make([]byte, 32))
		assert.Error(t, err, "encLen=%d must be rejected", encLen)
	}
}
