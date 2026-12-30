package qotp

import (
	"context"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testZone answers TXT lookups from a map; a name it does not have is
// NXDOMAIN, as the resolver reports it
type testZone map[string][]string

func (z testZone) lookupTXT(_ context.Context, name string) ([]string, error) {
	if txts, ok := z[name]; ok {
		return txts, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// binaryRecord is the binary form of the record
func binaryRecord(id [hashSize]byte) string { return "\x00" + string(id[:]) }

func TestDNS_BothForms(t *testing.T) {
	l := newTestListener(prvIdAlice, prvSigAlice)
	id := l.PubKeyHash()

	for _, txts := range [][]string{
		{DNSRecord(id)},
		{binaryRecord(id)},
		{DNSRecord(id), binaryRecord(id)}, // both, naming one ID
		{"v=spf1 -all", binaryRecord(id)},
	} {
		z := testZone{"_qotp.example.com.": txts}
		got, err := lookupDNS(context.Background(), "example.com.", z.lookupTXT)
		require.NoError(t, err, txts)
		assert.Equal(t, id, got, txts)
	}
}

func TestDNS_NoRecord(t *testing.T) {
	_, err := lookupDNS(context.Background(), "example.com", testZone{}.lookupTXT)
	assert.ErrorIs(t, err, ErrNoDNSRecord)

	// Only records of other kinds or versions at the name
	z := testZone{"_qotp.example.com.": {"v=spf1 -all", "v=qotp2; id=AAAA", "\x01" + string(make([]byte, 32)), ""}}
	_, err = lookupDNS(context.Background(), "example.com", z.lookupTXT)
	assert.ErrorIs(t, err, ErrNoDNSRecord)
}

func TestDNS_Parsing(t *testing.T) {
	l := newTestListener(prvIdAlice, prvSigAlice)
	id := l.PubKeyHash()
	b64 := dnsEncoding.EncodeToString(id[:])

	ok := []string{
		"v=qotp0; id=" + b64,
		"v=qotp0;id=" + b64,
		" v=qotp0 ; x=future ; id = " + b64 + " ;",
		"v=qotp0; id=" + b64[:20] + " " + b64[20:], // split by a provider
	}
	for _, txt := range ok {
		got, err := ParseDNSRecord([]byte(txt))
		require.NoError(t, err, txt)
		assert.Equal(t, id, got, txt)
	}

	other := newTestListener(prvIdBob, prvSigBob).PubKeyHash()
	bad := [][]string{
		{DNSRecord(id), binaryRecord(other)}, // two IDs: which one?
		{"v=qotp0"},                          // no ID
		{"v=qotp0; id=" + b64[:42]},          // too short
		{"v=qotp0; id=" + b64 + "="},         // padded
		{"v=qotp0; id=" + b64[:42] + "+"},    // standard base64, not base64url
		{binaryRecord(id)[:32]},              // binary, a byte short
	}
	for _, txts := range bad {
		_, err := dnsID(txts)
		assert.Error(t, err, txts)
	}
}
