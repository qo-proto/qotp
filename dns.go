package qotp

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
)

// =============================================================================
// DNS
//
// A listener publishes its ID in one TXT record at _qotp.<host>, as text or
// as binary:
//
//	_qotp.<host>  TXT "v=qotp1; id=<ID, unpadded base64url>"
//	_qotp.<host>  TXT "qotp1<ID, 32 bytes>"
//
// The ID is all a peer needs: DialWithHash takes it, and a signature is
// checked against it (see PubKeyHash). It is as trustworthy as the DNS
// answer.
// =============================================================================

const (
	dnsLabel  = "_qotp"
	dnsText   = "v=qotp1"
	dnsBinary = "qotp1"
)

var dnsEncoding = base64.RawURLEncoding.Strict()

// ErrNoDNSRecord is returned by LookupDNS for a host that publishes no ID
var ErrNoDNSRecord = errors.New("no qotp1 record")

// DNSRecord is the text of the TXT record that publishes id at
// _qotp.<host>, in text form
func DNSRecord(id [hashSize]byte) string {
	return dnsText + "; id=" + dnsEncoding.EncodeToString(id[:])
}

// DNSRecordBinary is the same record in binary form: "qotp1" and the 32
// bytes of id, 37 bytes. A zone file writes the bytes as \DDD escapes.
func DNSRecordBinary(id [hashSize]byte) string {
	return dnsBinary + string(id[:])
}

// LookupDNS looks up the ID host publishes (see DNSRecord), for
// DialWithHash. The name is absolute: a record under a search domain would
// be another host's.
func LookupDNS(ctx context.Context, host string) ([hashSize]byte, error) {
	return lookupDNS(ctx, host, net.DefaultResolver.LookupTXT)
}

func lookupDNS(
	ctx context.Context,
	host string,
	lookupTXT func(context.Context, string) ([]string, error),
) (id [hashSize]byte, err error) {
	name := dnsLabel + "." + strings.TrimSuffix(host, ".") + "."
	txts, err := lookupTXT(ctx, name)
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		err = ErrNoDNSRecord
	}
	if err == nil {
		id, err = dnsID(txts)
	}
	if err != nil {
		return id, fmt.Errorf("%s: %w", name, err)
	}
	return id, nil
}

// dnsID is the ID in the qotp1 records among txts, in either form. Records
// of other kinds or versions are skipped. Several records are fine as long
// as they name one ID: with two, there is no telling which one the server has.
func dnsID(txts []string) ([hashSize]byte, error) {
	var ids [][hashSize]byte
	for _, txt := range txts {
		id, ok, err := parseDNS(txt)
		if err != nil {
			return id, err
		}
		if ok && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	switch len(ids) {
	case 0:
		return [hashSize]byte{}, ErrNoDNSRecord
	case 1:
		return ids[0], nil
	}
	return [hashSize]byte{}, errors.New("more than one ID")
}

// parseDNS reads one TXT record; ok is false for one that is not qotp1. In
// the text form, spaces around fields are ignored, and so are unknown tags;
// spaces inside the value are dropped, as some providers put them where
// they split a record.
func parseDNS(txt string) (id [hashSize]byte, ok bool, err error) {
	if b, found := strings.CutPrefix(txt, dnsBinary); found {
		if len(b) != hashSize {
			return id, false, fmt.Errorf("a binary qotp1 record is %d bytes", len(dnsBinary)+hashSize)
		}
		return [hashSize]byte([]byte(b)), true, nil
	}
	fields := strings.Split(txt, ";")
	if strings.TrimSpace(fields[0]) != dnsText {
		return id, false, nil
	}
	var value string
	for _, f := range fields[1:] {
		if k, v, ok := strings.Cut(f, "="); ok && strings.TrimSpace(k) == "id" {
			value = strings.Join(strings.Fields(v), "")
		}
	}
	b, err := dnsEncoding.DecodeString(value)
	if err != nil || len(b) != hashSize {
		return id, false, fmt.Errorf("id= is not %d bytes of base64url", hashSize)
	}
	return [hashSize]byte(b), true, nil
}
