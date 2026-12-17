package main

import (
	"strconv"
	"testing"

	"github.com/qo-proto/qotp"
)

// unquote reads a zone-file string as RFC 1035 does: \DDD is a decimal
// byte, \X is X
func unquote(t *testing.T, s string) string {
	t.Helper()
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		t.Fatalf("not quoted: %q", s)
	}
	s = s[1 : len(s)-1]
	var out []byte
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '"':
			t.Fatalf("unescaped quote in %q", s)
		case s[i] == '\\' && i+3 < len(s) && s[i+1] >= '0' && s[i+1] <= '9':
			n, err := strconv.Atoi(s[i+1 : i+4])
			if err != nil || n > 255 {
				t.Fatalf("bad escape in %q", s)
			}
			out = append(out, byte(n))
			i += 3
		case s[i] == '\\':
			out = append(out, s[i+1])
			i++
		default:
			out = append(out, s[i])
		}
	}
	return string(out)
}

func TestQuote(t *testing.T) {
	var id [32]byte
	for i := range id {
		id[i] = byte(i * 37) // control bytes, " (34) and \ (92) among them
	}
	id[1], id[2] = '"', '\\'
	for _, text := range []string{qotp.DNSRecordBinary(id), qotp.DNSRecord(id)} {
		if got := unquote(t, quote(text)); got != text {
			t.Errorf("quote(%q) reads back as %q", text, got)
		}
	}
}
