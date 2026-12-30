// Command qotp-dns makes the DNS record that publishes a QOTP listener's
// ID, and checks what DNS serves.
//
//	qotp-dns new FILE                                write a new seed to FILE
//	qotp-dns record [-ttl S] [-binary] -seed FILE HOST
//	qotp-dns check [-seed FILE] HOST
//
// A seed file holds the 64-byte seed that qotp.WithSeed takes, as 128 hex
// digits. The record is printed in zone-file form; see
// qotp.ParseDNSRecord for the format.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/qo-proto/qotp"
)

// seedSize is the size of the seed qotp.WithSeed takes
const seedSize = 64

const usage = `usage:
  qotp-dns new FILE
        write a new seed to FILE (mode 0600) and print its ID
  qotp-dns record [-ttl SECONDS] [-binary] -seed FILE HOST
        print the TXT record that publishes the seed's ID for HOST,
        as text, or binary as zone-file escapes
  qotp-dns check [-seed FILE] HOST
        look up HOST's ID, and check it against the seed if given
`

func main() {
	slog.SetDefault(slog.New(slog.DiscardHandler)) // Listen logs its address
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "new":
		err = cmdNew(os.Args[2:])
	case "record":
		err = cmdRecord(os.Args[2:])
	case "check":
		err = cmdCheck(os.Args[2:])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "qotp-dns:", err)
		os.Exit(1)
	}
}

func cmdNew(args []string) error {
	if len(args) != 1 {
		return errors.New("new takes one FILE")
	}
	var seed [seedSize]byte
	rand.Read(seed[:])
	// O_EXCL: an existing seed is a key in use, never overwritten
	f, err := os.OpenFile(args[0], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(f, hex.EncodeToString(seed[:])); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	l, err := listen(seed)
	if err != nil {
		return err
	}
	defer l.Close()
	fmt.Println(encodeID(l.PubKeyHash()))
	return nil
}

func cmdRecord(args []string) error {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	seedFile := fs.String("seed", "", "seed `FILE`")
	ttl := fs.Int("ttl", 3600, "TTL in seconds")
	binary := fs.Bool("binary", false, "the binary form: a zero byte and the 32 bytes of the ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *seedFile == "" || fs.NArg() != 1 {
		return errors.New("record needs -seed FILE and one HOST")
	}
	seed, err := readSeed(*seedFile)
	if err != nil {
		return err
	}
	l, err := listen(seed)
	if err != nil {
		return err
	}
	defer l.Close()

	id := l.PubKeyHash()
	text := qotp.DNSRecord(id)
	if *binary {
		text = "\x00" + string(id[:]) // see qotp.ParseDNSRecord
	}
	host := strings.TrimSuffix(fs.Arg(0), ".")
	fmt.Printf("_qotp.%s. %d IN TXT %s\n", host, *ttl, quote(text))
	return nil
}

func cmdCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	seedFile := fs.String("seed", "", "seed `FILE` the ID must match")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("check needs one HOST")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	id, err := qotp.LookupDNS(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	fmt.Printf("ID    %s\n", encodeID(id))

	if *seedFile == "" {
		return nil
	}
	seed, err := readSeed(*seedFile)
	if err != nil {
		return err
	}
	l, err := listen(seed)
	if err != nil {
		return err
	}
	defer l.Close()
	if l.PubKeyHash() != id {
		return fmt.Errorf("the ID in DNS is not the seed's, %s", encodeID(l.PubKeyHash()))
	}
	fmt.Println("seed  matches the ID")
	return nil
}

// listen makes a listener with the seed's keys, on loopback: only for its
// ID and records
func listen(seed [seedSize]byte) (*qotp.Listener, error) {
	return qotp.Listen(qotp.WithSeed(seed), qotp.WithListenAddr("127.0.0.1:0"))
}

func readSeed(file string) ([seedSize]byte, error) {
	var seed [seedSize]byte
	text, err := os.ReadFile(file)
	if err != nil {
		return seed, err
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(text)))
	if err != nil || len(b) != len(seed) {
		return seed, fmt.Errorf("%s: a seed is %d hex digits", file, 2*len(seed))
	}
	return [seedSize]byte(b), nil
}

func encodeID(id [32]byte) string {
	return base64.RawURLEncoding.EncodeToString(id[:])
}

// quote writes a TXT record's text as a zone-file string: printable ASCII
// as it is, every other byte, and " and \, as \DDD (decimal, RFC 1035)
func quote(text string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			fmt.Fprintf(&b, "\\%03d", c)
		} else {
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}
