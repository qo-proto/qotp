package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/qo-proto/qotp"
	"github.com/qo-proto/qotp/experiments/internal/bench"
	quic "github.com/quic-go/quic-go"
)

// writeSize is how much an upload over TCP or QUIC writes at a time. Progress
// is known only between writes, so on a slow link it has to be small: at
// 1 Mbit/s shared by three, 256 kB take six seconds.
const writeSize = 16 * 1024

// =============================================================================
// TCP
// =============================================================================

// tcpRunner is runTCP with a congestion control; empty is the kernel's default.
func tcpRunner(congestion string) runFn {
	d := net.Dialer{Timeout: dialTimeout}
	if congestion != "" {
		d.Control = setCongestion(congestion)
	}
	return func(addr string, dir bench.Dir, size uint64, until time.Time, prog *atomic.Uint64) (time.Duration, error) {
		return runTCP(&d, addr, dir, size, until, prog)
	}
}

func runTCP(d *net.Dialer, addr string, dir bench.Dir, size uint64, until time.Time, prog *atomic.Uint64) (time.Duration, error) {
	c, err := d.Dial("tcp", addr)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	c.SetWriteDeadline(until)
	tc, _ := c.(*net.TCPConn)

	start := time.Now()
	if _, err := c.Write(bench.EncodeHeader(dir, size)); err != nil {
		return 0, err
	}

	if dir == bench.Download {
		if err := drain(c, size, until, prog); err != nil {
			return 0, err
		}
		return time.Since(start), nil
	}

	filler := bench.Filler()[:writeSize]
	for sent := uint64(0); sent < size && !expired(until); {
		n := uint64(len(filler))
		if r := size - sent; r < n {
			n = r
		}
		w, err := c.Write(filler[:n])
		if err != nil && !expired(until) {
			return 0, err
		}
		sent += uint64(w)
		// Write-side bytes overstate delivery by the kernel send buffer; ask
		// the kernel what the peer actually acked.
		if tc != nil {
			if acked, ok := tcpBytesAcked(tc); ok {
				prog.Store(acked)
				continue
			}
		}
		prog.Store(sent)
	}
	if until.IsZero() {
		var ack [1]byte
		if _, err := io.ReadFull(c, ack[:]); err != nil {
			return 0, err
		}
		prog.Store(size)
	}
	return time.Since(start), nil
}

// =============================================================================
// QUIC
// =============================================================================

func runQUIC(addr string, dir bench.Dir, size uint64, until time.Time, prog *atomic.Uint64) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout())
	defer cancel()

	dialCtx, dialCancel := context.WithTimeout(ctx, dialTimeout)
	defer dialCancel()
	conn, err := quic.DialAddr(dialCtx, addr, bench.ClientTLS(), &quic.Config{MaxIdleTimeout: idleTimeout})
	if err != nil {
		return 0, err
	}
	defer conn.CloseWithError(0, "")

	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return 0, err
	}
	defer s.Close()
	s.SetWriteDeadline(until)

	start := time.Now()
	if _, err := s.Write(bench.EncodeHeader(dir, size)); err != nil {
		return 0, err
	}

	if dir == bench.Download {
		if err := drain(s, size, until, prog); err != nil {
			return 0, err
		}
		return time.Since(start), nil
	}

	filler := bench.Filler()[:writeSize]
	for sent := uint64(0); sent < size && !expired(until); {
		n := uint64(len(filler))
		if r := size - sent; r < n {
			n = r
		}
		w, err := s.Write(filler[:n])
		if err != nil && !expired(until) {
			return 0, err
		}
		sent += uint64(w)
		prog.Store(sent)
	}
	if until.IsZero() {
		var ack [1]byte
		if _, err := io.ReadFull(s, ack[:]); err != nil {
			return 0, err
		}
		prog.Store(size)
	}
	return time.Since(start), nil
}

// =============================================================================
// QOTP
//
// Event-loop driven: the transfer is a state machine advanced by the Loop
// callback, which returns errDone to break out once the run finishes.
// =============================================================================

var errDone = errors.New("done")

func runQOTP(addr string, dir bench.Dir, size uint64, until time.Time, prog *atomic.Uint64) (time.Duration, error) {
	ln, err := qotp.Listen(qotp.WithListenAddr("0.0.0.0:0"))
	if err != nil {
		return 0, err
	}
	defer ln.Close()

	conn, err := ln.Dial(addr)
	if err != nil {
		return 0, err
	}
	stream := conn.Stream(0)
	if stream == nil {
		return 0, fmt.Errorf("qotp: stream 0 unavailable")
	}

	hdr := bench.EncodeHeader(dir, size)
	filler := bench.Filler()
	toSend := uint64(len(hdr))
	if dir == bench.Upload {
		toSend += size
	}

	var sent, recvd uint64
	start := time.Now()
	var dur time.Duration

	ctx, cancel := context.WithTimeout(context.Background(), runTimeout())
	defer cancel()

	loopErr := ln.Loop(ctx, func(ctx context.Context, s *qotp.Stream) error {
		if expired(until) {
			dur = time.Since(start)
			return errDone
		}
		if sent < toSend {
			var chunk []byte
			switch {
			case sent < uint64(len(hdr)):
				chunk = hdr[sent:]
			default:
				n := uint64(len(filler))
				if r := toSend - sent; r < n {
					n = r
				}
				chunk = filler[:n]
			}
			n, err := stream.Write(chunk)
			if err != nil {
				return err
			}
			sent += uint64(n)
		}

		data, err := stream.Read()
		if errors.Is(err, qotp.ErrConnectionClosed) {
			return err
		}
		recvd += uint64(len(data))

		if dir == bench.Upload {
			// BytesDelivered is connection-wide acked payload, which includes
			// the 9-byte header; the send buffer holds 16MB, so write-side
			// bytes would be badly wrong here.
			if d := stream.BytesDelivered(); d > uint64(len(hdr)) {
				prog.Store(d - uint64(len(hdr)))
			}
			if until.IsZero() && recvd >= 1 { // the server's ack
				dur = time.Since(start)
				prog.Store(size)
				return errDone
			}
		} else {
			// Sample arrival, not in-order delivery: Read() hands out only
			// contiguous data, so recvd freezes while a head-of-line hole is
			// unrepaired even though the link is busy, drawing a stall into
			// the rate curve that never happened on the wire. BytesReceived is
			// the counterpart of the upload branch's BytesDelivered, so both
			// directions measure the same thing. Completion still waits for
			// delivery, as it does for tcp and quic.
			prog.Store(stream.BytesReceived())
			if until.IsZero() && recvd >= size {
				dur = time.Since(start)
				prog.Store(size)
				return errDone
			}
		}
		return nil
	})
	if loopErr != nil && !errors.Is(loopErr, errDone) {
		return 0, loopErr
	}
	if dur == 0 {
		return 0, fmt.Errorf("qotp: transfer did not complete")
	}
	return dur, nil
}

func expired(until time.Time) bool {
	return !until.IsZero() && !time.Now().Before(until)
}

// drain reads size bytes, or until the deadline in duration mode.
func drain(r io.Reader, size uint64, until time.Time, prog *atomic.Uint64) error {
	buf := make([]byte, bench.Chunk)
	var got uint64
	for got < size && !expired(until) {
		n := uint64(len(buf))
		if rem := size - got; rem < n {
			n = rem
		}
		k, err := r.Read(buf[:n])
		if k > 0 {
			got += uint64(k)
			prog.Store(got)
		}
		if got >= size {
			return nil // a final short read may also report EOF
		}
		if err != nil {
			return err
		}
	}
	return nil
}
