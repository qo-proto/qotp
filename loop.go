package qotp

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"
)

// =============================================================================
// Event loop: Listen receives one packet, Flush sends one, Loop alternates
// =============================================================================

// Listen reads and processes one packet; nowNano is Now(). Returns the stream that received
// data, or nil on timeout or for a packet that carried none. A stream that has
// something to read without a packet, such as its end, comes first (see
// Listener.ready). An error is a failure of the socket, never of a packet.
func (l *Listener) Listen(timeoutNano uint64, nowNano uint64) (*Stream, error) {
	if len(l.ready) > 0 {
		s := l.ready[0]
		l.ready = slices.Delete(l.ready, 0, 1)
		return s, nil
	}

	n, rAddr, lAddr, elapsedNano, err := l.localConn.ReadFromUDPAddrPort(l.readBuf, timeoutNano, nowNano)
	nowNano += elapsedNano // the arrival time

	if err != nil {
		if isTimeout(err) {
			return nil, nil
		}
		slog.Error("Listen/Error", slog.Any("error", err))
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}

	// A packet that cannot be processed is dropped: on an open port anyone
	// can send anything, and it must not stop the loop
	s, err := l.receive(l.readBuf[:n], rAddr, lAddr, nowNano)
	if err != nil {
		slog.Debug("packet dropped", slog.Any("error", err))
	}
	return s, nil
}

func (l *Listener) receive(encData []byte, rAddr netip.AddrPort, lAddr netip.Addr, nowNano uint64) (*Stream, error) {
	header := encData[0]
	if version := header & 0x1F; version != cryptoVersion {
		return nil, fmt.Errorf("unsupported version: %d", version)
	}
	msgType := cryptoMsgType(header >> 5)
	if len(encData) < minSize(msgType) {
		return nil, fmt.Errorf("packet too small for message type %d: %d bytes", msgType, len(encData))
	}

	if isRequest(msgType) {
		replies, err := l.answerRequest(encData, rAddr, msgType, nowNano)
		for _, reply := range replies {
			if err := l.localConn.WriteToUDPAddrPort(reply, rAddr, lAddr, nowNano); err != nil {
				return nil, err
			}
		}
		return nil, err
	}
	c, payload, sn, err := l.decodePacket(encData, rAddr, msgType, nowNano)
	if err != nil || c == nil {
		return nil, err
	}

	c.touched.Store(true)

	// Only the peer's newest packet says that it is alive and which of our
	// addresses it uses. Anyone can forge a handshake reply, which is not
	// sealed, or send a packet of the peer again. The replies count while we
	// wait for them, and so does the packet that made the connection.
	if sn > c.rcvSnHigh || c.hs != nil || c.lastReadTimeNano == 0 {
		c.lastReadTimeNano = max(c.lastReadTimeNano, nowNano)
		if lAddr.IsValid() {
			c.localAddr = lAddr
		}
	}
	if payload == nil { // a handshake message, or nothing to process
		return nil, nil
	}

	p, payload, err := decodeProto(payload)
	if err != nil {
		return nil, fmt.Errorf("decoding payload: %w", err)
	}
	if msgType == initCtIdRcv {
		// Its stream header only names the stream the answer travels on:
		// there is no data in it, and nothing to acknowledge. The answer is
		// our window, which any packet carries.
		c.processIncomingPayload(p, nil, sn, nowNano)
		c.rwndAnnounceDue = true
		s, _ := c.peerStream(p.streamId)
		return s, nil
	}
	return c.processIncomingPayload(p, payload, sn, nowNano), nil
}

// Flush sends one packet, round-robin over connections and streams, and
// returns how long until the next send is due; nowNano is Now()
func (l *Listener) Flush(nowNano uint64) uint64 {
	l.expireHalfOpen(nowNano)

	minPacing := minDeadline

	// What is left of the last walk would keep connections in memory that have
	// ended, with all their data
	clear(l.connBuf)
	clear(l.walkBuf)

	// Every connection once, starting after the one that sent last and
	// wrapping around; in each, every stream once, starting after the one of
	// that connection that sent last. The cursors stay when nothing is sent,
	// so the next free slot goes to the next in turn, not to the first.
	l.connBuf = l.connMap.ring(l.currentConnID, l.connBuf[:0])
	for _, c := range l.connBuf {
		// Nothing is due yet, and nothing has happened to it since we looked:
		// thousands of idle connections cost next to nothing
		if nowNano < c.dueNano && !c.touched.Load() {
			minPacing = min(minPacing, c.dueNano-nowNano)
			continue
		}
		c.touched.Store(false)
		c.dueNano = 0
		wait := minDeadline

		// Checked for every connection, also one whose streams have all
		// finished: nothing else would ever remove it
		if c.lastReadTimeNano != 0 && nowNano > c.lastReadTimeNano+readDeadline {
			slog.Info("close connection, timeout",
				slog.Uint64("now", nowNano),
				slog.Uint64("last", c.lastReadTimeNano))
			l.dropConn(c, fmt.Errorf("nothing received for %v", time.Duration(readDeadline)))
			continue
		}

		l.walkBuf = c.streams.ring(c.streamCursor, l.walkBuf[:0])
		if len(l.walkBuf) > 0 {
			c.finishedNano = 0
		} else if c.lastReadTimeNano != 0 { // not one just dialed, whose streams are to come
			pacingNano, err := c.flushFinished(nowNano)
			if err != nil {
				l.dropConn(c, err)
				continue
			}
			wait = min(wait, pacingNano)
		}
		for _, stream := range l.walkBuf {
			dataSent, pacingNano, err := c.flushStream(stream, nowNano)
			if err != nil {
				slog.Info("closing connection", slog.Any("err", err))
				l.dropConn(c, err)
				break
			}

			// A gap that has lasted too long, and the end of a stream, come
			// without a packet: Listen returns the stream for them
			gapNano := c.rcv.checkGap(stream.streamID, nowNano, stream.gapTimeoutNano.Load())
			ended := !stream.rcvClosed.Load() && c.rcv.isReadyToClose(stream.streamID)
			if gapNano == 0 || ended {
				l.ready = append(l.ready, stream)
			}
			if ended {
				stream.rcvClosed.Store(true)
			}
			if c.snd.checkStreamFullyAcked(stream.streamID) {
				stream.sndClosed.Store(true)
			}
			if stream.rcvClosed.Load() && stream.sndClosed.Load() {
				c.cleanupStream(stream)
			}

			if dataSent > 0 {
				l.currentConnID = new(c.connId) // a copy: a pointer into c would keep it in memory
				c.streamCursor = &stream.streamID
				return 0
			}

			wait = min(wait, pacingNano, gapNano)
		}
		c.dueNano = nowNano + wait
		minPacing = min(minPacing, wait)
	}

	return minPacing
}

// dropConn ends a connection that cannot go on. Its streams learn why from
// Read and Write, and Listen returns each of them, so a callback that only
// looks at the streams it is given sees them too: once, or twice for a
// stream with data still to read, which one Read takes in full, so that a
// callback reading once per call gets the data and then the error.
func (l *Listener) dropConn(c *Conn, cause error) {
	c.end(cause)
	for _, s := range c.streams.values() {
		l.ready = append(l.ready, s)
		if c.rcv.hasInOrder(s.streamID) {
			l.ready = append(l.ready, s)
		}
	}
	l.connMap.remove(c.connId)
}

// Loop runs until the context is cancelled or an error occurs. The callback
// runs after every Listen, with a nil stream on timeout, for periodic work.
func (l *Listener) Loop(ctx context.Context, callback func(ctx context.Context, s *Stream) error) error {
	for ctx.Err() == nil {
		waitNextNano := l.Flush(Now())
		s, err := l.Listen(waitNextNano, Now())
		if err != nil {
			return err
		}
		if err := callback(ctx, s); err != nil {
			return err
		}
	}
	return nil
}
