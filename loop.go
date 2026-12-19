package qotp

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"time"
)

// =============================================================================
// Event loop: Listen receives one packet, Flush sends one, Loop alternates
// =============================================================================

// Listen reads and processes one packet. Returns the stream that received
// data, or nil on timeout or for a packet that carried none. A stream of a
// connection that ended comes first, without a read (see dropConn). An
// error is a failure of the socket, never of a packet.
func (l *Listener) Listen(timeoutNano uint64, nowNano uint64) (*Stream, error) {
	if len(l.dropped) > 0 { // see dropConn
		s := l.dropped[0]
		l.dropped = l.dropped[1:]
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

	if nowNano > c.lastReadTimeNano {
		c.lastReadTimeNano = nowNano
	}
	if lAddr.IsValid() {
		c.localAddr = lAddr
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
		// there is no data in it, and nothing to acknowledge. Acknowledging
		// nothing could be taken for the acknowledgement of a close at the
		// same offset. The answer is our window, which any packet carries.
		c.processIncomingPayload(p, nil, sn, nowNano)
		c.rwndAnnounceDue = true
		return c.getOrCreateStream(p.streamId), nil
	}
	return c.processIncomingPayload(p, payload, sn, nowNano), nil
}

// Flush sends one packet, round-robin over connections and streams, and
// returns how long until the next send is due
func (l *Listener) Flush(nowNano uint64) uint64 {
	l.expireHalfOpen(nowNano)

	minPacing := minDeadline

	// Every connection once, starting after the one that sent last and
	// wrapping around; in each, every stream once, starting after the one of
	// that connection that sent last. The cursors stay when nothing is sent,
	// so the next free slot goes to the next in turn, not to the first.
	conns := l.connBuf[:0]
	for _, c := range l.connMap.iterator(l.currentConnID) {
		conns = append(conns, c)
	}
	if l.currentConnID != nil {
		for _, c := range l.connMap.iterator(nil) {
			if len(conns) > 0 && c == conns[0] {
				break
			}
			conns = append(conns, c)
			if c.connId == *l.currentConnID {
				break
			}
		}
	}
	l.connBuf = conns

	for _, c := range conns {
		// Checked for every connection, also one whose streams have all
		// finished: nothing else would ever remove it
		if c.lastReadTimeNano != 0 && nowNano > c.lastReadTimeNano+readDeadline {
			slog.Info("close connection, timeout",
				slog.Uint64("now", nowNano),
				slog.Uint64("last", c.lastReadTimeNano))
			l.dropConn(c, fmt.Errorf("nothing received for %v", time.Duration(readDeadline)))
			return minPacing
		}

		streams := l.walkBuf[:0]
		for _, s := range c.streams.iterator(c.streamCursor) {
			streams = append(streams, s)
		}
		if c.streamCursor != nil {
			for _, s := range c.streams.iterator(nil) {
				if len(streams) > 0 && s == streams[0] {
					break
				}
				streams = append(streams, s)
				if s.streamID == *c.streamCursor {
					break
				}
			}
		}
		l.walkBuf = streams

		for _, stream := range streams {
			dataSent, pacingNano, err := c.flushStream(stream, nowNano)
			if err != nil {
				slog.Info("closing connection", slog.Any("err", err))
				l.dropConn(c, err)
				return minPacing
			}

			if stream.rcvClosed.Load() && stream.sndClosed.Load() && !c.rcv.hasPendingAckForStream(stream.streamID) {
				c.cleanupStream(stream.streamID)
				continue
			}

			if dataSent > 0 {
				l.currentConnID = &c.connId
				c.streamCursor = &stream.streamID
				return 0
			}

			if pacingNano < minPacing {
				minPacing = pacingNano
			}
		}
	}

	return minPacing
}

// dropConn ends a connection that cannot go on. Its streams learn why from
// Read and Write, and Listen returns each of them, so a callback that only
// looks at the streams it is given sees them too: once, or twice for a
// stream with data still to read, which one Read takes in full, so that a
// callback reading once per call gets the data and then the error.
func (l *Listener) dropConn(c *Conn, cause error) {
	err := fmt.Errorf("%w: %w", ErrConnectionClosed, cause)
	c.closeErr.Store(&err)
	for _, s := range c.streams.iterator(nil) {
		l.dropped = append(l.dropped, s)
		if c.rcv.hasInOrder(s.streamID) {
			l.dropped = append(l.dropped, s)
		}
	}
	l.connMap.remove(c.connId)
}

// Loop runs until the context is cancelled or an error occurs. The callback
// runs after every Listen, with a nil stream on timeout, for periodic work.
func (l *Listener) Loop(ctx context.Context, callback func(ctx context.Context, s *Stream) error) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}

		waitNextNano := l.Flush(uint64(time.Now().UnixNano()))

		s, err := l.Listen(waitNextNano, uint64(time.Now().UnixNano()))
		if err != nil {
			return err
		}

		if err := callback(ctx, s); err != nil {
			return err
		}
	}
}
