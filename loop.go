package qotp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"
)

// =============================================================================
// Event loop: Listen receives one packet, Flush sends one, Loop alternates
// =============================================================================

// Listen reads and processes one packet. Returns the stream that received
// data, or nil on timeout or for a packet that carried none. An error is a
// failure of the socket, never of a packet.
func (l *Listener) Listen(timeoutNano uint64, nowNano uint64) (*Stream, error) {
	n, rAddr, lAddr, elapsedNano, err := l.localConn.ReadFromUDPAddrPort(l.readBuf, timeoutNano, nowNano)
	nowNano += elapsedNano // the arrival time

	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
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
		reply, err := l.answerRequest(encData, rAddr, msgType, nowNano)
		if reply != nil {
			err = l.localConn.WriteToUDPAddrPort(reply, rAddr, lAddr, nowNano)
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
		s := c.getOrCreateStream(p.streamId)
		// A Data packet that arrived first can be opened now
		if early, kept := l.early.remove(c.connId); kept {
			if sEarly, _ := l.receive(early, rAddr, lAddr, nowNano); sEarly != nil {
				return sEarly, nil
			}
		}
		return s, nil
	}
	return c.processIncomingPayload(p, payload, sn, nowNano), nil
}

// Flush sends one packet, round-robin over connections and streams, and
// returns how long until the next send is due
func (l *Listener) Flush(nowNano uint64) uint64 {
	l.expireHalfOpen(nowNano)

	minPacing := minDeadline
	if l.connMap.size() == 0 {
		return minPacing
	}

	startStreamID := l.currentStreamID

	for _, c := range l.connMap.iterator(l.currentConnID) {
		for _, stream := range c.streams.iterator(startStreamID) {
			dataSent, pacingNano, err := c.flushStream(stream, nowNano)
			if err != nil {
				slog.Info("closing connection", slog.Any("err", err))
				l.connMap.remove(c.connId)
				return minPacing
			}

			// Removing the cursor entry ends this walk; the rest of the
			// streams get their turn on the next Flush
			if stream.rcvClosed.Load() && stream.sndClosed.Load() && !c.rcv.hasPendingAckForStream(stream.streamID) {
				c.cleanupStream(stream.streamID)
				continue
			}

			if dataSent > 0 {
				l.currentConnID = &c.connId
				l.currentStreamID = &stream.streamID
				return 0
			}

			if c.lastReadTimeNano != 0 && nowNano > c.lastReadTimeNano+readDeadline {
				slog.Info("close connection, timeout",
					slog.Uint64("now", nowNano),
					slog.Uint64("last", c.lastReadTimeNano))
				l.connMap.remove(c.connId)
				return minPacing
			}

			if pacingNano < minPacing {
				minPacing = pacingNano
			}
		}
		startStreamID = nil
	}

	l.currentConnID = nil
	l.currentStreamID = nil
	return minPacing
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
