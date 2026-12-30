package qotp

import (
	"bytes"
	"math"
	"testing"
)

func FuzzPayload(f *testing.F) {
	// Add seed corpus
	payloads := []struct {
		header *payloadHeader
		data   []byte
	}{
		{
			// DATA with ACK
			header: &payloadHeader{
				streamId:     1,
				streamOffset: 100,
				ack:          &ack{streamId: 10, offset: 200, len: 10},
			},
			data: []byte("test data"),
		},
		{
			// DATA no ACK (ping with empty data)
			header: &payloadHeader{
				streamId:     5,
				streamOffset: 50,
			},
			data: []byte{},
		},
		{
			// CLOSE with ACK
			header: &payloadHeader{
				isClose:      true,
				streamId:     10,
				streamOffset: 1000,
				ack:          &ack{streamId: 20, offset: 500, len: 100},
			},
			data: []byte("closing"),
		},
		{
			// CLOSE no ACK
			header: &payloadHeader{
				isClose:      true,
				streamId:     15,
				streamOffset: 200,
			},
			data: []byte{},
		},
		{
			// regular ack (nil userData, no data header)
			header: &payloadHeader{
				ack: &ack{streamId: 30, offset: 300, len: 50},
			},
			data: nil,
		},
		{
			// Max values
			header: &payloadHeader{
				streamId:     math.MaxUint32,
				streamOffset: math.MaxUint64,
			},
			data: []byte("max"),
		},
		{
			// A 48-bit ACK offset before a 24-bit stream offset
			header: &payloadHeader{
				streamId:     1,
				streamOffset: 100,
				ack:          &ack{streamId: 2, offset: 1 << 40, len: 100},
			},
			data: []byte("mixed"),
		},
		{
			// Every flag at once
			header: &payloadHeader{
				isClose:      true,
				unreliable:   true,
				maxPU:        1400,
				streamId:     3,
				streamOffset: 1 << 30,
				ack:          &ack{streamId: 4, offset: 1 << 30, len: 100},
			},
			data: []byte("all"),
		},
	}

	for _, p := range payloads {
		encoded := encodeProto(p.header, p.data)
		f.Add(encoded)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		decoded, payloadData, err := decodeProto(data)
		if err != nil {
			t.Skip()
		}

		// Re-encode and decode
		reEncoded := encodeProto(decoded, payloadData)
		reDecoded, reDecodedData, err := decodeProto(reEncoded)
		if err != nil {
			t.Fatal("Failed to decode our own encoded data:", err)
		}

		// Compare data
		if !bytes.Equal(payloadData, reDecodedData) {
			t.Fatalf("Data mismatch: original=%v, reDecoded=%v", payloadData, reDecodedData)
		}

		// Compare payload fields
		if decoded.isClose != reDecoded.isClose {
			t.Fatal("IsClose mismatch")
		}
		if decoded.streamId != reDecoded.streamId {
			t.Fatal("StreamID mismatch")
		}
		if decoded.streamOffset != reDecoded.streamOffset {
			t.Fatal("StreamOffset mismatch")
		}
		if decoded.unreliable != reDecoded.unreliable {
			t.Fatal("Unreliable mismatch")
		}
		if decoded.maxPU != reDecoded.maxPU {
			t.Fatal("MaxPU mismatch")
		}

		// Compare Ack
		if (decoded.ack == nil) != (reDecoded.ack == nil) {
			t.Fatal("Ack presence mismatch")
		}
		if decoded.ack != nil {
			if decoded.ack.streamId != reDecoded.ack.streamId {
				t.Fatal("Ack.streamID mismatch")
			}
			if decoded.ack.offset != reDecoded.ack.offset {
				t.Fatal("Ack.offset mismatch")
			}
			if decoded.ack.len != reDecoded.ack.len {
				t.Fatal("Ack.len mismatch")
			}
		}

		// rcvWnd rides the header on every packet; its encoding is lossy, so
		// compare the encoded forms
		enc1 := encodeRcvWindow(decoded.rcvWnd)
		enc2 := encodeRcvWindow(reDecoded.rcvWnd)
		if enc1 != enc2 {
			t.Fatalf("rcvWnd encodes differently: %d->%d vs %d->%d",
				decoded.rcvWnd, enc1, reDecoded.rcvWnd, enc2)
		}
	})
}
