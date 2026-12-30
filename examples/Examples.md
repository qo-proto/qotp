# QOTP Examples

Progressive examples from simple to advanced, demonstrating all public API functions.

## Example 1: Minimal Echo Server

The simplest possible server - echoes back whatever it receives.

```go
package main

import (
    "context"
    "io"
    "log"

    "github.com/qo-proto/qotp"
)

func main() {
    // Create listener on random port
    listener, err := qotp.Listen()
    if err != nil {
        log.Fatal(err)
    }
    defer listener.Close()

    log.Println("Server started")

    // Run event loop
    ctx := context.Background()
    listener.Loop(ctx, func(ctx context.Context, stream *qotp.Stream) error {
        if stream == nil {
            return nil // No data yet
        }

        data, err := stream.Read()
        if err == io.EOF {
            return nil // Stream closed
        }
        if err != nil {
            // The connection ended (wraps qotp.ErrConnectionClosed).
            // Returning err would end the loop for every peer.
            log.Println(err)
            return nil
        }

        if len(data) > 0 {
            stream.Write(data) // Echo back
        }

        return nil
    })
}
```

## Example 2: Minimal Client

Connect to a server and send a message.

```go
package main

import (
    "context"
    "fmt"
    "io"
    "log"
    "time"

    "github.com/qo-proto/qotp"
)

func main() {
    listener, err := qotp.Listen()
    if err != nil {
        log.Fatal(err)
    }
    defer listener.Close()

    // Connect to server (asks for its identity key first, then the handshake)
    conn, err := listener.Dial("127.0.0.1:8888")
    if err != nil {
        log.Fatal(err)
    }

    // Get stream 0
    stream := conn.Stream(0)

    // Send data
    stream.Write([]byte("Hello, QOTP!"))

    // Run loop to receive response
    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
    defer cancel()

    listener.Loop(ctx, func(ctx context.Context, s *qotp.Stream) error {
        if s == nil {
            return nil
        }

        data, err := s.Read()
        if err == io.EOF {
            return nil
        }
        if err != nil {
            return err
        }

        if len(data) > 0 {
            fmt.Println("Received:", string(data))
            cancel() // Done
        }
        return nil
    })
}
```

## Example 3: Fixed Listen Address

Bind to a specific address and port.

```go
listener, err := qotp.Listen(
    qotp.WithListenAddr("0.0.0.0:8888"),
)
```

## Example 4: Deterministic Keys

Use a seed to derive a peer's two keys, the identity key (X-Wing) and the
signing key (ML-DSA-87), from one secret. Useful for:
- Keeping the same identity across restarts
- Having a stable ID (the hash over both keys) that peers can check

```go
// From raw bytes
var seed [64]byte
copy(seed[:], someBytes)
listener, err := qotp.Listen(qotp.WithSeed(seed))

// From a hex string in a config file
b, _ := hex.DecodeString("1234567890abcdef...")
listener, err := qotp.Listen(qotp.WithSeed([64]byte(b)))

// The listener's ID: 32 bytes, small enough for a DNS record
id := listener.PubKeyHash()
```

## Example 5: Knowing Who the Peer Is

A peer's ID is a SHA3-256 hash over its identity key and its signing key. The
identity keys themselves are 1216 bytes, too large to hand out beside an
address, so the peers exchange them in the handshake and each proves that it
holds its own.

```go
// Client: connect only to the peer with this ID, or the dial fails
clientListener, _ := qotp.Listen(qotp.WithSeed(clientSeed))
conn, err := clientListener.DialWithHash("127.0.0.1:8888", id)

stream := conn.Stream(0)
stream.Write([]byte("hello"))
```

With the peer's identity given beforehand, the dial does not ask for it, and
data goes out after one round trip instead of two. The identity is 1248
bytes, the identity key and the hash of the signing key; it may come from
anywhere, as it counts only for the ID it hashes to:

```go
// identity is the server's serverListener.Identity()
id, err := clientListener.AddPeerIdentity(identity)
conn, err := clientListener.DialWithHash("127.0.0.1:8888", id)
```

The ID can come from DNS. The server publishes one TXT record at
`_qotp.<host>`, which `qotp.DNSRecord(id)` makes (or `go run ./cmd/qotp-dns
record -seed FILE HOST` prints, with `-binary` in binary). The client reads
either:

```go
id, err := qotp.LookupDNS(ctx, "example.com")
if err != nil {
    return err // errors.Is(err, qotp.ErrNoDNSRecord): the host publishes no ID
}
conn, err := clientListener.DialWithHash("example.com:8888", id)
```

Both sides can ask who the peer is. The answer is there once the handshake
has proven it:

```go
// Server, in the Loop callback
if peer, proven := stream.PeerPubKeyHash(); proven {
    fmt.Printf("request from %x\n", peer)
}
```

A peer that should not be recognized from one connection to the next uses a
listener without a seed: its keys, and so its ID, are new.

### Signing what the protocol on top sends

The ID also names the peer's signing key, which QOTP itself never uses or
sends. A protocol on top signs with it, and anyone who has the signing key and
the hash of the identity key can trace the signature to the ID, with or
without a connection:

```go
// The signer: sends pubKeySig, pubKeyIdHash and the signature along
prvKeySig := listener.PrvKeySig() // *mldsa.PrivateKey, ML-DSA-87
sig, _ := prvKeySig.Sign(nil, msg, &mldsa.Options{})
pubKeySig, pubKeyIdHash := prvKeySig.PublicKey().Bytes(), listener.PubKeyIdHash()

// Anyone, later: is this signed by the peer with this ID?
if qotp.PubKeyHash(pubKeyIdHash, pubKeySig) == id {
    pk, _ := mldsa.NewPublicKey(mldsa.MLDSA87(), pubKeySig)
    err := mldsa.Verify(pk, msg, sig, &mldsa.Options{})
}
```

What is signed should include the signer's ID: the handshake proves that a
peer holds its identity key, not its signing key. To use a signing key of your
own, pass `qotp.WithPrvKeySig(key)`; without it and without a seed, the
listener makes a new one.

## Example 6: Multiple Streams

A single connection can multiplex multiple independent streams.

```go
conn, _ := listener.Dial("127.0.0.1:8888")

// Create multiple streams
stream0 := conn.Stream(0) // Control channel
stream1 := conn.Stream(1) // Data channel
stream2 := conn.Stream(2) // Another channel

// Each stream is independent
stream0.Write([]byte("control message"))
stream1.Write([]byte("data payload"))
stream2.Write([]byte("parallel data"))

// Close streams independently
stream1.Close() // Only closes stream 1
```

## Example 7: Stream Lifecycle

Understanding stream states and graceful close.

```go
stream := conn.Stream(0)

// Initiate close (sends FIN)
stream.Close()

// After Close():
stream.Write([]byte("x")) // returns io.EOF

// The receive direction is reported by Read: io.EOF once the peer's FIN
// and everything before it have been delivered.

// Once our FIN is ACKed and the peer's FIN has been read, the stream is
// finished: the loop drops it, and conn.Stream(0) returns nil from then on.

// If the connection ends first (the handshake or a retransmit ran out of
// attempts, or nothing arrived for 30 s), Read returns the data received in
// order, then an error wrapping qotp.ErrConnectionClosed; Write returns it.
// Listen returns each stream of the connection once more (twice if it has
// data left to read), so the Loop callback sees it:
if _, err := stream.Read(); errors.Is(err, qotp.ErrConnectionClosed) {
    log.Println(err) // e.g. "connection closed: nothing received for 30s"
}
```

## Example 8: Graceful Shutdown

Wait for all streams to complete before closing.

```go
ctx, cancel := context.WithCancel(context.Background())

// Signal shutdown (e.g., from signal handler)
go func() {
    <-shutdownChan
    cancel()
}()

// Run until context cancelled
listener.Loop(ctx, func(ctx context.Context, s *qotp.Stream) error {
    // ... handle streams
    return nil
})

// After Loop returns, wait for active streams
for listener.HasActiveStreams() {
    // Keep flushing to send FINs and pending ACKs, and listening (up to
    // 10ms) for the peer's: Flush alone never sees our FIN acknowledged
    listener.Flush(qotp.Now())
    listener.Listen(10_000_000, qotp.Now())
}

listener.Close()
```

## Example 9: Keep-Alive with Ping

QOTP has no automatic keep-alive, and a connection that hears nothing for 30s
ends (its streams then return `ErrConnectionClosed`). Call `Ping()`
periodically (e.g. every 20-25s) to keep an idle connection and its NAT
bindings alive; the peer's ACK keeps it alive on both sides.

## Example 10: Custom maxPU

Adjust the maximum payload unit, the largest UDP payload, for your network. Default is `interfaceMTU - 48` (typically 1452 for Ethernet); a smaller value is raised to 1232.

```go
listener, err := qotp.Listen(
    qotp.WithMaxPU(1372), // Smaller payload for tunnels/VPNs (1420 - 48)
)
```

Connections start at a conservative 1232 bytes and negotiate up to `min(local, remote)` maxPU. A peer sends its `maxPU` on its packets until one of them has been acknowledged. The negotiated size is used once the path has carried it: until an ACK for a packet of that size comes back, data goes out at the largest size proven (at least 1232), and one packet at a time at the negotiated size, as a probe. A lost probe is not taken for congestion. If 4 probes are lost while later packets get through, the connection stays at 1232 bytes; a confirmed size is never lowered.

A listener holds at most 4096 handshakes that peers have started and not finished, about 300 bytes each; above that the oldest is dropped.

A peer can have at most 4096 streams open on a connection. A packet for one more is not acknowledged, so the peer sends it again until another stream has finished. A stream is finished when both sides have closed it: a server has to call `Close()` on its side too. The streams you open yourself are not limited.

## Example 11: Low-Level Control (Listen + Flush)

For advanced use cases, you can call Listen and Flush separately.

```go
listener, _ := qotp.Listen(qotp.WithListenAddr("0.0.0.0:8888"))

for {
    // Send what is due; it returns how long until the next send is
    waitNano := listener.Flush(qotp.Now())

    // Receive one packet, or wait until then
    stream, err := listener.Listen(waitNano, qotp.Now())
    if err != nil {
        return err // the socket failed
    }
    
    if stream != nil {
        data, _ := stream.Read()
        if len(data) > 0 {
            stream.Write([]byte("response"))
        }
    }
}
```

This is what `Loop` does. The time is always `qotp.Now()`, never
`time.Now().UnixNano()`: QOTP's clock does not jump when the system's is set.

## Example 12: Connection Info

Get identifiers for logging/debugging.

```go
stream := conn.Stream(5)

fmt.Printf("Connection ID: %d\n", stream.ConnID())
fmt.Printf("Stream ID: %d\n", stream.StreamID())
```

## Example 13: Handling Partial Writes

Write may return less than requested if buffer is full.

```go
data := make([]byte, 10_000_000) // 10MB

written := 0
for written < len(data) {
    n, err := stream.Write(data[written:])
    if err == io.EOF {
        log.Println("stream closed")
        break
    }
    if err != nil {
        log.Fatal(err)
    }
    written += n
    
    if n == 0 {
        // Buffer full, need to flush
        time.Sleep(10 * time.Millisecond)
    }
}
```

## Example 14: Check Connection Activity

```go
// Check if any connection has active streams
if listener.HasActiveStreams() {
    log.Println("Still processing...")
}
```

## Example 15: Unreliable (Best-Effort) Streams

For real-time traffic (audio, video, game state) where retransmitting stale
data is worse than dropping it. Lost data is skipped after a gap timeout
instead of being retransmitted, so the application must frame its own messages.

```go
stream := conn.Stream(1)
stream.SetReliable(false) // call before the first Write

stream.Write(frame) // sent once, never retransmitted

// On the receiving side, in the Loop callback: Read() delivers what arrived,
// and lost ranges are silently skipped.
// Optional: how long to wait for a missing packet before skipping it
// (default 100ms). It is a setting of the side that reads.
s.SetGapTimeoutNano(50_000_000)
data, err := s.Read()
```

Close (FIN) is always reliable, even on unreliable streams.

---

## API Summary

### Listener Creation

| Function | Description |
|----------|-------------|
| `Listen(options...)` | Create a new listener |
| `WithListenAddr(addr)` | Bind to specific address |
| `WithMaxPU(maxPU)` | Set max UDP payload (default: interfaceMTU - 48, at least 1232) |
| `WithSeed(seed)` | Both keys from 64 bytes: a stable ID |
| `WithPrvKeyId(key)` | Use a specific identity key (X-Wing, `hpke.MLKEM768X25519()`) |
| `WithPrvKeySig(key)` | Use a specific signing key (ML-DSA-87) |

### Listener Methods

| Method | Description |
|--------|-------------|
| `Close()` | Close the listener and end all connections at once (see Example 8 to finish first) |
| `Loop(ctx, callback)` | Run event loop (recommended) |
| `Listen(timeout, qotp.Now())` | Receive one packet (low-level); first returns the streams that have something to read without one: a gap was skipped, the end was reached, or the connection ended (twice for one with data left to read) |
| `Flush(qotp.Now())` | Send pending data (low-level) |
| `HasActiveStreams()` | Check for active streams |
| `Dial("host:port")` | Connect to whoever answers at the address |
| `DialWithHash("host:port", id)` | Connect only to the peer with this ID |
| `Identity()` | What the listener shows of itself in a handshake (1248 bytes), for a peer's `AddPeerIdentity` |
| `AddPeerIdentity(identity)` | Make a peer's identity known and get its ID: a `DialWithHash` to it sends data after one round trip instead of two |
| `PubKeyHash()` | The listener's ID: a hash over its identity key and its signing key |
| `PubKeyIdHash()` | The hash of the identity key, handed out with a signature |
| `PrvKeySig()` | The signing key, for the protocol on top |

### Connection Methods

`Dial` and `DialWithHash` return a `*Conn`:

| Method | Description |
|--------|-------------|
| `Stream(id)` | Get or create stream (nil once it has finished) |

### Stream Methods

| Method | Description |
|--------|-------------|
| `Read()` | Read available data; io.EOF after the peer's FIN; once the connection has ended, an error wrapping `ErrConnectionClosed` after the data received in order |
| `Write(data)` | Queue data for sending (may take less than all); io.EOF once closing; an error wrapping `ErrConnectionClosed` once the connection has ended |
| `Close()` | Initiate graceful close |
| `Ping()` | Send a ping, again if it is lost, to keep an idle connection |
| `SetReliable(bool)` | Toggle retransmission (default true; set before first Write). Carried as a flag on every packet of the stream |
| `SetGapTimeoutNano(nano)` | How long an unreliable stream waits for a missing packet before skipping it (default 100ms) |
| `StreamID()` | Get stream ID |
| `ConnID()` | Get connection ID |
| `PeerPubKeyHash()` | The peer's ID, once the handshake has proven it |
| `BytesDelivered()` | The connection's acknowledged payload, of all its streams and in any order |
| `BytesReceived()` | The connection's payload received, counted on arrival |

### Package

| Name | Description |
|------|-------------|
| `PubKeyHash(pubKeyIdHash, pubKeySig)` | The ID for a hash of an identity key and a signing key, to check a signature |
| `DNSRecord(id)` | The TXT record that publishes an ID at `_qotp.<host>`, as text |
| `ParseDNSRecord(record)` | The ID in one TXT record, in text or in binary (0x00 and the 32 bytes) |
| `Now()` | The clock that `Listen` and `Flush` take |
| `LookupDNS(ctx, host)` | The ID a host publishes in DNS, in either form |
| `ErrNoDNSRecord` | Returned by `LookupDNS` for a host that publishes no ID, and by `ParseDNSRecord` for a record of another kind |
| `ErrConnectionClosed` | Wrapped, with the cause, by Read and Write on the streams of a connection that ended |

---

## Missing API (Consider Adding)

| Method | Description |
|--------|-------------|
| `Listener.LocalAddr()` | Get listen address |
