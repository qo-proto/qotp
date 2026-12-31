# QOTP - Quite OK Transport Protocol

⚠️ **Warning**: Protocol format is not final and may change.

A UDP-based transport protocol with an opinionated approach, similar to QUIC but focused on reasonable defaults over configurability. Goals: lower complexity, simplicity, security, and reasonable performance.

QOTP is P2P-friendly, supporting UDP hole punching, multi-homing (packets from different source addresses), out-of-band key exchange, no TIME_WAIT state, and single socket for multiple connections.

## Example

The following [link](examples/Examples.md) shows example usage. Here is the most basic example that echoes back whatever it receives.

```go
package main

import (
    "context"
    "errors"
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
        if errors.Is(err, qotp.ErrConnectionClosed) {
            return nil // Peer gone; keep serving the others
        }
        if err != nil {
            return err
        }

        if len(data) > 0 {
            stream.Write(data) // Echo back
        }

        return nil
    })
}
```

## Key Design Choices

- **Single crypto suite**: X-Wing (ML-KEM-768 + X25519)/chacha20poly1305, a hybrid key exchange: post-quantum, and as strong as X25519 should ML-KEM fail
- **Always encrypted**: No plaintext option
- **Key ratchet**: keys are replaced by a one-way hash before the sequence number can wrap; nothing is exchanged for it
- **Mutual authentication**: both peers prove the identity key they present; a peer's ID is a 32-byte hash over that key and its signing key
- **Identity by hash**: the 1216-byte identity keys are exchanged in band; only the ID needs publishing, in one DNS TXT record for instance (see DNS)
- **Signatures anyone can check**: the ID also names an ML-DSA-87 signing key, so a protocol on top can sign what it sends and anyone can trace the signature to the ID, long after the connection
- **PQNoise pattern**: the handshake is pqIX of PQNoise, the KEM version of the Noise framework, and pqIK when the dialed peer's identity is known; with X-Wing for every key it is hybrid in all three key pairs, not only in the ephemeral one as with Noise's HFS extension; split into packets that arrive in any order, and not a Noise protocol (Why, A.2)
- **One handshake**: three requests, three replies, and data flows two round trips after the dial, once the dialed peer has proven itself; one round trip when its identity is known from an earlier connection. No 0-RTT, no early data, no packet that can be replayed
- **No reflection**: until an address is proven, a peer sends one reply, smaller than the request, for each request it receives
- **BBR-style congestion control**: paces at the measured delivery rate, bounds the data in flight by congestion loss, and tells random loss from congestion, so it carries lossy paths and shares a bottleneck with TCP and QUIC
- **Connection-level flow control**: Congestion control at connection level, not per-stream
- **Simple teardown**: FIN/ACK with timeout
- **Compact**: ~3.7k LoC source code (find . -maxdepth 1 -type f ! -name '*_test.go' -print0 | xargs -0 tokei)

In QOTP, there is 1 supported crypto algorithm (X-Wing/chacha20-poly1305) as in contrast to TLS with
many options. It is mentioned [here](https://www.cs.auckland.ac.nz/~pgut001/pubs/bollocks.pdf) that there
are 60 RFCs for TLS. However, the [Wikipedia](https://en.wikipedia.org/wiki/Transport_Layer_Security) site
only mentions 9 primary RFCs and 48 extensions and informational RFCs, totalling 57 RFC.

## Similar Projects

* https://github.com/Tribler/utp4j
* https://github.com/quic-go/quic-go
* https://github.com/skywind3000/kcp (no encryption)
* https://github.com/johnsonjh/gfcp (golang version)
* https://eprints.ost.ch/id/eprint/846/
* https://eprints.ost.ch/id/eprint/879/ (https://github.com/stalder-n/lrp2p-go)
* https://eprints.ost.ch/id/eprint/979/
* PQNoise, https://doi.org/10.1145/3548606.3560577 (implemented by https://github.com/NicsTr/clatter): the handshake's pattern, pqIX/pqIK
* Noise HFS, KEM-based Hybrid Forward Secrecy for Noise, https://github.com/noiseprotocol/noise_hfs_spec/blob/master/noise_hfs.md: Noise's hybrid, a KEM beside the ephemeral Diffie-Hellman only (tokens `e1`, `ekem1`)
* Hybrid PQNoise, Renckens et al., SecITC 2024, https://doi.org/10.1007/978-3-031-87760-5_12: each interactive Noise pattern combined with its PQNoise counterpart, X25519 and Kyber512
* X-Wing, https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/ (in HPKE: https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/): the hybrid KEM of every key pair, ML-KEM-768 and X25519

## Core Assumptions

* Max RTT: Up to 30 seconds connection timeout (no hard RTT limit; an RTT sample above 30s is logged and discarded)
* Packet identification: Stream offset (24 or 48-bit) + length (16-bit)
* maxPU (maximum payload unit, the largest UDP payload a peer accepts): `interfaceMTU - 48` (typically 1452 for Ethernet; configurable via `WithMaxPU`)
  * Connections start at `conservativeMTU` (1232) and negotiate up via the `maxPU` field, which a peer sends until it has been acknowledged; data goes out at the negotiated size once the path has carried a packet of it (see Path MTU)
* Buffer capacity: 16MB send + 16MB receive (configurable constants)
* Path asymmetry: the return direction carries at least 1:15 of the forward rate
  * Every data packet is answered by its own ACK packet, 72 bytes on the wire (IPv4) against 1480: about 1:20 of the forward rate goes back as ACKs
  * On a path more asymmetric than that (some cable gigabit tiers, ADSL) the ACKs fill the return direction, and the forward rate is limited to what they let through
* Crypto sequence space: 48-bit sequence number per key
  * Separate from transport layer stream offsets
  * At 2^47 packets a sender ratchets its key; the sequence number then restarts at 1 under the new key (0 is the dialed peer's confirmation, see Completion)
  * Connection lifetime is unbounded via the ratchet
* Transport sequence space: 48-bit stream offsets per stream
  * Multiple independent streams per connection

## Protocol Specification

### Message Flow

*Snd* dials, *Rcv* is dialed. Three key pairs make the session key, each the
same way: the public key (1216 bytes) travels one way, a ciphertext made from
it (1120 bytes) comes back, and both sides hold the 32-byte secret inside.
Every pair is X-Wing, the hybrid of ML-KEM-768 and X25519 (an ML-KEM key or
ciphertext followed by an X25519 one): the secret holds as long as either
does. A key and a ciphertext do not fit one packet, so each has its own;
everything fits the IPv6 minimum MTU.

| Pair | Whose | Its secret gives |
|---|---|---|
| `Ep` | Snd's ephemeral key, new for every connection | forward secrecy, and proof of Snd's address |
| `IdSnd` | Snd's identity key | proof of Snd's identity |
| `IdRcv` | Rcv's identity key | proof of Rcv's identity |

Names say what a value is (`pubKey`, `ct` for ciphertext, `secret`) and which
pair it belongs to. A message is named for the value it carries. A key
travels alone, and so does `ctEp`; a ciphertext for an identity key travels
with `hashSig`, the hash of its sender's signing key (see Identity), which is
how each side learns the other's.

```
Flight 1, Snd → Rcv (unencrypted, each padded to 1232 bytes)
  InitKeyEp      pubKeyEp
  InitKeyIdSnd   pubKeyIdSnd
  InitReqIdRcv   nothing: asks for Rcv's identity key

Flight 2, Rcv → Snd (unencrypted, one reply per request)
  InitCtEp       ctEp                  1129 bytes
  InitCtIdSnd    ctIdSnd, hashSigRcv   1161 bytes
  InitKeyIdRcv   pubKeyIdRcv           1225 bytes, no state kept

Flight 3, Snd → Rcv (sealed under the session key)
  InitCtIdRcv    ctIdRcv, hashSigSnd   1194 bytes, no stream data (with Snd's maxPU)

Flight 4, Rcv → Snd (sealed under the session key)
  Data           Rcv's answer; from here on both sides send normally
```

When Snd knows Rcv's identity already (see Identity), its ciphertext goes
with the first flight, and Rcv proves itself with the second:

```
Flight 1, Snd → Rcv
  InitKeyEp, InitKeyIdSnd   as above
  InitReqIdRcv   ctIdRcv, hashSigSnd, in place of the padding

Flight 2, Rcv → Snd
  InitCtEp, InitCtIdSnd     as above, no InitKeyIdRcv
  Data           Rcv's confirmation: sealed, sequence number 0, 40 bytes

Flight 3, Snd → Rcv
  Data           from here on Snd sends normally; no InitCtIdRcv, Rcv has the ciphertext
```

The requests are independent: they and their replies arrive in any order, and
Snd re-sends the ones still unanswered, with InitReqIdRcv each time. A
repeated request draws a new ciphertext, and Snd goes on with the first reply
of each kind. Snd's first stream data leaves two round trips after the dial,
or one when it knew Rcv's identity; Rcv's leaves after one and a half.

**Identity**

A peer has two long-lived keys: the identity key (X-Wing), which the
handshake proves it holds, and a signing key (ML-DSA-87), which the handshake
does not use. The ciphertext it makes for the other's identity key travels
with `hashSig`, the SHA3-256 of the signing key, and one ID names both keys:

```
ID = H("qotp0 id" | H(pubKeyId) | hashSig)        Listener.PubKeyHash()
```

`DialWithHash` accepts only the peer with the given ID; `Dial` accepts whoever
answers. Either way `Stream.PeerPubKeyHash()` reports the peer's ID once the
handshake has proven it, on both sides. A peer that wants to stay unknown uses
new keys, which a `Listen` without a seed creates.

A listener keeps the identity of each peer it dials, by ID, up to 1024, and
`AddPeerIdentity` adds one from elsewhere: what the peer's `Identity()` returns
(1248 bytes: the identity key and `hashSig`), from disk for instance. A `DialWithHash` to a known ID then sends
data a round trip sooner. An identity is only ever used for the ID it hashes
to, so a wrong one cannot be planted, and one does not go stale: a peer with a
new key has a new ID.

**DNS**

A peer publishes its ID in one TXT record under its host name (spec §10), as
text or as binary; a client reads both:

```
_qotp.example.com. 3600 IN TXT "v=qotp0; id=Tbcm5ybeqNzjCtGms6cLzEqDJLqZXNTAa-W6Z8w_M6Q"
_qotp.example.com. 3600 IN TXT "\000M\183&\231&\222..."   (0x00 and the 32 bytes, as escapes)
```

The first byte tells the two apart: 0x00 never starts a text. `DNSRecord(id)`
makes the text form, `LookupDNS` looks a host's record up, and `ParseDNSRecord`
reads one that was looked up some other way.
The ID is all a peer needs: `DialWithHash` takes it, and a signature is checked
against it. The tool `cmd/qotp-dns` makes a seed, prints its record, and checks
what DNS serves:

```
go run ./cmd/qotp-dns new server.seed            # 128 hex digits, mode 0600; prints the ID
go run ./cmd/qotp-dns record -seed server.seed example.com
go run ./cmd/qotp-dns record -binary -seed server.seed example.com
go run ./cmd/qotp-dns check -seed server.seed example.com
```

The ID is as trustworthy as the DNS answer: DNSSEC, or a resolver you trust.
For a key change, lower the TTL first, then change the key and the record
together: a client cannot tell which of two IDs the server has.

**Signing, in the protocol on top**

The signing key is for whatever runs over QOTP: it signs with
`Listener.PrvKeySig()` and sends the signing key (2592 bytes) and the signature
(4627 bytes) itself. Anyone who is given the signing key and the 32-byte
`Listener.PubKeyIdHash()` can check them against an ID, with no connection at
all:

```go
qotp.PubKeyHash(pubKeyIdHash, pubKeySig) == id   // then verify the signature
```

The handshake proves that a peer holds its identity key, not its signing key:
a peer could name someone else's signing key in its ID. So what is signed
should include the signer's ID.

**Session key** (H = SHA3-256)

```
part = H("qotp0 part" | secret | pubKey | ct | hashSig)   one for each key pair
K    = H("qotp0 session" | partEp | partIdSnd | partIdRcv)
```

The `hashSig` in a part is the one that came with its ciphertext: none in
`partEp`, Rcv's in `partIdSnd`, Snd's in `partIdRcv`. So the session key binds
both IDs, and a `hashSig` changed on the way leads to a key the peers do not
share. Snd takes Rcv's from InitCtIdSnd; one that knew it at the dial drops a
reply that brings another.

A peer makes a part the moment it has the secret, and needs neither the key
nor the ciphertext afterwards. So of a handshake that is not finished Rcv keeps
no connection, only the parts it has made, one for each reply and one from
InitReqIdRcv's ciphertext, with Snd's `hashSig`, about 300 bytes. When InitCtIdRcv arrives, or Snd's
first Data packet after a confirmation, it tries them: normally there is one of each kind.

The replies of flight 2 are not authenticated. A forged one leads to a key the
peers do not share: the handshake fails, and the forger learns nothing.

**Completion**

- Rcv: when InitCtIdRcv opens, 1.5 round trips after the dial. Only a peer
  that received both ciphertexts and holds both private keys can seal it, so
  Snd's address and identity are real. Rcv answers with a Data packet and
  sends normally from here.
- Snd: when that packet opens, 2 round trips after the dial. Only the holder
  of Rcv's identity key can have the session key.

Snd has the session key after one round trip, but not yet proof that Rcv
shares it: the replies of flight 2 are unsealed, and an identity key cannot
sign. Rcv proves itself only by opening `ctIdRcv`, which Snd can make once it
has Rcv's key, from flight 2, and Rcv's answer is that proof.

So until Rcv answers, Snd sends no data, only InitCtIdRcv again on a timeout.
Data sealed before then would be safe today, as only Rcv opens `ctIdRcv`,
but not for good: an attacker who replaced `ctEp` and `ctIdSnd` knows those
two secrets, and would read it after stealing Rcv's identity key.

When Snd knew Rcv's identity, Rcv makes the third part from InitReqIdRcv,
and as soon as it has all three it seals a confirmation under the session
key, from the newest reply of each kind, and sends it with its reply. It
opens only under the key Snd derived, so it is the proof that otherwise comes
with flight 4, and Snd sends data from one round trip after the dial. Rcv
holds `ctIdRcv` already, so Snd sends no InitCtIdRcv: its first Data packet
opens under the same parts and gives Rcv the connection, as Rcv's proof of
Snd. With nothing to send that packet is a probe, a stream header without
data, sent again like data until Rcv answers. Snd waits one RTO for the
confirmation. Without it (lost, or Snd took an older reply than Rcv's newest)
the handshake goes on as above, with InitCtIdRcv, and a Data packet for a
handshake that is not finished is not Snd's: Rcv drops it.

Sequence number 0 is the confirmation's alone: a connection starts at 1, also
after a ratchet. So Snd tells the confirmation from Rcv's packets, and every
confirmation under a key is the same packet, which repeats no nonce.

**Reflection**

A packet with a forged source address must not draw more traffic than it cost:

- The three requests are padded to 1232 bytes; shorter ones are dropped
- Each reply (1129, 1161 or 1225 bytes), with a confirmation (40 bytes), is smaller
  than the request that draws it
- Until InitCtIdRcv opens, or Snd's Data packet after a confirmation, Rcv only
  answers requests, never on a timer. Snd's timers carry the handshake.
- A connection belongs to the source address of the request that created it.
  InitKeyEp and InitKeyIdSnd for it from another address are ignored, so the
  ciphertexts only ever go to that address, and so does the connection's data.
  InitReqIdRcv asks only for the public identity key and is answered to anyone;
  one with a ciphertext is opened only for a handshake under way from its
  address.

### Encryption Layer

#### Header Format (1 byte)

```
Bits 0-4: Version (5 bits, currently 0)
Bits 5-7: Message Type (3 bits)
```

**Message Types**:
- `000` (0): InitKeyEp - Snd's ephemeral public key
- `001` (1): InitKeyIdSnd - Snd's identity public key
- `010` (2): InitReqIdRcv - Request for Rcv's identity public key, or the ciphertext for it
- `011` (3): InitCtEp - Ciphertext for Snd's ephemeral key
- `100` (4): InitCtIdSnd - Ciphertext for Snd's identity key
- `101` (5): InitKeyIdRcv - Rcv's identity public key
- `110` (6): InitCtIdRcv - Ciphertext for Rcv's identity key, sealed
- `111` (7): Data - All data messages

#### Constants

```
CryptoVersion       = 0
MacSize             = 16 bytes (Poly1305)
SnSize              = 6 bytes (48-bit sequence number)
MinProtoSize        = 9 bytes (minimum payload)
PubKeySize          = 1216 bytes (X-Wing public key: ML-KEM-768 1184 + X25519 32)
CtSize              = 1120 bytes (X-Wing ciphertext: ML-KEM-768 1088 + X25519 32)
HashSize            = 32 bytes (SHA3-256: keys and peer IDs)
CtValueSize         = 1152 bytes (ciphertext + hashSig of its sender)
HeaderSize          = 1 byte
ConnIdSize          = 8 bytes

InitCtSizeHdr           = 1161 bytes (header + connId + ciphertext + hashSig)
MinDataSizeHdr          = 9 bytes (header + connId)
FooterDataSize          = 22 bytes (6 SN + 16 MAC)
MinPacketSize           = 40 bytes (9 + 22 + 9)

maxPU                   = interfaceMTU - 48 (typically 1452)
Conservative MTU        = 1232 (IPv6 min link MTU 1280 - 48)
Send Buffer Capacity    = 16 MB
Receive Buffer Capacity = 16 MB
```

### Message Structures

Bytes 1-8 are the connection ID in every message.

#### Requests: InitKeyEp (000), InitKeyIdSnd (001), InitReqIdRcv (010), 1232 bytes

Unencrypted. Padded with zeros to 1232 bytes to prevent amplification attacks.

```
InitKeyEp
Byte 0:          Header (version=0, type=000)
Bytes 1-1216:    pubKeyEp (X-Wing)
                 First 8 bytes = Connection ID
Bytes 1217+:     Padding

InitKeyIdSnd
Byte 0:          Header (version=0, type=001)
Bytes 1-8:       Connection ID
Bytes 9-1224:    pubKeyIdSnd (X-Wing)
Bytes 1225+:     Padding

InitReqIdRcv
Byte 0:          Header (version=0, type=010)
Bytes 1-8:       Connection ID
Bytes 9-1160:    zeros: a request for Rcv's identity key; or, when Snd has
                 the key already, ctIdRcv (X-Wing, bytes 9-1128) and
                 hashSigSnd, the SHA3-256 of Snd's signing key (1129-1160)
Bytes 1161+:     Padding
```

**Connection ID**: First 64 bits of pubKeyEp, used for the lifetime of the connection.

#### Replies: InitCtEp (011), InitCtIdSnd (100), InitKeyIdRcv (101)

Unencrypted, not padded.

```
Byte 0:          Header (version=0)
Bytes 1-8:       Connection ID
InitCtEp, 1129 bytes
Bytes 9-1128:    ctEp (X-Wing)

InitCtIdSnd, 1161 bytes
Bytes 9-1128:    ctIdSnd (X-Wing)
Bytes 1129-1160: hashSigRcv, the SHA3-256 of Rcv's signing key

InitKeyIdRcv, 1225 bytes
Bytes 9-1224:    pubKeyIdRcv (X-Wing)
```

#### InitCtIdRcv (Type 110, 1194 bytes)

Sealed under the session key. Its payload is a stream header without data,
with Snd's `maxPU`.

```
Byte 0:          Header (version=0, type=110)
Bytes 1-8:       Connection ID
Bytes 9-1128:    ctIdRcv (X-Wing)
Bytes 1129-1160: hashSigSnd
Bytes 1161-1166: Encrypted Sequence Number (48-bit)
Bytes 1167+:     Encrypted Payload (11 bytes)
Last 16:         MAC (Poly1305)
```

#### Data (Type 111, Min: 40 bytes)

All subsequent data messages after handshake.

```
Byte 0:       Header (version=0, type=111)
Bytes 1-8:    Connection ID
Bytes 9-14:   Encrypted Sequence Number (48-bit)
Bytes 15+:    Encrypted Payload (min 9 bytes)
Last 16:      MAC (Poly1305)
```

### Double Encryption Scheme

QOTP uses deterministic double encryption for sequence numbers and payload. A comparison with QUIC shows that QUIC uses a different approach called "header protection" where it samples 16 bytes from the encrypted payload, runs it through AES-ECB (or ChaCha20), and XORs the result with the packet number and header bits. This is a custom construction designed specifically for QUIC.

Note: The author is not a cryptographer. QOTP's approach was chosen for simplicity and reliance on standard primitives rather than custom constructions.

**Encryption Process**:

1. **First Layer** (Payload):
   - Nonce: 12 bytes deterministic
     - Bytes 0-5: Zero
     - Bytes 6-11: Sequence number (48-bit)
     - Byte 0, bit 7 (MSB): 1 = dialing peer, 0 = dialed peer (prevents nonce collision)
   - Encrypt payload with ChaCha20-Poly1305
   - AAD: header (unencrypted packet prefix)
   - Output: ciphertext + 16-byte MAC

2. **Second Layer** (Sequence Number):
   - Nonce: First 24 bytes of first-layer ciphertext
   - Encrypt sequence number (bytes 6-11 of deterministic nonce) with XChaCha20-Poly1305
   - Take first 6 bytes only (discard MAC)

**Decryption Process**:

1. Extract encrypted sequence number (first 6 bytes after header)
2. Use first 24 bytes of ciphertext as nonce
3. Decrypt 6-byte sequence number with XChaCha20 (no MAC verification)
4. Reconstruct deterministic nonce with decrypted sequence number
5. Try decryption with the peer's current and previous keys, then with its next one (see Key Ratchet)
6. Verify MAC on payload - any tampering fails authentication

**Sequence Number Exhaustion**:

- At 2^47 packets a sender ratchets its key and restarts the sequence number at 1 (0 is the confirmation's)
- Nonces never repeat under one key: the direction bit separates the peers, the ratchet bounds the packet count

### Key Ratchet

A key must be replaced before its 48-bit sequence number wraps. Nothing is
exchanged for that:

```
next key = SHA3-256("qotp0 ratchet" | key)
```

- **Sender**: at sequence number 2^47 it switches to the next key and starts counting from 1
- **Receiver**: a Data packet that opens under neither the peer's current key nor its previous one is tried under the next. If that opens it, the next key becomes the current one; the old one is kept for packets still in flight
- Each direction ratchets on its own
- The hash is one-way: a key does not reveal the ones before it. A stolen key does reveal the ones after it

### Transport Layer (Payload Format)

After decryption, payload contains transport header + data. Min 9 bytes total.

#### Payload Header Format

**Byte 0 (Header byte)**:
```
Bit 0: ack         an ACK block
Bit 1: extendAck   the ACK offset is 48-bit instead of 24-bit (needs ack)
Bit 2: stream      stream header: streamId + streamOffset (+ userData)
Bit 3: extendData  the stream offset is 48-bit instead of 24-bit (needs stream)
Bit 4: fin         the stream ends here (needs stream)
Bit 5: unreliable  the stream is best-effort (needs stream)
Bit 6: maxPU       maxPU is on the packet
Bit 7: finAck      the acknowledged packet had fin (needs ack)
```

One bit for each thing a packet may have. A packet has an ACK block, a stream
header, or both. Only a packet with a stream header is acknowledged, and a
close has to be: so its bit needs the `stream` bit, as do the other two that
describe the stream header, and `extendAck` and `finAck` need `ack`. With both
blocks everything goes with everything, and `maxPU` goes on any packet. That
leaves 88 valid values of the flags byte, and a receiver drops a packet with
any other: neither block, or a bit without its block. No bit is free: the next
one needs a new version. Each block has its own offset width: an offset is 24-bit while it fits, whatever
the other one needs.

**Stream reliability** is the `unreliable` bit, on every packet that has a
stream header. A best-effort stream never retransmits, so a once-announced
marker could be lost and strand the receiver waiting on gaps that never fill.
The receiver's marking is sticky: gaps from lost packets are skipped after a
gap timeout (see Unreliable Streams). Whether the sender retransmits an
individual packet — it always does for FIN, even on a best-effort stream — is
local state and never appears on the wire. Stream IDs use all 32 bits.

**MTU Negotiation (`maxPU`):**
- A 2-byte field behind the receive window, present on a packet with the `maxPU` bit (the unencrypted handshake messages carry no transport header)
- A peer's `maxPU` is fixed when its listener is created. It puts the field on every packet, a close and an ACK alone included, until the other side has acknowledged one of them (for the dialing peer, the answer to InitCtIdRcv counts): any of those packets may be the first to arrive. Only a packet with a stream header is acknowledged, so while the value is due a peer's acknowledgements are probes. If such a probe is lost, the ACKs that go alone until it has timed out still bring the value. After that the two bytes carry stream data
- Both peers exchange their `maxPU`; connection MTU = `min(local, remote)`, floored at `conservativeMTU` (1232), and 1232 until the peer's value has arrived

**Path MTU.** `maxPU` says what the peer's *interface* accepts; it says
nothing about the path in between, which may black-hole larger packets while
DF is set and the ICMP that would say so is filtered. The MTU therefore moves
only on evidence, never on ordinary loss:

- A connection starts at `conservativeMTU`; the negotiated size is the peer's word, unconfirmed
- An ACK for a **first transmission** proves that its size traverses the path. Until the negotiated size is proven, data goes out at the largest size proven so far, at least `conservativeMTU`, and one packet at a time at the negotiated size: the probe. The probe is data — no separate probe traffic. Its ACK confirms the size, and from then on every packet is full size
- A probe's loss is not congestion: it is no loss event and does not back off the RTO. The probe is retransmitted at the proven size, and the next new packet is the next probe
- A best-effort packet is never the probe, since its loss would not be seen: until the size is confirmed, best-effort data goes out at the proven size
- A probe lost while packets sent after it got through (by the count or the time threshold, not by a timeout) failed at its size. After `maxRetry` (4) such probes the connection downgrades to `conservativeMTU`, logs a warning, and stays there for its life. Later `maxPU` advertisements cannot undo it. A probe lost to a timeout does not count, and loss alone never lowers a confirmed size
- A packet within `mtuProbeLastAttempts` (2) of giving up is retransmitted at `conservativeMTU`, so that data gets through if the path's MTU shrinks after it was confirmed. If that cut-down send is acknowledged after the confirmed size failed three times, the path may have changed: the size is unconfirmed, data goes out at the size that got through, and the negotiated size is probed again as at the start
- A packet that the socket refuses as too big (`EMSGSIZE`) is certain, unlike a loss: it never left. The error does not say what would fit, so the kernel is asked for the path's MTU (`IP_MTU`, Linux): the interface's, or less once a router has reported a smaller link. The connection takes that size, probes it as at the start, and sends the refused data again at once in smaller packets. Where the system cannot tell, the size is `conservativeMTU`. A path that does not take 1232 bytes ends the connection, with an error that says so

**Design decision: a path below 1500 bytes is normal, not a fault.** PPPoE,
VPNs, tunnels and mobile networks all take some of the 1500 bytes of an
Ethernet frame, often behind an interface that still says 1500. Of the TCP
sessions that APNIC measured in 2019, only 23% over IPv4 and 21% over IPv6
announced the segment size of a full 1500-byte packet
([Huston, 2019](https://blog.apnic.net/2019/07/31/tcp-mss-values-whats-changed/)).
Every protocol has to deal with it. For TCP the kernel does, by the routers'
ICMP messages, and many routers lower the segment size in the SYN because those
messages are often filtered. Protocols over UDP have to do it themselves: they
stay small (DNS at 1232 bytes), let IP fragment, or probe, as QUIC does. QOTP
probes, from 1232 bytes up, and does not rely on ICMP; where the kernel knows
more, it uses that to get to the right size without trying.

Inferring an MTU problem from loss instead, as an earlier version did, made the
MTU oscillate many times a second on any lossy path and re-split in-flight data
on every change. Sending at the negotiated size before the path had carried it,
as the previous version did, lost every full-size packet on a path with a
smaller MTU (VPN, DS-Lite, PPPoE, 1280-byte links) until the downgrade: 1 MB
over such a path took 2.34s, and takes 0.25s now.

**Stream header** (streamId + offset, the `stream` bit) is included when:
- The close flag is set, OR
- Has user data, OR
- No ACK (for minimum packet size)

**ACK-only packets** (the `ack` bit without the `stream` bit): omit stream header to save space; trailing bytes after the ACK block are rejected.

**PING packets** (a stream header with zero remaining bytes): used for keepalive/RTT measurement. A lost ping is sent again like data, also on a best-effort stream: a connection ends after 30 seconds of silence, and the next ping may come too late.

#### Packet Structure

**With ACK + Stream Data:**
```
Byte 0:           Header (flags)
Byte 1:           Receive Window (8-bit, encoded, always present)
Next 2:           maxPU (16-bit) [maxPU]
Next 4:           ACK Stream ID (32-bit) [ack]
Next 3/6:         ACK Offset (24-bit, 48-bit with extendAck) [ack]
Next 2:           ACK Length (16-bit) [ack]
Next 2:           ACK Run (16-bit, encoded) [ack]
Bytes A-A+3:      Stream ID (32-bit) [stream]
Bytes A+4-A+6/9:  Stream Offset (24-bit, 48-bit with extendData) [stream]
Bytes A+7/10+:    User Data
```

**ACK run.** Every ACK also says how many bytes right below its offset the
receiver holds without a gap, measured when the ACK goes out (0 on a
best-effort stream). The sender drops every packet in that span from its
retransmit list as delivered, without an RTT or rate sample, so a lost ACK no
longer costs a retransmit or a loss. The run of an ACK for a packet that is
acknowledged already is not looked at: it hardly ever holds anything new. It is
encoded like the receive window, in 16 bits: exact below 4096, above that
rounded down by less than 1/2048, up to about 4.4 TB. Rounded down, it never
claims a byte that did not arrive.

#### Receive Window Encoding

The 8-bit receive window rides every packet, not just ACK-carrying ones: it
describes the whole connection's receive buffer, and a sender blocked by it has
nothing to acknowledge, so inside the ACK block it would be unreachable exactly
when it matters. It encodes buffer capacity from 0 to ~893 GB using logarithmic
encoding with 8 substeps per power of 2: 1 = 128 B, 18 = 1 KB, 98 = 1 MB,
130 = 16 MB, 255 = about 893 GB.

### Flow Control and Congestion

**Stale windows are ignored.** Free space describes the instant a packet was
built, so a reordered older packet carries a smaller, obsolete value. The
sender applies a window only from the highest sequence number it has seen,
which costs no wire bytes — the sequence number is already on every packet. The
counter resets when the peer's key rotates, because its sequence number does.

**Blocked senders probe.** The window is only ever learned from a received
packet, and a peer with nothing to acknowledge sends none — so a sender that
went quiet when blocked would wait for a peer that is waiting for it. A blocked
sender therefore emits an empty packet until the window reopens, and a receiver
whose buffer drains well below what it last announced sends one unprompted.
That update may be lost, so it does not replace the probe.

A packet is out of attempts after `maxRetry` retransmits spaced by doubling
backoff, and a last wait as long as the one before it — about 4.6s at a 200ms
RTO, and never more than 10s. That ends the connection only if the peer has
never acknowledged anything: it is not there. Once it has, the path worked,
and the packet was unlucky, which under heavy loss happens to some packet
sooner or later, or the path is out for a while: the packet keeps going out,
spaced like its last wait, and a peer that stays silent is ended by the 30s
read deadline, as QUIC's idle timeout does. Silence is what ends a connection,
not loss.

The probe repeats once per RTO and never gives up: a peer refusing data is
behaving correctly, so there is no failure to count. The receiver also
announces a reopened window itself, so the probe is the retry for a lost
announcement and the keepalive during a long block. A peer that has actually
gone away is ended by the 30s read deadline instead — the probe reports zero
bytes sent, so it cannot hold the connection open.

#### Congestion Control

In the manner of BBR: the sender paces at the delivery rate it measures and
bounds the data in flight, instead of growing a window until the queue
overflows. As in BBRv2 the bound comes from congestion loss, so that a qotp
flow yields to loss-based TCP and QUIC flows on a shared bottleneck, while
random loss, which slowing down does not prevent, costs it little.
[Tuning.md](Tuning.md) lists what each of the constants below changes, with
measured examples.

**Slow start**: `cwnd` starts at 10 packets and grows by what is ACKed
(doubles per round trip). It ends at the first congestion loss, or after 3
rounds in which the delivery rate grew by less than 25%. Losses of packets
sent before then do not reduce the window again.

**An application that sends little** says nothing about the path. A loss while
less than half of the window is in use, or after slow start less than half of
what the path holds, does not reduce the window: a transfer after a chat on a
path that loses packets would start at the chat's own rate.

**After slow start**:

```
pacing rate = BW_max × gain                    gain: 1.0 cruise, 1.25 probe, 0.75 drain
cwnd        = min(4 × BW_max × RTT_min, inflight_hi × 0.90)    × 1.05 instead of 0.90 in a probe
congestion loss, once per round trip:
inflight_hi = max(min(inflight_hi, in_flight) × 0.85, inflight_hi / 2)
                                               × 0.75 for a loss without a queue
                                               one exception: where a loss test starts, see below
```

- **Probe**: up to 5 rounds; each round without congestion loss raises
  `inflight_hi` by 5%. When the rate, not `inflight_hi`, holds the flow back,
  the probe goes on while no queue shows and the delivery rate grows by 10% a
  round (once it grew, one round without growth is allowed), up to 30 rounds:
  a path whose rate rose is found within one probe. One drain round follows.
- **Probe interval**: `0.4 × W` round trips or `cbrt(0.59 × W)` seconds,
  whichever comes first (`W` the window in packets): when a CUBIC flow of the
  same window would have recovered from a loss. The time is 0.63 of that
  while `inflight_hi` is below where the last loss with a queue came.
- A window that is less than half in use does not grow.

**Which loss is congestion**:

- **With a queue**: the smoothed RTT is `0.5ms + 6 × RTT_dev` above
  `RTT_floor`, the lowest smoothed RTT of the last two 5-second periods, or in
  the top 30% of its range if that is 0.3ms or more. The loss is congestion if
  at least 3 of the flow's packets are queued,
  `min(cwnd, in_flight + 1 packet) × (SRTT − RTT_lowest) / SRTT`
  (TCP Veno's estimate, `RTT_lowest` the lowest smoothed RTT of the
  connection), less a credit of up to twice the loss rate seen
  without a queue. If loss is not at least twice as frequent with a queue as
  without one, the queue is jitter and the loss counts as one without.
- **Without a queue**: the loss is the path's or a policer's, and it reduces
  `inflight_hi` to 75%.
- **Loss test**: every reduction after slow start starts one: the next
  packets, enough for 4 loss events at the path's loss rate but no more than
  the path window, and at least two windows and 64 packets. While it runs, loss
  without a queue does not reduce again; a probe ends it. If at least
  half of the expected events come, the loss stayed and is the path's: up to
  twice its rate is tolerated from then on. A loss event is all that is lost
  within `SRTT/2` of its first loss (TFRC's loss event rate), so a burst is
  one event. The path's rate is measured over the last half to whole path
  window: 65536 packets, or what 10 seconds carry at the path's rate if that
  is more. At 1e-5 loss a shorter window rarely holds two events, the test
  finds none, and every random loss reduces again, which ratchets the rate
  down on a long fast path; rare loss is rare in time, so above about 70
  Mbit/s the window grows with the rate.
- **Where a loss test starts**: if the reduction that starts it would leave
  more in flight than the path holds (the delivery rate of the last round ×
  SRTT), it is taken from what the path holds instead, and may then be more
  than half. Otherwise a policer goes on dropping what slow start sent too
  much, and the test takes that for the path's loss. Not while a queue shows,
  nor below a window of 30 packets, where one round's rate says too little.
- **Small buffers**: a probe that loses in 2 or more loss events, at more than
  3 times the rate between probes, filled a buffer too small to show as delay:
  its last step is taken back and the bound is reduced as for a congestion
  loss.
- **Regardless**: loss above 5% of the last 256 to 512 packets (10% from a
  window of 30 packets) is congestion; without a queue, at least what the loss
  test tolerates.
- A retransmission timeout is a loss like any other. A retransmit that times
  out again is the loss already answered, not a new one (TCP holds ssthresh
  on repeated timeouts, RFC 5681): after an outage the flow is back at its
  rate within 0.2s, not 2 to 3s.
- An MTU probe's loss is none of these: the packet may only have been too
  large (see Path MTU).

**Pacing**:

```
pacing_interval = packet_size / (BW_max × gain)           after slow start
pacing_interval = packet_size × SRTT / (cwnd × 2)         in slow start
```

Before the first RTT sample: 10 packets per `defaultRTO` (one per 20ms). A
late wakeup may catch up at most 5 packets or 2ms of sending time, whichever
is more; after the window held the sender back, 5 packets. On Linux the last
millisecond of every wait (all of one under 2ms) is spent in `ppoll`, since the
runtime's poller rounds waits up to whole milliseconds.

**Measurements**:

```
SRTT    = (7/8) × SRTT + (1/8) × RTT_sample          (RFC 6298; feeds RTO)
RTTVAR  = (3/4) × RTTVAR + (1/4) × |SRTT - RTT_sample|
RTT_dev = (31/32) × RTT_dev + (1/32) × |SRTT - RTT_sample|   (queue margin)
BW_sample = bytes ACKed since the packet was sent / max(ACK interval, send interval)
```

**Karn's algorithm**: ACKs of retransmitted packets are never measured — they
are ambiguous (original or retransmit?), and a wrong sample would stick in
the extremal min/max filters below.

**RTT_min filter**: time-windowed minimum with a 10-second TTL, kept as a
monotonic staircase of candidates (oldest & smallest first). Higher samples
during queue buildup never displace the minimum; when the minimum expires,
the best still-valid candidate takes over.

**ProbeRTT**: when no sample has come near `RTT_min` (within the jitter
allowance of the queue check) for 8 seconds after slow start, the flow's own
queue may be hiding it: for 200 ms, and at least one SRTT, the window is held
to half the BDP, the queue drains, and the minimum shows again. On a deep
buffer the standing queue otherwise becomes the minimum once the old one
expires, and the window grows with it.

**BW_max filter**: windowed maximum over the best sample of each of the last
10 packet-timed rounds (not per-ACK), and after slow start also the best of
this probe cycle and the one before, until a congestion loss. It is the
pacing rate, and 4 × it × `RTT_min` caps the window.

**Rounds**: a round ends when all packets in flight at its start are ACKed
(tracked via `ackedAtSend.bytes >= roundAckedTarget`).

#### Retransmission (RTO)

```
RTO = min(SRTT + max(4 × RTTVAR, 100ms), 2000ms)
Default RTO = 200ms (when no SRTT)

Backoff: wait before retransmit n (n = 0..3) = min(RTO × 2^n, 2000ms)
Each timeout (at most one per RTO) adds a doubling that every packet waits at
least, up to 4, until an ACK for a packet sent only once gives a fresh RTT sample
Max retransmit attempts: 4 (maxRetry), five sends in all, then the connection
errors if the peer has never acknowledged anything; otherwise the packet keeps
going out, spaced like its last wait, and the read deadline (30s without a
packet from the peer) ends the connection
```

A packet's timer runs from its send, or from the latest ACK while no packet
sent after it has been acknowledged (TCP restarts its timer with every ACK).
Fast retransmit: a packet is lost once 3 later-sent packets are acknowledged,
the last of them sent at least `RTT_min / 4` after it, so that reordering is
not loss (RACK). The window doubles, up to `RTT_min`, whenever an ACK comes
sooner after a retransmission than `RTT_min / 2`: that ACK is for the
original, which had been overtaken, not lost (RFC 8985).

At the end of a transfer there are no later packets to count. So when no new
data waits to be sent, a packet is also lost once a later-sent packet has been
acknowledged and it is still unacknowledged `SRTT` plus the reorder window after
it went out (RACK's time threshold). That counts as a loss, not a timeout: the
RTO does not back off. An ACK for a retransmit sent for a loss, arriving at least
`RTT_min` after it, counts as a later-sent packet too. The loop wakes when the
next packet is due, instead of at its next poll.

**Example timing** (default RTO = 200ms):
- Original send: t=0 (wait 200ms)
- Retransmit 1: t=200ms (wait 400ms)
- Retransmit 2: t=600ms (wait 800ms)
- Retransmit 3: t=1400ms (wait 1600ms)
- Retransmit 4: t=3000ms (wait 1600ms, as before it)
- t=4600ms: out of attempts. If the peer has never acknowledged anything the
  connection errors; otherwise the packet goes out again, and again every
  1600ms

At the RTO ceiling of 2000ms every wait is 2000ms, and a peer that never
answered is given up after 10 seconds. One that went silent is ended by the
read deadline, 30 seconds after its last packet.

Best-effort packets (unreliable data, ACK probes) are never retransmitted: they
are dropped from in-flight tracking one plain RTO after sending (no backoff), or
2 seconds as long as there is no RTT sample. Dropped before its ACK can arrive, a
packet would never give one. Congestion control does not count them as lost.

#### Flow Control

**Receive Window**: 
- Advertised on every packet
- Calculated as: `max(0, buffer_capacity - current_buffer_usage)` (usage can briefly exceed capacity, see below)
- Encoded logarithmically (8-bit → 893 GB range)
- Sender respects: `data_in_flight + MTU ≤ rcv_window`

**Pacing**: 
- Sender tracks `next_write_time`
- Waits until `now ≥ next_write_time` before sending
- ACKs are not held by pacing: they go out at once, and do not move
  `next_write_time`, which only packets with stream data do

### Stream Management

Stream IDs are application-chosen: any 32-bit value, used once per connection.
A finished stream is remembered for good, with one bit, so that a late or
repeated packet cannot open it again. IDs that count up by one take no memory,
however many there were; a million finished streams take about 1 MB if the IDs
count up by two, and 19 MB if they are random.

#### Stream Lifecycle

**Stream States**:
- `Open`: Normal read/write operations
- `Closing`: Close called; the FIN goes out after the queued data and waits for its acknowledgment
- `Closed`: FIN acknowledged and the peer's FIN read; the loop drops the stream. Also once the connection has ended (see Error Handling)

#### Close Protocol

QOTP implements a clean bidirectional close mechanism similar to TCP FIN:

**Close Initiation (calling Close())**:
1. Marks `closeAtOffset` in send buffer at current write position (queued data + pending)
2. Continues sending queued data normally
3. When all data up to `closeAtOffset` is sent, sends CLOSE packet (may contain final data)
4. `sndClosed` becomes true once CLOSE has been sent and nothing is in flight any more: all data is ACKed, or dropped if it was best-effort

**Receiving CLOSE**:
1. Receives CLOSE packet at offset X
2. Marks `closeAtOffset = X` in receive buffer
3. Continues reading until reaching close offset
4. `rcvClosed` becomes true when `nextInOrder >= closeAtOffset`. `Listen` then returns the stream once more, so that a callback that reads once per call gets the `io.EOF` too

**Stream Cleanup**:
- Stream is fully closed when both `sndClosed` and `rcvClosed` are true
- ACKs still queued for it go out all the same: an ACK names its stream itself

**Key Properties**:
- Both directions close independently (half-close supported)
- CLOSE packets must be ACKed like regular data, by an ACK with the `finAck` bit. An empty CLOSE has the offset and length of a ping, a probe or a window announcement sent before it; without the bit the ACK of one of those would pass for the ACK of a CLOSE that was lost, and the peer would never learn of it
- CLOSE can be combined with data (final data packet includes CLOSE flag)
- Empty CLOSE packets allowed when no data pending
- `Write()` returns `io.EOF` after `Close()` is called
- `Read()` returns `io.EOF` after receive direction is closed

**Example Flow**:
```
A writes 100 bytes → calls Close()
  A.closeAtOffset = 100
  A sends DATA[0-100] with CLOSE flag

B receives CLOSE at offset 100
  B.closeAtOffset = 100
  B sends ACK for [0-100] with finAck
  B reads data, when nextInOrder reaches 100: B.rcvClosed = true

A receives ACK for [0-100]
  No in-flight data, sent up to closeAtOffset: A.sndClosed = true

B calls Close()
  B.closeAtOffset = 50 (whatever B's position is)
  B sends CLOSE
  
A receives CLOSE at offset 50
  A.closeAtOffset = 50
  A reads to offset 50: A.rcvClosed = true

When both sides have sndClosed && rcvClosed: stream cleanup
```

### Unreliable (Best-Effort) Streams

Streams are reliable by default. `SetReliable(false)` (call before the first
`Write`) switches a stream to best-effort delivery for real-time traffic
where retransmitting stale data is worse than dropping it.

**Sender side**:
- The `unreliable` bit is set on every packet of the stream; data packets
  are never retransmitted
- Lost packets are dropped from in-flight tracking one RTO after sending
  (no backoff); congestion control does not count them
- Close (FIN) remains reliable even on unreliable streams
- ACKs are best-effort in both modes (sent once, never retransmitted)

**Receiver side (gap skipping)**:
- Any packet with the marker bit set marks the stream unreliable (sticky).
  Because every packet of the stream carries the bit, losing a packet cannot
  leave the receiver treating a best-effort stream as reliable
- A head-of-line gap (lost packet) is skipped once the data behind it has
  waited for the gap timeout: delivery advances to the next buffered segment,
  or to the close offset when the tail of the stream was lost. `Listen` then
  returns the stream, as no packet may come for it any more
- Every gap has its own age: 200 packets lost in one burst delay the stream by
  one timeout, not by 200
- Gap timeout: 100ms default, per-stream `SetGapTimeoutNano`. In-order
  data is never delayed, so this is not a jitter buffer; it only bounds the
  stall after a loss
- Data arriving for an already-skipped range is dropped, and so is data that
  arrives while the receive buffer is full. On a reliable stream the peer
  retransmits the latter, on an unreliable one it is lost

**Consequences for the application**:
- The delivered byte stream may have lost ranges silently removed, so the
  application must do its own message framing
- RTT/bandwidth measurement works unchanged (delivered packets are ACKed)

### Connection Management

**Connection ID**: 
- First 64 bits of the dialing peer's ephemeral key (`pubKeyEp[0:8]`)
- Set once at connection creation, unchanged for connection lifetime
- Enables multi-homing (packets from different source addresses)

**Connection Timeout**: 
- 30 seconds of inactivity, checked for every connection, also one whose streams have all finished
- A connection without streams still acknowledges a close that the peer sends again, as the last ACK may have been lost. It does so for 30 seconds after its last stream at most, whatever the peer goes on sending
- Only the peer's newest packet counts as activity, and only it says which of our addresses to reply from. A forged handshake reply, or a packet of the peer that an attacker sends again, changes neither
- The connection is removed, and its streams report it (see Error Handling)
- Configured via the `readDeadline` variable
- Unanswered handshake: the dialing peer re-sends its flight after 1 second,
  then with backoff, and the connection errors after `maxRetry` re-sends (9s
  without any reply). A re-sent flight goes out twice: the path that lost it
  loses packets, and each copy draws its own reply. The dialed peer never
  re-sends on its own (see Reflection).
- A dialed peer drops a handshake that is not finished 10 seconds after its
  last request. It holds at most 4096 of them; above that
  the oldest goes, so no request is refused and a handshake only has to outlast
  the round trip it takes to finish.

**Single Socket**: 
- All connections share one UDP socket
- No TIME_WAIT state
- Scales to many short-lived connections

### Buffer Management

**Send Buffer** (`sender`):
- Capacity: 16 MB (configurable constant `sndBufferCapacity`)
- Tracks: queued data, in-flight data, ACKed data
- Per-stream accounting
- `queuedData`: data waiting to be sent (not yet transmitted)
- `inFlight`: sent but not ACKed, in send order, one LinkedMap per retransmission generation, keyed by offset+length: the first packet of each is the next one to expire
- `byOffset`: the same packets in offset order, in one LinkedMap: the first one is where the ACKed data ends, and the packets an ACK run covers are next to each other. A retransmission changes only the send order
- Retransmission: the oldest expired reliable packet (RTO, fast retransmit or time threshold); best-effort packets are dropped instead

**Receive Buffer** (`receiver`):
- Capacity: 16 MB (configurable constant `rcvBufferCapacity`)
- Handles: out-of-order delivery, overlapping segments
- Per-stream segments stored in LinkedMap (sorted by offset)
- Deduplication: checks against `nextInOrder`
- Overlap handling: overlapping segments are stored as they arrive and reconciled on delivery; overlapping bytes from an honest peer are identical, and the peer is authenticated
- In-order data (fills the head-of-line gap) is accepted even when full — it is immediately drainable, so accepting it frees space; rejecting it would deadlock. Usage may briefly exceed capacity by one segment as a result.
- Remembers finished streams, one bit each, to reject data for them (see Stream Management)

**Packet Key Encoding** (64-bit):
```
Bits 0-15:  Length (16-bit)
Bits 16-63: Offset (48-bit)
```

Enables O(1) in-flight packet tracking and ACK processing.

## Overhead Analysis

**Crypto Layer Overhead**:
- Handshake requests: 3 × 1232 bytes (no data, padding)
- Handshake replies: 1129 + 1161 + 1225 bytes (no data)
- InitCtIdRcv: 1194 bytes (1161 header + 6 SN + 16 MAC + 11 payload, no data)
- Confirmation, with a known identity: 40 bytes, in place of InitKeyIdRcv
- Data: 40+ bytes (9 header + 6 SN + 16 MAC + ≥9 payload)

**Transport Layer Overhead** (variable; every packet includes the 1-byte
receive window, and 2 bytes more while it still carries `maxPU`):
- No ACK, 24-bit offset: 9 bytes
- No ACK, 48-bit offset: 12 bytes
- With ACK, both offsets 24-bit: 20 bytes
- With ACK, one offset 48-bit: 23 bytes
- With ACK, both offsets 48-bit: 26 bytes
- ACK-only (no stream header), 24-bit offset: 13 bytes
- ACK-only (no stream header), 48-bit offset: 16 bytes

**Total Minimum Overhead** (Data message with payload):
- Best case: 40 bytes (9 + 6 + 16 + 9 transport header)
- Typical: 40-51 bytes for data packets
- 1452-byte packet: ~2.8-3.5% overhead

## Implementation Details

### Data Structures

**LinkedMap**: O(1) insertion, deletion, lookup, and Next/Prev traversal. Used for:
- Connection map (connId → conn)
- Stream map per connection (streamID → Stream)
- In-flight packets (packetKey → sendPacket), once in send order and once in offset order
- Receive segments (offset → data)

### Thread Safety

The design is a single event-loop goroutine: `Loop` calls `Flush` (send) then
`Listen` (receive) in sequence, so those two never overlap. User goroutines may
concurrently call `Stream` methods (`Read`/`Write`/`Ping`/`Close`) and
`Listener` methods. `Write`, `Ping` and `Close` end the loop's wait, so what
they queue goes out at once. The boundary between them and the loop is guarded by
per-component locks:

- `sender.mu` / `receiver.mu`: send and receive buffers (shared: user
  `Write`/`Read` vs. the loop's send/receive)
- `sharedLinkedMap.mu`: the connection and stream maps
- `conn.mu`: creating a stream vs. cleaning one up
- `Listener.peersMu`: the known peer identities (`AddPeerIdentity`, `DialWithHash`)
- Atomics: the stream close flags and settings, the peer ID,
  the delivered-bytes counter, the connection's close error and its `touched`
  flag

`Flush` looks only at connections that have something to do: one whose wait is
over, or one that is `touched`, because a packet has come for it or a user
goroutine has written, read, closed or pinged. So everything that happens by
itself, such as a retransmission or a best-effort packet that expires, has to be
in the wait that `flushStream` returns.

The **send path (`Flush` → `flushStream`) runs without `conn.mu`** and mutates
connection-scalar state (measurements, `dataInFlight`, `phase`, sequence
number) — this is safe only because it shares the loop goroutine with the
receive path.

### Time

`Loop` keeps time itself. Whoever calls `Flush` and `Listen` directly passes
`qotp.Now()`: it starts at the wall clock's time and then runs on the monotonic
clock, so that setting the system's clock neither stalls the pacing nor ends a
connection. `time.Now().UnixNano()` is the wall clock alone and must not be
mixed with it.

### Error Handling

**Crypto Errors**:
- A packet that cannot be processed (failed authentication, malformed,
  unknown connection, too small) is dropped and logged at debug level.
  `Listen` returns an error only for a failure of the socket; `Loop` also
  returns the one its callback returns.
- Key ratchet: tries the peer's current and previous keys, then its next one

**Buffer Full**:
- Send: `Write()` returns partial bytes written
- Receive: packet dropped

**Connection Errors**: `Flush` ends a connection when
- RTO exhausted (4 retransmit attempts) and nothing ever acknowledged by the peer
- Handshake unanswered after 4 init re-sends (5 flights, 9s)
- 30-second inactivity (nothing received)
- 30 seconds without a stream in use
- The path does not take packets of 1232 bytes
- The socket is closed

Any other error from the socket, such as "network is unreachable" while a link
is down for a moment, counts as a lost packet: the data is sent again, and only
the 30 seconds of silence end the connection. A handshake fails at once.

It stores an error that wraps the exported `ErrConnectionClosed` and the
cause. On each of the connection's streams `Read` returns the data still
received in order, then that error; `Write` returns it. `Listen` returns each of those streams, before it reads the
socket, so a `Loop` callback sees them: once, or twice for a stream with
data still to read, so that a callback reading once per call gets the data
and then the error.

`Listener.Close` ends all connections at once: `Read` and `Write` report it in
the same way, and `Loop` returns the socket's error. What has not been sent by
then is lost, and the peers find out by the silence. To finish first, close the
streams and go on until `HasActiveStreams` is false.

An identity key without the expected hash is ignored: the handshake does not
proceed, and gives up after its 5 flights.

## Usage Example

```go
// Server
listener, _ := qotp.Listen(qotp.WithListenAddr("127.0.0.1:8888"))
defer listener.Close()

ctx, cancel := context.WithCancel(context.Background())
defer cancel()

listener.Loop(ctx, func(ctx context.Context, stream *qotp.Stream) error {
    if stream == nil {
        return nil // No data yet, continue
    }
    
    data, err := stream.Read()
    if err == io.EOF {
        return nil // Stream closed
    }
    if errors.Is(err, qotp.ErrConnectionClosed) {
        return nil // Connection ended: handshake or retransmits gave up, or 30s silence
    }
    if err != nil {
        return err // Exit loop on error
    }
    
    if len(data) > 0 {
        stream.Write([]byte("response"))
        stream.Close()
    }
    return nil
})

// Client: connects to whoever answers at the address
listener, _ := qotp.Listen()
conn, _ := listener.Dial("127.0.0.1:8888")
stream := conn.Stream(0)
stream.Write([]byte("hello"))

// Client: connects only to the peer with this ID, the hash over its identity
// key and its signing key. It is what the server publishes, in DNS for instance:
//   id := serverListener.PubKeyHash()
conn, _ := listener.DialWithHash("127.0.0.1:8888", id)

// Client: knows the server's identity (serverListener.Identity(), 1248 bytes)
// and sends data a round trip sooner. After one connection the listener
// knows it anyway.
id, _ = listener.AddPeerIdentity(identity)
conn, _ = listener.DialWithHash("127.0.0.1:8888", id)

// Client: takes the ID from DNS (_qotp.example.com, see DNS)
id, err := qotp.LookupDNS(ctx, "example.com")
conn, _ = listener.DialWithHash("example.com:8888", id)

// Either side: who is the peer? Known once the handshake has proven it.
if id, proven := stream.PeerPubKeyHash(); proven {
    fmt.Printf("peer %x\n", id)
}
```

A listener that is given no keys makes new ones, so its ID is new every time.
`WithSeed` derives both keys from one secret and makes the ID stable;
`WithPrvKeyId` and `WithPrvKeySig` set them one by one, and whichever is
missing is new.

### Stream Methods

```go
// Read returns available in-order data.
// Returns io.EOF after FIN received and all data delivered.
// Returns nil data (not error) if no data available yet.
// If the connection ended first: the data still received in order,
// then an error that wraps ErrConnectionClosed.
func (s *Stream) Read() ([]byte, error)

// Write queues data for transmission.
// Returns io.EOF if stream is closing/closed, and an error that wraps
// ErrConnectionClosed once the connection has ended.
// May return partial write if buffer full.
func (s *Stream) Write(userData []byte) (int, error)

// Close initiates graceful close of send direction.
// Receive direction remains open until peer's FIN.
func (s *Stream) Close()

// Ping queues a packet without data that the peer acknowledges, sent again if
// it is lost: every 20s or so it keeps an idle connection, which otherwise
// ends after 30s of silence.
func (s *Stream) Ping()

// SetReliable controls retransmission of lost data (default true).
// Set to false for real-time streams; call before the first Write.
func (s *Stream) SetReliable(reliable bool)

// SetGapTimeoutNano sets how long an unreliable stream waits for a missing
// packet before skipping it and delivering the data behind it (default 100ms).
func (s *Stream) SetGapTimeoutNano(timeoutNano uint64)

// StreamID and ConnID identify the stream, for a map of the application.
func (s *Stream) StreamID() uint32
func (s *Stream) ConnID() uint64

// PeerPubKeyHash is the peer's ID, false until the handshake has proven it.
func (s *Stream) PeerPubKeyHash() ([32]byte, bool)

// BytesDelivered / BytesReceived count the payload of the whole connection:
// acknowledged by the peer, and received from it.
func (s *Stream) BytesDelivered() uint64
func (s *Stream) BytesReceived() uint64
```

### Listener Options

```go
// Address to listen on
qotp.WithListenAddr("127.0.0.1:8888")

// Custom maxPU, the largest UDP payload (default: interfaceMTU - 48, typically 1452; at least 1232)
qotp.WithMaxPU(1400)

// Pre-configured identity key (X-Wing)
qotp.WithPrvKeyId(privateKey)

// Pre-configured signing key (ML-DSA-87), for the protocol on top
qotp.WithPrvKeySig(signingKey)

// Derive both keys from a 64-byte seed
qotp.WithSeed([64]byte{...})
```

## Contributing

Protocol is experimental. Contributions welcome but expect breaking changes.