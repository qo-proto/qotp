#set document(title: "QOTP Specification", author: "QOTP")
#set page(paper: "a4", margin: 1.05cm, columns: 2)
#set text(font: "Noto Sans", size: 9pt, lang: "en", hyphenate: true)
#set par(justify: true, leading: 0.72em, spacing: 1.15em)
#set table(stroke: 0.3pt + luma(170), inset: 4.5pt)

// Mono, flush left, wherever alignment carries meaning: code and tables.
#let mono(it) = {
  set text(size: 8pt, font: "JetBrainsMonoNL NF")
  it
}
#show raw: mono
#show raw.where(block: true): set par(justify: false)
#show table: set text(size: 8pt, font: "JetBrainsMonoNL NF", hyphenate: false)
#show table: set par(justify: false)
#show link: set text(fill: rgb("#0000ee"))
#show heading: set text(size: 10pt)
#show heading: set block(above: 1.5em, below: 0.7em)
#show raw.where(block: true): b => block(
  fill: luma(243), inset: 7pt, radius: 2pt, width: 100%, above: 1.1em, below: 1.1em,
  breakable: false, b,
)

#place(top + center, scope: "parent", float: true, clearance: 1.4em)[
  #text(size: 15pt, weight: "bold")[
    QOTP -- Quite OK Transport Protocol, version 0 (beta ⚠️)
  ]
]

QOTP is an post quantum encrypted, multiplexed UDP transport. Packets are authenticated by a single cipher suite. A connection carries independent byte streams, reliable or best-effort. What QOI is to PNG, QOTP is to QUIC: less complex, good enough. All integers are little-endian. Sizes are in bytes.

= 1. Assumptions

Every packet with a stream header gets one ACK packet, so the return path needs at least 1:15 of the forward rate. There is no hard RTT limit. A connection lasts until five sends go unacked or 30s pass in silence, otherwise it stays. A packet is identified by its stream id, its `offset` and its length. The largest UDP payload (PU) is negotiated, never below 1232. Sequence numbers are 48 bits, and `offset` is 48 bits per stream, sent as 24 bits when it fits.

= 2. Packets and handshake

Every packet is one UDP datagram. In type 0 the key starts with the connection ID, its first 8 bytes. Types 0..5 do not carry encrypted sn/payload header(ph)/payload and MAC. Types 6 and 7 are encrypted, with additional unencrypted authenticated data (AAD).

```
type | version    1  (bits 7..5 | 4..0)      (AAD)
connection ID     8  (first 8b of pubKeyEp)  (AAD)
crypto header     0..1216, by type           (AAD)
encrypted sn      6                   (types 6, 7)
encrypted payload N (min 9, incl. ph) (types 6, 7)
MAC               16                  (types 6, 7)
```

The `version` is 0. `type` selects one of 8 messages. _Snd_ dials, _Rcv_ is dialed; Snd(1) is Snd's first flight. A handshake of 2 RTT:

#table(
  columns: (auto, auto, auto, 1fr, auto),
  table.header([*t*], [*name*], [*from*], [*bytes*], [*total*]),
  [0], [InitKeyEp], [Snd(1)], [1..1216~`pubKeyEp`], [1232],
  [1], [InitKeyIdSnd], [Snd(1)], [9..1224~`pubKeyIdSnd`], [1232],
  [2], [InitReqIdRcv], [Snd(1)], [9..1231~zeros], [1232],
  [3], [InitCtEp], [Rcv(1)], [9..1128~`ctEp`], [1129],
  [4], [InitCtIdSnd], [Rcv(1)], [9..1128~`ctIdSnd` \ 1129..1160~`hashSigRcv`], [1161],
  [5], [InitKeyIdRcv], [Rcv(1)], [9..1224~`pubKeyIdRcv`], [1225],
  [6], [InitCtIdRcv], [Snd(2)], [9..1128~`ctIdRcv` \ 1129..1160~`hashSigSnd` \ 1161..~sn/ph/MAC], [1194],
  [7], [Data], [Rcv(2)], [9..~sn/ph/data/MAC], [40+],
  [7], [Data], [both], [9..~sn/ph/data/MAC], [40+],
)

Rcv(2) can send after 1.5 RTT. A handshake of 1 RTT, when Snd got `pubKeyIdRcv` and `hashSigRcv` earlier or out of band:

#table(
  columns: (auto, auto, auto, 1fr, auto),
  table.header([*t*], [*name*], [*from*], [*bytes*], [*total*]),
  [0], [InitKeyEp], [Snd(1)], [1..1216~`pubKeyEp`], [1232],
  [1], [InitKeyIdSnd], [Snd(1)], [9..1224~`pubKeyIdSnd`], [1232],
  [2], [InitReqIdRcv], [Snd(1)], [9..1128~`ctIdRcv` \ 1129..1160~`hashSigSnd`], [1232],
  [3], [InitCtEp], [Rcv(1)], [9..1128~`ctEp`], [1129],
  [4], [InitCtIdSnd], [Rcv(1)], [9..1128~`ctIdSnd` \ 1129..1160~`hashSigRcv`], [1161],
  [7], [Data], [Rcv(1)], [9..~sn~0/9~zeros/MAC], [40],
  [7], [Data], [both], [9..~sn/ph/data/MAC], [40+],
)

= 3. Encryption

One suite: X-Wing, SHA3-256, ChaCha20-Poly1305 and XChaCha20-Poly1305. No negotiation. X-Wing is the hybrid of ML-KEM-768 and X25519 of draft-ietf-hpke-pq (MLKEM768-X25519, KEM ID 0x647a): a key or ciphertext is the ML-KEM one followed by the X25519 one. It is used through HPKE (RFC 9180) in base mode with the KDF SHAKE256 (0x0011), the export-only AEAD (0xffff) and empty info. HPKE's sender setup takes a public key and returns `enc`, the bytes to send: that is the ciphertext `ct`. `secret` is 32 bytes exported with the label `"qotp0 secret"`; the receiver setup gives the owner of the key the same `secret` from `ct`.

The handshake is close to #link("https://doi.org/10.1007/978-3-031-87760-5_12")[hybrid PQNoise], a Noise pattern run beside its KEM form (#link("https://doi.org/10.1145/3548606.3560577")[PQNoise]): pqIX, and pqIK when Snd has Rcv's identity, with the same tokens and order. The exceptions: the hybrid is inside the KEM, X-Wing for all three key pairs, not two exchanges side by side. A flight is three packets in any order, hence no running hash; `K` hashes every key and ciphertext instead. Nothing is encrypted before `K`, so both identities are readable. No payload travels under a key the peer has not confirmed. The requests are padded against reflection. A ciphertext for an identity key comes with `hashSig`. However, with SHA3-256 and no HKDF chain it is not a Noise protocol.

At sequence number `2^47` a sender replaces its key with `H("qotp0 ratchet" | key)` and restarts at 1, unannounced (0 is the confirmation's). A receiver that cannot open a Data packet under the peer's current or previous key tries the next; if that opens it, it is the current key from then on. Each direction ratchets on its own.

A packet is encrypted twice under the key: the payload with ChaCha20-Poly1305, then the `sn` with XChaCha20, so that it is not a plaintext correlator.

```
nonce  = direction (1) | zeros (5) | sn (6)
sealed = ChaCha20-Poly1305(key,nonce,payload,AAD)
mask   = XChaCha20(key,sealed[0..23],counter 1)
packet = AAD | sn xor mask[0..5] | sealed
```

`direction` is 0x80 when the sender opened the connection, 0 otherwise, so the two directions never share a nonce under one key. `AAD` is everything before the `sn`, and `sealed` the encrypted payload with its MAC. `mask` is the keystream of block 1: XChaCha20-Poly1305 uses block 0 for its MAC key and encrypts from block 1 on. The `sn` has no MAC of its own: a wrong `sn` gives a wrong nonce, and `sealed` does not open. A receiver computes `mask` from the packet, recovers the `sn`, rebuilds the nonce and opens `sealed`. The minimum sizes guarantee the 24 bytes of `sealed`.

= 4. Payload

Inside the encryption, every packet but the confirmation carries a payload header, `ph`:

```
flags        1  always
rcvWnd       1  always
maxPU        2  if maxPU
ack         11  if ack    (14 if extendAck)
streamHdr    7  if stream (10 if extendData)
data        ..
```

```
flags bit
0  ack         ACK block
1  extendAck   48-bit ACK offset    (ack)
2  stream      stream header
3  extendData  48-bit stream offset (stream)
4  fin         stream ends here     (stream)
5  unreliable  best-effort stream   (stream)
6  maxPU       maxPU present
7  finAck      acked packet had fin (ack)
```

Only a packet with a stream header is acknowledged. A packet has `ack`, `stream` or both. A bit with a
name in brackets MUST be 0 without that bit. A receiver MUST drop a packet whose flags break these
rules: 88 values are valid.

`maxPU` (u16), the maximum payload unit, is the sender's largest acceptable UDP payload, sent until the peer acknowledges a packet carrying it. The connection PU is `max(min(local, remote), 1232)`, 1232 until the peer's is known: the endpoints' bound, not the path's, which may drop larger packets silently. A first transmission shows its size carried when acknowledged, and not carried when lost while later packets get through. Until a size is shown, a sender SHOULD send at the largest size shown, at least 1232, and one packet at a time at the connection PU, whose loss need not count as congestion. After repeated losses of such a probe it gives up: a sender MUST be able to fall back to 1232. A sender's `maxPU` is its link MTU less the IP header (40 bytes for IPv6, 20 for IPv4) and the UDP header (8): 1452 over IPv6 and 1472 over IPv4 for an MTU of 1500, 1372 over IPv6 for a tunnel's 1420. A sender that does not know the IP version beforehand takes off 48 for both. 1232 is the smallest IPv6 link MTU, 1280 (RFC 8200), less 48.

*ACK block* -- one packet acknowledged per block.

```
0..3   stream ID (u32)
4..6   offset (u24; u48 if extendAck)
7..8   length (u16)
9..10  run (u16)
```

`run` is how many bytes right below `offset` the
receiver holds without a gap, measured when the ACK is
sent: every packet in `[offset - run, offset)` is
acknowledged too, for when its own ACK was lost. It is
0 for a best-effort stream. It is encoded like
`rcvWnd`, but in 16 bits, and a receiver MUST round it
down. It is exact below 4096, and above that it is
rounded down by less than 1/2048, up to about 4.4 TB:

```
x = enc >> 11,  f = enc & 0x7FF
x = 0:  value = enc
else:   value = (2048 + f) << (x - 1)
```

An ACK of a packet with `fin` MUST have `finAck`, and
no other ACK may. A sender MUST NOT take an ACK
without it for the ACK of a `fin`: a probe has the
offset and length of an empty `fin` sent after it.

A receiver SHOULD send each ACK at once. Below a
return rate of about 1:20 of the forward rate the ACKs
fill the return direction and limit the forward rate.

*Stream header.*

```
0..3  stream ID (u32)
4..6  offset (u24; u48 if extendData)
7..   data
```

A stream header with no data is a probe, which is how
a side that only receives obtains an RTT sample. A packet without
a stream header MUST have no trailing bytes.

The smallest payload is 9 bytes: flags, `rcvWnd`, and
a stream header with a 24-bit offset.


---

Offsets are from the start of the datagram. Types 0..2
are the requests: zeros fill
them up to 1232 bytes, so that no reply is larger than
its request. Types 3..5 are the
replies. `sn`, `ph`, `data` and `MAC` are the encrypted
sequence number (6 bytes), the encrypted payload header
with the stream data behind it, and the MAC (16 bytes).
A receiver MUST
drop a packet shorter than its minimum: 1192 bytes for
InitCtIdRcv, 40 for Data, that is 9 (type and ID) +
1152 (crypto header) + 6 (`sn`) + 16 (MAC) + 9 (smallest
payload).

The *connection ID* is the first 8 bytes of
`pubKeyEp`, so a receiver can select the connection,
and therefore the key, before decrypting.

Three X-Wing key pairs make the session key, each the
same way: the public key travels one way, a ciphertext
made from it comes back, and both sides hold the
32-byte secret inside. `Ep`, Snd's ephemeral key,
gives forward secrecy; `IdSnd` and `IdRcv`, the
long-lived identity keys, prove their owners. In the
terms of PQNoise this is the pattern pqIX, and pqIK
with a known identity; it is not a Noise protocol.

Each request is answered by one reply, in any order; a
repeat by a new ciphertext. Snd re-sends the requests still
unanswered, with InitReqIdRcv each time; the reference
implementation sends a re-sent flight twice. An
InitReqIdRcv with zeros is answered by InitKeyIdRcv, and Rcv
keeps no state for it.

*Identity.* A peer is known by `identity = pubKeyId |
hashSig`: its identity key and the hash of its ML-DSA-87
signing key, which protocols on top sign with. The
peer's ID, which fits a DNS record, is
`H("qotp0 id" | H(pubKeyId) | hashSig)`. An ID is
enough to know Rcv in 2 RTT; 1 RTT takes the identity
itself, which is too large for a DNS record. A Snd that
knows Rcv's identity MUST ignore an InitCtIdSnd that
brings another `hashSigRcv`. A Snd that dialed an ID
MUST NOT make `ctIdRcv` for a key and hash that do not
give it, and MUST ignore the InitKeyIdRcv.

*Key.* `H` is SHA3-256. Each pair gives one part of
the session key `K`:

```
part = H("qotp0 part" | secret | pubKey |
         ct | hashSig)
K = H("qotp0 session" |
      partEp | partIdSnd | partIdRcv)
```

`hashSig` is the one that came with the ciphertext:
none in `partEp`, Rcv's in `partIdSnd`, Snd's in
`partIdRcv`; so `K` binds both IDs. Rcv keeps only its
parts, one per reply and one from a `ctIdRcv` in
InitReqIdRcv, with the hash of Snd's identity key and
`hashSigSnd`.

*Completion.* InitCtIdRcv carries a stream header with
Snd's `maxPU` and no data. When it opens
under Rcv's parts, Rcv knows Snd's address and
identity, has a connection, and answers on that stream
with a Data packet, which may carry data, without
acknowledging the header. When that opens, Snd knows
Rcv's identity. Until then Snd MUST NOT send Data, and
re-sends InitCtIdRcv on a timeout: data under a key Rcv
has not confirmed would have forward secrecy against a
passive attacker only.

With a known identity Rcv has `ctIdRcv` before Snd has
proven anything, and no connection to answer from. Once
it has a part of each kind it sends with its reply a
confirmation: a Data packet sealed under `K` from the
newest part of each kind, with sequence number 0 and 9
bytes of payload that mean nothing. A connection MUST
NOT use sequence number 0, not even after a ratchet,
so every confirmation under a key is the same
packet. When it opens, Snd knows Rcv's identity and
sends Data, with no InitCtIdRcv; a Snd with no data
sends a probe. The first Data packet that opens
under Rcv's parts gives Rcv the connection, as
InitCtIdRcv does. Without a confirmation, for which the
reference implementation waits one RTO, Snd sends
InitCtIdRcv. Rcv drops any other Data packet for which
it has no connection.

*Reflection.* A forged source address must not be sent
more than was sent to Rcv. Rcv MUST ignore a request
shorter than 1232 bytes. Until InitCtIdRcv or Snd's first Data packet opens, Rcv
sends only replies and confirmations, which together
are smaller than the request they answer, and none
on a timer. A connection belongs to the source
address of the request that created it: Rcv MUST ignore
InitKeyEp, InitKeyIdSnd and a `ctIdRcv` for it from any
other, and sends to no other. Rcv opens a `ctIdRcv`
only for a handshake under way.











= 6. Streams

A stream is an independent byte stream inside a
connection, identified by an application-chosen `u32`.

*Reliability is a property of the stream, not of the
packet.* Best-effort means: the sender never
retransmits that stream's data, and the receiver, once
the data behind a head-of-line gap has waited for a gap
timeout, skips it and continues. Each gap has its own
age, or many losses would add up. Every packet with a
stream header says so -- a marker announced once could
be lost, and a best-effort stream never retransmits
the announcement.

A close is retransmitted even on a best-effort stream,
and so is a ping.

Each direction closes independently. A FIN marks
the last byte; a stream is gone once both directions
have closed and no acknowledgements are outstanding.

= 7. Loss, flow and congestion

*Loss.* A packet is retransmitted
when its timeout expires, or when three later packets
have been acknowledged, the last sent at least
`rttMin/4` after it; that window doubles, up to
`rttMin`, when an acknowledgement shows a
retransmission was not needed. When the sender has no
new data left to send, a packet is also lost when a
packet sent after it has been acknowledged and it is
still unacknowledged `srtt` plus that window after it
was sent. A sender gives up after five sends if the
peer has never acknowledged anything, and otherwise
after 30 s of silence.

*Receive window.* Free space in the receiver's buffer,
connection-wide, on every packet. An 8-bit
logarithm: 8 steps per power of two, 0 B to about
893 GB. True only when built, so a sender MUST take it
from the newest packet seen, ordered by sequence
number.

```
enc 0  -> 0
enc 1  -> 128
else, a = enc - 2:
  base  = 1 << (a/8 + 8)
  value = base + (a mod 8) * base/8
```

A sender MUST NOT put more unacknowledged stream bytes
in flight than the window. A receiver MUST accept
in-order data even when full, or reassembly deadlocks.
Retransmissions are exempt; while the window is closed
a sender SHOULD retransmit only its lowest
unacknowledged offset, the one packet the receiver is
sure to take.

A blocked sender MUST NOT go quiet: the window arrives
only in a packet, and a peer with nothing to say sends
none. It sends an empty packet once per RTO until the
window reopens, never giving up. A receiver SHOULD send
one unprompted when it drops a packet for lack of space
or drains well below what it announced; that may be
lost, so it does not replace the probe.

*Congestion control.* The algorithm is an
implementation matter, not part of this specification.
What is required: limit the data in flight; pace, do
not burst; respond to loss; and never let the scheduled
send time run unboundedly ahead of the clock. A sender
SHOULD respond to congestion loss so that a flow takes
no more of a shared bottleneck than a TCP flow would.
The reference implementation paces at the measured
delivery rate and bounds the data in flight by what
congestion loss has shown, in the manner of BBR. A
sender MAY ignore a loss it can show was not caused by
congestion.

Pacing and the bandwidth estimate count *bytes on the
wire*, headers included. A packet carrying no payload yields an RTT
sample but never a bandwidth sample: it was sent
because there was nothing else to send, so its rate
would measure the sender's idleness, not the link.

= 8. Constants

#table(
  columns: (auto, 1fr),
  [*value*], [*meaning*],
  [0], [protocol version],
  [1232], [PU floor; size of a handshake request],
  [1216], [X-Wing public key (ML-KEM-768 1184, X25519 32)],
  [1120], [X-Wing ciphertext (ML-KEM-768 1088, X25519 32)],
  [32], [SHA3-256 hash; every key],
  [8], [connection ID],
  [6], [sequence number (48-bit)],
  [16], [Poly1305 MAC],
  [9], [smallest payload],
  [40], [smallest Data packet],
  [5], [sends before a sender gives up],
  [`2^47`], [sn at which a sender ratchets its key],
)

= 9. Security notes

- The replies are not authenticated. Whoever can
  read a request and answer first can make a handshake
  fail, never read or join it.

- A peer is authenticated as holding the identity key
  it presented. Whose key that is, only an ID known
  beforehand can tell.

- The connection ID, the packet type and the keys and
  ciphertexts of the handshake, the identities among
  them, are readable on the wire. Stream IDs, offsets
  and the sequence number are not.

- Nonce reuse is prevented by the key ratchet and the
  direction bit.

= 10. DNS records

A peer MAY publish its ID in a TXT record under its
host name, in either form:

```
_qotp.<host>  "v=qotp0; id=<ID>"  text
_qotp.<host>  0x00 | ID            binary, 33 bytes
```

The first byte of the binary form is the version. It
tells the two forms apart, as no text starts with it.

In the text form the ID is base64url without padding
(RFC 4648 §5), 43 characters. The record is a list of
`tag=value` fields separated by `;`, spaces around
either ignored, and the first is `v=qotp0`. A client
ignores tags it does not know and drops spaces inside
a value.

A client reads both forms and skips records of other
kinds. A name whose qotp0 records name more than one
ID has no valid one. The name is absolute: a client
MUST NOT look it up under a search domain.

An ID from DNS is as trustworthy as the answer:
DNSSEC, or a resolver the client trusts.
