#set document(title: "QOTP Specification", author: "QOTP")
#set page(paper: "a4", margin: 1.05cm, columns: 2)
#set text(
  font: ("JetBrainsMonoNL NF", "Source Code Pro", "DejaVu Sans Mono"),
  size: 7.2pt,
)
#set par(justify: false, leading: 0.72em, spacing: 1.15em)
#show heading: set text(size: 8.4pt)
#show heading: set block(above: 1.5em, below: 0.7em)
#show raw: set text(size: 6.5pt)
#show raw.where(block: true): b => block(
  fill: luma(243), inset: 7pt, radius: 2pt, width: 100%, above: 1.1em, below: 1.1em,
  breakable: false, b,
)
#set table(stroke: 0.3pt + luma(170), inset: 4.5pt)

#place(top + center, scope: "parent", float: true, clearance: 1.4em)[
  #text(size: 15pt, weight: "bold")[
    QOTP -- Quite OK Transport Protocol, version 1
  ]
]

QOTP is an encrypted, multiplexed transport over UDP.
Every packet is authenticated; there is one cipher
suite and no negotiation. A connection carries any
number of independent byte streams, each reliable or
best-effort.

All integers are little-endian. All sizes are bytes.
The companion document, _QOTP -- Why_, explains the
reasoning behind each mechanism; references of the form
"Why, A.n" point there.

= 1. Packet

Every packet is one UDP datagram. A sealed one:

```
plaintext header   9 or 1161 bytes      <- AAD
encrypted sn       6
encrypted payload  variable
MAC                16
```

The plaintext header always starts with the type byte:

```
bit  7 6 5 | 4 3 2 1 0
     type  |  version
```

`version` is 1. `type` selects one of eight messages:

#table(
  columns: (auto, auto, 1fr),
  [*t*], [*name*], [*carries*],
  [0], [InitKeyEp], [`pubKeyEp`],
  [1], [InitKeyIdSnd], [`pubKeyIdSnd`],
  [2], [InitReqIdRcv], [nothing: asks for `pubKeyIdRcv`; or `ctIdRcv`, `hashSigSnd`],
  [3], [InitCtEp], [`ctEp`, `hashSigRcv`],
  [4], [InitCtIdSnd], [`ctIdSnd`, `hashSigRcv`],
  [5], [InitKeyIdRcv], [`pubKeyIdRcv`],
  [6], [InitCtIdRcv], [`ctIdRcv`, `hashSigSnd`, then sealed like Data],
  [7], [Data], [everything after the handshake],
)

Types 0..5 are not encrypted. In the two sealed
messages the whole plaintext header is the AEAD's
additional data: readable by anyone, modifiable by no
one.

= 2. Handshake

_Snd_ dials, _Rcv_ is dialed. Three X-Wing key pairs
make the session key, each the same way: the public key
(1216 bytes) travels one way, a ciphertext made from it
(1120) comes back, and both sides hold the 32-byte
secret inside (§4). A key travels alone; a ciphertext
travels with `hashSig`, the hash of its sender's
signing key (Identity, below). `Ep`, Snd's ephemeral key,
gives forward secrecy; `IdSnd` and `IdRcv`, the
long-lived identity keys, prove their owners. In the
terms of PQNoise this is the pattern pqIX, and pqIK
with a known identity; it is not a Noise protocol
(Why, A.2).

```
Snd -> Rcv  InitKeyEp     [pubKeyEp]     pad to 1232
Snd -> Rcv  InitKeyIdSnd  [pubKeyIdSnd]  pad to 1232
Snd -> Rcv  InitReqIdRcv  []             pad to 1232
Rcv -> Snd  InitCtEp      [ctEp, hashSigRcv]
Rcv -> Snd  InitCtIdSnd   [ctIdSnd, hashSigRcv]
Rcv -> Snd  InitKeyIdRcv  [pubKeyIdRcv]
Snd -> Rcv  InitCtIdRcv   [ctIdRcv, hashSigSnd], sealed
Rcv -> Snd  Data          ...
```

Each request draws one reply, in any order; a repeat
draws a new ciphertext. Snd re-sends the requests still
unanswered, with InitReqIdRcv each time; the reference
implementation sends a re-sent flight twice. InitReqIdRcv
is answered without state.

*A known identity.* A Snd that has Rcv's identity
already, from an earlier handshake or out of band, puts
`ctIdRcv` and `hashSigSnd` into InitReqIdRcv, where the
request has zeros.
Rcv then sends no InitKeyIdRcv; with all three parts it
sends a confirmation (§2, Completion):

```
Snd -> Rcv  InitReqIdRcv  [ctIdRcv, hashSigSnd]  pad
Rcv -> Snd  Data          sn 0, sealed
Snd -> Rcv  InitCtIdRcv, then Data
```

*Identity.* A peer is known by `identity = pubKeyId |
hashSig`: its identity key and the hash of its ML-DSA-87
signing key, which protocols on top sign with. The
peer's ID, which fits a DNS record (§10), is
`H("qotp1 id" | H(pubKeyId) | hashSig)`. Snd takes
`hashSigRcv` from the first Ct reply and MUST ignore a
second one that brings another. A Snd that dialed an ID
MUST NOT make `ctIdRcv` for a key and hash that do not
give it, and MUST ignore the InitKeyIdRcv.

*Key.* `H` is SHA3-256. Each pair gives one part of
`K`, which seals InitCtIdRcv and Data:

```
part = H("qotp1 part" | secret | pubKey |
         ct | hashSig)
K = H("qotp1 session" |
      partEp | partIdSnd | partIdRcv)
```

`hashSig` is the one that came with the ciphertext:
Rcv's in `partEp` and `partIdSnd`, Snd's in
`partIdRcv`; so `K` binds both IDs. Rcv keeps only its
parts, one per reply and one from a `ctIdRcv` in
InitReqIdRcv, with the hash of Snd's identity key and
`hashSigSnd`, and tries them on InitCtIdRcv. A forged
reply makes the handshake fail.

*Completion.* InitCtIdRcv carries a stream header and
no data. When it opens, Rcv knows Snd's address and
identity and answers on that stream with a Data packet,
without acknowledging the header. When that opens, Snd
knows Rcv's identity. Until then Snd MUST NOT send
Data, and re-sends InitCtIdRcv on a timeout: data under
a key Rcv has not confirmed would have forward secrecy
against a passive attacker only (Why, A.2).

With a known identity, Rcv makes `partIdRcv` from
InitReqIdRcv and, once it has a part of each kind,
sends with its reply a confirmation: a Data packet
sealed under `K` from the newest part of each kind,
with sequence number 0 and 9 bytes of payload that mean
nothing. A connection MUST NOT use sequence number 0,
not even after a ratchet (§4), so every confirmation
under a key is the same packet. When it opens, Snd
knows Rcv's identity and MAY send Data; it still
re-sends InitCtIdRcv until Rcv answers. A Data packet
for a handshake whose InitReqIdRcv brought `ctIdRcv`
that opens under Rcv's parts finishes the handshake as
InitCtIdRcv does. Rcv drops any other Data packet for
which it has no connection.

*Reflection.* A forged source address must not draw
more than was sent to Rcv. Requests are exactly 1232
bytes; Rcv MUST ignore a shorter one. Until InitCtIdRcv
opens, Rcv sends only replies and confirmations, which
together are smaller than the request that draws them,
and none on a timer. A connection belongs to the source
address of the request that created it: Rcv MUST ignore
InitKeyEp, InitKeyIdSnd and a `ctIdRcv` for it from any
other, and sends to no other. Rcv opens a `ctIdRcv` in
InitReqIdRcv only for a handshake under way. An empty
InitReqIdRcv asks only for the public identity key.

The *connection ID* is the first 8 bytes of
`pubKeyEp`, in the clear on every packet, so a receiver
can select the connection, and therefore the key,
before decrypting.

= 3. Message layouts

Offsets are from the start of the datagram. Bytes 1..8
are the connection ID in every message; in InitKeyEp
they are also the start of the key. Requests are zero
padded.

```
InitKeyEp     0 type  1..1216 pubKeyEp
InitKeyIdSnd  0 type  1..8 ID  9..1224 pubKeyIdSnd
InitReqIdRcv  0 type  1..8 ID  9..1160 zeros, or
              9..1128 ctIdRcv  1129..1160 hashSigSnd
InitCtEp      0 type  1..8 ID  9..1128 ctEp
              1129..1160 hashSigRcv
InitCtIdSnd   0 type  1..8 ID  9..1128 ctIdSnd
              1129..1160 hashSigRcv
InitKeyIdRcv  0 type  1..8 ID  9..1224 pubKeyIdRcv
InitCtIdRcv   0 type  1..8 ID  9..1128 ctIdRcv
              1129..1160 hashSigSnd
              1161..1166 sn   1167.. payload + MAC
Data          0 type  1..8 ID
              9..14 sn        15.. payload + MAC
```

The replies are 1161, 1161 and 1225 bytes. `sn` is the
encrypted sequence number (§4). A receiver MUST drop a
packet shorter than its minimum: 1192 bytes for
InitCtIdRcv, 40 for Data, that is `header + 6 (sn) +
16 (MAC) + 9 (smallest payload, §5)`.

= 4. Encryption

One suite: X-Wing, SHA3-256, ChaCha20-Poly1305 and
XChaCha20-Poly1305. No negotiation.

X-Wing is the hybrid of ML-KEM-768 and X25519 of
draft-ietf-hpke-pq (MLKEM768-X25519, KEM ID 0x647a): a
key or ciphertext is the ML-KEM one followed by the
X25519 one. It is used through HPKE (RFC 9180) in base
mode with the KDF SHAKE256 (0x0011), the export-only
AEAD (0xffff) and empty info: `ct` is HPKE's `enc`,
and `secret` is `Export("qotp1 secret", 32)`.

The payload is sealed with ChaCha20-Poly1305 under the
key, with the plaintext header as additional data,
using a deterministic 12-byte nonce:

```
byte   0      1..5         6..11
     [dir]  [ zero ]  [ sn 48-bit ]
```

`dir` is bit 7 of byte 0: 1 when the sender opened the
connection, 0 otherwise. The two directions therefore
never share a nonce under one key.

The sequence number is then encrypted separately, so it
is not a plaintext correlator. It is sealed with
XChaCha20-Poly1305 under the same key, taking its
24-byte nonce from the first 24 bytes of the
already-sealed payload; only the first 6 bytes of the
result go on the wire. A packet must therefore carry at
least 24 bytes of sealed payload, which the minimum
sizes in §3 guarantee.

To decrypt: recover `sn` (XChaCha20 keystream, counter
1), rebuild the nonce, open the payload.

*Key ratchet.* At sequence number `2^47` a sender
replaces its key with `H("qotp1 ratchet" | key)` and
restarts at 1, unannounced (0 is for the confirmation,
§2). A receiver that cannot
open a Data packet under the peer's current or
previous key tries the next; if that opens it, it is
the current key from then on. Each direction ratchets
on its own.

= 5. Payload

Inside the encryption, every packet carries a transport
header. Sizes in bytes, in wire order:

```
flags        1  always
rcvWnd       1  always
maxPayload   2  if kind 3
ack         13  if kind 0 or ack (16 if extend)
streamHdr    7  if kind > 0      (10 if extend)
data        ..
```

```
flags bit
0..1  kind      0 ACK only     1 stream header
                2 and FIN      3 and maxPayload
2     ack       ACK block too    (kind > 0)
3     unreliable  best-effort, §6 (kind > 0)
4     extend    48-bit offsets, not 24
5     hold      hold ACKs, §5 (kind > 0)
6..7  reserved  MUST be 0
```

Only a packet with a stream header is acknowledged.
With kind 0, bits 2, 3 and 5 are ignored.

`maxPayload` (u16) is the sender's largest acceptable
UDP payload, sent until the peer has acknowledged a
packet that carried it. The connection MTU is
`max(min(local, remote), 1232)`, and 1232 until the
peer's is known: a bound the endpoints agree on, not a
property of the path, which may drop larger packets
silently. Until an acknowledgement for a first
transmission shows that the path carries the connection
MTU, a sender SHOULD send at the largest size so shown,
at least 1232, and only one packet at a time at the
connection MTU, whose loss it need not count as
congestion. A sender MUST be able to fall back to 1232
(Why, A.3).

`rcvWnd` (u8, §7) is on every packet: it changes all
the time, and it describes the connection, not one
stream.

*ACK block* -- one packet acknowledged per block.

```
0..3   stream ID (u32)
4..6   offset (u24; u48 if extend)
7..8   length (u16)
9..10  run (u16)
11..12 time (u16)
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

`time` is the receiver's clock when the ACK is sent,
in units of 65,536 ns: bits 16 to 31 of a
nanosecond clock, wrapping every 4.3 s. Only
differences between stamps mean anything; the clocks
need not agree. A sender MUST NOT let a stamp affect
anything but `hold`: it may use the stamps to see
whether its ACKs queue on the way back, and then set
`hold` on its packets with a stream header. While the
latest such packet from the peer has `hold`, a
receiver MAY delay the ACK for in-order data by up to
1 ms, or until two more packets of the stream have
come, and let the next ACK's `run` answer it;
otherwise it SHOULD send each ACK at once (Why, A.6).

*Stream header.*

```
0..3  stream ID (u32)
4..6  offset (u24; u48 if extend)
7..   data
```

A stream header with no data is a probe: it is
acknowledged like any other, and is how a side that
only receives obtains an RTT sample. A packet without
a stream header MUST have no trailing bytes.

The smallest payload is 9 bytes: flags, `rcvWnd`, and
a stream header with a 24-bit offset.

= 6. Streams

A stream is an independent byte stream inside a
connection, identified by an application-chosen `u32`.

*Reliability is a property of the stream, not of the
packet.* Best-effort means: the sender never
retransmits that stream's data, and the receiver, once
a head-of-line gap has been open longer than a gap
timeout, skips it and continues. Every packet with a
stream header says so -- a marker announced once could
be lost, and a best-effort stream never retransmits
the announcement.

A close is retransmitted even on a best-effort stream.

Each direction closes independently. A FIN marks
the last byte; a stream is gone once both directions
have closed and no acknowledgements are outstanding.

= 7. Loss, flow and congestion

*Acknowledgement.* Each ACK names one packet by
`(stream, offset, length)`, and its run the packets
right below it (§5). A packet is retransmitted
when its timeout expires, or when three later packets
have been acknowledged, the last sent at least
`rttMin/4` after it; that window doubles, up to
`rttMin`, when an acknowledgement shows a
retransmission was not needed. When the sender has no
new data left to send, a packet is also lost when a
packet sent after it has been acknowledged and it is
still unacknowledged `srtt` plus that window after it
was sent. A sender gives up after
a bounded number of attempts if the peer has never
acknowledged anything, and otherwise after 30 s of
silence (Why, A.6).

*Receive window.* Free space in the receiver's buffer,
connection-wide, on every packet (§5). An 8-bit
logarithm: 8 steps per power of two, 0 B to about
893 GB. True only when built, so a sender MUST take it
from the newest packet seen, ordered by sequence
number (§4).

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
sure to take (Why, A.5).

A blocked sender MUST NOT go quiet: the window arrives
only in a packet, and a peer with nothing to say sends
none. It sends an empty packet once per RTO until the
window reopens, never giving up. A receiver SHOULD send
one unprompted when it drops a packet for lack of space
or drains well below what it announced; that may be
lost, so it does not replace the probe.

*Congestion control.* A sender limits the data in
flight and paces it instead of sending it in bursts. It
SHOULD respond to congestion loss so that a flow takes
no more of a shared bottleneck than a TCP flow would.
The reference implementation paces at the measured
delivery rate and bounds the data in flight by what
congestion loss has shown, in the manner of BBR (Why,
A.10). A sender MAY ignore a loss it can show was not
caused by congestion (Why, A.11).

Pacing and the bandwidth estimate count *bytes on the
wire*, headers included. A packet carrying no payload yields an RTT
sample but never a bandwidth sample: it was sent
because there was nothing else to send, so its rate
would measure the sender's idleness, not the link.

The algorithm is an implementation matter, not part of
this specification. What is required: respond to loss;
pace, do not burst; and never let the scheduled send
time run unboundedly ahead of the clock.

= 8. Constants

#table(
  columns: (auto, 1fr),
  [*value*], [*meaning*],
  [1], [protocol version],
  [1232], [MTU floor; size of a handshake request],
  [1216], [X-Wing public key (ML-KEM-768 1184, X25519 32)],
  [1120], [X-Wing ciphertext (ML-KEM-768 1088, X25519 32)],
  [32], [SHA3-256 hash; every key],
  [8], [connection ID],
  [6], [sequence number (48-bit)],
  [16], [Poly1305 MAC],
  [9], [smallest payload],
  [40], [smallest Data packet],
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
_qotp.<host>  "v=qotp1; id=<ID>"     text
_qotp.<host>  "qotp1" | ID           binary, 37 bytes
```

In the text form the ID is base64url without padding
(RFC 4648 §5), 43 characters. The record is a list of
`tag=value` fields separated by `;`, spaces around
either ignored, and the first is `v=qotp1`. A client
ignores tags it does not know and drops spaces inside
a value. In the binary form the record is the 5 bytes
`qotp1` followed by the 32 bytes of the ID.

A client reads both forms and skips records of other
kinds. A name whose qotp1 records name more than one
ID has no valid one. The name is absolute: a client
MUST NOT look it up under a search domain.

An ID from DNS is as trustworthy as the answer:
DNSSEC, or a resolver the client trusts.
