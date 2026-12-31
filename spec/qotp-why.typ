#set document(title: "QOTP -- Why", author: "QOTP")
#set page(paper: "a4", margin: 1.05cm, columns: 2)
#set text(font: "Noto Sans", size: 8.5pt, lang: "en", hyphenate: true)
#set par(justify: true, leading: 0.72em, spacing: 1.15em)
#set table(stroke: 0.3pt + luma(170), inset: 4.5pt)

// Mono, flush left, wherever alignment carries meaning: code and tables.
#let mono(it) = {
  set text(size: 6.5pt, font: "JetBrainsMonoNL NF")
  it
}
#show heading: set text(size: 10pt)
#show heading: set block(above: 1.5em, below: 0.7em)
#show raw: mono
#show raw.where(block: true): set par(justify: false)
#show table: set text(size: 6.5pt, font: "JetBrainsMonoNL NF")
#show table: set par(justify: false)
#show raw.where(block: true): b => block(
  fill: luma(243), inset: 7pt, radius: 2pt, width: 100%, above: 1.1em, below: 1.1em,
  breakable: false, b,
)

#place(top + center, scope: "parent", float: true, clearance: 1.4em)[
  #text(size: 15pt, weight: "bold")[
    QOTP -- Why: the reasoning behind the mechanisms
  ]
]

The specification says what a second implementation
must agree on. This document says why the reference
implementation does what it does, so that a reader can
judge which choices are essential and which are ours.
Section numbers here are A.n; the specification's are
§n. Numbers are the reference implementation's
defaults.

= A.1 One suite, two layers

There is no cipher negotiation because negotiation is
where downgrade attacks live. An earlier design
exchanged keys with X25519; this one uses X-Wing,
ML-KEM-768 and X25519 together. ML-KEM is believed to hold against a
quantum computer, including one that opens today's
recorded traffic later; X25519 has held against every
other attack for twenty years, while ML-KEM and its
implementations are young. X-Wing hashes both secrets
into one, so it holds as long as either does. The
earlier design was never released, so this one is
version 0; the version bits are there to select a
successor.

*Why X25519.* It adds 32 bytes to a key and to a
ciphertext, which leaves both in one packet beside the
connection ID, and about 0.14 ms of CPU to each side of
a handshake, which doubles what ML-KEM alone costs. Any
other curve costs more of both: a P-384 point is 49
bytes even compressed, which pushes a key past the 1232
bytes of a packet, and its arithmetic is ten times
slower. The classical half only has to hold until a
quantum computer exists, and then no curve helps. X448
is in neither Go's standard library nor its x/crypto.
The KEM stays at ML-KEM-768: an ML-KEM-1024 key and
ciphertext are 1568 bytes each, more than a packet
holds, so the handshake would need messages in halves
and their reassembly.

X-Wing is used through HPKE, in export-only mode: the
sender's `enc` is the ciphertext, the exported value
the secret. That is how Go offers it, and the export
adds a label, so the secret is QOTP's alone.

The sequence number is encrypted separately, under a
nonce taken from the sealed payload, so that a passive
observer cannot count packets or correlate flows by
their counters. Encrypting a packet twice this way is
not new. QUIC's header protection (RFC 9001, section
5.4) and the record number encryption of DTLS 1.3
(RFC 9147, section 4.2.3) seal the packet first and
then mask its number with a second cipher, keyed for
that alone and fed a sample of the ciphertext. This is
the same idea with fewer moving parts: the packet's own
key, and XChaCha20, whose 24-byte nonce takes the
sample whole.

= A.2 The handshake

A key exchange in the Diffie-Hellman style lets either
side combine its own secret with the other's public
key, so two 32-byte keys in one packet each way were a
whole handshake. A KEM does not work that way. Only
the holder of a key can open what was sealed to it, an
X-Wing key is 1216 bytes and a ciphertext 1120, and no
two of them fit a 1232-byte packet. So every key and every
ciphertext has a packet of its own, and the names say
which: `Key` or `Ct`, and the pair it belongs to.

*Three pairs.* The ephemeral pair gives forward
secrecy. The two identity pairs prove the two peers:
whoever opens the ciphertext made for a key holds that
key. The earlier design sent the dialing peer's
identity key too, but never used it, so it was a claim. Here it is
proven, by the same exchange as the other two, and a
peer that wants to stay unknown uses a new identity key
for every connection: there is no anonymous variant of
the protocol to get wrong.

*One flight for all of it.* Snd cannot make its
ciphertext before it has Rcv's key, which would be a
round trip to fetch the key and another for the
handshake. Instead Snd asks for everything at once:
its two keys go out, and a request for Rcv's key with
them. The price is that Rcv's replies are not sealed,
because the session key needs a ciphertext Snd has yet
to make. A reply forged by someone who saw the request
makes the two sides derive different keys, and the
handshake fails; the forger learns nothing, as it
still lacks the secret of Rcv's identity key.

A 1216-byte key does not belong in a DNS record; a
32-byte hash fits anywhere. That is why the key is
fetched in band and checked against the hash, and why
a peer is named by the hash (DNS, below). Once
fetched, it is kept (below).

*A signing key in the ID.* A KEM key proves its holder
to the peer it talks to, and to nobody else: there is
nothing to show a third party. A protocol on top that
wants its requests and responses checkable later needs
signatures, and an ML-DSA-87 key and signature are 2592
and 4627 bytes, too much for a handshake packet. So the
handshake carries only the 32-byte hash of the signing
key, and the ID is a hash over it and the identity key.
The hash goes with the ciphertext a peer makes for the
other's identity key: a key fills its packet, and a
ciphertext leaves room. Once is enough, so the
ciphertext for the ephemeral key travels alone. The
session key binds the hash, as the part is taken over
the ciphertext with the hash beside it. The handshake does not prove that the peer
holds the signing key, only which one its ID names;
what is signed should therefore include the ID.
The signing key is ML-DSA-87, the strongest of the
three sets: only its hash travels, so the handshake
pays nothing for it, and a protocol on top pays 4627
bytes per signature instead of 3309.

*The session key* is a hash over the three secrets and
every public value of the handshake. Leave out a
secret and its property is gone; hash the public
values in and two sides that saw different handshakes
cannot end up with the same key. Snd knows the key one
round trip after it dialed, and sends data under it a
round trip later, or at once if it knew Rcv's key
(below).

*In parts.* The hash is taken in two steps: each pair
first gives a 32-byte part, over its secret, key and
ciphertext, with the hash of the signing key that came
along. Rcv makes the part when it answers a
request and then needs neither key nor ciphertext, so
all it holds for an address nobody has proven is the
parts, about 300 bytes, and no connection. A repeated
request therefore draws a new ciphertext, and Rcv
tries the parts it made. When it holds too many
unfinished handshakes the oldest goes: nobody is
refused, and a handshake only has to outlast its own
round trip.

*No data before the answer.* Snd has the session key
one round trip after it dialed, but not yet proof that
Rcv has it too. The replies came unsealed: an attacker
who replaced `ctEp` and `ctIdSnd` knows those two
secrets, though not the third, as only Rcv opens
`ctIdRcv`. Data sealed now would be safe today, but
whoever later steals Rcv's identity key could open it,
and Snd cannot tell whether that is the case. Rcv
cannot prove itself sooner: a KEM key does not sign, so
the proof is that Rcv opens a ciphertext made for its
key, and Snd has the key only from flight 2. So Snd
sends no data until Rcv's answer, two round trips
after the dial, proves that Rcv saw the same
handshake; from there forward secrecy holds against an
active attacker too. Rcv needs no such wait: when
InitCtIdRcv opens, one and a half round trips after
the dial, Snd has proven all of it.

A Data packet sent along with InitCtIdRcv would have a
request that fits it answered after two round trips
instead of three. But forward secrecy that holds only
if nobody interfered is not a property a sender can
count on, and a round trip is all it would save: for
bulk data, one packet's head start.

*A known key saves the round trip.* The wait comes
from Snd making `ctIdRcv` only once flight 2 has
brought Rcv's key. A Snd that has the key already puts
`ctIdRcv` into InitReqIdRcv, and Rcv, holding all three
secrets after flight 1, proves itself at once: a Data
packet sealed under the session key, sent with its
reply. It opens only under the key Snd derived, so it
proves what Rcv's answer to InitCtIdRcv otherwise
proves, a round trip sooner, and Snd's data has the
full forward secrecy from the first packet. The
listener keeps the identity of every peer it dials, by
ID: the ID pins the key, so a kept key never goes
stale, as a peer with a new key has a new ID, and no
one can plant a wrong one. One from out of band, DNS
included, is checked the same way.

Nothing depends on the shortcut. Rcv opens a
ciphertext only for a handshake under way from that
address, and sends the confirmation only with a reply:
40 bytes, while the key it replaces would have been
1225. After the confirmation the proof of Snd is its
first Data packet, which opens under the same parts:
Rcv holds the ciphertext, so InitCtIdRcv would bring
1152 bytes it has and make it open them a second time.
With nothing to send, that packet is a probe, tracked
and sent again like data; one that is not tracked
would be acknowledged like a close without data at the
same offset. Snd waits one RTO for the confirmation,
as for any packet: it arrives right behind the
replies, and a Snd that did not wait would send
InitCtIdRcv before it has read it. When the
confirmation is lost, or Rcv sealed it with a newer
reply than the one Snd took, InitCtIdRcv goes out
after that wait, and the handshake takes two round
trips as without the key. The confirmation
takes sequence number 0, which no connection uses:
that tells it from Rcv's packets without a message
type of its own, and makes every confirmation under a
key the same packet, so a repeat reuses no nonce for
anything else.

*Handshake packets carry no stream data.* InitCtIdRcv
has room for 38 bytes of it. Using that room would
put the message type into the send buffer, and make
"which packet carries the ciphertext when this is
re-sent" a question. A Data packet goes out with it
instead.

*Reflection.* An attacker can put a victim's address
on a packet, and whatever Rcv sends in answer goes to
the victim. The requests are padded to 1232 bytes, the
payload that fits the IPv6 minimum link MTU of 1280
and is therefore never fragmented, and every reply is
smaller. That bounds one reply; it does not bound a
peer that retransmits. So until an address is proven
Rcv has no timers at all. It sends one reply for each
request, and Snd, who wants the connection, re-sends.
A re-sent flight goes out twice: the path that lost it
loses packets, and at 20% loss 3% of setups failed with
one copy, none with two. Each copy draws its own reply,
so the bound holds.
QUIC allows a server three times what it received;
one-for-one is simpler to state, and there is nothing
Rcv needs the rest for.

The proof is InitCtIdRcv. It is sealed under the
session key, which takes the two ciphertexts Rcv sent.
For that to prove an address, they must have gone to
one address only. Rcv therefore ties a connection to
the address that created it: otherwise an attacker
would create it from a forged address, collect the
ciphertexts with repeats from its own, and have the
connection's data sent to the victim.

*The answer to InitCtIdRcv* is a Data packet, any
packet. Rcv does not acknowledge the stream header in
it: an acknowledgement of zero bytes at that offset
would be indistinguishable from that of a close
without data sent right behind it.

The connection ID is the first 8 bytes of the
ephemeral key: unique enough for one listener, free to
compute, unlinkable to the identity, and it lets a
receiver find the key before it decrypts.

*Noise.* In the terms of PQNoise, the Noise framework
with KEMs in place of Diffie-Hellman (Angel, Dowling,
Hülsing, Schwabe and Weber, CCS 2022,
#link("https://doi.org/10.1145/3548606.3560577")[doi:10.1145/3548606.3560577]), this handshake
is the pattern pqIX, and pqIK when Snd knows Rcv's
identity. `e` is Snd's ephemeral key, `s` an identity
key, `ekem` and `skem` the ciphertexts made for the
peer's ephemeral and identity key:

```
pqIX               QOTP
-> e, s            InitKeyEp, InitKeyIdSnd,
                   InitReqIdRcv
<- ekem, skem, s   InitCtEp, InitCtIdSnd,
                   InitKeyIdRcv
-> skem            InitCtIdRcv

pqIK, Rcv's s known beforehand
-> skem, e, s      InitReqIdRcv [ctIdRcv],
                   InitKeyEp, InitKeyIdSnd
<- ekem, skem      InitCtEp, InitCtIdSnd,
                   confirmation
```

The tokens, their order and what each message proves
are the same. Four things differ, each for a reason
given above:

- *Flights, not messages.* A Noise message is one
  packet, read in order, and a running hash covers
  all that was sent so far. A QOTP flight is three
  packets that arrive in any order and are re-sent
  one by one. So there is no running hash; the
  session key hashes every key and ciphertext
  instead, in parts, to the same end: two sides that
  saw different handshakes cannot agree on a key.
- *Nothing is encrypted before the session key.*
  Noise encrypts `s` and `skem` once it has a key: in
  pqIX Rcv's identity, under the secrets of `ekem`
  and `skem`, in pqIK Snd's, under the secret of the
  first `skem`. That hides an identity from a passive
  observer. QOTP sends both in the clear: an ID is
  meant to be published, a peer that wants to stay
  unknown uses new keys, and a reply that is not
  encrypted does not depend on the others.
- *No payload before the answer.* Noise lets every
  message carry a payload, with whatever security the
  handshake has reached. QOTP sends data only under a
  key the peer has confirmed (above), so there is
  nothing to grade.
- *Addresses.* Noise leaves the transport to its
  user; QOTP pads the requests and answers one for
  one (Reflection, above).

IX rather than XX: XX would hide both identities from
a passive observer, but it sends Snd's identity key
only in the third message and the ciphertext for it in
a fourth, so Rcv would know Snd half a round trip
later and hold state for an unproven address longer.
The ciphertexts for the identity keys also carry
`hashSig`, which has no counterpart in Noise. The primitives are X-Wing for
every key, SHA3-256 and ChaCha20-Poly1305; SHA3 is
not one of Noise's hash functions, and there is no
HKDF chain. So QOTP takes the pattern, not the
framework: it has no Noise protocol name, and a Noise
implementation cannot talk to it.

*Hybrid.* Noise makes a handshake hybrid with its HFS
extension (Perrin, _KEM-based Hybrid Forward Secrecy
for Noise_, 2018,
#link("https://github.com/noiseprotocol/noise_hfs_spec/blob/master/noise_hfs.md")[github.com/noiseprotocol/noise_hfs_spec]):
a KEM pair, the tokens `e1` and `ekem1`, goes beside
the ephemeral Diffie-Hellman, and each secret is mixed
into the chaining key in turn. Only the ephemeral
exchange becomes post-quantum; the identity keys stay
classical. Renckens, Rønne, Großschädl and Ryan
(SecITC 2024,
#link("https://doi.org/10.1007/978-3-031-87760-5_12")[doi:10.1007/978-3-031-87760-5_12])
combine each interactive Noise pattern with its PQNoise
counterpart instead, X25519 beside Kyber512. QOTP is
hybrid in all three pairs, as a combination of IX and
pqIX is, but it combines inside the KEM: X-Wing
(#link("https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/")[draft-connolly-cfrg-xwing-kem])
takes the place of every KEM of pqIX, and the pattern
stays the one above.

*DNS.* What a peer publishes is its ID, one TXT
record at `_qotp.` in front of its host name (§10).
That is the minimum, and all that is needed: the
handshake checks the identity key against it, and a
signature is checked against it with the hash of the
identity key and the signing key, which the signer
sends along. Publishing the identity as well would
save the first connection a round trip, but takes
1216 bytes, more than one UDP answer holds, so two
records more and a rule for halves that do not match.
After one connection the identity is known anyway.

A record is TXT in either of two forms, text or
binary. TXT because every DNS provider and every
resolver library handles it; a record type of our own
would need the generic syntax of RFC 3597 in the zone
file, which many providers refuse, and Go's resolver
cannot ask for it. Inside TXT both forms cost a client
a few lines. Text, `v=qotp0; id=` and 43 characters of
base64url, survives every web form and is readable in
`dig`; base64url and not standard base64, so that an
ID can go into a URL or a file name as it is. Binary,
a zero byte and the 32 bytes, is 22 bytes shorter and
needs no decoding, but a zone file writes it as
escapes, and not every provider takes those.

A name may hold both forms, as long as they name one
ID: with two IDs a client could not tell which one the
server has. A key change therefore waits out the TTL:
lower it first, then change the key and the record
together. The name is looked up as an absolute name:
under a search domain, the record would be another
host's.

= A.3 Path MTU

A connection starts at 1232 and rises to the smaller of
the two endpoints' advertised sizes. That size is what
the interfaces support, not what the path carries: a
tunnel or a PPPoE link in between may be smaller, and
with Don't Fragment set such a link drops the packet
and often nobody hears the ICMP error. Full-size
packets then vanish while small ones pass.

So the reference implementation does not take the size
on trust. Until an ACK for a first transmission shows
that the path carries it, data goes out at the largest
size an ACK has shown, 1232 at first, and one packet at
a time at the agreed size: the probe. It is real data,
so finding the size costs no packets. Its ACK confirms
the size, and from then every packet is full size. Only
first transmissions confirm a size, because an ACK for
a retransmit could answer any of the sends.

A lost probe is not congestion: it counts as no loss,
does not back off the timer, and goes out again at the
size shown, while the next packet becomes the probe. A
probe lost while packets sent after it got through
failed where they did not, and after four of those the
connection drops to 1232 for its whole life. One lost
to a timeout does not count: everything else may have
been lost with it. Loss alone never lowers a confirmed
size: after that, loss is congestion, not an MTU
problem. A best-effort packet is never the probe, as
its loss would not be seen: it waits at the size shown.

Taken on trust, the size cost every connection on such
a path, a VPN, DS-Lite, PPPoE or a 1280-byte link, its
first data: the initial window vanished, and the
fall-back to 1232 came on a packet's fourth send, about
2.3 s whatever the rate. Confirmed first, 1 MB takes
0.25 s there, and 0.014 s instead of 1.73 on a 1 Gbit/s
LAN; normal paths are unchanged, and 800 connections
on lossy links saw no false downgrade.

From its fourth send on a packet still goes out at
1232, so that data gets through if the path's MTU
shrinks after the size was confirmed. If that send is
acknowledged where the confirmed size failed three
times, the path has likely changed: the size is
unconfirmed, data goes out at the size shown, and the
agreed size is probed again, as at the start. Without
this a connection whose path's MTU fell to 1400 bytes
carried 12 Mbit/s of 100, and one whose MTU fell to
1280 ended; with it they carried 85 and 40 of 50. On a
lossy link a size is now and then unconfirmed by
chance, which costs the probe that confirms it again.

= A.4 What rides on every packet

`rcvWnd` is unconditional so that a drained buffer
reaches the peer on the next packet, with no "already
announced" state that could be lost with the packet
carrying it. The window describes the connection, so
it cannot live inside a per-stream ACK block: a sender
blocked on a stale window has nothing to acknowledge,
and would never receive the update.

`maxPU` is different: it changes rarely, if ever.
A sender puts it on every packet only until the peer
has acknowledged one of them. Any of those packets may
be the first to arrive, so none can be the one that
carries it; once one is acknowledged, the peer has it,
and the two bytes go back to stream data. For Snd the
answer to InitCtIdRcv is as good as an acknowledgement.
Until the peer's value is known a connection stays at
1232.

*What goes together.* The flags are one bit for each
thing a packet may have: an ACK block, a stream
header, and what describes the two. Only a packet with
a stream header is acknowledged, and a close has to
be. So its bit needs the stream header's, as do the
best-effort marker and the bit for a 48-bit stream
offset; the bits for a 48-bit ACK offset and for the
ACK of a close need the ACK block's. A packet has at
least one of the two blocks.
That leaves 88 of the 256 values, and a receiver drops
a packet with any other: no bit is ever set and
ignored. With both blocks everything goes with
everything.

*The ACK of a close says so.* An ACK names a packet by
stream, offset and length. That is enough for data,
but a close without data has a length of 0, as have a
ping, a probe and a window announcement, and one of
those sent just before it has the same offset too. If
the close was lost, the ACK of the other would pass
for its own: the sender would stop, and the peer would
wait for an end that never comes. So an ACK has a bit
that says it is for a close. It is not a message type:
those are outside the encryption, where anyone on the
path could see a stream end. It takes the last free
bit of the flags, so a further one needs a new version.

`maxPU` goes on any packet. A close carries it,
so a peer that closes its only stream before sending
anything else, and then only receives, does not leave
the connection at 1232. An ACK alone carries it as
well. It is never acknowledged, so it cannot end the
sending: while the value is due an ACK goes out with a
stream header, and that packet's acknowledgement ends
it. But when that packet is lost, the ACKs alone that
follow until its timeout bring the value, and the peer
is not held at 1232 for that long.

Each block has its own offset width, as the two
offsets belong to opposite directions. In a large
transfer one way with small requests the other, one is
beyond 16 MB and the other is not; a shared bit would
cost every packet with both blocks 3 bytes, and widen
an ACK packet for a stream offset that is not in it.

An earlier layout put four cases into a two-bit kind:
an ACK alone, a stream header, one that closes, one
with `maxPU`. It saved two bits, could not put a
close and `maxPU` on one packet, and left bits
that meant nothing on an ACK packet, where they were
ignored.

A window is a snapshot of free space, valid at the
moment it was built. Packets reorder, so an older
packet can arrive after a newer one with a smaller,
stale value; applying it would block the sender for
nothing. The sequence number orders them.

Free space is not monotonic, so a stale value must be
rejected rather than merely ignored. An absolute byte
limit, as QUIC carries in MAX_DATA, is monotonic and so
safe to retransmit: a late copy can never shrink the
window. The reference implementation keeps free space
and the sequence number that dates it, trading a
retransmittable update for a one-byte field instead of
an offset, and the sender's probe (A.5) instead of a
retransmitted announcement.

The best-effort marker is on every packet with a stream
header for the same reason: a best-effort stream never
retransmits anything, so a marker sent once could be
lost forever.

= A.5 A full receiver

With an honest window the sender never overruns: it
stops when one more packet would not fit. Its own
accounting is conservative, since a byte the receiver
has stored but not yet acknowledged counts on both sides
at once. So in the normal case nothing is ever dropped;
"full" means the sender waits at the edge.

Waiting at the edge is a deadlock unless someone
speaks. The window only travels on packets, and a peer
that receives nothing has nothing to acknowledge. The
sender is the one that knows it is blocked, so the
sender probes: an empty packet with a stream header,
which is acknowledged like any other, and every ACK
carries the window. The receiver cannot take that job
over, because from its side a silent peer might be
blocked or might simply have nothing to say, and
announcing forever to every idle peer is waste.

The probe repeats once per RTO with no backoff. A
backoff would only reduce traffic to a peer that stays
full, at the cost of slower recovery from a lost
announcement: after a long block the interval would sit
at two seconds. Once per RTO caps that cost at one RTO,
and the traffic it costs is a few tiny packets per
second, each answered by an equally tiny ACK. The
probe never gives up, because a peer refusing data is
behaving correctly; a peer that has gone away is ended
by the 30-second read deadline, and the probe cannot
keep it alive since it sends no data.

The receiver announces a reopened window itself, so the
common case costs one round trip rather than waiting
for the next probe. The announcement is a single
untracked packet: tracking it would occupy the stream's
one zero-payload slot and give the receiver a way to
fail the connection over a window update. The probe is
the retry. The announcement waits until the buffer has
drained by two MTUs past what was last advertised, the
classic silly-window rule, or a slowly reading
application would generate a packet per read.

A packet that does not fit can still arrive, from a
peer that ignores the window or in the MTU corner case
of A.7. The receiver accepts it anyway if it is in
order, because in-order data is drainable at once and
refusing it would leave a hole nothing could fill.
Out-of-order data is dropped, counted, and answered
with an immediate window announcement, since the peer
evidently believes the window is larger than it is.

The dropped packet is never acknowledged, so the sender
retransmits it. Into a full buffer every such
retransmit is dropped again and times out, and every
timeout adds a doubling to the wait of every packet
(A.6), up to two seconds, while the receiving
application merely does not read. So while the window
is closed the sender retransmits
only its lowest unacknowledged offset. Everything below
that offset is acknowledged, so that packet is the
receiver's next in-order byte, or a duplicate whose ACK
was lost, and either way it is accepted. Every packet
above it is held with its timer and attempt count
intact until the window opens. The lowest offset is at
the head of each generation's map (A.6), so this costs
one comparison per generation and no search.

= A.6 Retransmission

Packets in flight live in one map per retransmission
generation, indexed by how often the packet has been
sent. Within a generation every packet has the same
backoff, so each map is in expiry order as well as send
order, and only the heads need checking. One map in
send order would put a just-retransmitted packet, with
its longer timer, in front of packets that expire
sooner, and fast retransmit could not reach a packet
that is not at the head. The generations cost about
forty lines of trivial loops and remove every special
case.

A packet is declared lost once three later packets have
been acknowledged, QUIC's threshold, inherited from
TCP's three duplicate ACKs, and the last of them was
sent at least a quarter of the minimum RTT after it,
TCP's RACK (RFC 8985). By count alone, a packet held
back by a millisecond is lost at 100 Mbit/s, and every
such loss slows the sender: with 2 ms of jitter the
count gave 20 of 100 Mbit/s, the window 94. A loss is
found a quarter RTT later. Where packets are held back
longer, an acknowledgement comes sooner after the
retransmission than half the minimum RTT, so it is for
the original, and the window doubles, up to the
minimum RTT (RFC 8985): with a tenth of the packets
10 ms late on a 20 ms path, the quarter gave 11 of 100
Mbit/s, the doubling 94. Acknowledgements of
retransmitted packets give no such evidence and no RTT
sample: they could answer any of the sends (Karn).

The count needs packets sent after the lost one, and
at the end of a transfer there are none: the last
packets lost waited for their RTO, the next for a
doubled one. Slow start overshoots into exactly that
end, and 1 MB at 100 Mbit/s with 1% loss took over a
second in 18% of the transfers. So when no new data
waits to be sent, a packet is also lost once a packet
sent after it has been acknowledged and it is still
unacknowledged a smoothed RTT plus the reorder window
after it went out, RACK's time threshold (RFC 8985,
RFC 9002 6.1.2): then none took over 0.5 s. While data
waits, the count works; used there too, the threshold
also ended bursts early, and made a window cut on burst
loss twice as likely to stick.

An ACK can be lost too, and then its packet looks lost:
it is retransmitted, and counted as a loss. So every
ACK carries the run, the bytes right below it that the
receiver holds without a gap, and the sender retires
every packet inside it, as delivered but with no RTT
sample. At 10% ACK loss a megabyte took 0.86 s instead
of 1.6 (median, simulated). Several ranges on the ACK,
as QUIC's ACK frame and TCP's SACK carry, help more
where data is lost as well, but cost a count and an
entry per range; the run is one field on every ACK,
with no flag. Two bytes, not
one: in one byte, rounded down by up to an eighth, the
packets right above a hole whose own ACKs were lost
fall out of it, and with 10% loss each way the slowest
tenth took 23% longer.

Every packet with a stream header is answered by its
own ACK, at once. An ACK-only packet is 72 bytes on the
wire against 1480 for a full data packet, so the ACKs
need about 1:20 of the forward rate on the way back.
The protocol assumes a return path of 1:15 or better,
a little headroom over what they need, so a path that
meets it never needs a thinner ACK. The assumption is
what keeps this part of the code small: one ACK per
packet, sent at once, needs no hold timer, no bundling
field, no request flag, and no logic to distrust the
peer's clock. A path worse than 1:15 pays throughput
instead, which is the whole cost it takes on. On one
that is more asymmetric, as some cable gigabit
tiers and ADSL are, the ACKs fill the return direction
and the forward rate is what they let through: 16
Mbit/s on a 50 Mbit/s path with a 1 Mbit/s return.

*Cable is closing the gap.* The ratio a subscriber sees
is download to upload, and US cable has moved inside
1:15 in the past two years as operators widened the
upstream band. Median uploads, from Ookla's
#link("https://www.ookla.com/articles/cable-providers-improving-uplink-speeds")[study of cable uplink upgrades] (Q2 2024 against Q2 2025),
against the downloads of Ookla's
#link("https://www.ookla.com/research/reports/united-states-converged-report-h1-2026")[US converged report, H1 2026], 376.6 Mbit/s
for Xfinity and 368.66 Mbit/s for Spectrum:

#table(
  columns: (1.3fr, 1fr, 1fr, 1fr),
  [*operator, split*], [*up 2024*], [*up 2025*], [*down : up*],
  [Xfinity, sub-split], [23.7], [—], [16:1],
  [Xfinity, mid-split], [—], [41.0], [9:1],
  [Xfinity, DOCSIS 4.0], [36.42], [63.86], [6:1],
  [Spectrum, sub-split], [20.5], [—], [18:1],
  [Spectrum, high-split], [20.5], [162.8], [2:1],
)

All but the first row are Mbit/s, each one the mean of
the markets the study lists. Xfinity's nationwide
mid-split took its markets from a ~23-24 baseline to a
~40-42 one (Chicago 23.54 to 40.06, Denver 23.83 to
42.03, Seattle 23.98 to 43.56); Colorado Springs, where
DOCSIS 4.0 is live, went 36.42 to 63.86. Charter's
high-split markets went from ~17-23 to ~108-202
(Dallas 17.27 to 158.42, Plano 21.38 to 107.81, Frisco
23.43 to 200.35, Lexington 21.33 to 148.78), about 15%
of its footprint at the time. DOCSIS 4.0 is specified
for symmetric multi-gigabit service, up to 10 Gbit/s
down and 6 Gbit/s up of capacity
(#link("https://www.cablelabs.com/technologies/docsis-4-0-technology")[CableLabs]),
so the trend runs toward 1:1.

The assumption is about one node, which a median does
not promise, and an ADSL line or a cable node not yet
upgraded sits outside it. Those pay throughput, not
correctness, and 18:1 today is 9:1 after one band
change, with nothing in the protocol different. The
trend is not a guarantee either: the same report notes
that a typical customer's upstream use is about 10% of
the downstream, which is where 1:15 came from.

An earlier version let one ACK answer up to three
packets there, held for up to 1 ms, when the sender
asked for it; it asked when a clock stamp on every ACK
showed them queueing on the way back. That doubled the
rate on such paths, at the cost of two bytes on every
ACK, a flag, and the logic to distrust the peer's
clock. Held always, without the request, the bunched
ACKs made bursts that overflowed small buffers, and on
localhost the hold read as a queue. It was removed for
the assumption above: that version paid code for the
rate, two bytes on every ACK, a flag, a hold timer and
the clock-trust logic, where the assumption makes an
asymmetric path pay throughput instead.

A packet's timer runs from its send, or from the
latest ACK while no packet sent after it has been
acknowledged, as TCP restarts its timer with every ACK
(RFC 6298 5.3). ACKs come in sending order, so until
then the ACKs ahead of it are late as well, and another
flow's burst can delay them by more than the RTO's
margin: timers run from the send would all expire
behind it. Each timeout, at most one per RTO, adds a
doubling that every packet waits at least, until a
packet sent once is acknowledged and gives a fresh RTT
sample, or a path
that has become slower than the RTO never yields one
(Karn).

Five sends, the wait doubling from the RTO and capped
at two seconds, and a last wait as long as the one
before it. A packet that is then still unacknowledged
ends the connection only if the peer has never
acknowledged anything: it is not there. Once it has,
the path worked, and this packet was unlucky: at 20%
loss each way one packet in 165 loses all five sends,
so a megabyte rarely arrives without one. Or the path
is out for a while: ending the connection after the
last wait lost it in outages of 6 and 12 s that TCP and
QUIC carried through. It goes out again, and a peer
that stays silent for 30 s is ended by the read
deadline, as QUIC's idle timeout does. Silence ends a
connection, not loss.

However a connection ends, by the read deadline, by a
packet out of attempts while the peer has acknowledged
nothing, or by a handshake after five flights, about
9 s without a reply, an application waiting for its
data would not otherwise learn of it. So its streams
say why: a read returns what arrived in order and then
the cause, a write the cause, and the loop hands each
stream to the application again, twice if data is left
to read, so that one read per call meets the cause.

Each peer takes its first RTT sample from the
handshake: Snd from its requests to the first reply,
none if it re-sent them; Rcv from the later of its
replies to InitKeyEp and InitKeyIdSnd to the packet
that finishes the handshake,
none if either request came twice. Without it a peer on a path
slower than the default RTO would retransmit every
packet before its acknowledgement arrives, and a
retransmitted packet never yields a sample.

Best-effort packets, unreliable data and probes, are
never retransmitted. They are dropped from tracking one
RTO after sending, when the ACK is not coming, so they
stop counting against the window. Without an RTT sample
they get the RTO's ceiling: dropped before its ACK can
arrive, a packet would never give one.

A ping is retransmitted, also on a best-effort stream.
It keeps an idle connection, which ends after 30 s of
silence: with a ping every 20 s and 1% loss, half of the
idle connections had ended after 12 minutes when a lost
ping was not sent again.

A stream has one zero-payload slot per send offset,
because the ACK identifies a packet by offset and
length, and every empty packet at one offset would
share a key. A ping, a window probe and a FIN contend
for it; the FIN wins, and a probe whose ACK was lost
must not hold it, or the recovery path would block
itself.

= A.7 Overlapping segments

The sender keeps plaintext in flight and encrypts on
every send. Resending the identical ciphertext would be
safe: the same nonce with the same plaintext reveals
nothing new, and every field that went stale, the
piggybacked ACK, the window, a key update, is already
handled as a duplicate or a stale snapshot. What
prevents it is the MTU: a packet resent at a smaller
size (A.3) is split into two, and ciphertext cannot be
split.

Those splits are the only source of overlapping
segments at the receiver, and only if the original
arrives after the split parts, which on a path that
swallowed the original is not a real case. The receiver
therefore does not reconcile overlaps on arrival. It
stores segments as they come and skips, on delivery,
whatever an earlier segment already covered. Between
honest, authenticated peers overlapping bytes are
identical.

= A.8 Round-trip time

Smoothed RTT and its variation are RFC 6298. The
minimum is a time-windowed minimum over ten seconds,
kept as a staircase of candidates ascending in both age
and value, so that when the minimum expires the
smallest sample still in the window takes over. The
alternative, one value reset to the current sample at
expiry, takes an inflated sample whenever a standing
queue exists at that moment, and the floor then
ratchets upward every ten seconds.

A packet is stamped with the time before the write,
not after. A stamp taken after the syscall can be late
by a scheduling pause, which makes the RTT sample
short, and a minimum filter keeps a short sample for
its whole window. Erring early only inflates a sample,
which the filter discards.

= A.9 Bandwidth

Each packet carries a snapshot of the acknowledgement
state at the moment it was sent: bytes acknowledged so
far, when the latest ACK arrived, and when the packet
that ACK acknowledged had been sent. Its own ACK then
yields a sample over the interval since: all bytes
acknowledged in that interval, which averages over a
flight rather than over one inter-ACK gap, divided by
the longer of the ACK-side and send-side intervals. A
rush of backlogged ACKs compresses the ACK interval,
but those ACKs belong to older packets and stretch the
send interval by the same amount, so the larger of the
two keeps every sample at or below the true rate. That
matters because the filter is a maximum: it forgives
low samples and latches onto high ones.

The maximum is over the best sample of each of the
last ten packet-timed rounds. It rises immediately and
decays only as rounds retire. It is the rate the sender
paces at, and four times it times the minimum RTT caps
the window (A.10). Paced at the estimate, the flow delivers the
estimate less its loss, and the estimate would sink
round by round with it; so the best sample of the
current probe cycle and the one before count too, until
a congestion loss (BBRv2). A round in which the window
was not in use measures the application: it may raise
the estimate but does not age it.

A packet with no payload gives an RTT sample but never
a bandwidth sample. It went out because there was
nothing else to send, so its rate measures the
sender's idleness. Pacing and the estimate count wire
bytes; the window counts payload.

= A.10 Congestion control

The sender works in the manner of BBR: it paces at the
delivery rate it measures (A.9) and bounds the data in
flight, instead of growing a window until the queue
overflows. Pacing at a rate is what lets it carry a
lossy path. A flow that cuts its window on every loss,
as CUBIC does, carries 6 of 100 Mbit/s at 1% random
loss, on a link with room for all of it.

A rate alone does not yield. A loss-based neighbour
backs off on every loss while a pacer keeps its rate,
and a version that reacted to loss only above a
threshold took 65 to 85% of a link shared with one TCP
and one QUIC flow. So, as in BBRv2, a congestion loss
sets a bound on the data in flight to 85% of what was
in flight, and the flow cruises at 90% of that bound:
0.765 in all, between Reno's 0.5 and BBRv2's 0.85,
which yields too little to a flow that joins. The bound
falls once per round trip, however many packets a
burst took (RFC 6582), and by no more than half at a
time. The window is also capped at four times the
bandwidth-delay product.

Probes raise the bound. A probe paces at 1.25 times
the rate and raises the bound by 5% for each round the
path takes without a congestion loss, for up to five
rounds; one round at 0.75 then drains the queue it
built. Five steps of 5% grow as much as one of 25%, but
no step puts more than a twentieth of the window above
what the path took. That matters at a policer, which
has no queue for the excess and drops it from every
flow, most of all from the bursts of a TCP flow: next
to this flow, a TCP flow got 28 Mbit/s of a 100 Mbit/s
policer with one step of 25%, and 35 with five (next to
another TCP flow, 43). Paced at less than 1.25, a probe
finds less bandwidth than random loss takes: at 1.05
and 3% loss the rate fell from 62 to 47 Mbit/s.

When the rate, not the bound, holds the flow back, a
probe goes on while no queue shows and the delivery
rate grows by a tenth a round, for up to 30 rounds;
once it grew, one round without growth is allowed.
Ended after one round there, a probe found a path whose
rate had risen a quarter at a time, once per probe
cycle: on a link that fell from 100 to 2 Mbit/s and
back every 10 s, the flow carried 7.5 Mbit/s, and 27
with the longer probe.

A probe is due when a loss-based flow of the same
window would have grown back after a loss: after 0.4
round trips per packet of window, or after the time
CUBIC takes whatever the round trip, cbrt(0.59 W)
seconds for a window of W packets (RFC 9438's K for
C = 0.4 and a reduction to 0.765), whichever comes
first. A fixed interval does not do: at 100 ms round
trip, 4 s took 60% of a link shared with a TCP and a
QUIC flow, and 8 s took 15%. A reduction takes more
than a probe gives back, so while the bound is below
where the last loss with a queue came, the time to the
next probe is 0.63 of the usual, two in the time CUBIC takes to
recover from twice the reduction. Not after a loss
without a queue: a policer drops what is above its rate
whatever the bound was.

A flow that keeps a deep buffer full never sees the
path's minimum round trip again; once that minimum
expires, the standing queue becomes the new one and the
window grows with it, so the queue creeps up. So when
no sample has come near the minimum for 8 s, the window
is held to half the bandwidth-delay product for 200 ms,
at least a round trip, as BBR's ProbeRTT does. On a
20 Mbit/s path with a 120 ms buffer the queue fell from
355 ms on average to 52, at the same rate; next to a
TCP flow it costs about 5% of the share, and it fires
only where a queue stands.

Slow start doubles the window per round trip, paced at
twice the window per round trip so that pacing is never
what holds it back. It ends at the first congestion
loss, or once the delivery rate has failed to grow by a
quarter for three rounds in a row; the window has by
then outgrown the path for three round trips, and the
losses of what it sent before do not reduce it again.
An application that sends little has not found out what
the path takes, so its losses reduce nothing: after a
chat on a path with 6% loss, 2 MB at 10 Mbit/s took 16 s
or more instead of 1.7 s.
A window less than
half in use does not grow: it was never tested
(RFC 7661). A retransmission timeout is a loss like any
other, and the only kind there is when nothing later
gets through. A retransmit that times out again is the
loss already answered, as TCP holds its threshold on
repeated timeouts (RFC 5681): reducing again for every
attempt took 1.7 and 2.8 s to recover after outages of
6 and 12 s, against 0.2 s.

Pacing is a token bucket: the next send is scheduled
from the previous one, not from now. The loop sends on
wakeups, which come about a millisecond apart, and
scheduling from now would cap throughput at one packet
per wakeup. A late wakeup may catch up five packets, or
two milliseconds of sending where that is more. A
sender that was held by its window was not late, and
catches up only the five: the window opening would
otherwise send a burst that a small shared buffer
drops. An ACK takes its own slot but never the
credit: one sent while the window holds the data back
would otherwise spend what the data is owed. Before the first RTT sample the sender paces ten
packets, TCP's initial window, over the default RTO.
On Linux the runtime rounds a wait of less than a
millisecond up to one, because epoll takes
milliseconds, so the last millisecond of every wait is
spent in ppoll instead, on time to within the kernel's timer
slack. The queue check of A.11 needs that precision.

= A.11 Which loss is congestion

Slowing down does not save a packet the path had room
for. A loss is congestion if the flow has packets
queued at the bottleneck, as TCP Veno asks: the window
times the share of the round trip above the lowest one
of the connection is the number of the flow's own
packets waiting in a queue. With three or more, the
bound is reduced. With fewer, the loss is the path's.
Next to a TCP or QUIC
flow the queue is full when a packet is dropped, so the
sender reduces when they do.

A queue shows when the smoothed round trip is half a
millisecond plus six times its deviation above the
floor. The floor is the lowest smoothed round trip of
the last two five-second periods, not the lowest single
sample: on a path with jitter the round trip is above
its lifetime minimum all the time, and 5 ms of jitter
with 1% loss then left 5 of 100 Mbit/s. A buffer too
small to pass that margin still shows, because a buffer
drops when it is full: the round trip around such a
loss is in the top 30% of its recent range, if that
range is at least 0.3 ms.

The count of queued packets above does not use this
floor. Two flows that keep a queue standing for more
than ten seconds raise it to the queue they made: on a
1 Mbit/s link of 50 ms it was 130 ms, the flow took two
of three losses for losses with a short queue, and it
held 72% next to a CUBIC flow. Counted from the lowest
smoothed round trip of the connection it held 56%, with
half the losses.

Random loss also falls while a queue shows, most often
near the queue of the flow's own probe. Loss at up to
twice the rate seen without a queue is credited, a few
packets at most. And if, over the long run, loss is not
at least twice as frequent with a queue showing as
without one, the queue does not cause it, and a loss is
judged as one without a queue. That is jitter, which
passes for a queue: 5 ms of it, changing every 2 ms,
did so for a quarter of the ACKs, and with 1% loss the
flow went from 32 to 76 of 100 Mbit/s with this rule.

Loss without a queue is the path's or a policer's,
which drops what is above its rate and has no queue to
show. Slowing down tells them apart: random loss goes
on, a rate limit's stops. So such a loss reduces the
bound to 75%, and every reduction after slow start
starts a test: the packets after the reduction, as many as should bring four loss events at
the path's loss rate. If half of them come, the loss
stayed, and up to twice the rate it stayed at is
tolerated from then on, with a credit for a burst.
While a test runs, loss without a queue does not reduce
again, and a probe ends the test. The rate averages this test and the ones before, since
bursty loss shows in one test and not in the next.

The test says nothing about a flow that still sends too
much. Slow start leaves about three times what a policer
passes in flight, and 75% of that keeps it dropping: the
test found 9% random loss where there was none, and the
flow ignored losses for half a minute. So where the
reduction that starts a test would leave more than the
path holds, the delivery rate of the last round times
the round trip, it is taken from what the path holds. At
a 100 Mbit/s policer with 100 ms round trip, the flow
lost 3674 packets in 40 s instead of 8110, at 78 Mbit/s
instead of 84, and its share next to a TCP flow fell
from 66 to 57%. Not while a queue shows, which is part
of the round trip then, nor below a window of 30
packets, where the rate of one round says too little.

A loss event is all that is lost within half a round
trip of its first loss, as in TFRC's loss event rate
(RFC 5348): a burst is one event, and dense loss one
per half round trip. Counted in packets, tests are
sized for losses that come one at a time. With 0.5%
loss in runs of 20, tests of 800 packets came where a
run came every 4000: most saw none, the tolerated rate
went to zero, and every run reduced the bound, for 42
of 100 Mbit/s; counted in events, 54. Where other flows
keep a shared policer dropping, the test sees that too,
and the flow takes a share nearer to theirs.

The path's loss rate is taken over at most its last
65536 packets, or what 10 s carry at its rate if that
is more, and a test is no longer unless two windows
are. Rare loss needs
that length: at 0.001% a window of 16384 packets rarely
held two loss events, the test found none, and every
random loss reduced the bound to 75%, so on long fast
paths the rate ratcheted down. With 65536, a path of
200 Mbit/s, 90 ms and 0.005% loss no longer collapsed,
one of 300 Mbit/s at 0.001% carried 210 to 237 Mbit/s
instead of 161, and a geostationary link of 25 Mbit/s
with 0.05% loss held 17 to 19 instead of anywhere from
2 to 20. The cost is on that link: a TCP flow next to
this one keeps 60% of what it gets next to another TCP
flow, 79% before. Rare loss is rare in time, not in
packets: above about 70 Mbit/s 65536 packets last less
than 10 s, and by a model of the controller a path of
10 Gbit/s, 100 ms and 0.0001% loss ratcheted down to
2954 Mbit/s with 65536 and held 7603 with 10 s; on the
emulator 300 Mbit/s at 0.001% gained 15%, 1 Gbit/s 31%.

A buffer of a millisecond or two shows neither as
delay nor as a queue when the loss is reported, but it
shows in a probe. A probe whose packets lose in two
loss events or more, at more than three times the rate
between probes, has filled such a buffer: its last step
is taken back and the bound is reduced as for a
congestion loss.

Above all this, loss above 5% of the last few hundred
packets, 10% once the window holds 30 packets, is
congestion whatever the delay says: a queue of a few
packets does not show in the round trip. Without a
queue the limit is at least what the test tolerates;
with 3 to 5% random loss each way, a fixed limit held a
flow at 1 Mbit/s of 100.

= A.12 Best-effort streams

Lost data on a best-effort stream is skipped after the
head-of-line gap has been open for the gap timeout,
100 ms by default and tunable per stream. This is not a
jitter buffer: in-order data is never delayed, and the
timer runs only while a gap is open. It bounds the
stall after a loss.

Data arriving below the delivery point on such a
stream is counted as late without any history of what
was skipped. The sender never retransmits best-effort
data, so such an arrival cannot be a duplicate of what
was delivered: it is a reordered packet for a range
already given up on. Drops for lack of buffer space
are counted separately, since on a best-effort stream
they are lost for good.

= A.13 Key ratchet

A key must be replaced before its 48-bit sequence
number wraps, or a nonce repeats. Half way, at `2^47`,
the sender hashes its key into the next one and starts
counting again. Nothing has to be exchanged for that,
so nothing has to be announced, acknowledged or
retransmitted: the receiver finds out because a packet
opens under the next key and not the current one. It
tries the next key only when the others have failed,
and never before it has a session key at all, since
the hash of nothing is something anybody can compute.

The earlier design exchanged fresh keys here instead. With
a KEM that would put a 1216-byte key into a data
packet, which leaves no room beside it, to guard
against a wrap that a sender reaches after `2^47`
packets. The ratchet is one-way, so an old key cannot
be recovered from a newer one; what it does not do is
recover from a stolen current key, which a fresh
exchange would.

QUIC ratchets too. Its key update (RFC 9001, section 6)
hashes the current secret into the next one, with HKDF
and the label `quic ku`, and exchanges nothing; TLS 1.3
updates its traffic secrets the same way. So QUIC
accepts the same limit: a stolen current key gives away
the later ones. The difference is the announcement.
QUIC flips a Key Phase bit in the packet header, and
the peer has to follow with its own keys. QOTP spends
no bit: each direction ratchets on its own, at a
sequence number both sides know.

= A.14 One loop

All protocol state belongs to one event loop and is
touched without locks. Application goroutines reach the
connection only through the send and receive buffers,
each behind its own mutex, the connection and stream
maps, also locked, and a few atomics: the stream close
flags, the counters, the RTT and peer ID copies, the
error a connection ended with, and the per-stream
settings the application may change
while the loop runs. That is the whole concurrency model, and
it is why the loop can be reasoned about as sequential
code.

That one loop is also the throughput ceiling. Every
connection on a listener is served by it, so a single
core is the limit however many connections share it,
and each data packet costs a second packet operation
for its acknowledgement. In userspace this is the
dominant cost at high rates, where TCP does the same
work in the kernel with segmentation offload: a
benchmark that pins a core is measuring per-packet
cost, not the protocol. The trade is deliberate. A
lockless core that reads as sequential code is worth
more at this stage than line rate, and throughput grows
by adding loops -- more listeners, or connections
sharded across them -- rather than by threading one.

= A.15 Where the timer and buffer numbers come from

The values not tied to a mechanism above. A second
implementation may change any of them; these are the
reference implementation's, with their provenance.

#table(
  columns: (1fr, 2fr),
  [*value*], [*why this one*],
  [initial RTO, 200 ms],
  [the estimate before any RTT sample; RFC 6298's 1 s would stall the first loss recovery on a fast path],
  [handshake timeout, 1 s],
  [until the first reply the path is unknown, and a first flight re-sent too early costs six full packets and six replies (a re-sent flight goes twice); the first reply is an RTT sample, so a single lost packet is still repaired fast],
  [RTO margin floor, 100 ms (RTO ≥ SRTT + 100 ms)],
  [below it, timers fire on jitter rather than loss],
  [RTO ceiling, 2 s],
  [bounds the backoff, so that a peer that never answered is given up in seconds, and a path back from an outage is found within 2 s; unbounded doubling would reach a minute],
  [retransmits, 4],
  [five sends in all; with doubling and the ceiling, a peer that never answered is given up in 2.3 to 10 s by RTT, one that went silent by the 30 s read deadline],
  [unfinished handshake, 10 s],
  [kept as long as the dialing peer may still finish it: five sends at the RTO ceiling],
  [unfinished handshakes, 4096],
  [about 300 bytes each, held for unproven addresses; above it the oldest goes],
  [queued packets, 3],
  [TCP Veno's threshold for a loss to be congestion (A.11)],
  [loss rate, 5% of 256 to 512 packets],
  [above it loss is congestion whatever the delay says (A.11), 10% from a window of 30 packets; the counters are halved at 512],
  [path loss window, 65536 packets or 10 s],
  [the path's loss rate and the longest loss test (A.11); with 16384, loss of 0.001% rarely showed two loss events, and every random loss reduced the bound; above about 70 Mbit/s 10 s at the path's rate is longer],
  [min-RTT trusted, 10 s],
  [BBR's RTProp window; a minimum older than this may belong to a path that has since changed],
  [min-RTT not seen again, 8 s; then half the BDP for 200 ms],
  [before the minimum expires, so a standing queue drains and does not become the minimum (A.10)],
  [bandwidth filter, 10 rounds],
  [BBR's BtlBw window; with the best of the last two probe cycles it spans the rounds between probes (A.9)],
  [send and receive buffers, 16 MB],
  [cap the advertised window and the data in flight; enough to fill a 1 Gbit path to about 130 ms RTT],
  [best-effort gap timeout, 100 ms],
  [a few typical RTTs: catches ordinary reordering, bounds the stall after a lost best-effort packet (A.12)],
)
