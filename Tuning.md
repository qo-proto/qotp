# Tuning Parameters

The tunables are the package variables at the top of
[measurement.go](measurement.go). They are not options: changing one means
editing the source. For each one below: the default, what raising or lowering
it changes, and an example. Examples are measured where a change showed in the
experiments, and computed from the code otherwise.

## How the examples were measured

The link emulator in [experiments](experiments) shapes one direction of a
link, and one variable was changed at a time (December 2026, the code of
commit bc94785):

- **Share**: QOTP, a TCP flow (CUBIC) and a QUIC flow (quic-go) upload over
  the same bottleneck for 90 s. The number is QOTP's percentage of the bytes;
  33% is a fair share.
- **Alone**: QOTP by itself for 30 s, in Mbit/s.
- **Startup**: QOTP by itself for 10 s, MB delivered at a few points in time,
  three runs each.

| Link | Path |
|------|------|
| a | 100 Mbit/s, 20 ms round trip |
| b | 100 Mbit/s, 100 ms |
| c | 10 Mbit/s, 20 ms |
| g | 100 Mbit/s, 20 ms, buffer 1 MB (4 BDP) |
| h | 20 Mbit/s, 200 ms |
| i | 50 Mbit/s, 20 ms |
| lb | 1 Mbit/s, 50 ms, buffer 15 kB (10 packets) |
| xb | 100 Mbit/s, 20 ms, up to 20 ms extra delay, drawn every 2 ms |
| fa, f, fq | 100 Mbit/s, 20 ms, buffer 60 kB, 30 kB, 96 kB |
| ff | 50 Mbit/s, 100 ms, buffer 30 kB |
| oa, od | policer at 100 Mbit/s, no queue: 20 ms and 125 kB bucket; 100 ms and 625 kB |
| e, pc, o, pd | 100 Mbit/s, 20 ms, 1%, 2%, 3%, 5% random loss each way |
| xs | e with up to 5 ms extra delay, drawn every 2 ms |
| xl | 100 and 50 Mbit/s alternating every 5 s, 40 ms, 5 ms jitter, 0.1% loss (satellite-like) |
| xm | 300 and 100 Mbit/s alternating every 3 s, 20 ms, 3 ms jitter, 0.1% loss (5G-like) |
| v | a with 1% of the packets held back 5 ms and overtaken |
| wa, xw | 50 Mbit/s, 10 ms, 3 ms jitter (per packet, per 2 ms), 1% loss in runs of 3, 0.5% overtaken by 2 ms |
| jb | a with up to 20 ms jitter per packet, order kept |
| xc | xb with 1% loss |
| sb, sc | 50 Mbit/s, 600 ms; 20 Mbit/s, 600 ms, 1% loss |

Buffers hold one BDP where no size is given.

With the defaults, six runs each gave (share in %, alone in Mbit/s, the range
of the six in brackets):

```
share  a 28 (27-30)  b 29 (25-37)  c 36 (35-37)  g 41 (39-47)  h 32 (25-39)
       i 24 (23-27)  lb 26 (22-30)  xb 36 (34-39)  fa 28 (27-30)  f 32 (30-34)
       fq 29 (28-30)  ff 32 (23-39)  oa 29 (22-35)  od 47 (29-66)
alone  e 89 (87-90)  pc 88 (81-90)  o 86 (84-86)  pd 68 (64-70)  xs 73 (69-78)
       xl 50 (45-53)  xm 101 (94-109)
```

A single run is only evidence where it lies well outside that range. b, h, ff
and the policers vary most. Each changed value ran once; where an effect
showed, it ran twice more, and two numbers for one value are that first run
and the mean of the two after it. Startup and timer runs were repeated from
the start, three and two times.

The examples below compare with the numbers above. They still hold for the
code of commit c6bddd0, measured the same way on 30 December 2026 (six runs,
alone three):

```
share  a 28 (25-33)  b 32 (24-44)  c 36 (36-36)  g 42 (37-49)  h 34 (27-41)
       i 24 (22-26)  lb 31 (26-37)  xb 35 (31-39)  fa 28 (26-31)  f 40 (36-51)
       fq 27 (25-29)  ff 35 (33-38)  oa 30 (22-44)  od 36 (27-54)
alone  e 90 (88-91)  pc 89 (87-90)  o 90 (90-90)  pd 87 (85-88)  xs 77 (75-80)
       xl 47 (42-55)  xm 98 (90-114)
```

Two differ. Alone at 3% and 5% loss (o, pd) the newer code is faster: the old
code gave 85 and 68 again when run beside it. On f the old code gave 41 as
well, so there it is the setup that changed, not the code.

## Against one other flow

Share in % of the first of two flows that upload for 60 s, the mean of three
runs (the range in brackets); 50% is fair. TCP against QUIC is the yardstick:
what two protocols without QOTP make of the link. quic-go 0.62 uses Reno,
quinn 0.11 and TCP use CUBIC.

The numbers are from the code of commit c6bddd0. [Experiments.md](Experiments.md)
has newer ones, with six runs, error bars, and also TCP Reno, BBR and quiche.

| Link | QOTP : TCP | QOTP : quic-go | TCP : quic-go | QOTP : quinn | TCP : quinn |
|------|------------|----------------|---------------|--------------|-------------|
| a | 48 (42-54) | 50 (47-55) | 43 (42-44) | 54 (48-59) | 62 (60-64) |
| b | 51 (49-55) | 53 (48-63) | 66 (66-66) | 51 (50-52) | 48 (46-49) |
| c | 50 (48-52) | 40 (39-41) | 34 (33-35) | 49 (46-52) | 49 (47-51) |
| g | 55 (39-70) | 69 (58-80) | 66 (60-69) | 44 (42-49) | 45 (38-50) |
| h | 37 (31-43) | 48 (48-48) | 72 (69-77) | 42 (41-42) | 54 (54-54) |
| i | 43 (38-47) | 40 (38-42) | 48 (46-50) | | |
| lb | 69 (64-73) | 53 (45-64) | 41 (38-43) | | |
| xb | 50 (42-55) | 81 (79-83) | 65 (62-67) | 48 (42-58) | 42 (40-43) |
| fa | 49 (44-51) | 50 (48-52) | 45 (41-48) | | |
| f | 59 (50-65) | 55 (46-62) | 47 (43-50) | | |
| fq | 50 (45-53) | 57 (55-61) | 45 (40-50) | | |
| ff | 59 (58-60) | 38 (37-39) | 63 (59-67) | | |
| oa | 59 (56-64) | 52 (51-55) | 44 (43-45) | | |
| od | 54 (47-61) | 72 (67-79) | 57 (56-59) | 73 (70-76) | 52 (47-62) |

Three links stand out against quic-go, and one of them against quinn too:

- **xb is quic-go.** It grows its window only on ACKs that arrive while the
  window is almost full. Varying delay bunches the ACKs, and a sender that
  paces has not refilled the window when the next one arrives: 72% of them did
  not count, and the window grew by 0.24 packets per round trip instead of 1.
  RFC 9002 (section 7.8) says that waiting for the pacer should not count as
  an unused window. With this check removed the share was 58. TCP switched to
  Reno got 54% of the link, so it is not Reno.
- **g and od are Reno.** Both flows are hit by the same losses and reduce by
  about the same: QOTP to 88% (g) and 68% (od) of its window, quic-go to 72%
  and 71%. But Reno adds one packet per round trip: at 50 Mbit/s and 100 ms,
  30% of the window is 130 packets, or 13 s. QOTP is back in about 5 s (g) and
  7 s (od), as its probes are timed like CUBIC's (see `probeCubic`), and was
  back before the next loss in all 26 cases. quic-go was not in 18 of 29, so
  its window shrinks from loss to loss. TCP does the same to it: 66% on g.
  With CUBIC the share on g is fair: 47 against quic-go switched to it, 44
  against quinn.
- **od also takes long to settle.** A policer has no queue that would warn of
  the limit, so all flows overshoot in slow start and lose thousands of
  packets, and who recovers first keeps the lead. CUBIC catches up in one to
  two minutes: against quinn QOTP had 76% in the first 20 s, 52% on average
  from 60 to 180 s, and 39% in the last 20 s. Reno does not: 75% over 300 s
  against quic-go. Ending QOTP's slow start at the first loss changed neither
  the losses nor the share. Runs of 60 s vary a lot here: three more gave 64
  (49-81) against quinn and 63 (50-80) against TCP.

## Slow start

- **`startupGain`** = 200 (%). Slow start paces the window over half a
  round trip, so that pacing never holds it back. Lower spreads each round's
  packets wider. Example: on sb (600 ms) 4.6 MB instead of 5.1 MB was
  delivered by 7 s at 150; 300 changed nothing measurable.
- **`startupExitRounds`** = 3, **`startupGrowthPct`** = 125. Slow start also
  ends after 3 rounds in a row in which the delivery rate grew by less than
  25%. On a buffer of 1 BDP the first loss comes sooner: on a, b, f, h, lb
  and sb, 1 or 6 rounds and 110% or 150% changed what was delivered by no more
  than run-to-run noise. A deep buffer is where the rounds matter. Example:
  on g (1 MB, 4 BDP) slow start overflowed the buffer at its end, and lost
  870 packets with 3 or 6 rounds but 200 with 1, with the same bytes
  delivered. 110% and 150% changed neither.
- **`initialWindowPackets`** = 10. The window slow start begins with. It
  matters on long paths, where slow start takes many round trips. Example,
  delivered with 4, 10 and 32:

  ```
  b  (100 ms) by 1 s   0.7 / 1.4 / 3.4 MB
  h  (200 ms) by 2 s   0.7 / 1.1 / 1.9 MB
  sb (600 ms) by 7 s   2.7 / 5.1 / 10.7 MB
  a  (20 ms)  by 0.5 s 3.9 / 4.3 / 4.6 MB
  ```
- **`initialWindowInterval`** = `defaultRTO / initialWindowPackets` = 20 ms.
  The pacing before the first RTT sample. The handshake gives one unless it
  was re-sent (Karn), so this paces only after a lost handshake packet.
  Example: 10 packets take 200 ms whatever the path; at 5 ms they take 50 ms.

## Window and pacing

- **`cwndGainPct`** = 400 (%). The window cap, as a percentage of
  `BW_max × RTT_min`. Pacing sets the rate; the cap only limits what is in
  flight while ACKs are late (jitter, a rising round trip, a rate that has
  dropped). Example: at 100 Mbit/s and 20 ms the BDP is 250 kB and the cap
  1 MB. 200 and 800 made no consistent difference on these links.
- **`minWindowPackets`** = 2. The least window (2 × 1232 bytes) and the least
  `inflight_hi` after a reduction (2 packets of the current size). Example:
  however much is lost, 2 packets stay in flight, which at 200 ms is
  0.1 Mbit/s. 1 and 4 made no measurable difference on these links, not
  even on lb (1 Mbit/s, a BDP of 5 packets).
- **`maxBurstLen`** = 5, **`maxBurstNano`** = 2 ms. After a late wakeup the
  sender catches up at most 5 packets or 2 ms of sending at once, whichever
  is more. Fewer packets make a smoother flow, which loses less in small
  buffers and takes more than TCP's share; more overflow small buffers at
  every probe. Example, share with `maxBurstLen` 2, 5, 10, the mean of two
  runs each beside a default run:

  ```
  fq 35 / 29 / 26   oa 38 / 25 / 25   fa 33 / 28 / 26   f 40 / 35 / 31
  ```

  The 2 ms matters at high rates: at 300 Mbit/s a packet takes 40 µs, so 5
  packets are 0.2 ms, less than one wakeup interval (about 1 ms). 1 ms and
  4 ms made no consistent difference on these links.

## Reduction and probing

- **`inflightBetaPct`** = 85, **`headroomPct`** = 90 (%). A congestion loss
  sets `inflight_hi` to 85% of what was in flight, and the flow cruises at
  90% of that: 0.765 of the loss point (a probe goes `probeStepPct` past it
  instead). Higher keeps more of the bottleneck.
  Example, share with 70, 85, 95 (`probeCubic` held at its default; in the
  source it follows from these two):

  ```
  a 20 / 28 / 34   i 16 / 24 / 31   fa 21 / 28 / 39   ff 18 / 32 / 63
  ```

  And with `headroomPct` 80, 90, 100:

  ```
  b 25 / 29 / 43   f 28 / 32 / 49   fq 24 / 29 / 37
  ```

  At 80, alone on pd (5% loss) gave 56 Mbit/s instead of 68.
- **`probeGain`** = 125 (%). The pacing gain of probe rounds, which builds
  the queue that tells a probe's step is too much. Paced lower, a probe finds
  less than random loss takes. Example: at 110, alone on o (3% loss) gave
  76 Mbit/s instead of 86, and on pd 46 instead of 68. At 150, xl gave 32
  instead of 50. Shares moved no consistent way.
- **`probeStepPct`** = 105 (%). Each probe round without a congestion loss
  raises `inflight_hi` by 5%. This is the strongest lever on the share.
  Example, share with 102, 105, 115:

  ```
  a 20 / 28 / 41   h 16 / 32 / 56   oa 15 / 29 / 66   f 24 / 32 / 53
  ```
- **`probeRounds`** = 5. A probe takes at most 5 steps (1.05^5 = 1.28 of the
  bound). Example, share with 2, 5, 10:

  ```
  a 21 / 28 / 35   f 20 / 32 / 43   oa 12 / 29 / 52
  ```

  With 2, alone on xm gave 60 Mbit/s instead of 101: its rate jumps from 100
  to 300 Mbit/s every 6 s, and 2 steps per probe do not keep up.
- **`probeGrowPct`** = 110 (%), **`probeGrowRounds`** = 30,
  **`probeNoGrowRounds`** = 2. When the rate, not `inflight_hi`, holds the
  flow back, the probe goes on while no queue shows and the delivery rate
  grows by 10% a round (once it grew, one round without growth is allowed),
  up to 30 rounds. Without this a probe ends after one round there, and a
  path whose rate rose is found at most 25% per probe cycle. Example, alone
  on a link that drops from 100 to 2 Mbit/s and back every 10 s: 27 Mbit/s
  instead of 7.5; from 100 to 10: 38 instead of 30. No pair or three-flow
  run changed.
- **`drainGain`** = 75 (%). One round paced at 75% after a probe empties the
  queue the probe built. Higher leaves some of it, which takes share on a
  deep buffer. Example: at 95, g's share was 51 in the sweep, then 45 against
  40 in two runs beside a default run; on b and f there was no consistent
  change. 50 changed nothing measurable.
- **`probeIntervalPct`** = 40. The next probe is due after `0.4 × W` round
  trips, `W` the window in packets. Example: a window of 200 packets probes
  every 80 round trips, 1.6 s at 20 ms. Share on short paths with 20, 40,
  80:

  ```
  a 40 / 28 / 19   i 32 / 24 / 17   fq 41 / 29 / 22
  ```

  At 80, a raised rate is found later: alone, xl gave 19 and 41 Mbit/s
  instead of 50, pd 47 and 51 instead of 68.
- **`probeCubic`** = `(1 − 0.765) / 0.4` ≈ 0.59. The next probe is also due
  after `cbrt(0.59 × W)` seconds, if that comes first: CUBIC's K, for
  C = 0.4 and a reduction to 0.765. The time rules on long paths. Example:
  on b (100 ms) a window of 1000 packets waits 400 round trips (40 s) by the
  count, but
  `cbrt(0.59 × 1000)` = 8.4 s by the time. Share with 0.3, 0.59, 1.2 on b
  was 41, 29, 21 in the sweep; in two more runs beside a default run, b gave
  34, 33, 26 and ff (also 100 ms) 46, 37, 32. On a, where the count rules,
  there was no consistent change.
- **`recoverPct`** = 63 (%). Below the bound of the last loss with a queue,
  the time to the next probe is 63% of the usual (two probes per K of twice
  the reduction: `cbrt(2) / 2`). Lower comes back sooner. Example: at 40,
  xb's share was 46 in the sweep, then 40 against 35 in two runs beside a
  default run, and ff's 53, then 40 against 37. 100 changed nothing
  measurable.

## Queue detection

- **`queuedPackets`** = 3. A loss while a queue shows is congestion only if
  at least 3 of the flow's packets are queued,
  `min(cwnd, in_flight + 1 packet) × (SRTT − RTT_lowest) / SRTT` (TCP
  Veno). Higher ignores loss at short queues. Example: share on c (10 Mbit/s,
  a BDP of 17 packets) with 1, 3, 10 was 25, 36, 53 in the sweep, and 28, 36,
  54 in two more runs, each beside a default run. On b it made no consistent
  difference.

  `RTT_lowest` is the lowest smoothed round trip of the connection, not the
  recent floor below: a queue that never drains becomes part of that floor,
  and the flow then takes its own queue for a short one. Example: on lb
  (1 Mbit/s, 50 ms) next to a CUBIC flow the recent floor was about 130 ms,
  and 62 of 95 losses did not count. With the lowest of the connection its
  share fell from 72 to 56% and the lost packets from 236 to 112 (December
  31, three runs each). The cost: after a change to a longer path, the added
  delay counts as queue. Alone at 100 Mbit/s with 1% loss, on a path that
  changes between 20 and 60 ms every 13 s, the rate was 61 instead of 64
  Mbit/s (three runs each).
- **`queueDelayMin`** = 0.5 ms, **`queueJitterGain`** = 6. A queue shows when
  the smoothed round trip is `0.5 ms + 6 × RTT_dev` above the floor. Lower
  lets jitter pass for a queue, and then random loss counts as congestion.
  Example, alone with `queueJitterGain` 3, 6, 12:

  ```
  xs (1% loss, 5 ms jitter)   51, 46 / 73 / 83, 82 Mbit/s
  xm (0.1%, 3 ms jitter)      34, 63 / 101 / 114, 107
  pd (5% loss)                51, 43 / 68 / 64, 65
  ```

  With `queueDelayMin` at 0.25 ms, xl alone gave 32 Mbit/s instead of 50; at
  2 ms, xs gave 85 instead of 73 and xl 58 (single runs).
- **`queuePeakPct`** = 70, **`queuePeakMin`** = 0.3 ms. A queue also shows
  when the smoothed round trip is in the top 30% of its range, if the range
  is 0.3 ms or more: a small buffer drops before the delay passes the margin
  above. Example: f's 30 kB at 100 Mbit/s hold 2.4 ms of queue, and from
  1.7 ms on it counts as one. 50 and 90, 0.1 ms and 1 ms gave no consistent
  change on these links.
- **`floorPeriodNano`** = 5 s. The floor is the lowest smoothed round trip of
  this 5 s period and the one before. Longer keeps an old, low floor after
  the path's delay has risen, so a queue shows where there is none; shorter
  lets a standing queue become the floor sooner. Example: after the round
  trip rises from 20 ms to 40 ms for good, a queue shows for 5 to 10 s. At
  10 s, xm alone gave 76 Mbit/s instead of 101 (its rate changes every 3 s),
  and g's share was 34 instead of 41. 2 s changed nothing measurable.

## Random loss while a queue shows

- **`randomLossRatio`** = 2, **`lossCreditMax`** = 3.0. While a queue shows,
  loss up to twice the rate seen without one is random, and is forgiven from
  a credit of at most 3 packets. A flow's own probe builds a queue, and
  random loss goes on meanwhile. Example: with no credit (the ratio at 0 for
  the credit alone), o (3% loss) alone gave 60 and 56 Mbit/s instead of 86,
  and xs 55 and 57 instead of 73. With `lossCreditMax` at 1, o gave 68 and
  74; 10 changed nothing measurable.
- **`randomLossRatio`** also says when the queue is jitter: if loss is not at
  least twice as frequent while a queue shows as while none does, its loss is
  judged as loss without a queue. **`correlationWindowPackets`** = 65536,
  **`correlationMinPackets`** = 1000: the rates are counted over the last 32k
  to 64k packets, and need 1000 of each to be compared. Example: at 1% random
  loss, 1000 packets without a queue hold 10 losses. For this test alone,
  ratios of 1 and 4, windows of 8k and 256k and minimums of 100 and 10k gave
  no consistent change on these links.

## Loss without a queue: the loss test

- **`lossTestBetaPct`** = 75 (%). A congestion loss without a queue reduces
  `inflight_hi` to 75% instead of 85%: a policer drops above its rate
  whatever the bound. Example: share on the policer oa with 50, 75, 90 was
  14, 29, 57 in the sweep, and 21, 36, 63 in two more runs, each beside a
  default run. On the shallow buffers f and fa there was no consistent
  change.

  Slow start leaves about three times what a policer passes in flight, and
  75% of that is still too much: the loss goes on, and the test takes it for
  random. So a reduction that starts a test and would leave more than the path
  holds (the rate of the last round times the round trip) is 75% of what the
  path holds. Example, alone for 40 s without and with this (December 31, 14
  runs each):

  ```
  od      100 Mbit/s, 100 ms, 625 kB bucket    8110 / 3674 lost    84 / 78 Mbit/s
          100 Mbit/s, 20 ms, 1 MB             11119 / 3591         88 / 87
          20 Mbit/s, 100 ms, 250 kB            3340 / 1166         18 / 17
  oa      100 Mbit/s, 20 ms, 125 kB             996 / 907          78 / 78
  ```

  On od the loss rate the test took for random fell from 9% to 0, and the
  share next to TCP from 66 to 57%. The cost is the rate on od, and 6 to 20%
  fewer bytes in the first 2 s on most policers. Random loss alone, the start
  on links with a buffer and the share of three flows did not change. It does
  not apply while a queue shows, which is part of the round trip then (without
  this condition f delivered 17 instead of 20 MB in the first 2 s), nor below
  `lossRateWindow` packets of window, where one round's rate says too little
  (lb had a share of 24 instead of 35).

  Still open: with a bucket of 1 MB (100 Mbit/s, 20 ms) or 1.5 MB (300 Mbit/s,
  40 ms) the test still takes 4 to 7% loss for random, on the other six
  policers below 1%. Tried and dropped:

  | Instead | Why not |
  |---------|---------|
  | this reduction at the end of slow start | the path is not known yet: much slower start |
  | the mean rate of a round, not the last one | far too low after a pause: od with 0.5% random loss 55 instead of 78 Mbit/s |
  | the best rate of three rounds | still applies often on lb |
  | no probe right after slow start, or the first one after 3 rounds | h had a share of 27 instead of 36%, and with the 1 MB bucket half the bytes after 2 s |
  | other values of the parameters here | none stops the losses on od; `inflightBetaPct` 70 lost a third less, but lowered the share on a from 28 to 20% |
- **`lossTestEvents`** = 4, **`pathWindowPackets`** = 65536. Every
  reduction after slow start starts a test that lasts long enough for 4 loss
  events at the path's rate, at most 64k packets, and at least two windows.
  The rate is counted over the last 32k to 64k packets. Example: at 1% loss
  in single packets, 400 packets, or two windows if that is more.
  `lossTestEvents` 2 and 8, a floor of 0, 16, 64 and 512 packets under the
  test, and `pathWindowPackets` 4k, 16k and 64k made no consistent
  difference on these links.

  Lower fails where loss is rare: a window that seldom holds two loss events
  lets the test find none, every random loss then reduces to 75%, and the
  rate ratchets down on long fast paths. Example, alone with 16384 and 65536
  (December 14, loss each way):

  ```
  200 Mbit/s, 90 ms, 0.005%   39-156 / 153-178 Mbit/s (six runs)
  300 Mbit/s, 90 ms, 0.001%   161 / 210-237 (means of four runs)
  1 Gbit/s, 40 ms, 0.001%     about 400 / 480-580
  ```

  The cost: on a GEO path (25 Mbit/s, 580 ms, 0.05%) beside a TCP flow,
  QOTP held 17 to 19 Mbit/s instead of anything from 2 to 20, and the TCP
  flow kept 60% of what it gets beside another TCP flow instead of 79%. At
  0.001% a loss event comes about every 100k packets, more than the window
  holds, so 65536 alone slows the decline there rather than ending it (see
  `pathWindowSeconds`).
- **`pathWindowSeconds`** = 10 s. The path window is `pathWindowPackets`, or
  what 10 s carry at the path's rate if that is more (above about 70
  Mbit/s): rare loss is rare in time, not in packets. Example, alone
  (December 15): 300 Mbit/s, 90 ms, 0.001% +15%; 1 Gbit/s, 40 ms, 0.001%
  +31%. By a controller model, 10 Gbit/s at 100 ms and 0.0001% gave 2954
  Mbit/s with 65536 and 7603 with 10 s; 65536 ratchets down from 2.5 Gbit/s
  up. 5 s did about as well, 30 s a little better at 0.00001%. Beside TCP
  nothing changed measurably (b, od, ff, ri, rk; on the policer od, six
  runs, TCP kept 35 Mbit/s against 33 with 65536 alone).
- **`persistGain`** = 2.0. A test finds the loss that stayed. Up to twice
  that rate is tolerated from then on, and without a queue it is the floor
  of the regardless limit below. Example, alone with 1, 2, 4 (for 1 and 4
  the mean of the two later runs):

  ```
  pd (5% loss)        3 / 68 / 63 Mbit/s
  e  (1% loss)       70 / 89 / 91
  xs (1%, jitter)    46 / 73 / 87
  ```

  The rate that stayed averages this test and the ones before. One wrong test
  is then enough to ignore loss for a while: of three flows on od QOTP gets
  51%. Tried and dropped (December 31, 2 to 6 runs each): the median of the last
  three tests, so that two have to find the loss. It helps on od, but next to
  BBR, which goes on dropping packets at a policer, the flow then gives way:

  ```
                                        od, three flows   oa next to BBR   sc alone
  average of all                          51%               50%             16 Mbit/s
  median                                  31%                5%             10
  ... short tests do not count            31%                2%             12
  ... short tests go on after a probe     36%               22%             12
  ... and a second test follows at once   38%               46% (10-58)     17
  ... and tests take 8 windows, not 2     47%               60%             15
  ```

  Short tests are those a probe cuts before their half. Without them a small
  window never learns that the loss stays, since it probes every few rounds:
  xs alone fell to 4 Mbit/s in one of six runs.
- **`persistHorizon`** = 4096, **`persistCreditMin`** = 8. What is tolerated
  is a credit of what 4096 packets lose at twice that rate, at least 8
  packets. Example: at 1% loss, a credit of 82 packets. Alone with 1024 and
  16384, xs gave 66, 60 and 88, 79 Mbit/s (73 by default), xm 77, 80 and
  106, 110 (101). `persistCreditMin` 2 and 32 made no consistent difference.

## Loss rate regardless of the queue

- **`lossRatePct`** = 5, **`lossRateLargePct`** = 10, **`lossRateWindow`** =
  30, **`lossWindowPackets`** = 512. Loss above 5% of the last 256 to 512
  packets is congestion, queue or not; 10% from a window of 30 packets on.
  A queue of a few packets does not show in the round trip. Example: lb's
  window stays under 30 packets, and its share was 20, 26 and 67 with
  `lossRatePct` 2, 5, 10; two more runs at 10 gave 56 and 60, and a default
  run beside them 30. With `lossRateLargePct` at 5, a loss rate of 3% or 5%
  crosses the limit by chance: alone, o (3%) gave 60 and 60 Mbit/s instead of
  86, pd (5%) 38 and 43 instead of 68. With `lossWindowPackets` at 128 the
  count is too short for the same reason: o gave 37 and 61, pd 51 and 50.
  20 and 2048 changed nothing measurable, nor did `lossRateWindow` 10 and
  100. `lossRateWindow` is also the smallest window for which the rate of one
  round says what the path holds (see `lossTestBetaPct`); the runs with 10 and
  100 are older than that.

## Small buffers

- **`probeLossEvents`** = 2, **`probeLossRatio`** = 3,
  **`cruiseWindowPackets`** = 8192. A probe that loses in 2 loss events or
  more, at more than 3 times the rate between probes (counted over the last
  4k to 8k packets), filled a buffer too small to show as delay: its last
  step is taken back and the bound reduced. Example: a probe of 5 rounds at
  1000 packets each sends 5000 packets; at a cruise loss rate of 0.1%, it
  counts as a small buffer from 2 loss events and 16 lost packets on.
  `probeLossEvents` 1 and 4, `probeLossRatio` 2 and 6 and
  `cruiseWindowPackets` 2k and 32k made no consistent difference.

## Retransmission

- **`defaultRTO`** = 200 ms. The RTO before the first RTT sample, which the
  handshake gives unless it was re-sent. It also paces the initial window
  (`initialWindowInterval`). Example: on a 600 ms path after a re-sent
  handshake, the first data packets go out again at 200 ms, before an ACK
  could have come. Best-effort packets, which are not sent again, are given
  `maxRTO` instead: dropped after 200 ms they never gave a sample, and a stream
  of 3 Mbit/s stayed at 0.5 Mbit/s for good on a 300 ms path.
- **`handshakeRTO`** = 1 s. How long the dialing peer waits for a reply
  before it re-sends its handshake flight; doubled per attempt up to
  `maxRTO`, `maxRetry + 1` sends in all; a re-sent flight goes out twice,
  since the path lost it. Example: unanswered, the flight goes out at 0, 1,
  3, 5 and 7 s, and the connection ends at 9 s. At 300 ms on a 600 ms path,
  the flight (three 1232-byte packets, each drawing a reply) goes again, as
  two copies, before the reply comes, and the handshake gives no RTT sample.
  Sending a re-sent flight once, setups at 20% loss failed 3.0% of
  the time (19 of 640) instead of none of 480, and 4 KB took 0.425 s at the
  median instead of 0.29.
- **`minRTO`** = 100 ms. The floor of the RTO's margin above the smoothed
  round trip, `RTO = SRTT + max(4 × RTTVAR, minRTO)`, not of the RTO. Example:
  on a steady 20 ms path the RTO is 120 ms; with `minRTO` at 20 ms it is
  40 ms. Lower costs little where the round trip varies, since
  `4 × RTTVAR` takes over: with up to 20 ms jitter (jb), 20 ms gave 88 Mbit/s
  against 85 and no extra bytes.
  Higher waits longer for lost tail packets: alone on pd (5% loss) gave 69,
  67 and 49 Mbit/s with 20, 100 and 300 ms.
- **`maxRTO`** = 2 s. The ceiling of the RTO and of every backed-off wait.
  Example: on a 600 ms path (RTO about 700 ms) a lost packet goes out again
  at 0.7, 2.1, 4.1 and 6.1 s, and a peer that never answered is given up at
  8.1 s. At 1 s: 0.7, 1.7, 2.7 and 3.7 s, given up at 4.7 s.
- **`maxRetry`** = 4. Retransmissions of a packet before the connection ends,
  if the peer has never acknowledged anything. Once it has, the packet keeps
  going out, spaced like its last wait, and only `readDeadline` ends a
  silent connection. It also sets the handshake's sends (`maxRetry + 1`
  flights), the
  backoff's cap (`maxRetry − 1` doublings), which attempts go out at
  1232 bytes if the packet is larger: the last 2 (`mtuProbeLastAttempts`),
  and how many MTU probes may be lost while later packets get through before
  the connection stays at 1232 bytes (see `conservativeMTU`).
  Example at a 200 ms RTO:

  ```
  4  sends at 0, 0.2, 0.6, 1.4, 3.0 s, given up at 4.6 s
  2  sends at 0, 0.2, 0.6 s, given up at 1.0 s
  6  sends at 0, 0.2, 0.6, 1.4, 3.0, 5.0, 7.0 s, given up at 9.0 s
  ```

  The last two retransmissions go out at 1232 bytes, so with 2 every one
  does. Ending a connection that had answered after the last wait cost
  outages: at 50 Mbit/s on a 20 ms path a 6 s outage ended it at 2.8 s, while
  TCP and QUIC carried on. Going on, it recovers 0.3 s after the outage and
  gives 37 Mbit/s over the run (TCP 37, QUIC 35); with 12 s, 31 (28, 25).
- **`fastRetxThreshold`** = 3, **`reorderWindowDiv`** = 4. A packet is lost
  once 3 packets sent after it are acknowledged, the last of them sent at
  least `RTT_min / 4` after it (RACK). A wider window keeps reordering from
  counting as loss; a narrower one retransmits the overtaken packets. Example:
  on v, where 1% of the packets are overtaken by 5 ms on a 20 ms path, the
  window is right at the reordering, and the overtaken packets were mostly
  sent twice:

  ```
  reorderWindowDiv     1000000 (none)   4 (5 ms)   1 (20 ms)
  alone, Mbit/s              88            88          94
  wire bytes over payload    7.2%          6.8%        5.4%
  ```

  On e, wa and xw the window made a difference of under 1% in bytes and none
  in rate. `fastRetxThreshold` 2 and 6 changed neither on any of the four.

  The window doubles, up to `RTT_min`, whenever an ACK comes sooner after a
  retransmission than `RTT_min / 2`, since it is for the original. On v it
  then gives 94 Mbit/s, as `reorderWindowDiv` 1 did. With 10% of the packets
  overtaken by 10 ms (100 Mbit/s, 20 ms path), alone: 94 Mbit/s instead of
  11 (TCP 71, QUIC 3).

  When no new data waits to be sent, a packet is also lost `SRTT` plus this
  window after it went out, once a packet sent after it is acknowledged: at
  the end of a transfer there are no later packets to count. Example: 1 MB
  at 100 Mbit/s on a 20 ms path with 1% loss took 0.61 s on average, and 18%
  of the transfers over 1 s, waiting for RTOs; with it 0.26 s, none over
  0.5 s. Using it while data waits too made a window cut on burst loss
  (100 Mbit/s, 10 packets lost at once) twice as likely to stick.
- **`rttMinTTLNano`** = 10 s. How long an RTT sample counts towards
  `RTT_min`. Example: after a route change from 20 ms to 60 ms the BDP is
  taken from 20 ms for up to 10 s, so the window cap is `4 × BW × 20 ms`, 1.3
  times the true BDP. That is still enough, since pacing, not the window,
  sets the rate. The reorder window follows `RTT_min` too.
- **`probeRTTAfterNano`** = 8 s, **`probeRTTNano`** = 200 ms. When no RTT
  sample has come within the jitter allowance of `RTT_min` for 8 s after
  slow start, the window is held to half the BDP for 200 ms (at least one
  SRTT), so a standing queue drains before the minimum expires. Example,
  alone on a 20 Mbit/s path with a 120 ms buffer: queue 355 ms mean, 556 at
  the 95th percentile without it, 52 and 67 with it, at the same rate; on a
  cable upload path 132/216 ms against 45/55. It fires only where a queue
  stands. The cost: next to TCP about 5% of the share; a 90 s transfer over
  a 120 ms buffer 1% slower; and on a path whose ACK direction is the
  bottleneck 17% (19.0 against 15.7 Mbit/s): there the minimum crept up to
  include the reverse queue without it, and the window grew with it.

## Deadlines

- **`minDeadline`** = 100 ms. The longest the send loop sleeps when there is
  nothing to send. It wakes for everything that has a time of its own, such as
  a retransmission, a gap to skip or a best-effort packet that expires, so this
  bounds only how late `readDeadline` and unfinished handshakes are noticed.
  Lower wakes an idle listener more often (now 10 times a second).
- **`readDeadline`** = 30 s. A connection that has heard nothing from its peer
  for 30 s is closed, and an RTT sample above 30 s is discarded. Example: a
  sender blocked by the receive window probes for ever, since a peer
  refusing data is behaving correctly; if the peer is gone, this closes the
  connection after 30 s. The same holds for a peer that went silent with data
  unacknowledged: `maxRetry` ends only a connection whose peer never
  answered. However a connection ends (this, `maxRetry`, the handshake's
  sends), its streams' Read and Write return an error wrapping
  `ErrConnectionClosed`.
- **`halfOpenDeadline`** = `(maxRetry + 1) × maxRTO` = 10 s. The dialed peer
  forgets an unfinished handshake when no request has come for 10 s. Set
  shorter than the dialing peer's retries, a handshake fails although it is
  still being retried.
  Example: on a 600 ms path the RTO after the handshake's sample is
  `0.6 + 4 × 0.3` = 1.8 s, so a lost InitCtIdRcv arrives again 2.4 s after
  the last request. With 2 s, the dialed peer has forgotten the handshake
  by then. Longer keeps abandoned handshakes longer, at most `maxHalfOpen`
  (4096) of them.

## Constants

These are constants, not variables, but they shape the same mechanisms:

- **`filterLen`** = 10. The bandwidth estimate is the best of the last 10
  rounds, and the RTT_min filter keeps up to 10 candidates. Example: after
  the rate halves, the estimate holds the old rate for 10 rounds (and, after
  slow start, for this probe cycle and the one before, until a congestion
  loss).
- **`maxPeers`** = 1024. The identities a listener keeps (about 1.2 KB
  each), learned from a handshake or given with `AddPeerIdentity`; a dial to
  a kept identity takes one round trip instead of two. Beyond 1024 an
  arbitrary one is dropped.
- **`mtuProbeLastAttempts`** = 2. A packet on its last 2 attempts goes out
  at 1232 bytes if it is larger (see `maxRetry`), so data still gets through
  when the path's MTU shrinks after its size was confirmed. If such a send is
  acknowledged after the confirmed size failed three times, the size is
  unconfirmed: data goes out at the size that got through, and the
  negotiated size is probed again. Example: when the path's MTU fell 15 s
  into a transfer, to 1400 bytes on a 100 Mbit/s path and to 1280 on a 50
  Mbit/s one, the connection without this kept sending full-size packets:
  11.8 Mbit/s on the first, and the second ended; with it, 85 and 40 Mbit/s.
  On lossy links the size was sometimes unconfirmed by chance, which costs
  only the probe that confirms it again.
- **`conservativeMTU`** = 1232 bytes, the IPv6 minimum of 1280 less 48 bytes
  of headers: the floor of the packet size and the unit of the windows above.
  The packet size is the smaller `maxPU` of the two peers, once an ACK
  for a first transmission shows the path carries it. Until then data goes
  out at the largest size proven, at least 1232 bytes, and one packet at a
  time at the full size: the probe, real data. Its loss is not congestion
  and does not back off the RTO, and it is sent again at the proven size.
  After `maxRetry` probes lost while later packets got through, the
  connection stays at 1232 bytes; a probe lost to a timeout does not count,
  and loss alone never lowers a confirmed size (see
  `mtuProbeLastAttempts`).
  Example: 1 MB over a path with an MTU below 1500 (1280, 1400, 1460) took
  2.34 s when the full size was used at once, until a retransmission at
  1232 bytes got through (1.37 s with `mtuProbeLastAttempts` at 3), and
  0.25 s with the probe; on a 1 Gbit/s LAN 1.73 s and 0.014 s. On other
  paths nothing changed, and 800 connections over lossy links were never
  held at 1232 bytes.
