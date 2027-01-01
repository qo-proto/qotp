# Experiments

QOTP next to TCP and other QUIC stacks, the newest measurement first. Each has a
name, and says which commit was measured and what changed in QOTP since the one
before. All come from [experiments/run.sh](experiments/run.sh); what it measures
and how is in [experiments/README.md](experiments/README.md).

## lowest-rtt

| | |
|---|---|
| Date | 31 December 2026 |
| Commit | `08b9cfd` |
| Changes | since baseline: `08b9cfd` Queued packets counted from the lowest round trip: a flow no longer ignores its own queue |
| Compared with | TCP CUBIC, Reno and BBR of Linux 7.3.11-arch1-2; quic-go 0.62.0, quinn 0.11.12, quiche 0.30.2 |
| Tests | each stack alone on 23 links; QOTP and TCP CUBIC next to every stack, three flows and all seven at once on 14 links; 6 runs each |
| Not repeated | the tests without QOTP, taken from baseline, 31 December 2026 |
| Machine | AMD Ryzen 7 8745HS w/ Radeon 780M Graphics, 8 cores, 4 links at a time |
| Check | 2310 runs. Packets the emulator was too slow for: 0 (must be 0). CPU: at most 9.2 of 16 threads busy. |

### Findings

The letters name the links, see the table in the
[report](experiments/records/lowest-rtt/report.md). "Before" is
[baseline](#baseline).

**The change does what it was made for.** On the slow link with a small buffer
(lb, 1 Mbit/s), QOTP no longer takes its own standing queue for a short one. Its
share, 50% is fair:

| Next to | Before | Now | Packets QOTP loses in 60 s |
|---|---|---|---|
| TCP CUBIC | 72 ± 4% | 54 ± 3% | 236 → 95 |
| TCP Reno | 70 ± 2% | 59 ± 4% | 220 → 109 |
| quinn | 59 ± 4% | 49 ± 3% | 164 → 80 |

Next to TCP CUBIC, QOTP now has 41 to 59% on all 14 links, before 43 to 72%.

**What else changed**, beyond the confidence intervals of both:

- c (10 Mbit/s), three flows: 36 → 31% next to TCP CUBIC and quic-go, 38 → 32%
  next to TCP CUBIC and quinn. 33% is fair.
- The cost: next to quiche on c 39 → 30%, where 50% would be fair, and next to BBR
  one or two points less on f and fa. After a change to a longer path, the added
  delay counts as queue: 61 instead of 64 Mbit/s where the path changes between
  20 and 60 ms (three runs each, not one of the links here).

With 163 tests and six runs each, a few such differences come by chance. Alone,
QOTP is as fast as before within the error bars on all 23 links. xl looked slower
(52 → 47 Mbit/s), but in 12 more runs of each side by side the new code had 51 and
the old 47.

**Still weak**, as before:

- **Changing rates (xl, xm):** 47 and 89 Mbit/s alone, BBR 65 and 171.
- **Policer with a large bucket (od):** 49% of three flows instead of 33%.
- **Losses:** alone on the 15 links without random loss, QOTP loses more packets
  than TCP CUBIC on all, for example 2.6% on h (TCP CUBIC 0.1%).

**Tried and dropped:** the median of the last three loss tests, instead of the
average of all, against the weak point od. It gave 31% of three flows there, but
next to BBR on the other policer (oa) the share of QOTP fell from 50 to 5%. Four
variants did not get both, see
[Tuning.md](Tuning.md#loss-without-a-queue-the-loss-test).

### Graphs

All numbers: [report](experiments/records/lowest-rtt/report.md). Graphs, each with its description:

- [One flow alone: how much of the link it uses](experiments/records/lowest-rtt/graphs/1-alone-rate.svg)
- [One flow alone: how long it makes the others wait](experiments/records/lowest-rtt/graphs/2-alone-queue.svg)
- [One flow alone: how many packets it loses by sending too fast](experiments/records/lowest-rtt/graphs/3-alone-loss.svg)
- [Two flows at once: overview](experiments/records/lowest-rtt/graphs/4-pairs-overview.svg)
- [Two flows at once: what QOTP and TCP CUBIC get next to each stack](experiments/records/lowest-rtt/graphs/5-pairs.svg)
- [Three flows at once: QOTP, TCP CUBIC and quic-go](experiments/records/lowest-rtt/graphs/6-three-flows-quic-go.svg)
- [Three flows at once, over time: QOTP, TCP CUBIC and quic-go](experiments/records/lowest-rtt/graphs/7-three-flows-quic-go-over-time.svg)
- [Three flows at once: QOTP, TCP CUBIC and quinn](experiments/records/lowest-rtt/graphs/8-three-flows-quinn.svg)
- [Three flows at once, over time: QOTP, TCP CUBIC and quinn](experiments/records/lowest-rtt/graphs/9-three-flows-quinn-over-time.svg)
- [All seven stacks at once](experiments/records/lowest-rtt/graphs/10-all-seven.svg)

![One flow alone: how much of the link it uses](experiments/records/lowest-rtt/graphs/1-alone-rate.svg)

![Two flows at once: overview](experiments/records/lowest-rtt/graphs/4-pairs-overview.svg)

## baseline

| | |
|---|---|
| Date | 31 December 2026 |
| Commit | `0c3fab9` |
| Changes | none, this is the first |
| Compared with | TCP CUBIC, Reno and BBR of Linux 7.3.11-arch1-2; quic-go 0.62.0, quinn 0.11.12, quiche 0.30.2 |
| Tests | each stack alone on 23 links; QOTP and TCP CUBIC next to every stack, three flows and all seven at once on 14 links; 6 runs each |
| Machine | AMD Ryzen 7 8745HS w/ Radeon 780M Graphics, 8 cores, 4 links at a time |
| Check | 2310 runs. Packets the emulator was too slow for: 0 (must be 0). CPU: at most 8.8 of 16 threads busy. |

### Findings

The letters name the links, see the table in the
[report](experiments/records/baseline/report.md).

Next to one other flow, 14 links. 50% is fair; TCP CUBIC in the same place is
the yardstick:

| Next to | Share of QOTP, mean (lowest-highest) | Share of TCP CUBIC |
|---|---|---|
| itself | 50% (47-54) | 49% (40-52) |
| TCP CUBIC | 54% (43-72) | |
| TCP Reno | 54% (42-75) | 56% (45-82) |
| quic-go (Reno) | 52% (39-80) | 52% (38-71) |
| quinn (CUBIC) | 50% (44-59) | 56% (40-68) |
| quiche (CUBIC) | 29% (6-56) | 27% (3-47) |
| TCP BBR | 22% (1-84) | 11% (1-53) |

What QOTP does well:

- **Fair to CUBIC and quinn.** Its share next to TCP CUBIC is 43 to 59% on 13 of
  the 14 links, next to quinn 44 to 59% on all.
- **Random loss.** At 1 to 5% loss on 100 Mbit/s (e, pc, o, pd, xs) QOTP alone
  gets 75 to 91 Mbit/s and BBR 91 to 94. TCP CUBIC, TCP Reno, quic-go and quinn
  get 2 to 9. quiche gets 51 at 1%, but its runs differ a lot, and 4 to 5 from 3%
  on.
- **Short queues on long paths.** Alone with a buffer of 1 BDP, a packet waits
  23 ms (b) and 41 ms (h), with TCP CUBIC 55 and 138 ms. TCP Reno is about as
  low as QOTP. With the deep buffer (g) QOTP does no better than TCP CUBIC: 65 and
  63 ms.

Where it is weak:

- **Changing rates (xl, xm).** QOTP stays near the lower rate. While xm gives 300
  Mbit/s, QOTP gets about 100, quiche 170 and BBR up to 280.
- **Slow link with a small buffer (lb).** QOTP takes 70 to 72% from TCP CUBIC and
  TCP Reno.
- **Policer with a large bucket (od).** Of three flows QOTP gets 48% (next to
  quic-go) and 52% (next to quinn) instead of 33%. The twelve runs range from 21
  to 70%, and 60 s are not enough to even out: in the last 10 s it is 23 to 79%.
- **Losses.** Alone on the 15 links without random loss, QOTP loses more packets
  than TCP CUBIC and TCP Reno on all, than quic-go on 14 and than quinn on 13.
  Example: 2.6% on h (TCP CUBIC 0.1%, quinn 1.6%), 0.2% on a (0.01%, 0.14%).

About the others:

- **BBR** leaves QOTP 1 to 25% on 12 of the 14 links. TCP CUBIC gets as little or
  less on all but h; on oa it gets 1% where QOTP gets 50%. With all seven at once,
  BBR takes 63% on average.
- **quiche** takes 61 to 94% next to QOTP on nine of the links with a buffer, and
  65 to 98% next to TCP CUBIC there, although it uses CUBIC too. The reason was
  not examined.
- **quic-go** gets only 20% next to QOTP on xb and 24% on od. The reasons are in
  [Tuning.md](Tuning.md#against-one-other-flow).
- **quinn** alone gets 9 of 50 Mbit/s on the satellite link sb, after losing 24%
  of its packets.

The measured code includes the new rule for the loss test (`0c3fab9`). What it
changed is in [Tuning.md](Tuning.md#loss-without-a-queue-the-loss-test).

### Graphs

All numbers: [report](experiments/records/baseline/report.md). Graphs, each with its description:

- [One flow alone: how much of the link it uses](experiments/records/baseline/graphs/1-alone-rate.svg)
- [One flow alone: how long it makes the others wait](experiments/records/baseline/graphs/2-alone-queue.svg)
- [One flow alone: how many packets it loses by sending too fast](experiments/records/baseline/graphs/3-alone-loss.svg)
- [Two flows at once: overview](experiments/records/baseline/graphs/4-pairs-overview.svg)
- [Two flows at once: what QOTP and TCP CUBIC get next to each stack](experiments/records/baseline/graphs/5-pairs.svg)
- [Three flows at once: QOTP, TCP CUBIC and quic-go](experiments/records/baseline/graphs/6-three-flows-quic-go.svg)
- [Three flows at once, over time: QOTP, TCP CUBIC and quic-go](experiments/records/baseline/graphs/7-three-flows-quic-go-over-time.svg)
- [Three flows at once: QOTP, TCP CUBIC and quinn](experiments/records/baseline/graphs/8-three-flows-quinn.svg)
- [Three flows at once, over time: QOTP, TCP CUBIC and quinn](experiments/records/baseline/graphs/9-three-flows-quinn-over-time.svg)
- [All seven stacks at once](experiments/records/baseline/graphs/10-all-seven.svg)

![One flow alone: how much of the link it uses](experiments/records/baseline/graphs/1-alone-rate.svg)

![Two flows at once: overview](experiments/records/baseline/graphs/4-pairs-overview.svg)

