# Experiment: fewer losses on a rate limiter (variant 8)

For the Claude session on the other machine: this file says what was found,
what is still open and how to go on. "Continue" means the section
[What to do](#what-to-do). The prompt to start with is
[experiments/fairness/prompt.txt](experiments/fairness/prompt.txt).

## The problem

Alone on a rate limiter without a queue (link `od` in [Tuning.md](Tuning.md):
100 Mbit/s, 100 ms, bucket 625 kB) QOTP loses about 10,000 packets in 60 s,
quic-go 2,250 and quinn 4,350. The others stop losing after the first
seconds, QOTP goes on for about 30 s.

## Why it happens

The cause is the loss test (`startLossTest`, `endLossTest` in
[measurement.go](measurement.go)), which asks: does the loss go on although
the flow slowed down? If so, it is random loss and is tolerated.

1. Slow start overshoots to about 2,600 packets. The path holds about 860.
2. The first reductions leave about 2,000 packets, still twice too many. The
   flow has not slowed down.
3. So the loss goes on, and the test finds "5 to 9% random loss".
4. Losses up to twice that rate are then ignored. Each later test only halves
   the value (8.8, 6.3, 3.1, 1.6, 0.8%), which takes the 30 s.

## What was tried

No parameter fixes it. 40 s alone on `od`, two runs each; "false rate" is the
highest loss rate the test took for random (0 is right here):

| Setting | Mbit/s | Lost | Lost after 5 s | False rate % |
|---|---|---|---|---|
| today | 83 | 6,792 | 2,682 | 5.0 |
| `lossTestBetaPct` 60 / 50 / 40 | 78 / 80 / 84 | 7,862 / 8,109 / 8,008 | 2,726 / 2,836 / 3,330 | 7.8 / 7.7 / 6.5 |
| `lossTestEvents` 8 | 88 | 6,830 | 1,992 | 2.9 |
| `persistGain` 1 | 80 | 5,980 | 992 | 6.3 |
| `inflightBetaPct` 70 | 75 | 4,717 | 1,060 | 3.8 |
| `lossRateLargePct` 5, `persistHorizon` 1024, `startupExitRounds` 1, `startupGrowthPct` 150, `startupGain` 100, `pathWindowPackets` 16384 | 79-84 | 5,581-7,996 | 936-2,782 | 5.0-8.6 |

`persistGain` 1 is no way out: alone at 5% random loss it gave 4 Mbit/s
instead of 68. `inflightBetaPct` 70 lowered the share on `a` from 28 to 20%.

Code variants, by where they reduce further:

| Variant | Result |
|---|---|
| 1: at the end of slow start, to delivery rate x minimum round trip | losses fixed, but the share fell on `b` 36 to 14%, `g` 47 to 24%, `h` 29 to 15% |
| 4: the same, with the round trip of now (so it includes the queue) | better, still `b` 20%, `h` 24% |
| 6: as 4, but when a loss test starts | `g` and `h` fine, `b` 23% |
| **8: as 6, but only if the usual reduction would leave more in flight than the path holds** | **the candidate** |

## Variant 8

It is [experiments/fairness/variant8.patch](experiments/fairness/variant8.patch).
The core, in `onLoss`:

```go
if held := m.lastRoundBw * m.rttLatest / secondNano; testStarts && held != 0 && top*beta/100 > held {
	top, least = held, minWindowPackets*mss
}
```

No new parameter. The rest of the patch is the switch (`VARIANT8=1`) and a log
(`QOTP_LOG=1`), only for the experiment.

Results so far (mean, range in brackets). **Today's code and variant 8 did not
run at the same time**, and the machine was shared with another job, so small
differences mean nothing:

| | Today | Variant 8 |
|---|---|---|
| `od` alone, Mbit/s | 83 (80-86) | 81 (79-84) |
| `od` alone, lost in 40 s | 6,792 (6,381-7,203) | 3,829 (3,713-3,970) |
| `od` alone, lost after 5 s | 2,682 (2,290-3,073) | 646 (529-820) |
| `od`, share next to TCP % | 59 (53-64) | 48 (45-51) |
| `od`, share next to quic-go % | 77 (75-78) | 72 (66-76) |
| random loss alone, Mbit/s: e pc o pd xs xl xm | 89 90 90 87 78 52 93 | 89 91 91 87 77 50 97 |
| share of three flows %: a b c g h i lb | 29 33 36 46 32 23 27 | 28 25 35 44 30 22 29 |
| share of three flows %: fa fq ff oa od | 29 28 38 31 64 | 30 31 38 31 60 |
| **share of three flows %: f** | **37 (36-38)** | **57 (55-59)** |
| **share of three flows %: xb** | **37 (30-41)** | **45 (42-46)** |
| MB after 2 s, alone: f / fa | 20.4 / 20.5 | 16.7 / 17.5 (one run) |

On `b`, `g` and `h` variant 8 never stepped in, so the difference on `b` is
chance.

## Open questions

1. Does variant 8 really take more on `f` (30 kB buffer) and `xb` (varying
   delay)? `f` depends on how busy the machine is: without the variant it was
   anywhere from 32 to 41% on different days, and one short run side by side
   (20 s) even gave 43% without and 33% with it.
2. Does it start more slowly on small buffers (`f`, `fa`)?
3. Does everything else hold with six runs, side by side?

## What to do

Needs Linux, Go 1.27, python3, iproute2 and user namespaces. Root only once,
if `setup.sh` says that the socket buffers are too small. Nothing else should
run on the machine.

Docker's syscall filter blocks user namespaces. So run the scripts on the host
(the results land in the shared folder), or start the container with
`--security-opt seccomp=unconfined`. `--cap-add=SYS_ADMIN` is not needed.

```
cd experiments/fairness
./setup.sh          # builds into /tmp/fairness, names what is missing
./run.sh open       # f and xb, 24 runs: about 2 minutes on 32 cores
python3 summary.py
./run.sh full       # everything, 306 runs: about 16 minutes on 32 cores
python3 summary.py
```

- `run.sh` measures one link per two cores at a time (a link takes one to two
  cores). Keep that number the same for all runs that are compared.
- Today's code (`base`) and variant 8 (`var8`) always run side by side. Do not
  compare with numbers from the other machine or from `Tuning.md`.
- `run.sh` skips what is done, so it can be stopped and started again. Results
  are in `experiments/results/variant8`, which git ignores.
- The last line of `summary.py` must say 0 packets lost by the emulator.
- Do not shorten the 60 s of the runs that measure a share: flows need that
  long to settle.

Then decide:

- **Take it** if `f` and `xb` stay within today's range and nothing else gets
  worse: put the core of the patch into `measurement.go` without the switch
  and the log, add a test that fails without it (a loss test must not start
  above what the path holds), run the full test suite with `-race`, and
  describe it in `Tuning.md` next to the loss test, and in the spec if it
  describes the reduction.
- **Change it** if `f` or `xb` really take more. First look: why does a deeper
  reduction lead to a *larger* share there? Perhaps the test then finds no
  loss that stays, or QOTP reaches the next probe sooner. `QOTP_LOG=1` shows
  every decision (`one.sh` sets it only for `od` alone).
- **Drop it** if the start on small buffers suffers and no change helps.

Write the results into this file, so that both machines have them. Remove
`experiment.md` and `experiments/fairness` once the question is settled.

## Working rules in this repository

- Commit only when asked, on a branch, then fast-forward into the local
  `main`. No co-author line. Do not push unless asked.
- Readable before short: simplify by removing, not with dense one-liners.
- Explain briefly, with small tables and examples, one question at the end.
