# Experiments

- **[run.sh](run.sh)** compares QOTP with TCP (CUBIC, Reno, BBR) and QUIC
  (quic-go, quinn, quiche) over 23 emulated links on one Linux machine, without
  root, and draws graphs with error bars. `./run.sh quick` shows in a few
  minutes whether it works here. `./run.sh all NAME` runs everything (about 9
  hours) and adds an entry to [Experiments.md](../Experiments.md): the date, the
  commit, what changed in QOTP since the last entry, and the graphs. The findings
  are written by hand. The devcontainer has all it needs; elsewhere it downloads
  Rust, cmake and libclang to `/tmp/qotp-experiments` if they are missing.
- **[local](local)** measures QOTP, TCP and QUIC on one machine, over loopback
  or a link shaped by the kernel (needs root).
- **[remote](remote)** measures between two real machines.

| Folder | What |
|---|---|
| `compare` | the links, the list of tests, the runs, statistics and graphs of `run.sh` |
| `linkemu` | the link emulator: rate, delay, buffer or policer, loss, jitter |
| `bench` | `qotp-bench`, client and server for all stacks |
| `peers` | client and server with quinn and with quiche, in Rust |
| `results` | all that was measured, by name; ignored by git |
| `records` | the graphs and tables of the entries in Experiments.md |

What `run.sh` measures, each test six times:

| Test | Links | Length |
|---|---|---|
| each stack alone | all 23 | 40 s (satellite 60 s) |
| QOTP next to each other stack and to itself | 14 | 60 s |
| TCP CUBIC next to each other stack and to itself, as a yardstick | 14 | 60 s |
| three flows: QOTP, TCP CUBIC and quic-go or quinn | 14 | 60 s |
| all seven at once | 14 | 60 s |

Good to know:

- After a change to QOTP alone, `./run.sh measure NAME -only qotp` repeats the
  978 runs with QOTP (about 4 hours with 8 cores), and `./run.sh take NAME FROM`
  takes the others from the earlier measurement `FROM`. The graphs and the entry
  say so. To find problems early, measure one round first (`-runs 1`, 40
  minutes), then go on with more.
- Error bars are 95% confidence intervals of the mean (Student's t).
- One link per two physical cores is measured at a time. More changes the
  results: on a link with a tiny buffer, QOTP's share next to TCP and QUIC went
  from 35% with 2 links at once to 65% with 8, on 8 cores.
- `compare` checks each run: no flow failed, none was faster than the link. The
  report says how many packets the emulator was too slow for; it must be 0.
- quinn and quiche count what the server has received, TCP and QOTP what was
  acknowledged, quic-go what was written to the stream (it blocks until the data
  is sent).
- All stacks run with their defaults. quinn and quiche get flow control windows
  of 16 MB, so that their congestion control is what is measured.
- quiche fills its window to the last byte and so sends many small packets after
  a loss. That is how the library behaves, not how it is used here.
