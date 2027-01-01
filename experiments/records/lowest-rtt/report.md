# QOTP, TCP and QUIC compared

6 runs of each test, 40 to 60 s long; the first fifth of each run is left out. QOTP commit 08b9cfd, quic-go 0.62.0, quinn 0.11.12, quiche 0.30.2, Linux 7.3.11-arch1-2, 31 December 2026 (tests without QOTP: taken from baseline, 31 December 2026). Emulated links on one machine (AMD Ryzen 7 8745HS w/ Radeon 780M Graphics, 8 cores), 4 at a time. Links: see links.go in experiments/compare.

2310 runs. Packets the emulator was too slow for: 0 (must be 0). CPU: at most 9.2 of 16 threads busy.

Numbers in the tables: mean ± half of the 95% confidence interval.

| Link | Rate, round trip | Buffer, loss, changes |
|---|---|---|
| c | 10 Mbit/s, 20 ms | buffer 30 kB (1.2 BDP) |
| i | 50 Mbit/s, 20 ms | buffer 125 kB (1 BDP) |
| a | 100 Mbit/s, 20 ms | buffer 250 kB (1 BDP) |
| b | 100 Mbit/s, 100 ms | buffer 1.25 MB (1 BDP) |
| h | 20 Mbit/s, 200 ms | buffer 500 kB (1 BDP) |
| g | 100 Mbit/s, 20 ms | deep buffer 1 MB (4 BDP) |
| fq | 100 Mbit/s, 20 ms | small buffer 96 kB (0.4 BDP) |
| fa | 100 Mbit/s, 20 ms | small buffer 60 kB (0.24 BDP) |
| f | 100 Mbit/s, 20 ms | tiny buffer 30 kB (0.12 BDP) |
| ff | 50 Mbit/s, 100 ms | tiny buffer 30 kB (0.05 BDP) |
| lb | 1 Mbit/s, 50 ms | buffer 15 kB (10 packets) |
| xb | 100 Mbit/s, 20 ms | delay varies by up to 20 ms |
| oa | 100 Mbit/s, 20 ms | policer, no queue, bucket 125 kB |
| od | 100 Mbit/s, 100 ms | policer, no queue, bucket 625 kB |
| e | 100 Mbit/s, 20 ms | 1% random loss |
| pc | 100 Mbit/s, 20 ms | 2% random loss |
| o | 100 Mbit/s, 20 ms | 3% random loss |
| pd | 100 Mbit/s, 20 ms | 5% random loss |
| xs | 100 Mbit/s, 20 ms | 1% loss, 5 ms jitter |
| xl | 100/50 Mbit/s every 5 s, 40 ms | 0.1% loss, 5 ms jitter (low orbit) |
| xm | 300/100 Mbit/s every 3 s, 20 ms | 0.1% loss, 3 ms jitter (like 5G) |
| sb | 50 Mbit/s, 600 ms | satellite, buffer 3.75 MB (1 BDP) |
| sc | 20 Mbit/s, 600 ms | satellite, 1% random loss |

## One flow alone: how much of the link it uses

Each stack uploads alone, so nothing but the link holds it back. A panel is one emulated link; it ends at the rate of the link (where two rates alternate, at the higher one). More is better. Large dot: mean of the runs. Bar: 95% confidence interval of the mean. Small dots: the single runs. Number: the mean.

![One flow alone: how much of the link it uses](graphs/1-alone-rate.svg)

| Link | QOTP | TCP CUBIC | TCP Reno | TCP BBR | quic-go (Reno) | quinn (CUBIC) | quiche (CUBIC) |
|---|---|---|---|---|---|---|---|
| c: 10 Mbit/s, 20 ms | 9.4 ± 0.0 | 9.6 ± 0.0 | 9.4 ± 0.0 | 9.4 ± 0.0 | 9.5 ± 0.0 | 9.5 ± 0.0 | 9.2 ± 0.0 |
| i: 50 Mbit/s, 20 ms | 47 ± 0 | 48 ± 0 | 48 ± 0 | 47 ± 0 | 48 ± 0 | 47 ± 0 | 43 ± 1 |
| a: 100 Mbit/s, 20 ms | 94 ± 0 | 96 ± 0 | 95 ± 0 | 94 ± 0 | 95 ± 0 | 95 ± 0 | 89 ± 1 |
| b: 100 Mbit/s, 100 ms | 93 ± 0 | 95 ± 0 | 96 ± 0 | 86 ± 3 | 95 ± 0 | 93 ± 0 | 91 ± 0 |
| h: 20 Mbit/s, 200 ms | 19 ± 0 | 19 ± 0 | 19 ± 0 | 19 ± 0 | 19 ± 0 | 18 ± 0 | 19 ± 0 |
| g: 100 Mbit/s, 20 ms | 93 ± 0 | 96 ± 0 | 96 ± 0 | 94 ± 0 | 95 ± 0 | 94 ± 0 | 90 ± 1 |
| fq: 100 Mbit/s, 20 ms | 94 ± 0 | 94 ± 0 | 86 ± 0 | 94 ± 0 | 94 ± 0 | 93 ± 0 | 88 ± 1 |
| fa: 100 Mbit/s, 20 ms | 86 ± 0 | 90 ± 0 | 80 ± 0 | 93 ± 0 | 90 ± 0 | 89 ± 0 | 86 ± 1 |
| f: 100 Mbit/s, 20 ms | 73 ± 2 | 73 ± 4 | 68 ± 4 | 92 ± 0 | 80 ± 2 | 78 ± 2 | 80 ± 3 |
| ff: 50 Mbit/s, 100 ms | 31 ± 3 | 38 ± 1 | 30 ± 1 | 45 ± 0 | 41 ± 0 | 41 ± 0 | 37 ± 0 |
| lb: 1 Mbit/s, 50 ms | 0.94 ± 0.00 | 0.96 ± 0.01 | 0.96 ± 0.01 | 0.95 ± 0.01 | 0.95 ± 0.00 | 0.93 ± 0.00 | 0.84 ± 0.00 |
| xb: 100 Mbit/s, 20 ms | 84 ± 3 | 47 ± 2 | 44 ± 4 | 93 ± 0 | 54 ± 12 | 87 ± 2 | 61 ± 1 |
| oa: 100 Mbit/s, 20 ms | 77 ± 1 | 63 ± 9 | 64 ± 5 | 94 ± 0 | 85 ± 0 | 82 ± 1 | 72 ± 6 |
| od: 100 Mbit/s, 100 ms | 82 ± 4 | 59 ± 5 | 44 ± 6 | 93 ± 1 | 84 ± 0 | 86 ± 0 | 55 ± 5 |
| e: 100 Mbit/s, 20 ms | 90 ± 1 | 5.7 ± 0.3 | 6.5 ± 0.2 | 93 ± 0 | 8.5 ± 0.5 | 6.5 ± 0.2 | 51 ± 28 |
| pc: 100 Mbit/s, 20 ms | 90 ± 2 | 3.7 ± 0.2 | 4.4 ± 0.2 | 93 ± 0 | 6.0 ± 0.2 | 4.6 ± 0.3 | 19 ± 33 |
| o: 100 Mbit/s, 20 ms | 91 ± 0 | 2.8 ± 0.1 | 3.4 ± 0.2 | 93 ± 0 | 4.8 ± 0.1 | 3.8 ± 0.1 | 4.8 ± 0.2 |
| pd: 100 Mbit/s, 20 ms | 86 ± 2 | 1.9 ± 0.2 | 2.3 ± 0.2 | 91 ± 1 | 3.5 ± 0.1 | 2.9 ± 0.1 | 3.6 ± 0.1 |
| xs: 100 Mbit/s, 20 ms | 75 ± 2 | 4.7 ± 0.3 | 5.2 ± 0.2 | 94 ± 0 | 6.8 ± 0.2 | 5.4 ± 0.2 | 36 ± 9 |
| xl: 100/50 Mbit/s every 5 s, 40 ms | 47 ± 7 | 9.5 ± 1.3 | 10 ± 2 | 65 ± 0 | 13 ± 1 | 9.9 ± 0.7 | 64 ± 0 |
| xm: 300/100 Mbit/s every 3 s, 20 ms | 89 ± 8 | 18 ± 1 | 21 ± 1 | 171 ± 1 | 24 ± 1 | 18 ± 2 | 133 ± 10 |
| sb: 50 Mbit/s, 600 ms | 46 ± 0 | 32 ± 1 | 35 ± 0 | 33 ± 0 | 39 ± 0 | 9.2 ± 0.0 | 47 ± 0 |
| sc: 20 Mbit/s, 600 ms | 18 ± 0 | 0.51 ± 0.10 | 0.23 ± 0.03 | 12 ± 5 | 0.33 ± 0.07 | 0.51 ± 0.10 | 14 ± 1 |


## One flow alone: how long it makes the others wait

Median time that a data packet of the flow waits in the buffer of the bottleneck. Everything else on the link waits as long. Less is better. Same runs as graph 1; the policers have no queue and are left out. Large dot: mean of the runs. Bar: 95% confidence interval of the mean. Small dots: the single runs. Number: the mean.

![One flow alone: how long it makes the others wait](graphs/2-alone-queue.svg)

| Link | QOTP | TCP CUBIC | TCP Reno | TCP BBR | quic-go (Reno) | quinn (CUBIC) | quiche (CUBIC) |
|---|---|---|---|---|---|---|---|
| c: 10 Mbit/s, 20 ms | 9.1 ± 0.1 | 12 ± 0 | 9.6 ± 0.0 | 13 ± 0 | 13 ± 0 | 12 ± 0 | 15 ± 0 |
| i: 50 Mbit/s, 20 ms | 8.9 ± 0.2 | 13 ± 0 | 9.0 ± 0.1 | 11 ± 0 | 12 ± 0 | 13 ± 0 | 12 ± 0 |
| a: 100 Mbit/s, 20 ms | 9.0 ± 0.1 | 13 ± 0 | 9.0 ± 0.0 | 2.6 ± 0.4 | 12 ± 0 | 12 ± 0 | 13 ± 0 |
| b: 100 Mbit/s, 100 ms | 27 ± 7 | 55 ± 7 | 20 ± 0 | 59 ± 38 | 85 ± 1 | 68 ± 0 | 90 ± 3 |
| h: 20 Mbit/s, 200 ms | 42 ± 5 | 138 ± 0 | 48 ± 0 | 1.8 ± 0.2 | 124 ± 8 | 142 ± 0 | 170 ± 5 |
| g: 100 Mbit/s, 20 ms | 65 ± 0 | 63 ± 0 | 49 ± 0 | 2.6 ± 0.3 | 63 ± 1 | 63 ± 0 | 70 ± 2 |
| fq: 100 Mbit/s, 20 ms | 0.75 ± 0.06 | 2.9 ± 0.1 | 1.00 ± 0.00 | 1.1 ± 0.0 | 2.9 ± 0.0 | 3.2 ± 0.1 | 2.4 ± 0.2 |
| fa: 100 Mbit/s, 20 ms | 0.35 ± 0.06 | 0.80 ± 0.00 | 0.70 ± 0.00 | 0.65 ± 0.06 | 0.87 ± 0.05 | 0.83 ± 0.05 | 0.55 ± 0.06 |
| f: 100 Mbit/s, 20 ms | 0.10 ± 0.09 | 0.42 ± 0.04 | 0.40 ± 0.00 | 0.58 ± 0.08 | 0.57 ± 0.05 | 0.52 ± 0.04 | 0.43 ± 0.05 |
| ff: 50 Mbit/s, 100 ms | 0.27 ± 0.05 | 0.70 ± 0.00 | 0.53 ± 0.05 | 0.20 ± 0.00 | 0.60 ± 0.00 | 0.70 ± 0.00 | 0.65 ± 0.06 |
| lb: 1 Mbit/s, 50 ms | 69 ± 1 | 81 ± 1 | 69 ± 0 | 50 ± 5 | 74 ± 0 | 74 ± 3 | 90 ± 1 |
| xb: 100 Mbit/s, 20 ms | 2.0 ± 0.5 | 2.2 ± 0.1 | 2.1 ± 0.2 | 15 ± 0 | 0.58 ± 0.53 | 2.6 ± 0.4 | 3.6 ± 0.2 |
| e: 100 Mbit/s, 20 ms | 0.63 ± 0.16 | 0.20 ± 0.00 | 0.20 ± 0.00 | 2.2 ± 0.1 | 0.10 ± 0.00 | 0.20 ± 0.00 | 4.0 ± 2.6 |
| pc: 100 Mbit/s, 20 ms | 0.42 ± 0.08 | 0.10 ± 0.00 | 0.20 ± 0.00 | 1.7 ± 0.1 | 0.10 ± 0.00 | 0.10 ± 0.00 | 1.1 ± 2.7 |
| o: 100 Mbit/s, 20 ms | 0.02 ± 0.04 | 0.10 ± 0.00 | 0.10 ± 0.00 | 0.97 ± 0.05 | 0.10 ± 0.00 | 0.10 ± 0.00 | 0.10 ± 0.00 |
| pd: 100 Mbit/s, 20 ms | 0.00 ± 0.00 | 0.10 ± 0.00 | 0.10 ± 0.00 | 0.55 ± 0.06 | 0.10 ± 0.00 | 0.10 ± 0.00 | 0.12 ± 0.04 |
| xs: 100 Mbit/s, 20 ms | 0.38 ± 0.04 | 0.30 ± 0.00 | 0.30 ± 0.00 | 16 ± 0 | 0.10 ± 0.00 | 0.20 ± 0.00 | 0.80 ± 0.24 |
| xl: 100/50 Mbit/s every 5 s, 40 ms | 0.42 ± 0.25 | 0.45 ± 0.06 | 0.43 ± 0.05 | 33 ± 1 | 0.20 ± 0.00 | 0.30 ± 0.00 | 16 ± 3 |
| xm: 300/100 Mbit/s every 3 s, 20 ms | 0.17 ± 0.24 | 0.40 ± 0.00 | 0.37 ± 0.05 | 14 ± 1 | 0.10 ± 0.00 | 0.12 ± 0.04 | 2.7 ± 0.9 |
| sb: 50 Mbit/s, 600 ms | 35 ± 40 | 101 ± 3 | 110 ± 0 | 67 ± 1 | 253 ± 6 | 283 ± 1 | 494 ± 3 |
| sc: 20 Mbit/s, 600 ms | 97 ± 95 | 0.57 ± 0.05 | 0.20 ± 0.18 | 0.40 ± 0.33 | 0.00 ± 0.00 | 0.50 ± 0.00 | 179 ± 31 |


## One flow alone: how many packets it loses by sending too fast

Packets dropped because the buffer was full or the policer was out of tokens, in percent of all data packets of the flow. The random loss of a link is not counted: no stack can avoid it. Less is better. Same runs as graph 1. Large dot: mean of the runs. Bar: 95% confidence interval of the mean. Small dots: the single runs. Number: the mean.

![One flow alone: how many packets it loses by sending too fast](graphs/3-alone-loss.svg)

| Link | QOTP | TCP CUBIC | TCP Reno | TCP BBR | quic-go (Reno) | quinn (CUBIC) | quiche (CUBIC) |
|---|---|---|---|---|---|---|---|
| c: 10 Mbit/s, 20 ms | 0.69 ± 0.03 | 0.24 ± 0.00 | 0.44 ± 0.03 | 1.4 ± 0.0 | 0.53 ± 0.03 | 0.31 ± 0.01 | 2.6 ± 0.1 |
| i: 50 Mbit/s, 20 ms | 0.27 ± 0.01 | 0.01 ± 0.00 | 0.11 ± 0.00 | 0.25 ± 0.04 | 0.14 ± 0.01 | 0.16 ± 0.01 | 0.82 ± 0.08 |
| a: 100 Mbit/s, 20 ms | 0.19 ± 0.01 | 0.01 ± 0.00 | 0.09 ± 0.00 | 0.15 ± 0.04 | 0.10 ± 0.01 | 0.14 ± 0.00 | 1.1 ± 0.3 |
| b: 100 Mbit/s, 100 ms | 0.97 ± 0.08 | 0.06 ± 0.02 | 0.32 ± 0.04 | 15 ± 6 | 0.54 ± 0.11 | 0.76 ± 0.01 | 1.4 ± 0.2 |
| h: 20 Mbit/s, 200 ms | 2.6 ± 0.0 | 0.10 ± 0.00 | 0.96 ± 0.01 | 1.1 ± 0.2 | 1.3 ± 0.7 | 1.6 ± 0.0 | 4.3 ± 0.2 |
| g: 100 Mbit/s, 20 ms | 0.26 ± 0.00 | 0.02 ± 0.00 | 0.24 ± 0.00 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.35 ± 0.00 | 1.1 ± 0.2 |
| fq: 100 Mbit/s, 20 ms | 0.18 ± 0.01 | 0.02 ± 0.00 | 0.03 ± 0.00 | 1.1 ± 0.1 | 0.10 ± 0.00 | 0.12 ± 0.00 | 0.65 ± 0.10 |
| fa: 100 Mbit/s, 20 ms | 0.18 ± 0.00 | 0.02 ± 0.00 | 0.02 ± 0.00 | 2.7 ± 0.0 | 0.11 ± 0.00 | 0.09 ± 0.01 | 0.26 ± 0.03 |
| f: 100 Mbit/s, 20 ms | 0.12 ± 0.02 | 0.02 ± 0.01 | 0.03 ± 0.01 | 3.5 ± 0.1 | 0.10 ± 0.01 | 0.06 ± 0.01 | 0.26 ± 0.02 |
| ff: 50 Mbit/s, 100 ms | 0.46 ± 0.02 | 0.03 ± 0.02 | 0.03 ± 0.00 | 3.9 ± 0.1 | 0.35 ± 0.04 | 0.35 ± 0.01 | 0.34 ± 0.06 |
| lb: 1 Mbit/s, 50 ms | 2.0 ± 0.0 | 1.6 ± 0.2 | 1.7 ± 0.1 | 0.80 ± 0.04 | 3.9 ± 0.1 | 1.6 ± 0.1 | 3.2 ± 0.3 |
| xb: 100 Mbit/s, 20 ms | 0.34 ± 0.10 | 0.09 ± 0.09 | 0.25 ± 0.16 | 5.9 ± 0.5 | 0.00 ± 0.00 | 0.27 ± 0.04 | 0.88 ± 0.24 |
| oa: 100 Mbit/s, 20 ms | 0.34 ± 0.01 | 0.14 ± 0.03 | 0.10 ± 0.01 | 7.5 ± 0.2 | 0.28 ± 0.01 | 0.27 ± 0.02 | 0.70 ± 0.19 |
| od: 100 Mbit/s, 100 ms | 1.3 ± 0.1 | 0.48 ± 0.08 | 0.46 ± 0.10 | 7.2 ± 1.2 | 0.70 ± 0.03 | 1.1 ± 0.0 | 1.3 ± 0.3 |
| e: 100 Mbit/s, 20 ms | 0.08 ± 0.08 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.15 ± 0.08 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.15 ± 0.08 |
| pc: 100 Mbit/s, 20 ms | 0.10 ± 0.10 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.16 ± 0.05 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.02 ± 0.06 |
| o: 100 Mbit/s, 20 ms | 0.26 ± 0.07 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.15 ± 0.05 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.00 ± 0.00 |
| pd: 100 Mbit/s, 20 ms | 0.13 ± 0.04 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.08 ± 0.05 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.00 ± 0.00 |
| xs: 100 Mbit/s, 20 ms | 0.01 ± 0.02 | 0.00 ± 0.00 | 0.00 ± 0.00 | 4.5 ± 0.2 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.03 ± 0.04 |
| xl: 100/50 Mbit/s every 5 s, 40 ms | 0.27 ± 0.31 | 0.51 ± 0.69 | 0.77 ± 0.90 | 4.8 ± 0.5 | 0.19 ± 0.32 | 1.1 ± 1.2 | 0.50 ± 0.17 |
| xm: 300/100 Mbit/s every 3 s, 20 ms | 0.36 ± 0.30 | 0.22 ± 0.57 | 0.23 ± 0.58 | 4.8 ± 0.2 | 0.01 ± 0.04 | 0.34 ± 0.88 | 0.39 ± 0.33 |
| sb: 50 Mbit/s, 600 ms | 3.3 ± 0.3 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.08 ± 0.07 | 24 ± 0 | 4.3 ± 0.1 |
| sc: 20 Mbit/s, 600 ms | 3.0 ± 2.5 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.34 ± 0.32 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.28 ± 0.23 |


## Two flows at once: overview

Share of the link, in percent, of the flow named above a table next to one flow of the stack in the column: mean ± half of the 95% confidence interval. Both start together. 50 is fair; blue: it gets more than the other flow, red: less. The second table is the yardstick: what TCP CUBIC gets in the same place. Graph 5 has the single runs.

![Two flows at once: overview](graphs/4-pairs-overview.svg)


Share of QOTP, %, next to:

| Link | QOTP | TCP CUBIC | TCP Reno | TCP BBR | quic-go (Reno) | quinn (CUBIC) | quiche (CUBIC) |
|---|---|---|---|---|---|---|---|
| c: 10 Mbit/s, 20 ms, buffer 30 kB | 49 ± 2 | 50 ± 2 | 44 ± 2 | 19 ± 1 | 39 ± 1 | 48 ± 2 | 30 ± 3 |
| i: 50 Mbit/s, 20 ms, buffer 125 kB | 51 ± 4 | 41 ± 2 | 42 ± 2 | 10 ± 0 | 39 ± 3 | 50 ± 2 | 29 ± 4 |
| a: 100 Mbit/s, 20 ms, buffer 250 kB | 49 ± 2 | 51 ± 4 | 45 ± 6 | 9.2 ± 0.5 | 42 ± 3 | 54 ± 2 | 20 ± 2 |
| b: 100 Mbit/s, 100 ms, buffer 1.25 MB | 51 ± 4 | 57 ± 6 | 55 ± 5 | 17 ± 2 | 48 ± 6 | 50 ± 1 | 5.4 ± 0.1 |
| h: 20 Mbit/s, 200 ms, buffer 500 kB | 51 ± 8 | 47 ± 4 | 49 ± 3 | 23 ± 2 | 44 ± 3 | 43 ± 4 | 5.1 ± 1.0 |
| g: 100 Mbit/s, 20 ms, deep buffer 1 MB | 49 ± 14 | 58 ± 6 | 42 ± 4 | 84 ± 4 | 66 ± 6 | 45 ± 4 | 5.6 ± 1.3 |
| fq: 100 Mbit/s, 20 ms, small buffer 96 kB | 51 ± 2 | 52 ± 4 | 50 ± 3 | 8.3 ± 0.1 | 55 ± 4 | 53 ± 2 | 21 ± 3 |
| fa: 100 Mbit/s, 20 ms, small buffer 60 kB | 51 ± 2 | 51 ± 6 | 53 ± 2 | 10 ± 0 | 49 ± 2 | 50 ± 2 | 25 ± 4 |
| f: 100 Mbit/s, 20 ms, tiny buffer 30 kB | 50 ± 6 | 52 ± 4 | 54 ± 4 | 17 ± 0 | 51 ± 4 | 51 ± 2 | 48 ± 8 |
| ff: 50 Mbit/s, 100 ms, tiny buffer 30 kB | 47 ± 6 | 54 ± 6 | 70 ± 6 | 16 ± 1 | 37 ± 5 | 52 ± 6 | 53 ± 11 |
| lb: 1 Mbit/s, 50 ms, buffer 15 kB | 50 ± 6 | 54 ± 3 | 59 ± 4 | 14 ± 2 | 48 ± 5 | 49 ± 3 | 38 ± 5 |
| xb: 100 Mbit/s, 20 ms, delay varies by up to 20 ms | 55 ± 10 | 59 ± 3 | 42 ± 4 | 1.1 ± 0.5 | 81 ± 1 | 49 ± 6 | 18 ± 4 |
| oa: 100 Mbit/s, 20 ms, policer, bucket 125 kB | 52 ± 4 | 58 ± 3 | 62 ± 4 | 51 ± 4 | 58 ± 2 | 46 ± 2 | 50 ± 5 |
| od: 100 Mbit/s, 100 ms, policer, bucket 625 kB | 44 ± 10 | 56 ± 11 | 75 ± 4 | 33 ± 5 | 74 ± 4 | 47 ± 4 | 54 ± 12 |

Share of TCP CUBIC, %, next to:

| Link | QOTP | TCP CUBIC | TCP Reno | TCP BBR | quic-go (Reno) | quinn (CUBIC) | quiche (CUBIC) |
|---|---|---|---|---|---|---|---|
| c: 10 Mbit/s, 20 ms, buffer 30 kB | 50 ± 2 | 51 ± 4 | 48 ± 1 | 11 ± 1 | 38 ± 1 | 49 ± 1 | 25 ± 1 |
| i: 50 Mbit/s, 20 ms, buffer 125 kB | 59 ± 2 | 48 ± 3 | 50 ± 3 | 11 ± 1 | 46 ± 3 | 59 ± 1 | 35 ± 4 |
| a: 100 Mbit/s, 20 ms, buffer 250 kB | 49 ± 4 | 52 ± 13 | 48 ± 6 | 9.1 ± 0.2 | 50 ± 2 | 68 ± 2 | 9.6 ± 1.0 |
| b: 100 Mbit/s, 100 ms, buffer 1.25 MB | 43 ± 6 | 51 ± 3 | 81 ± 1 | 3.4 ± 5.4 | 61 ± 0 | 53 ± 6 | 9.2 ± 0.5 |
| h: 20 Mbit/s, 200 ms, buffer 500 kB | 53 ± 4 | 50 ± 3 | 82 ± 4 | 28 ± 4 | 71 ± 4 | 55 ± 0 | 10 ± 2 |
| g: 100 Mbit/s, 20 ms, deep buffer 1 MB | 42 ± 6 | 48 ± 5 | 61 ± 4 | 53 ± 1 | 65 ± 4 | 44 ± 5 | 2.5 ± 0.7 |
| fq: 100 Mbit/s, 20 ms, small buffer 96 kB | 48 ± 4 | 50 ± 5 | 45 ± 4 | 7.2 ± 0.2 | 43 ± 4 | 64 ± 4 | 21 ± 3 |
| fa: 100 Mbit/s, 20 ms, small buffer 60 kB | 49 ± 6 | 51 ± 6 | 48 ± 6 | 4.3 ± 0.2 | 44 ± 2 | 65 ± 2 | 27 ± 2 |
| f: 100 Mbit/s, 20 ms, tiny buffer 30 kB | 48 ± 4 | 48 ± 4 | 47 ± 2 | 3.2 ± 0.1 | 44 ± 2 | 66 ± 2 | 47 ± 4 |
| ff: 50 Mbit/s, 100 ms, tiny buffer 30 kB | 46 ± 6 | 47 ± 10 | 65 ± 2 | 1.7 ± 0.1 | 54 ± 7 | 57 ± 5 | 43 ± 7 |
| lb: 1 Mbit/s, 50 ms, buffer 15 kB | 46 ± 3 | 51 ± 4 | 57 ± 3 | 15 ± 1 | 41 ± 2 | 47 ± 3 | 32 ± 3 |
| xb: 100 Mbit/s, 20 ms, delay varies by up to 20 ms | 41 ± 3 | 49 ± 4 | 53 ± 3 | 0.90 ± 0.07 | 63 ± 1 | 40 ± 4 | 30 ± 5 |
| oa: 100 Mbit/s, 20 ms, policer, bucket 125 kB | 42 ± 3 | 52 ± 6 | 47 ± 3 | 1.4 ± 0.1 | 45 ± 4 | 65 ± 7 | 47 ± 6 |
| od: 100 Mbit/s, 100 ms, policer, bucket 625 kB | 44 ± 11 | 40 ± 22 | 57 ± 19 | 0.89 ± 0.15 | 56 ± 5 | 50 ± 7 | 41 ± 12 |


## Two flows at once: what QOTP and TCP CUBIC get next to each stack

Two flows start together and upload over the same link. A row is the other flow, a dot the share of the link that QOTP (blue) or TCP CUBIC (orange) gets next to it. TCP CUBIC is the yardstick: what today's standard TCP gets in the same place. Left of the middle the other flow gets more. The row of a stack itself is two flows of the same kind. Large dot: mean of the runs. Bar: 95% confidence interval of the mean. Small dots: the single runs. Number: the mean. The number is QOTP's.

![Two flows at once: what QOTP and TCP CUBIC get next to each stack](graphs/5-pairs.svg)


Share of QOTP, %, next to:

| Link | QOTP | TCP CUBIC | TCP Reno | TCP BBR | quic-go (Reno) | quinn (CUBIC) | quiche (CUBIC) |
|---|---|---|---|---|---|---|---|
| c: 10 Mbit/s, 20 ms | 49 ± 2 | 50 ± 2 | 44 ± 2 | 19 ± 1 | 39 ± 1 | 48 ± 2 | 30 ± 3 |
| i: 50 Mbit/s, 20 ms | 51 ± 4 | 41 ± 2 | 42 ± 2 | 10 ± 0 | 39 ± 3 | 50 ± 2 | 29 ± 4 |
| a: 100 Mbit/s, 20 ms | 49 ± 2 | 51 ± 4 | 45 ± 6 | 9.2 ± 0.5 | 42 ± 3 | 54 ± 2 | 20 ± 2 |
| b: 100 Mbit/s, 100 ms | 51 ± 4 | 57 ± 6 | 55 ± 5 | 17 ± 2 | 48 ± 6 | 50 ± 1 | 5.4 ± 0.1 |
| h: 20 Mbit/s, 200 ms | 51 ± 8 | 47 ± 4 | 49 ± 3 | 23 ± 2 | 44 ± 3 | 43 ± 4 | 5.1 ± 1.0 |
| g: 100 Mbit/s, 20 ms | 49 ± 14 | 58 ± 6 | 42 ± 4 | 84 ± 4 | 66 ± 6 | 45 ± 4 | 5.6 ± 1.3 |
| fq: 100 Mbit/s, 20 ms | 51 ± 2 | 52 ± 4 | 50 ± 3 | 8.3 ± 0.1 | 55 ± 4 | 53 ± 2 | 21 ± 3 |
| fa: 100 Mbit/s, 20 ms | 51 ± 2 | 51 ± 6 | 53 ± 2 | 10 ± 0 | 49 ± 2 | 50 ± 2 | 25 ± 4 |
| f: 100 Mbit/s, 20 ms | 50 ± 6 | 52 ± 4 | 54 ± 4 | 17 ± 0 | 51 ± 4 | 51 ± 2 | 48 ± 8 |
| ff: 50 Mbit/s, 100 ms | 47 ± 6 | 54 ± 6 | 70 ± 6 | 16 ± 1 | 37 ± 5 | 52 ± 6 | 53 ± 11 |
| lb: 1 Mbit/s, 50 ms | 50 ± 6 | 54 ± 3 | 59 ± 4 | 14 ± 2 | 48 ± 5 | 49 ± 3 | 38 ± 5 |
| xb: 100 Mbit/s, 20 ms | 55 ± 10 | 59 ± 3 | 42 ± 4 | 1.1 ± 0.5 | 81 ± 1 | 49 ± 6 | 18 ± 4 |
| oa: 100 Mbit/s, 20 ms | 52 ± 4 | 58 ± 3 | 62 ± 4 | 51 ± 4 | 58 ± 2 | 46 ± 2 | 50 ± 5 |
| od: 100 Mbit/s, 100 ms | 44 ± 10 | 56 ± 11 | 75 ± 4 | 33 ± 5 | 74 ± 4 | 47 ± 4 | 54 ± 12 |

Share of TCP CUBIC, %, next to:

| Link | QOTP | TCP CUBIC | TCP Reno | TCP BBR | quic-go (Reno) | quinn (CUBIC) | quiche (CUBIC) |
|---|---|---|---|---|---|---|---|
| c: 10 Mbit/s, 20 ms | - | 51 ± 4 | 48 ± 1 | 11 ± 1 | 38 ± 1 | 49 ± 1 | 25 ± 1 |
| i: 50 Mbit/s, 20 ms | - | 48 ± 3 | 50 ± 3 | 11 ± 1 | 46 ± 3 | 59 ± 1 | 35 ± 4 |
| a: 100 Mbit/s, 20 ms | - | 52 ± 13 | 48 ± 6 | 9.1 ± 0.2 | 50 ± 2 | 68 ± 2 | 9.6 ± 1.0 |
| b: 100 Mbit/s, 100 ms | - | 51 ± 3 | 81 ± 1 | 3.4 ± 5.4 | 61 ± 0 | 53 ± 6 | 9.2 ± 0.5 |
| h: 20 Mbit/s, 200 ms | - | 50 ± 3 | 82 ± 4 | 28 ± 4 | 71 ± 4 | 55 ± 0 | 10 ± 2 |
| g: 100 Mbit/s, 20 ms | - | 48 ± 5 | 61 ± 4 | 53 ± 1 | 65 ± 4 | 44 ± 5 | 2.5 ± 0.7 |
| fq: 100 Mbit/s, 20 ms | - | 50 ± 5 | 45 ± 4 | 7.2 ± 0.2 | 43 ± 4 | 64 ± 4 | 21 ± 3 |
| fa: 100 Mbit/s, 20 ms | - | 51 ± 6 | 48 ± 6 | 4.3 ± 0.2 | 44 ± 2 | 65 ± 2 | 27 ± 2 |
| f: 100 Mbit/s, 20 ms | - | 48 ± 4 | 47 ± 2 | 3.2 ± 0.1 | 44 ± 2 | 66 ± 2 | 47 ± 4 |
| ff: 50 Mbit/s, 100 ms | - | 47 ± 10 | 65 ± 2 | 1.7 ± 0.1 | 54 ± 7 | 57 ± 5 | 43 ± 7 |
| lb: 1 Mbit/s, 50 ms | - | 51 ± 4 | 57 ± 3 | 15 ± 1 | 41 ± 2 | 47 ± 3 | 32 ± 3 |
| xb: 100 Mbit/s, 20 ms | - | 49 ± 4 | 53 ± 3 | 0.90 ± 0.07 | 63 ± 1 | 40 ± 4 | 30 ± 5 |
| oa: 100 Mbit/s, 20 ms | - | 52 ± 6 | 47 ± 3 | 1.4 ± 0.1 | 45 ± 4 | 65 ± 7 | 47 ± 6 |
| od: 100 Mbit/s, 100 ms | - | 40 ± 22 | 57 ± 19 | 0.89 ± 0.15 | 56 ± 5 | 50 ± 7 | 41 ± 12 |


## Three flows at once: QOTP, TCP CUBIC and quic-go

All start together and upload over the same link. Share: what a flow delivered, in percent of what all of them delivered. The same share for all is fair. Large dot: mean of the runs. Bar: 95% confidence interval of the mean. Small dots: the single runs. Number: the mean.

![Three flows at once: QOTP, TCP CUBIC and quic-go](graphs/6-three-flows-quic-go.svg)

| Link | QOTP | TCP CUBIC | quic-go (Reno) |
|---|---|---|---|
| c: 10 Mbit/s, 20 ms | 31 ± 0 | 23 ± 1 | 46 ± 1 |
| i: 50 Mbit/s, 20 ms | 24 ± 2 | 38 ± 1 | 38 ± 2 |
| a: 100 Mbit/s, 20 ms | 28 ± 2 | 34 ± 3 | 38 ± 4 |
| b: 100 Mbit/s, 100 ms | 34 ± 12 | 44 ± 3 | 22 ± 11 |
| h: 20 Mbit/s, 200 ms | 26 ± 4 | 53 ± 5 | 21 ± 3 |
| g: 100 Mbit/s, 20 ms | 41 ± 8 | 36 ± 9 | 24 ± 3 |
| fq: 100 Mbit/s, 20 ms | 30 ± 2 | 31 ± 3 | 39 ± 2 |
| fa: 100 Mbit/s, 20 ms | 29 ± 1 | 32 ± 2 | 40 ± 2 |
| f: 100 Mbit/s, 20 ms | 36 ± 4 | 29 ± 2 | 35 ± 2 |
| ff: 50 Mbit/s, 100 ms | 42 ± 4 | 27 ± 4 | 31 ± 4 |
| lb: 1 Mbit/s, 50 ms | 32 ± 8 | 26 ± 5 | 42 ± 4 |
| xb: 100 Mbit/s, 20 ms | 42 ± 7 | 40 ± 6 | 18 ± 2 |
| oa: 100 Mbit/s, 20 ms | 25 ± 2 | 31 ± 1 | 45 ± 2 |
| od: 100 Mbit/s, 100 ms | 49 ± 12 | 32 ± 8 | 19 ± 4 |


## Three flows at once, over time: QOTP, TCP CUBIC and quic-go

The same runs as the graph before. All flows start at second 0. Line: mean rate of the runs in Mbit/s, over 2 seconds each. Band: 95% confidence interval of the mean. Lines that come together show that the flows find a fair share; a wide band shows that the runs differ.

![Three flows at once, over time: QOTP, TCP CUBIC and quic-go](graphs/7-three-flows-quic-go-over-time.svg)

## Three flows at once: QOTP, TCP CUBIC and quinn

All start together and upload over the same link. Share: what a flow delivered, in percent of what all of them delivered. The same share for all is fair. Large dot: mean of the runs. Bar: 95% confidence interval of the mean. Small dots: the single runs. Number: the mean.

![Three flows at once: QOTP, TCP CUBIC and quinn](graphs/8-three-flows-quinn.svg)

| Link | QOTP | TCP CUBIC | quinn (CUBIC) |
|---|---|---|---|
| c: 10 Mbit/s, 20 ms | 32 ± 2 | 31 ± 1 | 37 ± 2 |
| i: 50 Mbit/s, 20 ms | 28 ± 2 | 42 ± 2 | 30 ± 1 |
| a: 100 Mbit/s, 20 ms | 32 ± 2 | 41 ± 2 | 26 ± 2 |
| b: 100 Mbit/s, 100 ms | 29 ± 3 | 38 ± 3 | 34 ± 2 |
| h: 20 Mbit/s, 200 ms | 25 ± 2 | 44 ± 2 | 32 ± 2 |
| g: 100 Mbit/s, 20 ms | 26 ± 4 | 37 ± 3 | 37 ± 5 |
| fq: 100 Mbit/s, 20 ms | 32 ± 2 | 37 ± 1 | 31 ± 2 |
| fa: 100 Mbit/s, 20 ms | 32 ± 1 | 37 ± 2 | 32 ± 2 |
| f: 100 Mbit/s, 20 ms | 37 ± 3 | 35 ± 3 | 28 ± 2 |
| ff: 50 Mbit/s, 100 ms | 42 ± 5 | 32 ± 5 | 26 ± 5 |
| lb: 1 Mbit/s, 50 ms | 32 ± 4 | 30 ± 5 | 38 ± 3 |
| xb: 100 Mbit/s, 20 ms | 28 ± 3 | 34 ± 4 | 38 ± 5 |
| oa: 100 Mbit/s, 20 ms | 34 ± 3 | 30 ± 2 | 36 ± 2 |
| od: 100 Mbit/s, 100 ms | 49 ± 17 | 27 ± 12 | 24 ± 8 |


## Three flows at once, over time: QOTP, TCP CUBIC and quinn

The same runs as the graph before. All flows start at second 0. Line: mean rate of the runs in Mbit/s, over 2 seconds each. Band: 95% confidence interval of the mean. Lines that come together show that the flows find a fair share; a wide band shows that the runs differ.

![Three flows at once, over time: QOTP, TCP CUBIC and quinn](graphs/9-three-flows-quinn-over-time.svg)

## All seven stacks at once

All start together and upload over the same link. Share: what a flow delivered, in percent of what all of them delivered. The same share for all is fair. Large dot: mean of the runs. Bar: 95% confidence interval of the mean. Small dots: the single runs. Number: the mean.

![All seven stacks at once](graphs/10-all-seven.svg)

| Link | QOTP | TCP CUBIC | TCP Reno | TCP BBR | quic-go (Reno) | quinn (CUBIC) | quiche (CUBIC) |
|---|---|---|---|---|---|---|---|
| c: 10 Mbit/s, 20 ms | 3.8 ± 0.5 | 5.4 ± 0.3 | 6.4 ± 0.3 | 54 ± 1 | 11 ± 0 | 8.7 ± 0.2 | 11 ± 1 |
| i: 50 Mbit/s, 20 ms | 6.0 ± 2.1 | 5.0 ± 0.2 | 5.4 ± 0.4 | 61 ± 1 | 9.0 ± 0.5 | 6.5 ± 0.4 | 7.5 ± 0.5 |
| a: 100 Mbit/s, 20 ms | 3.8 ± 0.3 | 4.3 ± 0.3 | 4.6 ± 0.2 | 69 ± 1 | 6.6 ± 0.1 | 4.6 ± 0.2 | 7.1 ± 0.5 |
| b: 100 Mbit/s, 100 ms | 2.2 ± 1.0 | 1.3 ± 0.8 | 1.0 ± 0.2 | 73 ± 7 | 1.3 ± 0.3 | 0.97 ± 0.28 | 20 ± 5 |
| h: 20 Mbit/s, 200 ms | 3.1 ± 1.8 | 3.7 ± 0.9 | 2.0 ± 0.6 | 67 ± 3 | 2.9 ± 0.3 | 3.7 ± 0.9 | 17 ± 4 |
| g: 100 Mbit/s, 20 ms | 3.3 ± 0.7 | 4.1 ± 0.8 | 4.2 ± 0.9 | 36 ± 4 | 5.4 ± 1.5 | 4.0 ± 0.6 | 43 ± 2 |
| fq: 100 Mbit/s, 20 ms | 5.7 ± 0.1 | 3.7 ± 0.1 | 3.8 ± 0.2 | 70 ± 1 | 6.3 ± 0.2 | 4.6 ± 0.2 | 5.8 ± 0.2 |
| fa: 100 Mbit/s, 20 ms | 9.1 ± 0.3 | 2.8 ± 0.2 | 3.1 ± 0.1 | 72 ± 0 | 4.9 ± 0.2 | 3.7 ± 0.1 | 4.6 ± 0.1 |
| f: 100 Mbit/s, 20 ms | 24 ± 9 | 1.8 ± 0.4 | 2.0 ± 0.4 | 64 ± 6 | 2.8 ± 0.7 | 2.4 ± 0.4 | 2.9 ± 0.5 |
| ff: 50 Mbit/s, 100 ms | 16 ± 0 | 0.77 ± 0.09 | 0.83 ± 0.06 | 78 ± 0 | 1.3 ± 0.0 | 1.1 ± 0.1 | 1.2 ± 0.1 |
| lb: 1 Mbit/s, 50 ms | 9.6 ± 1.7 | 8.8 ± 2.3 | 8.8 ± 2.8 | 26 ± 5 | 15 ± 1 | 13 ± 1 | 19 ± 1 |
| xb: 100 Mbit/s, 20 ms | 0.42 ± 0.10 | 0.81 ± 0.06 | 0.99 ± 0.10 | 95 ± 0 | 1.2 ± 0.1 | 0.90 ± 0.06 | 1.0 ± 0.1 |
| oa: 100 Mbit/s, 20 ms | 48 ± 3 | 1.2 ± 0.1 | 1.3 ± 0.1 | 44 ± 3 | 1.6 ± 0.1 | 1.4 ± 0.1 | 2.1 ± 0.1 |
| od: 100 Mbit/s, 100 ms | 21 ± 8 | 0.39 ± 0.16 | 0.44 ± 0.19 | 76 ± 7 | 0.55 ± 0.14 | 0.39 ± 0.11 | 0.55 ± 0.10 |

