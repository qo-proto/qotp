# QOTP, TCP and QUIC compared

6 runs of each test, 40 to 60 s long; the first fifth of each run is left out. QOTP commit 0c3fab9, quic-go 0.62.0, quinn 0.11.12, quiche 0.30.2, Linux 7.3.11-arch1-2, 31 December 2026. Emulated links on one machine (AMD Ryzen 7 8745HS w/ Radeon 780M Graphics, 8 cores), 4 at a time. Links: see links.go in experiments/compare.

2310 runs. Packets the emulator was too slow for: 0 (must be 0). CPU: at most 8.8 of 16 threads busy.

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
| fa: 100 Mbit/s, 20 ms | 86 ± 1 | 90 ± 0 | 80 ± 0 | 93 ± 0 | 90 ± 0 | 89 ± 0 | 86 ± 1 |
| f: 100 Mbit/s, 20 ms | 75 ± 3 | 73 ± 4 | 68 ± 4 | 92 ± 0 | 80 ± 2 | 78 ± 2 | 80 ± 3 |
| ff: 50 Mbit/s, 100 ms | 33 ± 0 | 38 ± 1 | 30 ± 1 | 45 ± 0 | 41 ± 0 | 41 ± 0 | 37 ± 0 |
| lb: 1 Mbit/s, 50 ms | 0.94 ± 0.00 | 0.96 ± 0.01 | 0.96 ± 0.01 | 0.95 ± 0.01 | 0.95 ± 0.00 | 0.93 ± 0.00 | 0.84 ± 0.00 |
| xb: 100 Mbit/s, 20 ms | 82 ± 7 | 47 ± 2 | 44 ± 4 | 93 ± 0 | 54 ± 12 | 87 ± 2 | 61 ± 1 |
| oa: 100 Mbit/s, 20 ms | 78 ± 1 | 63 ± 9 | 64 ± 5 | 94 ± 0 | 85 ± 0 | 82 ± 1 | 72 ± 6 |
| od: 100 Mbit/s, 100 ms | 78 ± 3 | 59 ± 5 | 44 ± 6 | 93 ± 1 | 84 ± 0 | 86 ± 0 | 55 ± 5 |
| e: 100 Mbit/s, 20 ms | 89 ± 0 | 5.7 ± 0.3 | 6.5 ± 0.2 | 93 ± 0 | 8.5 ± 0.5 | 6.5 ± 0.2 | 51 ± 28 |
| pc: 100 Mbit/s, 20 ms | 90 ± 2 | 3.7 ± 0.2 | 4.4 ± 0.2 | 93 ± 0 | 6.0 ± 0.2 | 4.6 ± 0.3 | 19 ± 33 |
| o: 100 Mbit/s, 20 ms | 91 ± 1 | 2.8 ± 0.1 | 3.4 ± 0.2 | 93 ± 0 | 4.8 ± 0.1 | 3.8 ± 0.1 | 4.8 ± 0.2 |
| pd: 100 Mbit/s, 20 ms | 86 ± 1 | 1.9 ± 0.2 | 2.3 ± 0.2 | 91 ± 1 | 3.5 ± 0.1 | 2.9 ± 0.1 | 3.6 ± 0.1 |
| xs: 100 Mbit/s, 20 ms | 75 ± 5 | 4.7 ± 0.3 | 5.2 ± 0.2 | 94 ± 0 | 6.8 ± 0.2 | 5.4 ± 0.2 | 36 ± 9 |
| xl: 100/50 Mbit/s every 5 s, 40 ms | 52 ± 8 | 9.5 ± 1.3 | 10 ± 2 | 65 ± 0 | 13 ± 1 | 9.9 ± 0.7 | 64 ± 0 |
| xm: 300/100 Mbit/s every 3 s, 20 ms | 93 ± 8 | 18 ± 1 | 21 ± 1 | 171 ± 1 | 24 ± 1 | 18 ± 2 | 133 ± 10 |
| sb: 50 Mbit/s, 600 ms | 46 ± 0 | 32 ± 1 | 35 ± 0 | 33 ± 0 | 39 ± 0 | 9.2 ± 0.0 | 47 ± 0 |
| sc: 20 Mbit/s, 600 ms | 18 ± 1 | 0.51 ± 0.10 | 0.23 ± 0.03 | 12 ± 5 | 0.33 ± 0.07 | 0.51 ± 0.10 | 14 ± 1 |


## One flow alone: how long it makes the others wait

Median time that a data packet of the flow waits in the buffer of the bottleneck. Everything else on the link waits as long. Less is better. Same runs as graph 1; the policers have no queue and are left out. Large dot: mean of the runs. Bar: 95% confidence interval of the mean. Small dots: the single runs. Number: the mean.

![One flow alone: how long it makes the others wait](graphs/2-alone-queue.svg)

| Link | QOTP | TCP CUBIC | TCP Reno | TCP BBR | quic-go (Reno) | quinn (CUBIC) | quiche (CUBIC) |
|---|---|---|---|---|---|---|---|
| c: 10 Mbit/s, 20 ms | 9.1 ± 0.0 | 12 ± 0 | 9.6 ± 0.0 | 13 ± 0 | 13 ± 0 | 12 ± 0 | 15 ± 0 |
| i: 50 Mbit/s, 20 ms | 8.5 ± 0.6 | 13 ± 0 | 9.0 ± 0.1 | 11 ± 0 | 12 ± 0 | 13 ± 0 | 12 ± 0 |
| a: 100 Mbit/s, 20 ms | 8.8 ± 0.3 | 13 ± 0 | 9.0 ± 0.0 | 2.6 ± 0.4 | 12 ± 0 | 12 ± 0 | 13 ± 0 |
| b: 100 Mbit/s, 100 ms | 23 ± 4 | 55 ± 7 | 20 ± 0 | 59 ± 38 | 85 ± 1 | 68 ± 0 | 90 ± 3 |
| h: 20 Mbit/s, 200 ms | 41 ± 5 | 138 ± 0 | 48 ± 0 | 1.8 ± 0.2 | 124 ± 8 | 142 ± 0 | 170 ± 5 |
| g: 100 Mbit/s, 20 ms | 65 ± 0 | 63 ± 0 | 49 ± 0 | 2.6 ± 0.3 | 63 ± 1 | 63 ± 0 | 70 ± 2 |
| fq: 100 Mbit/s, 20 ms | 0.70 ± 0.07 | 2.9 ± 0.1 | 1.00 ± 0.00 | 1.1 ± 0.0 | 2.9 ± 0.0 | 3.2 ± 0.1 | 2.4 ± 0.2 |
| fa: 100 Mbit/s, 20 ms | 0.25 ± 0.11 | 0.80 ± 0.00 | 0.70 ± 0.00 | 0.65 ± 0.06 | 0.87 ± 0.05 | 0.83 ± 0.05 | 0.55 ± 0.06 |
| f: 100 Mbit/s, 20 ms | 0.13 ± 0.05 | 0.42 ± 0.04 | 0.40 ± 0.00 | 0.58 ± 0.08 | 0.57 ± 0.05 | 0.52 ± 0.04 | 0.43 ± 0.05 |
| ff: 50 Mbit/s, 100 ms | 0.20 ± 0.00 | 0.70 ± 0.00 | 0.53 ± 0.05 | 0.20 ± 0.00 | 0.60 ± 0.00 | 0.70 ± 0.00 | 0.65 ± 0.06 |
| lb: 1 Mbit/s, 50 ms | 68 ± 0 | 81 ± 1 | 69 ± 0 | 50 ± 5 | 74 ± 0 | 74 ± 3 | 90 ± 1 |
| xb: 100 Mbit/s, 20 ms | 1.8 ± 0.7 | 2.2 ± 0.1 | 2.1 ± 0.2 | 15 ± 0 | 0.58 ± 0.53 | 2.6 ± 0.4 | 3.6 ± 0.2 |
| e: 100 Mbit/s, 20 ms | 0.57 ± 0.09 | 0.20 ± 0.00 | 0.20 ± 0.00 | 2.2 ± 0.1 | 0.10 ± 0.00 | 0.20 ± 0.00 | 4.0 ± 2.6 |
| pc: 100 Mbit/s, 20 ms | 0.28 ± 0.12 | 0.10 ± 0.00 | 0.20 ± 0.00 | 1.7 ± 0.1 | 0.10 ± 0.00 | 0.10 ± 0.00 | 1.1 ± 2.7 |
| o: 100 Mbit/s, 20 ms | 0.03 ± 0.05 | 0.10 ± 0.00 | 0.10 ± 0.00 | 0.97 ± 0.05 | 0.10 ± 0.00 | 0.10 ± 0.00 | 0.10 ± 0.00 |
| pd: 100 Mbit/s, 20 ms | 0.00 ± 0.00 | 0.10 ± 0.00 | 0.10 ± 0.00 | 0.55 ± 0.06 | 0.10 ± 0.00 | 0.10 ± 0.00 | 0.12 ± 0.04 |
| xs: 100 Mbit/s, 20 ms | 0.38 ± 0.12 | 0.30 ± 0.00 | 0.30 ± 0.00 | 16 ± 0 | 0.10 ± 0.00 | 0.20 ± 0.00 | 0.80 ± 0.24 |
| xl: 100/50 Mbit/s every 5 s, 40 ms | 4.3 ± 5.8 | 0.45 ± 0.06 | 0.43 ± 0.05 | 33 ± 1 | 0.20 ± 0.00 | 0.30 ± 0.00 | 16 ± 3 |
| xm: 300/100 Mbit/s every 3 s, 20 ms | 0.08 ± 0.17 | 0.40 ± 0.00 | 0.37 ± 0.05 | 14 ± 1 | 0.10 ± 0.00 | 0.12 ± 0.04 | 2.7 ± 0.9 |
| sb: 50 Mbit/s, 600 ms | 55 ± 53 | 101 ± 3 | 110 ± 0 | 67 ± 1 | 253 ± 6 | 283 ± 1 | 494 ± 3 |
| sc: 20 Mbit/s, 600 ms | 117 ± 94 | 0.57 ± 0.05 | 0.20 ± 0.18 | 0.40 ± 0.33 | 0.00 ± 0.00 | 0.50 ± 0.00 | 179 ± 31 |


## One flow alone: how many packets it loses by sending too fast

Packets dropped because the buffer was full or the policer was out of tokens, in percent of all data packets of the flow. The random loss of a link is not counted: no stack can avoid it. Less is better. Same runs as graph 1. Large dot: mean of the runs. Bar: 95% confidence interval of the mean. Small dots: the single runs. Number: the mean.

![One flow alone: how many packets it loses by sending too fast](graphs/3-alone-loss.svg)

| Link | QOTP | TCP CUBIC | TCP Reno | TCP BBR | quic-go (Reno) | quinn (CUBIC) | quiche (CUBIC) |
|---|---|---|---|---|---|---|---|
| c: 10 Mbit/s, 20 ms | 0.70 ± 0.02 | 0.24 ± 0.00 | 0.44 ± 0.03 | 1.4 ± 0.0 | 0.53 ± 0.03 | 0.31 ± 0.01 | 2.6 ± 0.1 |
| i: 50 Mbit/s, 20 ms | 0.29 ± 0.01 | 0.01 ± 0.00 | 0.11 ± 0.00 | 0.25 ± 0.04 | 0.14 ± 0.01 | 0.16 ± 0.01 | 0.82 ± 0.08 |
| a: 100 Mbit/s, 20 ms | 0.20 ± 0.01 | 0.01 ± 0.00 | 0.09 ± 0.00 | 0.15 ± 0.04 | 0.10 ± 0.01 | 0.14 ± 0.00 | 1.1 ± 0.3 |
| b: 100 Mbit/s, 100 ms | 1.0 ± 0.1 | 0.06 ± 0.02 | 0.32 ± 0.04 | 15 ± 6 | 0.54 ± 0.11 | 0.76 ± 0.01 | 1.4 ± 0.2 |
| h: 20 Mbit/s, 200 ms | 2.6 ± 0.0 | 0.10 ± 0.00 | 0.96 ± 0.01 | 1.1 ± 0.2 | 1.3 ± 0.7 | 1.6 ± 0.0 | 4.3 ± 0.2 |
| g: 100 Mbit/s, 20 ms | 0.26 ± 0.00 | 0.02 ± 0.00 | 0.24 ± 0.00 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.35 ± 0.00 | 1.1 ± 0.2 |
| fq: 100 Mbit/s, 20 ms | 0.18 ± 0.01 | 0.02 ± 0.00 | 0.03 ± 0.00 | 1.1 ± 0.1 | 0.10 ± 0.00 | 0.12 ± 0.00 | 0.65 ± 0.10 |
| fa: 100 Mbit/s, 20 ms | 0.18 ± 0.01 | 0.02 ± 0.00 | 0.02 ± 0.00 | 2.7 ± 0.0 | 0.11 ± 0.00 | 0.09 ± 0.01 | 0.26 ± 0.03 |
| f: 100 Mbit/s, 20 ms | 0.12 ± 0.01 | 0.02 ± 0.01 | 0.03 ± 0.01 | 3.5 ± 0.1 | 0.10 ± 0.01 | 0.06 ± 0.01 | 0.26 ± 0.02 |
| ff: 50 Mbit/s, 100 ms | 0.45 ± 0.01 | 0.03 ± 0.02 | 0.03 ± 0.00 | 3.9 ± 0.1 | 0.35 ± 0.04 | 0.35 ± 0.01 | 0.34 ± 0.06 |
| lb: 1 Mbit/s, 50 ms | 2.1 ± 0.1 | 1.6 ± 0.2 | 1.7 ± 0.1 | 0.80 ± 0.04 | 3.9 ± 0.1 | 1.6 ± 0.1 | 3.2 ± 0.3 |
| xb: 100 Mbit/s, 20 ms | 0.28 ± 0.06 | 0.09 ± 0.09 | 0.25 ± 0.16 | 5.9 ± 0.5 | 0.00 ± 0.00 | 0.27 ± 0.04 | 0.88 ± 0.24 |
| oa: 100 Mbit/s, 20 ms | 0.35 ± 0.01 | 0.14 ± 0.03 | 0.10 ± 0.01 | 7.5 ± 0.2 | 0.28 ± 0.01 | 0.27 ± 0.02 | 0.70 ± 0.19 |
| od: 100 Mbit/s, 100 ms | 1.3 ± 0.1 | 0.48 ± 0.08 | 0.46 ± 0.10 | 7.2 ± 1.2 | 0.70 ± 0.03 | 1.1 ± 0.0 | 1.3 ± 0.3 |
| e: 100 Mbit/s, 20 ms | 0.10 ± 0.08 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.15 ± 0.08 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.15 ± 0.08 |
| pc: 100 Mbit/s, 20 ms | 0.09 ± 0.11 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.16 ± 0.05 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.02 ± 0.06 |
| o: 100 Mbit/s, 20 ms | 0.23 ± 0.09 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.15 ± 0.05 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.00 ± 0.00 |
| pd: 100 Mbit/s, 20 ms | 0.18 ± 0.08 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.08 ± 0.05 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.00 ± 0.00 |
| xs: 100 Mbit/s, 20 ms | 0.11 ± 0.13 | 0.00 ± 0.00 | 0.00 ± 0.00 | 4.5 ± 0.2 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.03 ± 0.04 |
| xl: 100/50 Mbit/s every 5 s, 40 ms | 0.62 ± 0.11 | 0.51 ± 0.69 | 0.77 ± 0.90 | 4.8 ± 0.5 | 0.19 ± 0.32 | 1.1 ± 1.2 | 0.50 ± 0.17 |
| xm: 300/100 Mbit/s every 3 s, 20 ms | 0.18 ± 0.25 | 0.22 ± 0.57 | 0.23 ± 0.58 | 4.8 ± 0.2 | 0.01 ± 0.04 | 0.34 ± 0.88 | 0.39 ± 0.33 |
| sb: 50 Mbit/s, 600 ms | 3.4 ± 0.1 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.08 ± 0.07 | 24 ± 0 | 4.3 ± 0.1 |
| sc: 20 Mbit/s, 600 ms | 3.2 ± 2.6 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.34 ± 0.32 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.28 ± 0.23 |


## Two flows at once: overview

Share of the link, in percent, of the flow named above a table next to one flow of the stack in the column: mean ± half of the 95% confidence interval. Both start together. 50 is fair; blue: it gets more than the other flow, red: less. The second table is the yardstick: what TCP CUBIC gets in the same place. Graph 5 has the single runs.

![Two flows at once: overview](graphs/4-pairs-overview.svg)


Share of QOTP, %, next to:

| Link | QOTP | TCP CUBIC | TCP Reno | TCP BBR | quic-go (Reno) | quinn (CUBIC) | quiche (CUBIC) |
|---|---|---|---|---|---|---|---|
| c: 10 Mbit/s, 20 ms, buffer 30 kB | 51 ± 1 | 49 ± 1 | 44 ± 2 | 20 ± 0 | 41 ± 1 | 48 ± 2 | 39 ± 1 |
| i: 50 Mbit/s, 20 ms, buffer 125 kB | 50 ± 3 | 43 ± 3 | 42 ± 2 | 10 ± 0 | 39 ± 1 | 50 ± 3 | 29 ± 4 |
| a: 100 Mbit/s, 20 ms, buffer 250 kB | 47 ± 5 | 53 ± 3 | 46 ± 6 | 9.4 ± 0.3 | 43 ± 2 | 53 ± 4 | 19 ± 4 |
| b: 100 Mbit/s, 100 ms, buffer 1.25 MB | 50 ± 6 | 59 ± 3 | 56 ± 3 | 17 ± 1 | 50 ± 5 | 49 ± 1 | 5.8 ± 0.2 |
| h: 20 Mbit/s, 200 ms, buffer 500 kB | 51 ± 6 | 45 ± 5 | 49 ± 1 | 22 ± 3 | 44 ± 3 | 44 ± 4 | 6.5 ± 1.6 |
| g: 100 Mbit/s, 20 ms, deep buffer 1 MB | 48 ± 11 | 59 ± 4 | 47 ± 7 | 84 ± 5 | 64 ± 4 | 44 ± 5 | 7.0 ± 1.0 |
| fq: 100 Mbit/s, 20 ms, small buffer 96 kB | 52 ± 3 | 54 ± 2 | 52 ± 2 | 8.6 ± 0.5 | 54 ± 2 | 51 ± 4 | 19 ± 2 |
| fa: 100 Mbit/s, 20 ms, small buffer 60 kB | 50 ± 3 | 51 ± 2 | 51 ± 4 | 11 ± 0 | 48 ± 2 | 52 ± 3 | 24 ± 2 |
| f: 100 Mbit/s, 20 ms, tiny buffer 30 kB | 52 ± 4 | 50 ± 2 | 53 ± 3 | 19 ± 1 | 50 ± 3 | 51 ± 1 | 43 ± 3 |
| ff: 50 Mbit/s, 100 ms, tiny buffer 30 kB | 51 ± 9 | 58 ± 8 | 70 ± 4 | 17 ± 1 | 42 ± 5 | 53 ± 5 | 56 ± 14 |
| lb: 1 Mbit/s, 50 ms, buffer 15 kB | 52 ± 12 | 72 ± 4 | 70 ± 2 | 16 ± 3 | 46 ± 5 | 59 ± 4 | 45 ± 5 |
| xb: 100 Mbit/s, 20 ms, delay varies by up to 20 ms | 54 ± 12 | 54 ± 4 | 42 ± 4 | 1.1 ± 0.4 | 80 ± 3 | 50 ± 6 | 16 ± 4 |
| oa: 100 Mbit/s, 20 ms, policer, bucket 125 kB | 50 ± 4 | 59 ± 2 | 65 ± 2 | 50 ± 3 | 56 ± 2 | 46 ± 3 | 50 ± 2 |
| od: 100 Mbit/s, 100 ms, policer, bucket 625 kB | 48 ± 9 | 55 ± 8 | 75 ± 2 | 25 ± 5 | 76 ± 6 | 48 ± 5 | 51 ± 11 |

Share of TCP CUBIC, %, next to:

| Link | QOTP | TCP CUBIC | TCP Reno | TCP BBR | quic-go (Reno) | quinn (CUBIC) | quiche (CUBIC) |
|---|---|---|---|---|---|---|---|
| c: 10 Mbit/s, 20 ms, buffer 30 kB | 51 ± 1 | 51 ± 4 | 48 ± 1 | 11 ± 1 | 38 ± 1 | 49 ± 1 | 25 ± 1 |
| i: 50 Mbit/s, 20 ms, buffer 125 kB | 57 ± 3 | 48 ± 3 | 50 ± 3 | 11 ± 1 | 46 ± 3 | 59 ± 1 | 35 ± 4 |
| a: 100 Mbit/s, 20 ms, buffer 250 kB | 47 ± 3 | 52 ± 13 | 48 ± 6 | 9.1 ± 0.2 | 50 ± 2 | 68 ± 2 | 9.6 ± 1.0 |
| b: 100 Mbit/s, 100 ms, buffer 1.25 MB | 41 ± 3 | 51 ± 3 | 81 ± 1 | 3.4 ± 5.4 | 61 ± 0 | 53 ± 6 | 9.2 ± 0.5 |
| h: 20 Mbit/s, 200 ms, buffer 500 kB | 55 ± 5 | 50 ± 3 | 82 ± 4 | 28 ± 4 | 71 ± 4 | 55 ± 0 | 10 ± 2 |
| g: 100 Mbit/s, 20 ms, deep buffer 1 MB | 41 ± 4 | 48 ± 5 | 61 ± 4 | 53 ± 1 | 65 ± 4 | 44 ± 5 | 2.5 ± 0.7 |
| fq: 100 Mbit/s, 20 ms, small buffer 96 kB | 46 ± 2 | 50 ± 5 | 45 ± 4 | 7.2 ± 0.2 | 43 ± 4 | 64 ± 4 | 21 ± 3 |
| fa: 100 Mbit/s, 20 ms, small buffer 60 kB | 49 ± 2 | 51 ± 6 | 48 ± 6 | 4.3 ± 0.2 | 44 ± 2 | 65 ± 2 | 27 ± 2 |
| f: 100 Mbit/s, 20 ms, tiny buffer 30 kB | 50 ± 2 | 48 ± 4 | 47 ± 2 | 3.2 ± 0.1 | 44 ± 2 | 66 ± 2 | 47 ± 4 |
| ff: 50 Mbit/s, 100 ms, tiny buffer 30 kB | 42 ± 8 | 47 ± 10 | 65 ± 2 | 1.7 ± 0.1 | 54 ± 7 | 57 ± 5 | 43 ± 7 |
| lb: 1 Mbit/s, 50 ms, buffer 15 kB | 28 ± 4 | 51 ± 4 | 57 ± 3 | 15 ± 1 | 41 ± 2 | 47 ± 3 | 32 ± 3 |
| xb: 100 Mbit/s, 20 ms, delay varies by up to 20 ms | 46 ± 4 | 49 ± 4 | 53 ± 3 | 0.90 ± 0.07 | 63 ± 1 | 40 ± 4 | 30 ± 5 |
| oa: 100 Mbit/s, 20 ms, policer, bucket 125 kB | 41 ± 2 | 52 ± 6 | 47 ± 3 | 1.4 ± 0.1 | 45 ± 4 | 65 ± 7 | 47 ± 6 |
| od: 100 Mbit/s, 100 ms, policer, bucket 625 kB | 45 ± 8 | 40 ± 22 | 57 ± 19 | 0.89 ± 0.15 | 56 ± 5 | 50 ± 7 | 41 ± 12 |


## Two flows at once: what QOTP and TCP CUBIC get next to each stack

Two flows start together and upload over the same link. A row is the other flow, a dot the share of the link that QOTP (blue) or TCP CUBIC (orange) gets next to it. TCP CUBIC is the yardstick: what today's standard TCP gets in the same place. Left of the middle the other flow gets more. The row of a stack itself is two flows of the same kind. Large dot: mean of the runs. Bar: 95% confidence interval of the mean. Small dots: the single runs. Number: the mean. The number is QOTP's.

![Two flows at once: what QOTP and TCP CUBIC get next to each stack](graphs/5-pairs.svg)


Share of QOTP, %, next to:

| Link | QOTP | TCP CUBIC | TCP Reno | TCP BBR | quic-go (Reno) | quinn (CUBIC) | quiche (CUBIC) |
|---|---|---|---|---|---|---|---|
| c: 10 Mbit/s, 20 ms | 51 ± 1 | 49 ± 1 | 44 ± 2 | 20 ± 0 | 41 ± 1 | 48 ± 2 | 39 ± 1 |
| i: 50 Mbit/s, 20 ms | 50 ± 3 | 43 ± 3 | 42 ± 2 | 10 ± 0 | 39 ± 1 | 50 ± 3 | 29 ± 4 |
| a: 100 Mbit/s, 20 ms | 47 ± 5 | 53 ± 3 | 46 ± 6 | 9.4 ± 0.3 | 43 ± 2 | 53 ± 4 | 19 ± 4 |
| b: 100 Mbit/s, 100 ms | 50 ± 6 | 59 ± 3 | 56 ± 3 | 17 ± 1 | 50 ± 5 | 49 ± 1 | 5.8 ± 0.2 |
| h: 20 Mbit/s, 200 ms | 51 ± 6 | 45 ± 5 | 49 ± 1 | 22 ± 3 | 44 ± 3 | 44 ± 4 | 6.5 ± 1.6 |
| g: 100 Mbit/s, 20 ms | 48 ± 11 | 59 ± 4 | 47 ± 7 | 84 ± 5 | 64 ± 4 | 44 ± 5 | 7.0 ± 1.0 |
| fq: 100 Mbit/s, 20 ms | 52 ± 3 | 54 ± 2 | 52 ± 2 | 8.6 ± 0.5 | 54 ± 2 | 51 ± 4 | 19 ± 2 |
| fa: 100 Mbit/s, 20 ms | 50 ± 3 | 51 ± 2 | 51 ± 4 | 11 ± 0 | 48 ± 2 | 52 ± 3 | 24 ± 2 |
| f: 100 Mbit/s, 20 ms | 52 ± 4 | 50 ± 2 | 53 ± 3 | 19 ± 1 | 50 ± 3 | 51 ± 1 | 43 ± 3 |
| ff: 50 Mbit/s, 100 ms | 51 ± 9 | 58 ± 8 | 70 ± 4 | 17 ± 1 | 42 ± 5 | 53 ± 5 | 56 ± 14 |
| lb: 1 Mbit/s, 50 ms | 52 ± 12 | 72 ± 4 | 70 ± 2 | 16 ± 3 | 46 ± 5 | 59 ± 4 | 45 ± 5 |
| xb: 100 Mbit/s, 20 ms | 54 ± 12 | 54 ± 4 | 42 ± 4 | 1.1 ± 0.4 | 80 ± 3 | 50 ± 6 | 16 ± 4 |
| oa: 100 Mbit/s, 20 ms | 50 ± 4 | 59 ± 2 | 65 ± 2 | 50 ± 3 | 56 ± 2 | 46 ± 3 | 50 ± 2 |
| od: 100 Mbit/s, 100 ms | 48 ± 9 | 55 ± 8 | 75 ± 2 | 25 ± 5 | 76 ± 6 | 48 ± 5 | 51 ± 11 |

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
| c: 10 Mbit/s, 20 ms | 36 ± 2 | 21 ± 1 | 43 ± 2 |
| i: 50 Mbit/s, 20 ms | 24 ± 2 | 38 ± 1 | 38 ± 2 |
| a: 100 Mbit/s, 20 ms | 28 ± 1 | 33 ± 3 | 40 ± 3 |
| b: 100 Mbit/s, 100 ms | 31 ± 10 | 45 ± 3 | 24 ± 8 |
| h: 20 Mbit/s, 200 ms | 24 ± 4 | 56 ± 4 | 19 ± 2 |
| g: 100 Mbit/s, 20 ms | 41 ± 2 | 33 ± 4 | 26 ± 2 |
| fq: 100 Mbit/s, 20 ms | 28 ± 1 | 34 ± 2 | 38 ± 2 |
| fa: 100 Mbit/s, 20 ms | 29 ± 1 | 31 ± 1 | 40 ± 1 |
| f: 100 Mbit/s, 20 ms | 34 ± 2 | 31 ± 1 | 35 ± 1 |
| ff: 50 Mbit/s, 100 ms | 38 ± 2 | 31 ± 6 | 31 ± 4 |
| lb: 1 Mbit/s, 50 ms | 31 ± 7 | 26 ± 3 | 43 ± 6 |
| xb: 100 Mbit/s, 20 ms | 41 ± 7 | 40 ± 5 | 19 ± 2 |
| oa: 100 Mbit/s, 20 ms | 25 ± 4 | 32 ± 1 | 43 ± 2 |
| od: 100 Mbit/s, 100 ms | 48 ± 17 | 31 ± 9 | 21 ± 9 |


## Three flows at once, over time: QOTP, TCP CUBIC and quic-go

The same runs as the graph before. All flows start at second 0. Line: mean rate of the runs in Mbit/s, over 2 seconds each. Band: 95% confidence interval of the mean. Lines that come together show that the flows find a fair share; a wide band shows that the runs differ.

![Three flows at once, over time: QOTP, TCP CUBIC and quic-go](graphs/7-three-flows-quic-go-over-time.svg)

## Three flows at once: QOTP, TCP CUBIC and quinn

All start together and upload over the same link. Share: what a flow delivered, in percent of what all of them delivered. The same share for all is fair. Large dot: mean of the runs. Bar: 95% confidence interval of the mean. Small dots: the single runs. Number: the mean.

![Three flows at once: QOTP, TCP CUBIC and quinn](graphs/8-three-flows-quinn.svg)

| Link | QOTP | TCP CUBIC | quinn (CUBIC) |
|---|---|---|---|
| c: 10 Mbit/s, 20 ms | 38 ± 1 | 27 ± 2 | 35 ± 1 |
| i: 50 Mbit/s, 20 ms | 26 ± 2 | 44 ± 2 | 29 ± 1 |
| a: 100 Mbit/s, 20 ms | 33 ± 3 | 39 ± 5 | 27 ± 2 |
| b: 100 Mbit/s, 100 ms | 29 ± 3 | 37 ± 3 | 34 ± 3 |
| h: 20 Mbit/s, 200 ms | 25 ± 4 | 40 ± 5 | 36 ± 5 |
| g: 100 Mbit/s, 20 ms | 29 ± 4 | 33 ± 3 | 38 ± 3 |
| fq: 100 Mbit/s, 20 ms | 33 ± 1 | 36 ± 1 | 30 ± 1 |
| fa: 100 Mbit/s, 20 ms | 32 ± 2 | 36 ± 2 | 32 ± 2 |
| f: 100 Mbit/s, 20 ms | 35 ± 2 | 35 ± 2 | 30 ± 3 |
| ff: 50 Mbit/s, 100 ms | 40 ± 2 | 32 ± 6 | 29 ± 5 |
| lb: 1 Mbit/s, 50 ms | 33 ± 3 | 30 ± 2 | 36 ± 4 |
| xb: 100 Mbit/s, 20 ms | 28 ± 5 | 32 ± 6 | 40 ± 4 |
| oa: 100 Mbit/s, 20 ms | 34 ± 2 | 30 ± 1 | 36 ± 2 |
| od: 100 Mbit/s, 100 ms | 52 ± 17 | 26 ± 9 | 22 ± 9 |


## Three flows at once, over time: QOTP, TCP CUBIC and quinn

The same runs as the graph before. All flows start at second 0. Line: mean rate of the runs in Mbit/s, over 2 seconds each. Band: 95% confidence interval of the mean. Lines that come together show that the flows find a fair share; a wide band shows that the runs differ.

![Three flows at once, over time: QOTP, TCP CUBIC and quinn](graphs/9-three-flows-quinn-over-time.svg)

## All seven stacks at once

All start together and upload over the same link. Share: what a flow delivered, in percent of what all of them delivered. The same share for all is fair. Large dot: mean of the runs. Bar: 95% confidence interval of the mean. Small dots: the single runs. Number: the mean.

![All seven stacks at once](graphs/10-all-seven.svg)

| Link | QOTP | TCP CUBIC | TCP Reno | TCP BBR | quic-go (Reno) | quinn (CUBIC) | quiche (CUBIC) |
|---|---|---|---|---|---|---|---|
| c: 10 Mbit/s, 20 ms | 3.9 ± 0.5 | 5.5 ± 0.4 | 6.5 ± 0.4 | 53 ± 2 | 11 ± 1 | 8.9 ± 0.5 | 11 ± 1 |
| i: 50 Mbit/s, 20 ms | 5.7 ± 0.4 | 5.1 ± 0.3 | 5.7 ± 0.2 | 60 ± 1 | 9.2 ± 0.3 | 6.5 ± 0.1 | 7.6 ± 0.3 |
| a: 100 Mbit/s, 20 ms | 4.1 ± 0.4 | 4.3 ± 0.2 | 4.4 ± 0.2 | 69 ± 1 | 6.6 ± 0.2 | 4.5 ± 0.2 | 6.9 ± 0.5 |
| b: 100 Mbit/s, 100 ms | 3.5 ± 2.3 | 1.3 ± 0.4 | 1.5 ± 0.2 | 71 ± 10 | 1.7 ± 0.1 | 1.5 ± 0.7 | 19 ± 9 |
| h: 20 Mbit/s, 200 ms | 2.2 ± 0.3 | 3.3 ± 0.5 | 2.0 ± 0.4 | 68 ± 3 | 2.9 ± 0.3 | 3.0 ± 0.5 | 18 ± 3 |
| g: 100 Mbit/s, 20 ms | 3.7 ± 1.5 | 4.4 ± 0.8 | 4.4 ± 0.9 | 37 ± 3 | 5.3 ± 1.1 | 3.7 ± 1.0 | 41 ± 2 |
| fq: 100 Mbit/s, 20 ms | 6.1 ± 0.2 | 3.6 ± 0.2 | 3.8 ± 0.2 | 70 ± 1 | 6.2 ± 0.2 | 4.5 ± 0.1 | 5.7 ± 0.1 |
| fa: 100 Mbit/s, 20 ms | 9.1 ± 0.1 | 2.7 ± 0.1 | 3.0 ± 0.1 | 72 ± 0 | 4.8 ± 0.1 | 3.7 ± 0.1 | 4.5 ± 0.1 |
| f: 100 Mbit/s, 20 ms | 20 ± 6 | 2.0 ± 0.3 | 2.2 ± 0.3 | 67 ± 4 | 3.1 ± 0.5 | 2.5 ± 0.3 | 3.3 ± 0.5 |
| ff: 50 Mbit/s, 100 ms | 16 ± 1 | 0.75 ± 0.09 | 0.81 ± 0.06 | 78 ± 1 | 1.3 ± 0.1 | 1.00 ± 0.06 | 1.2 ± 0.1 |
| lb: 1 Mbit/s, 50 ms | 12 ± 6 | 8.7 ± 2.1 | 8.5 ± 2.0 | 26 ± 11 | 14 ± 2 | 12 ± 2 | 18 ± 2 |
| xb: 100 Mbit/s, 20 ms | 0.39 ± 0.17 | 0.77 ± 0.07 | 0.87 ± 0.11 | 95 ± 1 | 1.1 ± 0.1 | 0.85 ± 0.08 | 0.98 ± 0.09 |
| oa: 100 Mbit/s, 20 ms | 46 ± 2 | 1.3 ± 0.2 | 1.4 ± 0.1 | 46 ± 3 | 1.6 ± 0.1 | 1.4 ± 0.1 | 2.2 ± 0.2 |
| od: 100 Mbit/s, 100 ms | 25 ± 11 | 0.41 ± 0.10 | 0.34 ± 0.12 | 73 ± 11 | 0.47 ± 0.09 | 0.36 ± 0.04 | 0.53 ± 0.10 |

