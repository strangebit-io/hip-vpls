# Reproducing HIP-VPLS throughput

[Thesis](vpls.pdf#page=25) · [Results and plots](results.pdf) · [Statistics](summary.csv)

The 100-round threads run averaged **66.37 Mbit/s**, 12.7% above the
**58.9 Mbit/s** reported in §3.2 on page 25. The saved thesis data reproduces
the printed result of **58.9 ± 0.52 Mbit/s** after rounding.

**The original Mininet measurements ran inside an Ubuntu 22.04 virtual
machine. UTM hosted that VM on an Apple M1 MacBook running macOS.** The new
runs used Debian 12 in Docker Desktop on an M1 Mac. The setup differences
prevent attributing the throughput gap to any one cause.

## Live experiment

| Router revision | Rounds | Receiver mean | Two-sided 95% CI | Evidence |
|---|---:|---:|---:|---|
| Main · `9191299` | 100 | 66.37 Mbit/s | 65.49–67.26 Mbit/s | [CSV](threads/rounds.csv) · [Log](threads/mininet.txt) |
| Earlier · `c6ee9c0` | 21 | 69.86 Mbit/s | 66.22–73.50 Mbit/s | [CSV](snapshot/rounds.csv) · [Log](snapshot/mininet.txt) |

The main run used the router code at `9191299` in
`HIP_VPLS_MODE=threads`. The comparison used `c6ee9c0`, the last repository
revision before the saved HIP-VPLS observations entered the thesis project
on 5 February 2025. The thesis does not identify the precise source revision.
That older daemon always uses threads. Both runs used the same current
[Mininet topology](../hipls-mn.py) and Docker image. They ran sequentially.

- **Path.** Four routers ran with the static mesh. One TCP stream ran from h1
  (192.168.1.100) to h2 (192.168.1.101) via r1 and r2. Host MTU was 1,400
  bytes. The topology applied its normal offload settings for threads mode.
  Pings warmed up ARP and HIP before timing. A packet capture verified ESP
  between the two provider addresses, then stopped before iperf.
- **Rekeying.** The harness set `rekey_after_packets` to **10,000,000** on
  all four disposable router copies before starting the daemons. This keeps
  the repository's current 100-packet demonstration threshold out of the
  measurement. The older code predates the current packet-triggered rekey
  logic. All four logs showed zero rekeys and zero errors in both runs.
  The checkout's router settings are unchanged.
- **Measurement.** Each round opened a fresh iperf 2 TCP connection to one
  persistent server. The thesis omits the exact command, duration and endpoint
  used for reporting. We chose `iperf -c 192.168.1.101 -t 10 -y C` and the
  receiver's reported bits/s divided by 1,000,000. Actual intervals can
  exceed 10 seconds while queued data drains. The harness pairs sender and
  receiver reports by port and byte count. All completed rounds are included.
- **Environment.** Docker Desktop provided eight virtual CPUs. The lab ran
  Debian 12.15 arm64, Linux 6.12.76-linuxkit, Python 3.11.2, PyCryptodome
  4.8.0, Mininet 2.3.0, Open vSwitch 3.1.0 and iperf 2.1.8. Docker networking
  was disabled. Mininet warned that it could not set resource limits.
  Measurements share one host and lab per series. The intervals assume
  independent rounds and do not measure variation between installations.

The initial trial with the 100-packet default was stopped and excluded
before starting the new 100-round series. An edit to the launcher interrupted
the CSV export after the main run finished. We extracted the 100 rows from
the saved console output and verified an exact match. The final launcher
exported the earlier revision's series and a separate smoke test automatically.

Consecutive rates were positively correlated in the main run (lag-one
correlation 0.36). As a sensitivity check, a t interval using the ten means
of consecutive, non-overlapping groups of ten rounds spans 64.96–67.79 Mbit/s.
The published mean falls below both intervals. The calculation retains the
lowest round (38.74 Mbit/s) and all other observations.

## What the saved data establishes

The [archive](archive) contains the numeric inputs and Mininet R scripts
from the thesis project's `graphics/` directory at `8ec486c`. The PDF is a
byte-for-byte copy of the supplied `vpls.pdf`. Its SHA-256 digest is
`6b4baa5b7fefa14eee4d996af3412eb1b5b68884b1777e70971e336442b1c55a`.

The two Mininet files each contain **21 observations**, although the text
describes 100 rounds. The files alone cannot establish what happened to
any other measurements. The [original R script](archive/hipvpls/stats.R)
uses `qt(0.95, n - 1) * sd(x) / sqrt(n)`. Used symmetrically around the
sample mean, this gives a central 90% interval. For a two-sided 95% interval
we use `qt(0.975, n - 1)` with the same standard error.

| Saved series | Printed in the thesis | Original calculation | Two-sided 95% interval |
|---|---:|---:|---:|
| [HIP-VPLS, p. 25](archive/hipvpls/throughput.txt) | 58.9 ± 0.52 | 58.871 ± 0.519 | 58.244–59.499 Mbit/s |
| [L3-VPN, p. 29](archive/l3-vpn/throughput.txt) | 19.7 ± 0.06 | 19.710 ± 0.062 | 19.635–19.784 Mbit/s |

The L3 result is a recalculation. Section 3.3 uses a separate hub-and-spoke
system with hop-by-hop encryption and authentication. This repository's
threads mode implements the L2 mesh.

For [Table 3.1](vpls.pdf#page=28), the [three files](archive/throughput) each
contain 50 measurements. The archived speedtest logger divided bit rates by
1,024 and the plotting scripts divided by 1,024 again. We preserved that
scale for comparison with the printed table. It corresponds to Mibit/s.
The means match at the published precision. Two entries differ under ordinary
rounding. The sample download SD is 2.351 (2.4 versus 2.3), and maximum
latency is 5.461 ms (5.5 versus 5.4). The physical Intel N95 testbed was
unavailable.

For [Figures 3.1 and 3.2](vpls.pdf#page=22), the [AES and HMAC files](archive/crypto)
provide means and interval limits for three implementations at ten message
sizes. The report redraws the curves using those summaries. The largest
saved block is 1,456 bytes. There is no 1,500-byte row or raw trial series
to check the exact speedups at that size. The Intel-specific benchmarks
were not rerun on the M1.

## Repeat the analysis

Run from the repository root with Python 3, Matplotlib and SciPy. The
recorded analysis used Python 3.13.2, Matplotlib 3.10.0 and SciPy 1.15.2.

```sh
python3 reproduction/analyze.py
```

This checks the CSVs against the retained console output and regenerates
`summary.csv` and `results.pdf`. The summary records both interval half-widths
and the endpoints of the two-sided 95% interval. To check the original
arithmetic independently with base R, run

```sh
(cd reproduction/archive/hipvpls && Rscript --vanilla stats.R)
(cd reproduction/archive/l3-vpn && Rscript --vanilla stats.R)
```

## Repeat the network measurements

Use the repository's Docker Compose lab. These commands create new output
directories, preserving the recorded runs. The optional snapshot comparison
needs the older commit in the local Git history.

```sh
docker compose build mininet
mkdir reproduction/repeat
bash reproduction/run.sh reproduction/repeat/threads 100 10
bash reproduction/run.sh --snapshot reproduction/repeat/snapshot 21 10
python3 reproduction/analyze.py reproduction/repeat
```

The last two numbers are the round count and requested seconds per round.
The [runner](run.sh) starts a disposable Compose container for each series.
The [benchmark](benchmark.py) runs in place of the interactive Mininet prompt.
It saves the console output in `mininet.txt` and writes `rounds.csv` only
after all paired reports arrive. The CSV records the UTC start, client
port, common byte count, and each endpoint's interval and rate in bits/s.
