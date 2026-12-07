# linkbench - convergence layers over realistic space links

`bench-links` sends 64 KiB bundles from one ION node to another over tcpv4cla,
quiccla and qbcla, through links modelled on what space links do: each
direction with its own rate, delay and loss, and the data direction fading -
stretches of time in which every packet is lost - as rain, scintillation,
turbulence or a handover would have it.  The CLAs' own benches sweep one
impairment at a time; this one compares them where they will be used.

```sh
make -C misc/linkimpair                 # once: the channel emulator
misc/linkbench/bench-links              # all links, CLAs, controllers, 3 seeds
misc/linkbench/bench-links lunar geo-ka # some links
BENCH_CLAS=qbcl BENCH_CCS=cubic QBCL_OPTS="-W 1000:8388608 -a 8" \
    BENCH_RESULTS=/tmp/a8.csv misc/linkbench/bench-links
```

CLAs built in this tree come first in `PATH`, else the installed ones.  The
script runs each run in private user, PID, network, IPC and mount namespaces,
as root there, so it needs no privilege on the host and touches nothing on
it; `BENCH_JOBS` runs go at once (half the CPUs, at most 12).  All of them -
six links, three CLAs, two controllers, three seeds, 108 runs - take about 11
minutes on 24 cores.  Its header lists the tunables and the columns of the
CSV it writes; it prints the median over the seeds of each link, controller
and CLA.

## The links

| link | one-way delay | data / return rate | loss outside fades, data / return | fades of the data direction |
|---|---|---|---|---|
| `leo-s` | 5 ms | 2 Mbit/s / 64 kbit/s | 0.01% / 0.1% | 0.1 s, about every 2 s |
| `leo-opt` | 5 ms | 100 Mbit/s / 1 Mbit/s | 0 / 0.01% | 5 ms, about every 45 ms (10% of the time) |
| `geo-ka` | 270 ms | 20 Mbit/s / 2 Mbit/s | 0.001% / 0.001% | 4 s, about every 40 s |
| `geo-scint` | 270 ms | 5 Mbit/s / 512 kbit/s | 0.01% / 0.01% | 0.5 s, about every 5 s |
| `lunar` | 1300 ms | 10 Mbit/s / 256 kbit/s | 0.001% / 0.001% | 3 s, about every 60 s |
| `isl` | 15 ms | 100 Mbit/s / 100 Mbit/s | 0.00001% / 0.00001% | 1 s, about every 20 s |

Rates are scaled to what a loopback carries one packet at a time; the
behaviour the links are drawn from is:

- **`leo-s`**, a CubeSat's S-band downlink and narrow uplink.  Telecommand
  links are designed to a frame rejection of 1 in 10^3 at threshold
  ([CCSDS 230.1-G-3 §11.2](https://ccsds.org/Pubs/230x1g3e1.pdf)), telemetry
  links to a frame error rate of 10^-5 to 10^-7, by each mission's choice,
  hence the uplink's ten times the downlink's loss.  A LEO pass sweeps the
  ionospheric pierce point at some 5 km/s, so scintillation decorrelates
  within 0.05 to 0.1 s, against 0.2 to 1 s for GEO geometry (inferred from
  [ITU-R P.531-14](https://www.itu.int/dms_pubrec/itu-r/rec/p/R-REC-P.531-14-201908-S!!PDF-E.pdf)).
- **`leo-opt`**, an optical downlink with no link-layer retransmission and an
  RF uplink.  Turbulence fades for 1 to 10 ms in LEO; TBIRD lost 5 to 15% of
  its 1.5 ms frames before ARQ, averaged over a pass
  ([Schieler et al., ICSOS 2023](https://ntrs.nasa.gov/api/citations/20230014010/downloads/icsos2023-tbird-schieler-paper-v2.pdf)).
- **`geo-ka`**, a GEO relay at Ka band in rain.  Most rain fades by count last
  seconds, while most outage time is in fades of minutes
  ([ITU-R P.1623-1](https://www.itu.int/dms_pubrec/itu-r/rec/p/R-REC-P.1623-1-200503-I!!PDF-E.pdf));
  a run lasts under a minute, so it meets the short kind.  Outside a fade,
  FEC leaves little: 10^-5 of the packets here.
- **`geo-scint`**, GEO at L or S band in an equatorial scintillation event:
  deep fades of median 0.29 s (95th percentile 0.88 s), a median 5.3 s apart
  ([Seo et al. 2009](https://web.stanford.edu/group/scpnt/gpslab/pubs/papers/Seo_RadioScience_2009.pdf)).
- **`lunar`**, a ground station and a lunar orbiter: a clean channel, with
  receiver reacquisition after a fade taking 1 to 20 s (Seo et al. 2009) and
  operations outages of about 1% of scheduled time (DSN telemetry
  availability 99.03% in 1981 to 1983,
  [TDA Progress Report](https://ui.adsabs.harvard.edu/abs/1984tdar.nasa..184S/abstract)).
  Operations cause far fewer drop-outs than one a minute; that many are there
  so that a run meets one.
- **`isl`**, an optical link between LEO satellites, near lossless while
  locked, with handovers: Starlink's minimum delay shifts about every 15 s,
  which is put down to handover ([arXiv 2408.15581](https://arxiv.org/html/2408.15581v1)).

No primary source was found for the 1:10 to 1:1000 ratios of data to return
rate that are often quoted, nor for the size of a spacecraft modem's buffer.
The bottleneck queue each way is the link's one-way delay plus 100 ms at its
rate, and 1000 packets at least.

## How a run goes

```
bpdriver -> node 1 -> CLA -> lo: netem (rate, queue) -> linkimpair -> CLA -> node 2 -> bpcounter
```

- **Two nodes.**  The QUIC CLAs dial from the socket of their induct, so a
  node sending to itself would put both directions on one pair of ports.
  Node 2's induct port (4557) tells the data direction (to it) from the
  return direction (from it).
- **The link.**  netem on the loopback serialises each direction at its rate
  behind a finite queue; at ingress, behind it, an NFQUEUE hands every packet
  to `misc/linkimpair`, which delays it and loses it, outside the fades at
  random and in them every one.  The fades come from the seed and the time
  since linkimpair started, so one seed meets every CLA with the same fades,
  give or take the second or so a node takes to start.  linkimpair starts
  before ION, so that the handshakes cross the link too.
- **Fades on the data direction only.**  A real fade takes both directions
  at once, but linkimpair draws each direction's fades on their own; while
  bundles flow the return direction carries only acknowledgements, so a fade
  there alone would be the further from the truth.
- **One packet per datagram,** as a radio link carries them:
  `QUICCLA_GSO=0`, `QBCLA_GSO=0`, and `gso_max_segs 1` on the loopback for
  TCP.  netem would otherwise queue a GSO train as one packet.
- **Windows.**  Every CLA gets `-W 1000:8388608` (quiccla also
  `-M 0:4194304`), enough for the lunar link's 3.3 MB in flight; their
  defaults would measure the window instead of the link.
- **Timing.**  bpdriver sends a 3-octet pilot bundle ahead of the others;
  `first s` is when it arrived, `done s` when the last bundle did, both from
  bpdriver's start, and Mbit/s is the payload over `done s`.  tcpv4cla sets
  its session up as ION starts, the QUIC CLAs theirs when the first bundle
  goes, so their `first s` includes the handshake.  `kB back per MB` is what
  the return direction carried per megabyte delivered.

## Results

Integration at dd30e0a with `QBCLA_GSO`, 24 cores, 12 runs at a time;
Mbit/s as a share of the link's rate, the median of three seeds:

| link | cubic: tcpv4 | cubic: quic | cubic: qbcl | bbr: tcpv4 | bbr: quic | bbr: qbcl |
|---|---|---|---|---|---|---|
| `leo-s` | 89% | 88% | 88% | 89% | 88% | 88% |
| `leo-opt` | 4%, 59% delivered | 10% | 11% | 34% | 20% | 21% |
| `geo-ka` | 61% | 70% | 77% | 61% | 70% | 70% |
| `geo-scint` | 75% | 77% | 79% | 70% | 71% | 70% |
| `lunar` | 40% | 40% | 46% | 34% | 25% | 24% |
| `isl` | 87% | 89% | 89% | 88% | 87% | 86% |

- **Long round trips** favour the QUIC CLAs with cubic: over the GEO and
  lunar links qbcla keeps 77, 79 and 46% of the rate, tcpv4cla 61, 75 and
  40%.
  They also start sooner: the pilot arrives after 1.0 s at GEO and 4.4 s at
  lunar distance over qbcla, 2.5 and 17.6 s over tcpv4cla, whose TCP, TLS
  and session set-up are still crossing the link when the bundles go.
- **With fades and a long round trip, ngtcp2 0.12's bbr does worse than its
  cubic:** at lunar distance quiccla and qbcla keep 25 and 24% of the rate
  with bbr, 40 and 46% with cubic.
- **Short, frequent fades** favour bbr: over the optical downlink tcpv4cla
  keeps 34% with bbr and 4% with cubic, which delivers no more than 59% of
  the bundles by the 90 s deadline; the QUIC CLAs about 20% with bbr and 10%
  with cubic.
- **Clean links** (`leo-s`, `isl`) are a draw.
- **The return direction** carries 26 to 30 kB per megabyte delivered over
  tcpv4cla, 32 to 52 kB over the QUIC CLAs, which acknowledge every second
  packet: on `leo-s` that is 77 to 79% of the 64 kbit/s uplink for
  tcpv4cla, 85 to 90% for qbcla and 89 to 94% for quiccla.  Their `-a`
  acknowledges less often (below).

## Acknowledging less: `-a 8`

The QUIC CLAs acknowledge every second packet that asks for it, as RFC 9000
13.2.2 advises; `-a 8` waits for eight, or for the 25 ms of max_ack_delay.
The same runs with `-a 8` at both ends (`QUIC_OPTS` and `QBCL_OPTS`), against
those above:

| link | kB back per MB: quiccla | qbcla | % of link, cubic: quiccla | qbcla | bbr: quiccla | qbcla |
|---|---|---|---|---|---|---|
| `leo-s` | 34 → 20 | 32 → 18 | 88 → 88% | 88 → 87% | 88 → 87% | 88 → 86% |
| `leo-opt` | 35 → 15 | 34 → 13 | 10 → 10% | 11 → 11% | 20 → 29% | 21 → 52% |
| `geo-ka` | 50 → 13 | 50 → 14 | 70 → 74% | 77 → 76% | 70 → 69% | 70 → 71% |
| `geo-scint` | 35 → 10 | 34 → 9 | 77 → 77% | 79 → 68% | 71 → 67% | 70 → 70% |
| `lunar` | 42 → 13 | 40 → 12 | 40 → 42% | 46 → 48% | 25 → 30% | 24 → 35% |
| `isl` | 34 → 9 | 33 → 8 | 89 → 89% | 89 → 89% | 87 → 87% | 86 → 87% |

- The return direction carries a quarter to a third of what it did, and
  less than over tcpv4cla; on `leo-s`, where max_ack_delay passes before
  eight packets have come in, about half: 34 kbit/s of the 64 where quiccla
  took 59, 31 where qbcla took 56.
- No link keeps less of its rate.  The two that seem to, `geo-scint` with
  qbcla and cubic and with quiccla and bbr, are seed 1 alone, which started a
  little later and met one fade more; the other seeds did as before.
- bbr gains where fades are many or the round trip long: over the optical
  downlink qbcla keeps 52% of the rate where it kept 21%.
