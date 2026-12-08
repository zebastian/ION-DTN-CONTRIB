# linkimpair - NFQUEUE link impairment for ION-DTN benchmarks

A benchmark run over loopback measures a link with no delay and no loss, which
is the one case a convergence layer never has to cope with: nothing is ever
retransmitted, congestion control never engages, and an unreliable service
looks exactly as good as a reliable one.  `linkimpair` puts the delay and the
loss back.

It takes packets that iptables has handed to an NFQUEUE, sends each one at a
rate, holds it for a one-way delay, and drops a configurable share of them:

```
linkimpair [-q queue] [-p port] [-d delay_ms] [-j jitter_ms] [-l loss_pct]
           [-g good_ms:bad_ms[:bad_loss_pct]] [-L sigma]
           [-r rate[:fade_rate]] [-Q packets] [-c to|from] [-s seed]
           [-S seconds] [-v]
```

The delay is **one-way**.  The usual rule pair queues both directions of a
link, so a `-d 25` gives a round-trip time of 50 ms.  Packets are released in
arrival order, per direction, so `-j` spreads arrival times without
reordering them: a single path can't reorder.

### Fades

A space link doesn't lose packets one by one, at random.  Its coding hands up
whole frames or none, and a margin a fraction of a dB too thin loses all of
them; what thins it lasts a time of its own, whatever the packet rate:
milliseconds of turbulence on a laser link, a third of a second of
ionospheric scintillation, seconds of a tumbling CubeSat, minutes of rain at
Ka band.  `-g good_ms:bad_ms[:bad_loss_pct]` models that as a channel that
switches between a good state and a bad one, staying in each for an
exponentially distributed time of that mean; a packet takes the loss of the
state it is sent in: `-l` in the good one, `bad_loss_pct` (100 by default) in
the bad one.  So `-l 0.001 -g 400:60` loses 0.001% of the packets and,
besides, everything in fades of 60 ms every 460 ms on average, 13% of the
time.

Measured fades are not exponential: there are many short ones and a few far
longer.  `-L sigma` makes the fades' lengths lognormal, of the same mean,
with sigma the standard deviation of their logarithm.  The scintillation
fades [Seo et al. 2009](https://web.stanford.edu/group/scpnt/gpslab/pubs/papers/Seo_RadioScience_2009.pdf)
measured, of median 0.29 s and 95th percentile 0.88 s, are
`-L 0.67` with a mean of 0.36 s: sigma is ln(0.88 / 0.29) / 1.645, the mean
0.29 exp(sigma^2 / 2).  No exponential length matches both, as its 95th
percentile is always 4.3 times its median.  The time between fades stays
exponential.

The fades depend on the seed and the time since linkimpair started only, not
on the traffic: every convergence layer run with the same seed meets the same
fades at the same times, which loss drawn per packet can't give - there, a
layer sending smaller packets would meet shorter fades.  `-S seconds` prints
what a seed gives, without a queue or root (`-v` lists each fade):

```
$ ./linkimpair -S 3600 -g 400:60 -s 3
linkimpair: link: 7861 fades in 3600.0 s, 59.4 ms long and 398.6 ms apart on average, 12.96% of the time (13.04% expected)
```

### Rate

`-r rate` sends each packet at that rate, in bit/s, `k`, `m` or `g` for
thousands, millions or billions, `64kbit` as tc writes it as well.  A packet
waits in a queue until those before it are sent, and a queue full of `-Q`
packets (1000 by default, as netem's) drops the next.

`-r rate:fade_rate` sends at `fade_rate` in the fades.  A link with adaptive
coding and modulation (DVB-S2, CCSDS 131.2) answers a fade by stepping down
to a coding that still closes, at a lower rate, rather than going dark: with
`bad_loss_pct` 0, `-g 40000:4000:0 -r 20m:5m` is a 20 Mbit/s link that drops
to 5 for 4 s fades.  A packet takes the rate of when its turn comes, not of
when it was queued, so the queue drains at the full rate as soon as a fade
ends.  netem can't give that: it times each packet as it queues it, and a
rate changed with tc reaches the packets queued after the change only.

### Each direction its own

`-d`, `-j`, `-l`, `-g`, `-L`, `-r` and `-Q` take a value for each direction as
`UP/DOWN`:
`-p port` makes packets to that port go up, and the others down.  An
uplink that loses more than the downlink, with fades on the downlink only, is
`-p 4556 -l 1/0.01 -g 0/400:60`.  To read the ports and lengths, `-p` and
`-r` have the kernel copy each packet's first 64 bytes, and it computes the
checksums of loopback packets in software for that, which costs some
throughput; without them linkimpair sees the metadata alone.

### Both directions at once

A fade of pointing, of a tumbling spacecraft, a handover or a receiver's
reacquisition takes both directions of a link at once.  `-c to|from` gives
both one channel, at one end of the link: the end `-p`'s port is on (`to`),
or the other (`from`).  `-g` and `-L` must be alike both ways.  A packet going
towards that end meets a fade as it arrives there, one delay after it was
sent; one coming from it, as it is sent.

Which end matters.  With the fade at the data's sender, the sender hears
nothing from the moment the fade begins, though what it sent before is still
arriving, and the acknowledgements of that are lost on their way back: it may
resend what got through.  At the data's receiver, the acknowledgements a fade
takes would have acknowledged little, as the data was lost in the same fade.

### Seeds

`-l` given as one whole percent, without `-g`, is drawn from `random()` as it
always was, so a seed drops the same packets it did before (`make check`
holds it to that).  Everything else draws from streams of its own, one per
direction and use, so that changing one leaves the others' draws alone.

It is modelled on `owlt_delay.c` from the ION-DTN simulator, which delays per
destination to model one-way light time.  This one impairs whatever the queue
is fed and adds loss, for benchmarking rather than simulation.

## Building

```
./install-deps.sh     # libnetfilter-queue-dev (Debian/Ubuntu)
make
make check            # needs unshare and iptables, but no root
```

`make check` (`selftest.py`) runs itself as root of new user and network
namespaces and sends numbered datagrams through linkimpair: a whole percent
drops the packets `random()` picks, each direction gets its own delay and
loss, fades come as long as asked for, packets leave at the rate, lower in
the fades, and one fade takes both directions where it is.

## Using it

Root is needed for both the iptables rules and the queue itself:

```
sudo ./impair-link start 4656       # queue UDP port 4656 (both directions)
sudo ./linkimpair -d 25 -l 2 -v     # 50 ms RTT, 2% loss, until Ctrl-C
sudo ./impair-link stop 4656
```

While the rules are installed, that port's traffic goes nowhere unless
`linkimpair` is bound to the queue.  That is deliberate: a benchmark that lost
its daemon should stall visibly rather than quietly report unimpaired numbers.
`impair-link stop` always removes the rules.

`bench-tcpv4-impaired` (in `CLA/tcpv4/bench`) drives all of this for you: it
installs its own rules - for a TCP port, where `impair-link` handles UDP -
runs the daemon, sweeps `BENCH_DELAYS`, and tears everything down on every
exit path.  `bench-quic-impaired` (in `CLA/quic/bench`) does the same for
the QUIC CLA's UDP port with `impair-link` itself.  Both run as root in
private user and network namespaces, so that they need no privilege on the
host.  `misc/linkbench` compares tcpv4cla, quiccla and qbcla over links that
fade, with linkimpair at ingress behind netem's rate and queue.

## Caveats

- Delay is applied per packet, in arrival order per direction; head-of-line
  blocking of a jittered packet is therefore possible by design.
- A fade decides a packet's fate when its last bit is sent: one that begins
  or ends while the packet is being sent doesn't catch it.  The rate counts
  the IP packet, not a link layer's framing.
- The kernel's queue is finite (65535 packets), and holds what waits in `-Q`
  as well as what is in flight.  A delay-bandwidth product larger than that
  overflows it, and the kernel drops the excess - which adds loss you did not
  ask for.  Watch for `ENOBUFS` on stderr.
- Only what the iptables rule matches is impaired; everything else on the host
  is untouched.
