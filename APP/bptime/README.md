# bptime — time sync between ION-DTN neighbors

`bptime` keeps a node's clock in step with its neighbors' over DTN
contacts, from low Earth orbit to Mars. It measures the offset the way NTP
does, with four timestamps per exchange (t1 to t4), but carries the
exchanges in bundles and runs them only over contacts in the contact plan.

**The only configuration is DTN endpoints.** There's no ephemeris, path
or schedule to set (a time source that orbits may be given its orbital
period, see *Frame convention*). Session size comes from the first measured
round trip, and contact windows come from ION's contact plan. A session can
span several contacts with the same neighbor as long as the contact plan
between the two nodes stays unchanged. The orbit's signature in the
round-trip times is estimated from the data itself.

| Program | Role |
|---|---|
| `bptime` | ION application: `serve` (time source), `neighbors` (who's in contact now), `probe` (one session with one neighbor, which may span several contacts; prints JSON), `listen` (the server's beacons, for a clock too far off to ask), `utcdelta` (ION's own clock correction) |
| `bptimed` | Daemon (Python, no packages beyond the standard library): starts a session when a contact opens, fits it, feeds chrony |

## Build

Built as part of ION-DTN-CONTRIB against an installed ION (4.0.0 to 4.2.0):

```sh
./configure --enable-app-bptime      # or --enable-all
make
sudo make install
```

`bptimed` needs Python 3.8 or later, and chrony to steer the clock
(`apt install chrony`, which replaces systemd-timesyncd).

## Setup

On every node, in `bprc`:

```
a endpoint ipn:<node>.123 q     # serves time   (nodes you trust)
a endpoint ipn:<node>.124 q     # syncs its clock
```

```sh
bptime serve ipn:1.123           # time authorities (e.g. ground station)
bptimed ipn:20.124               # nodes whose clock should follow
```

chrony.conf on the syncing node:

```
refclock SOCK /run/chrony.bptime.sock refid DTN poll 11 filter 1 stratum 2
makestep 1 3
```

- `poll 11` lets chrony accept samples up to 4096 s old. Long sessions over
  several contacts report the offset at their last exchange instead of the
  centroid when the centroid would be too old.
- `filter 1` makes one sample per poll interval enough on older chrony
  releases, which ignored refclock samples until they had several; bptimed
  sends one per session.
- `stratum 2`: by default a refclock is stratum 0, and chrony would announce
  itself as stratum 1 on time that came from another node's clock.
- `makestep 1 3` lets chrony step the clock on its first three updates
  instead of slewing it: after a reset, the first offset can be minutes or
  days (see step 8 below).

`bptimed --direct` steps CLOCK_REALTIME instead; `--utcdelta` changes
ION's `utcdelta`, in whole seconds, which is ION's way with a clock that
must not be stepped; `--dry-run` only logs. See `bptime(1)` and
`bptimed(1)`.

## How a session works

1. **Trigger.** Every 5 s, bptimed asks ION which neighbors are in contact
   in both directions. A new pass starts a session with
   `ipn:<neighbor>.123`, nearest neighbor first, or with the sources named
   by `--peer`, in their order. There's one session per pass, plus a
   re-sync every 6 h in long passes, up to 3 retries after a rejection, and
   neighbors that never answer are skipped until their next pass.
2. **Direct neighbors only.** Relays run both `bptime serve` and bptimed;
   there are no end-to-end sessions through store-and-forward hops.
3. **Sizing.** One request goes out after 0.25 s, not at once (on CPUs
   still at full clock from the probe's start-up it would go through ION
   faster than the later ones), then more at doubling gaps
   until the first reply gives the round-trip time (RTT). After that, one
   every max(RTT/8, 0.25 s), stretched so that each reply comes back
   halfway between two requests, not with one (the two would wait for
   each other in ION), until the burst spans ≥ 2×RTT and holds ≥ 16
   requests. On a slow link the requests are spaced at least twice the
   time a reply or a request takes to send at the plan's rates, so that
   none waits behind the one before. With `--server-period`, the session
   goes on, over as many contacts as it takes, until it spans that period
   (at most 12 h), one request every period/256 at least.
4. **Sending only inside contacts.** A request goes out only if the contact
   to the neighbor is open now and the contact back will be open when the
   reply is sent, and never in the first 2 s of a contact: ION switches
   contacts on a one-second clock, and bundles sent right at a contact's
   start were seen to wait 0.05–2.6 s.
5. **Several contacts.** If a contact closes before the burst is complete,
   the session pauses and resumes in the next contact with the same
   neighbor, as long as the gap is ≤ 2 h, the session stays ≤ 12 h, and the
   contact and range entries between the two nodes are exactly as they were
   at session start (checked at every resume and at the end). A split
   session keeps sampling until it has used at least 3 contacts, so the fit
   sees the orbit's signature across occultations.
6. **Rejected or left out.** The session is rejected if any request goes
   unanswered or is answered twice, if a request left outside the contact
   to the neighbor or a reply outside the contact back, or if the plan
   between the two nodes changed. An exchange whose RTT disagrees with
   ION's range entries by > 3 s (a segment sent again, a bundle held back)
   is left out; if most are, the session is rejected, as its path isn't the
   plan's.
7. **Fit.** First, the time each request and reply took to send at the
   contact plan's rate, for the bytes ION reckons the bundle takes, is taken
   out of its leg. Candidate RTT models are polynomials of degree 1–3 and,
   for long sessions, a polynomial plus one sinusoid whose period is
   searched from the data. The choice is made by BIC, among the models
   whose curvature a range can have (at most 1000 m/s² of acceleration; a
   LEO pass overhead peaks near 150): a sharper one follows ION's own
   delays as they change during the burst. The leg split uses
   `h·P'(t)` for the polynomial part and the exact `tan(ωh)/ω·S'(t)` for
   the sinusoid, and takes the server as at rest (see *Frame convention*;
   with `--server-period`, a sinusoid at the server's orbital period is
   taken as its motion, if that is the more certain). Exchanges far off
   the model fitted without them (robust 5σ, ≥ 3 ms) are left out, one at
   a time, the farthest first: above it, queued; below it, on a link that
   holds data back as a rule, as ION's TCP does, the first exchange after
   an idle spell. Then so are those whose offset is far off the others',
   one leg quicker than usual and the other slower, as on a new TCP
   connection; there, no nearer than the session's largest leg split,
   which an error in the split could account for. The models are fitted
   again, round by round. With the exchanges the probe left out, at most
   half the session may go, and 8 exchanges must stay; beyond that, the
   session is rejected. The
   reported σ includes statistics, the leg-split error, and the *model
   spread*: how far any other plausible model would move the result. The
   statistics count fewer exchanges when successive residuals are
   correlated, as when a clock's frequency changes during the session. A
   session too short to pin down its own geometry therefore reports a
   large σ instead of a falsely confident one, and is rejected above 20
   ms. A session whose
   frequency is off by more than 500 ppm is rejected too, but only by
   more than its own frequency uncertainty: a short session with
   milliseconds of timestamp jitter can't pin its frequency down that well.
8. **Cold start.** A node whose clock is off by more than a contact, as
   after a reset, can't sync by sessions: ION sends only in the contacts
   its own clock sees open, and the link is up in the ones that are. Its
   requests go out while the link is down. So `bptime serve` sends a
   beacon early in each contact to a node that has asked before, or is
   named with `--beacon`: the time it leaves, and the plan's light time.
   Between sessions bptimed waits for one (`bptime listen`), and a session
   with no reply yet ends on one that puts the offset more than 3 s off.
   If no session has been accepted for 12 h (none yet, after a restart),
   a beacon more than 3 s off goes out as a session's offset would. It is
   good to a second or so, after which the plan's contacts are the link's
   again, and a session runs in the same contact, 2 s after the step: in
   the first second ION's clock daemons can stall a send for some 0.4 s.

Requests and replies are one line of text per bundle, sent at expedited
priority: `BPTIME/1 REQ <session> <seq> <t1>` and
`BPTIME/1 RSP <session> <seq> <t1> <t2> <t3>`, times in integer nanoseconds
of UTC as each node's ION sees it. A beacon is
`BPTIME/1 BCN <seq> <t3> <owlt>`, its light time in nanoseconds too.

## Accuracy

**Simulation** (`make check` runs it), RMS error over 20 runs, 0.5 ms
timestamp jitter. For Mars orbiters, the orbiter is hidden behind Mars for
⅓ of every 112-minute orbit, as seen from Earth (MRO-like). There's no
orbit or ephemeris input.

| Link | Contacts | Session | bptime | ±σ reported | Plain NTP |
|---|---|---|---|---|---|
| Ground ↔ LEO | 1 | 3.8 s | 0.13 ms | 0.12 ms | 0.1 ms |
| Ground ↔ GEO | 1 | 4.0 s | 0.13 ms | 0.12 ms | 0.1 ms |
| Ground ↔ lunar orbiter | 1 | 8.3 s | 0.14 ms | 0.37 ms | 0.1 ms |
| Mars orbiter ↔ rover | 1 | 3.8 s | 0.13 ms | 0.12 ms | 0.1 ms |
| Ground ↔ Mars orbiter, OWLT 3 min | 1 | 19 min | 0.23 ms | 0.70 ms | 5 ms |
| … OWLT 10 min | 1 | 60 min | 0.57 ms | 0.76 ms | 38 ms |
| … OWLT 13 min | 3 | 5 h | 0.14 ms | 0.24 ms | 65 ms |
| … OWLT 17 min | 3 | 5 h | 0.17 ms | 0.51 ms | 48 ms |
| … OWLT 22 min | 3 | 2.7 h | 1.4 ms | 3.2 ms | 61 ms |

For OWLT ≥ 13 min the fit finds the orbit from the data (estimated period
6690–7090 s, against a true 6720 s).

**Mission scenarios** (also in `make check`), with the geometry an
ephemeris would give, which bptime never sees:

| Scenario | Contacts | Session | bptime | ±σ reported | Plain NTP |
|---|---|---|---|---|---|
| LEO pass, 500 km, overhead; sessions anywhere in the pass, closest approach included | 1 | 3.8 s | 0.12 ms | 0.13 ms | 0.1 ms |
| Lunar lander ↔ orbiter at 100 km, one pass | 1 | 3.8 s | 0.12 ms | 0.13 ms | 0.1 ms |
| Earth station ↔ lunar NRHO station (6.6-day halo orbit, station turning with the Earth) | 1 | 8.6 s | 0.13 ms | 0.37 ms | 0.1 ms |
| DSN ↔ Jupiter, OWLT 45 min, one 8 h pass from AOS | 1 | 4.5 h | 0.39 ms | 0.90 ms | 139 ms |
| Mars orbiter at 13 min with a TCXO: 1 ppm off, swinging ±0.5 ppm each orbit | 3 | 5 h | 0.24 ms | 0.25 ms | 65 ms |

Two effects that two-way timing can't see by itself, and how bptime
handles them:

- **Asymmetric link rates.** With a 2 kbit/s command uplink and a 1 Mbit/s
  downlink, a 150-byte reply takes 0.6 s to send and a request 1.2 ms.
  Without the rates, the offset would be off by half the difference,
  −299.4 ms. bptime takes the sending times from the contact plan's rates,
  and the error is 0.13 ms RMS (σ 0.37 ms).
- **Frequency swings within a session.** The offset is fitted as a + b·t,
  one frequency per session, so a clock whose frequency swings during the
  session leaves correlated residuals. bptime counts those as fewer
  samples, and σ stays honest over a 5 h session:

  | TCXO swing each orbit | Error (RMS) | ±σ reported |
  |---|---|---|
  | ±0.5 ppm | 0.24 ms | 0.25 ms |
  | ±1 ppm | 0.41 ms | 0.31 ms |
  | ±2 ppm | 0.78 ms | 0.53 ms |
  | ±5 ppm | 1.91 ms | 1.38 ms |

**Real ION** (`tests/bptime-2node`): two nodes, 2 s light time growing at
2 ms/s through a UDP proxy, which sends each bundle at the plan's rate
(100 kB/s) as a link would. Both nodes share one clock, but node 2 runs
with ION's `utcdelta` at −1, so the true offset is −1 s and a sign error
would show. Errors over five runs, with about 3 ms RMS round-trip jitter
from ION and the proxy on a shared host:

| Contact plan | Contacts | bptime error | ±σ reported | Plain NTP error |
|---|---|---|---|---|
| One long contact | 1 | +0.50 to +1.61 ms | 0.61–1.71 ms | −3.8 to −4.2 ms |
| 10 s open / 10 s closed | 3 | 0.00 to +0.88 ms | 0.20–0.65 ms | −3.8 to −4.4 ms |

The errors lean positive: ION takes about 0.9 ms longer to pass a reply
on than a request on this host, which two-way timing can't tell from an
offset. The tests allow 3 ms.

The test also checks that the sample reaches a chrony SOCK socket in
chrony's format, at −1 s.

Five more tests run on real ION, all but `bptime-ground` through the same
proxy:

- **`tests/bptime-faults`**: a plan update about another node leaves a
  running session alone; one about the contact between the two nodes
  rejects it. A 4 s outage inside a scheduled contact loses replies (6 of
  16 came back) and the session is rejected; bptimed tries again in the
  same pass, 60 s later, and that session is accepted (−1.10 to +1.00 ms).
  With replies sent at 500 B/s and requests at 100 kB/s, a reply takes
  349 ms to send and a request 1.3 ms, and the offset would be −173.7 ms
  off. bptimed takes +153.8 ms of that out, from the plan's rates and
  ION's byte count. ION counts 20 B fewer than the proxy carries, which
  leaves −19.9 ms; the results were within −0.45 to +0.37 ms of that.
- **`tests/bptime-ltp`**: over LTP, each leg takes 10–35 ms longer than
  the light time, varying. In five runs, every lossless session was
  accepted at the first try, within −0.58 to +0.12 ms (σ 2.0–3.0 ms).
  One lost data segment makes its exchange take 8.6–9.5 s instead of 4;
  that exchange is left out, and the rest is fitted within +0.37 to
  +0.98 ms. One corrupted data segment (7 bits of a request, past the
  LTP header) is taken by LTP and not sent again; the bundle fails its
  payload block's CRC and is thrown away, and the session, 15 of 16
  replies received, is rejected (one run).
- **`tests/bptime-relay`**: Earth, an orbiter and a lander. The orbiter,
  its source named with `--peer`, was within +0.65 to +2.43 ms of Earth,
  and the lander within +0.40 to +0.69 ms of the orbiter (truths −1 s and
  +1 s), with the orbiter serving and syncing at once. The lander, which
  reaches Earth only through the orbiter, can't run a session with it.
- **`tests/bptime-ground`**: two ground nodes over ION's TCP convergence
  layer, straight, in a contact that is always open, with no light time,
  to a clock 1 s behind. The round trip is still about 105 ms: ION writes
  each bundle's segment header and its data apart and doesn't set
  `TCP_NODELAY`, so on each leg the data waits for the header's delayed
  ACK, about 40 ms. The requests go out at the least interval, 0.25 s,
  16 in 3.75 s. A session's first exchange is off: after an idle spell
  nothing waits, and its round trip takes 14–22 ms; over a new
  connection one leg takes 7 ms and the other 115–140 ms, which puts its
  offset 55–67 ms off while its round trip is only 17–42 ms longer than
  the rest. Either way it is left out.
  In five runs, every probe was within −0.11 to +0.30 ms and every
  bptimed session within +0.03 to +0.43 ms (σ 0.04–0.15 ms), each at the
  first try.
- **`tests/bptime-coldstart`**: a clock off by more than a contact. The
  link, 1 s of light time, is up only in the plan's contacts, 20 s every
  50 s; between them the proxy drops everything. Node 2's clock, set
  60 s behind, sees its next contact open after node 1's next beacon,
  which bptimed takes between sessions. Set 25 s behind, it sees a
  contact open between two of the link's, and its session gets no reply
  until node 1's beacon ends it. In four runs each beacon put the offset
  17–23 ms short, ION's own latency, and utcdelta went back to 0; the
  session that followed, 2 s after the step and in the same contact, was
  within −0.80 to +1.74 ms (σ 0.9–2.4 ms).

**What remains:**
- **Frame convention.** Two-way timing sees how the distance between the
  nodes changes, not which of them moves, and the offset depends on
  which node is taken to carry the motion. bptime takes the server as at
  rest. In a frame in which the server moves at u along the line of
  sight, that is off by ρ·u/c (ρ the one-way light time).
  `tests/bptime_frame_sim.py` (in `make check`) moves both nodes in an
  inertial frame, with exact light times, and judges the offset in that
  frame. Its RMS errors over 12 runs, 0.5 ms timestamp jitter, in ms
  (σ: with the server at rest / with `--server-period`):

  | Client ← server | Frame | OWLT | ρ·u/c | Server at rest | `--server-period` | Half each | Client at rest | ±σ |
  |---|---|---|---|---|---|---|---|---|
  | LEO ← station | geocentric | ms | 0.000 | 0.12 | 0.12 | 0.12 | 0.12 | 0.14 |
  | Lunar lander ← orbiter | selenocentric | ms | 0.000 | 0.12 | 0.06 | 0.12 | 0.12 | 0.14 / 0.08 |
  | Lunar NRHO ← DSN | geocentric | 1.3 s | 0.001 | 0.15 | 0.15 | 0.13 | 0.12 | 0.21 |
  | Mars orbiter ← DSN | Earth's | 4–17 min | 0.45 | 0.64 | 0.64 | 12.7 | 25.1 | 0.68 |
  | Mars orbiter ← DSN | barycentric | 4–17 min | 54 | 54.0 | 54.0 | 41.7 | 29.4 | 0.68 |
  | Jupiter ← DSN | Earth's | 35–47 min | 1.8 | 1.79 | 1.79 | 85 | 170 | 0.88 |
  | Jupiter ← DSN | barycentric | 35–47 min | 185 | 185 | 185 | 100 | 15.6 | 0.88 |
  | DSN ← Mars orbiter | Mars's | 4–17 min | 2.8 | 3.37 | 0.12 | 13.1 | 25.3 | 1.72 / 0.19 |
  | DSN ← Mars orbiter | barycentric | 4–17 min | 30 | 29.8 | 29.0 | 41.9 | 54.1 | 1.72 / 0.19 |

  - Near the Earth and the Moon the frame doesn't matter.
  - Splitting the motion any other way, without an ephemeris, is worse in
    every frame tied to a body, by tens to hundreds of ms. Taking the
    client at rest comes out ahead only in the barycentric frame, where
    Jupiter happens to move slower than the Earth.
  - `--server-period` makes each session span the server's orbit (up to
    12 h) and takes the orbit out, which gives the time in the frame of
    the body it orbits. A Mars orbiter serving a DSN station: 0.12 ms RMS
    (σ 0.19 ms), against 3.37 ms with the server at rest (whose σ, 1.72
    ms, doesn't show the frame error), with sessions of 4.8 h instead of
    2.4 h. Near a body, the frame doesn't matter and the option only
    lengthens sessions: a lunar lander's with its orbiter run 4 h, over
    several passes, instead of seconds (the extra exchanges halve the
    error).
  - A ground station turns with the Earth, but a session spans too little
    of a day for its rotation to be told apart: forced in, it would make
    the error 1.45 ms instead of 0.64 at Mars and 2.62 instead of 1.79 at
    Jupiter. bptime leaves it out, and σ doesn't show that error either.
  - The barycentric frame (TDB) is out of reach without an ephemeris, a
    matter of definition that a mission's time scale settles.

  Rate differences (a Mars clock runs about 477 µs/day ahead of an Earth
  clock, a lunar one about 56 µs/day) are taken in by the frequency fit
  and by chrony; Shapiro delay is the same on both legs and cancels.
- **Timestamps** are taken at the application layer (around `bp_receive`
  and `bp_send`), adding about 0.1 ms to a few ms.
- **Holdover** between passes, at the oscillator's drift rate: about 40 ms
  over 12 h for a TCXO, 0.4 ms for an OCXO, negligible for a USO.
- **Long-OWLT sessions take hours.** At 22 min OWLT, only about 32 min of
  each 75-min view arc is usable (replies must arrive in view). Sessions
  therefore need several arcs, and pass lengths limit how many.

## Limits and notes

- **No strata yet.** Every neighbor that answers on `.123` is trusted, and
  all of them feed the one chrony source.
- **One session at a time**, nearest neighbor (by plan OWLT) first. A
  session over several contacts blocks other neighbors while it runs (up
  to 12 h).
- **ION range entries must be maintained.** The RTT-vs-plan check (3 s)
  rejects sessions when they're stale. That's deliberate.
- **Plan updates end a running session.** Any change to the contact or
  range entries between the two nodes (adding, editing or deleting one
  before it ends) stops it. Normal expiry of finished contacts doesn't, and
  nor do changes to either node's contacts with other nodes.
- **Fixed sizes:** a session holds at most 512 exchanges; `bptime` takes at
  most 1024 contacts and 1024 ranges between the two nodes, and lists at
  most 256 neighbors.
- **32-bit targets:** bptimed packs chrony's sample with the C `long` of
  the Python it runs on. Where chrony is built with a 64-bit `time_t` on a
  32-bit system (`_TIME_BITS=64`), the sizes differ and chrony drops the
  samples.
- **Internal limits** (with defaults that need no change): first-reply wait
  2×plan OWLT + 60 s (1 h without a range entry), max gap between contacts
  2 h, max session 12 h, ≥ 3 contacts once split, 2 s start guard.
- **The sending-time correction is only as good as the plan's rates and
  ION's byte count.** bptime takes each leg's sending time from the
  contact's rate in the plan and the bytes ION reckons the bundle takes
  (a nominal primary block, the payload, and ION's allowance for the
  convergence layer). What that misses of the frames on the link still
  biases the offset by half the difference of the two legs' misses, and
  σ doesn't show it: on ION through the proxy, ION's count is 20 B under
  the UDP datagrams, which leaves about −20 ms at 500 B/s. A plan whose
  rates are placeholders gets no correction where its rates are equal and
  a wrong one where they differ.
- **LTP:** block aggregation adds its wait to every timestamp, up to the
  aggregation time limit. bptime needs a span that closes each block at
  once (aggregation size limit 1 byte), which applies to all traffic to
  that engine. A lost segment makes its exchange at least one RTT late;
  the exchange is left out, and the session survives as long as at most
  half are. LTP checks no data of its own: a segment that a link hands
  on corrupted is taken and acknowledged, and only BP's CRC catches it,
  so its request goes unanswered and the session is rejected.
- **Relays:** without `--peer`, bptimed tries the nearest neighbor first,
  whether it serves time or not. A neighbor that serves none costs the
  first-reply wait (2×plan OWLT + 60 s) once per pass, and with `--once`
  ends the run rejected.
- **Cold start:** a beacon is good to a second or so: the plan gives light
  times in whole seconds, and a busy link can hold a beacon up. It corrects
  only a node with no session accepted in 12 h, whose offset it puts more
  than 3 s off, so a late one can't undo a good sync. A clock that was
  ahead has cost the contacts that ended by it, since ION drops a contact
  once it's over by its own clock: the plan must be loaded again for
  those. More than a day ahead, ION may also purge the beacons as expired
  before they're delivered, unless the node runs with `m clocksync 0`.
  `bptime serve` keeps the last 64 nodes that asked in memory only: after
  it restarts, name with `--beacon` the nodes it must reach before they
  ask. Beacons are trusted as they come, as replies are.
- **Ground links:** a route that differs in each direction, as across a
  terrestrial network, biases the offset by half the difference, as with
  NTP, and σ doesn't show it. Over ION's TCP convergence layer each leg
  takes some 50 ms (see `tests/bptime-ground`), the same both ways.
- **Not tested:** real radio links. LTP and three nodes are tested on one
  host, through a UDP proxy; TCP on one host, straight.

## Tests

- `make check`: the message codec and the contact-plan checks (C, no ION),
  a replay of the message fuzz corpus, the simulation above, and the
  frame simulation (`python3 tests/bptime_frame_sim.py --table` prints
  its table alone).
- `make fuzz`: libFuzzer over the message parser, which reads what other
  nodes send.
- `./test.sh APP_BPTIME` runs six tests on real ION: five with each node
  behind a UDP proxy (`tests/common/delayproxy.py`), four of them with a
  growing light time, and one over TCP, straight:
  - `tests/bptime-2node`: `bptime neighbors`, rejected probes, a session
    in one contact fed to a stand-in chrony socket, and a session over
    three short contacts, all to a clock 1 s off;
  - `tests/bptime-faults`: plan updates, an outage and a retry, a slow
    uplink;
  - `tests/bptime-ltp`: LTP, without loss, with a segment lost, and
    with one corrupted;
  - `tests/bptime-relay`: an Earth–orbiter–lander chain;
  - `tests/bptime-ground`: two ground nodes over ION's TCP convergence
    layer, straight, with no light time;
  - `tests/bptime-coldstart`: a clock off by more than a contact, set
    right by the server's beacons, once between sessions and once in
    one.
