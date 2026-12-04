# bptime — time sync between ION-DTN neighbors

`bptime` keeps a node's clock in step with its neighbors' over DTN
contacts, from low Earth orbit to Mars. It measures the offset the way NTP
does, with four timestamps per exchange (t1 to t4), but carries the
exchanges in bundles and runs them only over contacts in the contact plan.

**The only configuration is DTN endpoints.** There's no ephemeris, orbit
period, path or schedule to set. Session size comes from the first measured
round trip, and contact windows come from ION's contact plan. A session can
span several contacts with the same neighbor as long as the contact plan
between the two nodes stays unchanged. The orbit's signature in the
round-trip times is estimated from the data itself.

| Program | Role |
|---|---|
| `bptime` | ION application: `serve` (time source), `neighbors` (who's in contact now), `probe` (one session with one neighbor, which may span several contacts; prints JSON) |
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

`bptimed --direct` steps CLOCK_REALTIME instead; `--dry-run` only logs.
See `bptime(1)` and `bptimed(1)`.

## How a session works

1. **Trigger.** Every 5 s, bptimed asks ION which neighbors are in contact
   in both directions. A new pass starts a session with
   `ipn:<neighbor>.123`. There's one session per pass, plus a re-sync every
   6 h in long passes, up to 3 retries after a rejection, and neighbors that
   never answer are skipped until their next pass.
2. **Direct neighbors only.** Relays run both `bptime serve` and bptimed;
   there are no end-to-end sessions through store-and-forward hops.
3. **Sizing.** One request goes out at once, then more at doubling gaps
   until the first reply gives the round-trip time (RTT). After that, one
   every max(RTT/8, 0.25 s) until the burst spans ≥ 2×RTT and holds ≥ 16
   requests.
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
6. **All or nothing.** The session is rejected if any request goes
   unanswered or is answered twice, if a request left outside the contact
   to the neighbor or a reply outside the contact back, if a measured RTT
   disagrees with ION's range entries by > 3 s, or if the plan between the
   two nodes changed.
7. **Fit.** Candidate RTT models are polynomials of degree 1–3 and, for long
   sessions, a polynomial plus one sinusoid whose period is searched from
   the data. The choice is made by BIC. The leg split uses `h·P'(t)` for the
   polynomial part and the exact `tan(ωh)/ω·S'(t)` for the sinusoid. Replies
   delayed far above the model (robust 5σ, ≥ 3 ms) are dropped, up to 20% of
   the session; beyond that, the session is rejected. The reported σ
   includes statistics, the leg-split error, and the *model spread*: how far
   any other plausible model would move the result. A session too short to
   pin down its own geometry therefore reports a large σ instead of a
   falsely confident one, and is rejected above 20 ms. A session whose
   frequency is off by more than 500 ppm is rejected too, but only by
   more than its own frequency uncertainty: a short session with
   milliseconds of timestamp jitter can't pin its frequency down that well.

Requests and replies are one line of text per bundle, sent at expedited
priority: `BPTIME/1 REQ <session> <seq> <t1>` and
`BPTIME/1 RSP <session> <seq> <t1> <t2> <t3>`, times in integer nanoseconds
of UTC as each node's ION sees it.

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
| Ground ↔ Mars orbiter, OWLT 3 min | 1 | 19 min | 0.23 ms | 0.69 ms | 5 ms |
| … OWLT 10 min | 1 | 60 min | 0.57 ms | 0.73 ms | 38 ms |
| … OWLT 13 min | 3 | 5 h | 0.14 ms | 0.23 ms | 65 ms |
| … OWLT 17 min | 3 | 5 h | 0.17 ms | 0.50 ms | 48 ms |
| … OWLT 22 min | 3 | 2.7 h | 1.4 ms | 2.9 ms | 61 ms |

For OWLT ≥ 13 min the fit finds the orbit from the data (estimated period
6690–7090 s, against a true 6720 s).

**Real ION** (`tests/bptime-2node`): two nodes, 2 s light time growing at
2 ms/s through a UDP proxy, both nodes on one clock so the truth is 0.
Offsets over three runs, with about 3 ms RMS round-trip jitter from ION
and the proxy on a shared host:

| Contact plan | Contacts | bptime | ±σ reported | Plain NTP |
|---|---|---|---|---|
| One long contact | 1 | +0.30 to +1.22 ms | 0.96–1.54 ms | −3.8 to −4.3 ms |
| 10 s open / 10 s closed | 3 | −0.42 to +0.57 ms | 0.24–0.50 ms | −3.7 to −4.7 ms |

The test also checks that the sample reaches a chrony SOCK socket in
chrony's format.

**What remains:**
- **Frame convention.** The responder is treated as at rest. This differs
  from barycentric (TDB) simultaneity by up to about R·v/c/2: microseconds
  near Earth, about 30–90 ms Earth↔Mars. It's systematic and a matter of
  definition, which no two-way method can resolve without velocity
  knowledge. It's far below ION's 1-second contact plans.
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
- **Not tested:** real radio links, LTP, more than two nodes.

## Tests

- `make check`: the message codec and the contact-plan checks (C, no ION),
  a replay of the message fuzz corpus, and the simulation above.
- `make fuzz`: libFuzzer over the message parser, which reads what other
  nodes send.
- `tests/bptime-2node` (`./test.sh APP_BPTIME`): two ION nodes behind a
  UDP proxy with a growing light time; `bptime neighbors`, rejected probes,
  a session in one contact fed to a stand-in chrony socket, and a session
  over three short contacts.
