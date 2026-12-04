# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Sebastian Jennen
"""Exact light-time simulation of bptime sessions, including occultations.

1-D line-of-sight model in an inertial frame: responder ("ground") at +L,
client at the origin side with a constant range rate plus orbital motion.
Uplink client->ground emitted T1:   c*d1 = g(T1+d1) - s(T1)
Downlink ground->client emitted T3: c*d2 = g(T3) - s(T3+d2)
Client clock = true + off + drift*t; the responder clock is perfect.

The send schedule re-implements bptime probe's sender, including pausing
when the link closes and resuming in the next contact (multi-contact
sessions). Visibility: the client is hidden behind its planet for a
fraction of each orbit (MRO: about one third). A request may go out only
if the client is visible when sending and when the reply arrives.

The sessions go through bptimed's estimator. Each case must report an
honest uncertainty: its RMS error over 20 runs within twice the sigma it
reports. Run by `make check`, which passes bptimed's path in $BPTIMED.
"""

import math
import os
import random
import runpy
import sys

BPTIMED = os.environ.get("BPTIMED") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "src", "bptimed"
)
_bptimed = runpy.run_path(BPTIMED, run_name="bptimed")
estimate = _bptimed["estimate"]
Reject = _bptimed["Reject"]
C = _bptimed["C"]


def schedule(
    rtt,
    visible=lambda t: True,
    min_iv=0.25,
    min_samples=16,
    min_arcs=3,
    max_gap=7200.0,
    max_duration=43200.0,
    margin=1.0,
    max_samples=512,
    guard=2.0,
):
    """Send times (s from session start) and contact index of each."""

    def open_(t):
        return all(
            visible(x)
            for x in (
                t - guard,
                t,
                t + margin,
                t + rtt - guard,
                t + rtt,
                t + rtt + margin,
            )
        )

    times, wins = [], []
    now, nxt, gap = 0.0, 0.0, min_iv
    first = last = None
    sized = split = False
    interval = target = 0.0
    windows = 1
    while len(times) < max_samples:
        n = len(times)
        known = n > 0 and now >= first + rtt
        if known and not sized:
            interval = max(rtt / 8, min_iv)
            nxt = max(last + interval, now)
            target = max(first + 2 * rtt, nxt + (min_samples - n - 1) * interval)
            sized = True
        met = sized and n >= min_samples and last - first >= 2 * rtt - interval - 1e-6
        if sized and not split and nxt > target + 1e-6:
            break
        if n > 0 and now - first > max_duration:
            break
        wake = min(nxt, first + rtt) if (not sized and n > 0) else nxt
        now = max(now, wake)
        if not sized and n > 0 and now >= first + rtt and now < nxt - 1e-9:
            continue  # re-plan first
        if not open_(now):
            if met and (not split or windows >= min_arcs):
                break
            start = now
            while not open_(now) and now - start <= max_gap:
                now += 1.0
            if not open_(now):
                break
            if n > 0:
                windows += 1
                split = True
            nxt = now
            continue
        times.append(now)
        wins.append(windows - 1)
        if n == 0:
            first = now
        last = now
        if sized:
            nxt += interval
        else:
            nxt = first + gap
            gap *= 2
    return times, wins


def run(
    owlt,
    vg=0.0,
    vs=0.0,
    orb_v=0.0,
    orb_period=6000.0,
    hidden=0.0,
    off=0.25,
    drift=2e-7,
    dwell=0.004,
    jitter=0.0005,
    frame="ground",
    seed=1,
    **sched_kw,
):
    rnd = random.Random(seed)
    w = 2 * math.pi / orb_period
    amplitude = orb_v / w
    L0 = owlt * C
    phase0 = rnd.uniform(0, orb_period)
    T0 = 1000.0

    def g(t):
        return L0 + vg * t

    def s(t):
        return vs * t + amplitude * math.sin(w * t + 1.0)

    def clk(T):
        return T + off + drift * T

    def vis(t):
        return ((T0 + t + phase0) % orb_period) / orb_period >= hidden

    def j():
        return rnd.gauss(0, jitter)

    def ns(x):
        return round(x * 1e9)

    times, wins = schedule(2 * owlt + dwell, vis, **sched_kw)
    samples = []
    for ts in times:
        T1 = T0 + ts
        d1 = owlt
        for _ in range(40):
            d1 = (g(T1 + d1) - s(T1)) / C
        T3 = T1 + d1 + dwell
        d2 = owlt
        for _ in range(40):
            d2 = (g(T3) - s(T3 + d2)) / C
        T4 = T3 + d2
        samples.append(
            {
                "t1": ns(clk(T1) + j()),
                "t2": ns(T1 + d1 + j()),
                "t3": ns(T3 + j()),
                "t4": ns(clk(T4) + j()),
            }
        )
    est = estimate(
        samples,
        frame=frame,
        max_sigma=1.0,
        timestamp_sigma=jitter,
        max_rtt_resid=1.0,
        max_offset_resid=1.0,
    )
    T_tag = (est["tag_local"] - off) / (1 + drift)
    truth = -(off + drift * T_tag)
    span = times[-1] - times[0] + 2 * owlt
    return est, truth, len(samples), max(wins) + 1, span


MRO = {"orb_v": 3.4e3, "orb_period": 6720.0}
CASES = [
    # name, owlt, geometry, visibility
    ("LEO 1000 km", 0.0035, {"orb_v": 7.4e3, "orb_period": 6300}, 0.0),
    ("GEO", 0.13, {"vs": 50.0, "orb_v": 3.0e3, "orb_period": 86164}, 0.0),
    ("Moon orbiter", 1.28, {"vs": 30.0, "orb_v": 1.6e3, "orb_period": 7200}, 0.0),
    ("Mars rover<-orbiter", 0.0035, {"orb_v": 3.4e3, "orb_period": 6720}, 0.0),
    ("Mars orb. 3 min", 190.0, {"vs": 10e3, **MRO}, 1 / 3),
    ("Mars orb. 10 min", 600.0, {"vs": 20e3, **MRO}, 1 / 3),
    ("Mars orb. 13 min", 800.0, {"vs": 25e3, **MRO}, 1 / 3),
    ("Mars orb. 17 min", 1000.0, {"vs": 15e3, **MRO}, 1 / 3),
    ("Mars orb. 22 min", 1300.0, {"vs": 15e3, **MRO}, 1 / 3),
]


def main(runs=20):
    ok = True
    print(
        f"{'case':20s} {'win':>3s} {'n':>4s} {'session':>8s} {'err ms':>7s}"
        f" {'sigma':>6s} {'NTP ms':>7s}  model (last run)"
    )
    for name, owlt, geo, hidden in CASES:
        errs, sigs, ntp, rej = [], [], [], 0
        for seed in range(runs):
            try:
                est, truth, n, win, span = run(owlt, hidden=hidden, seed=seed, **geo)
            except Reject:
                rej += 1
                continue
            errs.append((est["offset"] - truth) * 1e3)
            sigs.append(est["sigma"] * 1e3)
            ntp.append((est["plain_ntp_offset_mean"] - truth) * 1e3)
        rms = math.sqrt(sum(e * e for e in errs) / len(errs))
        sig = math.sqrt(sum(x * x for x in sigs) / len(sigs))
        nrms = math.sqrt(sum(e * e for e in ntp) / len(ntp))
        sess = f"{span / 60:.0f} min" if span >= 120 else f"{span:.1f} s"
        rejected = f"  ({rej} rejected)" if rej else ""
        print(
            f"{name:20s} {win:3d} {n:4d} {sess:>8s} {rms:7.2f} {sig:6.2f}"
            f" {nrms:7.1f}  {est['rtt_model']}{rejected}"
        )
        # sigma must be honest: RMS error within 2x the reported sigma
        if rms > 2 * max(sig, 0.3):
            ok = False
    ok = check_freq(runs) and ok
    print("PASS" if ok else "FAIL")
    return ok


def check_freq(runs):
    """A clock drifting by more than any clock does is rejected; a short
    session whose timestamp jitter (5 ms, the most bptime's README
    allows for) blurs its frequency is not rejected at all. Both are one
    contact at 2 s light time, receding at 0.002 c, as in the
    bptime-2node test."""
    rejected = {}
    for name, kw in (
        ("jitter 5 ms", {"jitter": 0.005, "drift": 0.0}),
        ("drift 1000 ppm", {"drift": 1e-3}),
    ):
        rejected[name] = 0
        for seed in range(runs):
            try:
                run(2.0, vs=0.002 * C, seed=seed, **kw)
            except Reject as e:
                rejected[name] += kw["drift"] == 0.0 or "frequency" in str(e)
        print(f"frequency check, {name}: {rejected[name]} of {runs} rejected")
    return rejected["jitter 5 ms"] == 0 and rejected["drift 1000 ppm"] == runs


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
