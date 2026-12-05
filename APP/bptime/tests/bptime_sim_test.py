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
    min_span=0.0,
):
    """Send times (s from session start) and contact index of each, as
    bptime probe sends them."""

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
            interval = max(rtt / 8, min_iv, min_span / (max_samples // 2))
            nxt = max(last + interval, now)
            target = max(
                first + 2 * rtt,
                nxt + (min_samples - n - 1) * interval,
                first + min_span,
            )
            sized = True
        met = (
            sized
            and n >= min_samples
            and last - first >= 2 * rtt - interval - 1e-6
            and last - first >= min_span - interval - 1e-6
        )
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
    range_fn=None,
    visible=None,
    clock_err=None,
    start=None,
    ser_req=0.0,
    ser_rsp=0.0,
    told=None,
    **sched_kw,
):
    """One session. By default the geometry is a line of sight with
    constant velocities and one orbit, and the client is hidden for a
    fraction of each orbit. Otherwise, in absolute time T:
      range_fn(T)   range from the responder, which is at rest
      visible(T)    whether the link is up
      clock_err(T)  client clock minus true time
      start(rnd)    when the session starts
      ser_req/rsp   serialization time of a request and of a reply,
                    which delays the leg it travels on
      told          what the probe tells of the link (req_bytes, rate_up,
                    rsp_bytes, rate_down), put in every sample"""
    rnd = random.Random(seed)
    w = 2 * math.pi / orb_period
    amplitude = orb_v / w
    L0 = owlt * C
    phase0 = rnd.uniform(0, orb_period)
    T0 = 1000.0 if start is None else start(rnd)

    if range_fn is None:

        def g(t):
            return L0 + vg * t

        def s(t):
            return vs * t + amplitude * math.sin(w * t + 1.0)

    else:
        owlt = range_fn(T0) / C

        def g(t):
            return 0.0

        def s(t):
            return -range_fn(t)

    if clock_err is None:

        def clk(T):
            return T + off + drift * T

    else:

        def clk(T):
            return T + clock_err(T)

    if visible is None:

        def vis(t):
            return ((T0 + t + phase0) % orb_period) / orb_period >= hidden

    else:

        def vis(t):
            return visible(T0 + t)

    def j():
        return rnd.gauss(0, jitter)

    def ns(x):
        return round(x * 1e9)

    times, wins = schedule(2 * owlt + dwell + ser_req + ser_rsp, vis, **sched_kw)
    samples = []
    for ts in times:
        T1 = T0 + ts
        d1 = owlt
        for _ in range(40):
            d1 = (g(T1 + ser_req + d1) - s(T1 + ser_req)) / C
        d1 += ser_req
        T3 = T1 + d1 + dwell
        d2 = owlt
        for _ in range(40):
            d2 = (g(T3 + ser_rsp) - s(T3 + ser_rsp + d2)) / C
        d2 += ser_rsp
        T4 = T3 + d2
        samples.append(
            {
                "t1": ns(clk(T1) + j()),
                "t2": ns(T1 + d1 + j()),
                "t3": ns(T3 + j()),
                "t4": ns(clk(T4) + j()),
                **(told or {}),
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
    if clock_err is None:
        T_tag = (est["tag_local"] - off) / (1 + drift)
        truth = -(off + drift * T_tag)
    else:
        T_tag = est["tag_local"]
        for _ in range(20):
            T_tag = est["tag_local"] - clock_err(T_tag)
        truth = -clock_err(T_tag)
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


# --- mission scenarios ------------------------------------------------
# Relative range from the responder, which bptime takes as at rest; the
# responder's own motion (a ground station turning with the Earth) is
# folded into it. bptime_frame_sim.py judges the offset in a frame in
# which the responder moves.

R_EARTH = 6371.0e3
MU_EARTH = 3.986004418e14
R_MOON = 1737.4e3
MU_MOON = 4.9048695e12
SIDEREAL_DAY = 86164.1
W_EARTH = 2 * math.pi / SIDEREAL_DAY
DSN_ROTATION = R_EARTH * math.cos(math.radians(35))  # station at 35 deg


def overhead_pass(radius, mu, altitude, min_elevation=10.0):
    """A circular orbit passing straight over the station, closest at
    T = 0: (range, visible, half the pass)."""
    a = radius + altitude
    n = math.sqrt(mu / a**3)

    def rng(T):
        return math.sqrt(a * a + radius * radius - 2 * a * radius * math.cos(n * T))

    def elevation(T):
        return math.degrees(math.asin((a * math.cos(n * T) - radius) / rng(T)))

    lo, hi = 0.0, math.pi / (2 * n)
    for _ in range(60):
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if elevation(mid) >= min_elevation else (lo, mid)
    half = lo
    return rng, (lambda T: abs(T) <= half), half


def pass_scenario(radius, mu, altitude):
    """Sessions starting anywhere in the pass, the closest approach
    (range rate changing sign) included."""
    rng, vis, half = overhead_pass(radius, mu, altitude)

    def make(seed):
        return {
            "owlt": rng(0) / C,
            "range_fn": rng,
            "visible": vis,
            "start": lambda rnd: rnd.uniform(-half, half - 30.0),
        }

    return make


def nrho(seed):
    """Earth station <-> a station in a lunar near-rectilinear halo orbit
    (6.6 days), seen from Earth: the Moon's distance (27.3 days), the
    halo orbit's motion along the line of sight (taken as +-20000 km) and
    the station turning with the Earth. Always in view."""
    g = random.Random(seed + 7919)
    p1, p2, p3 = (g.uniform(0, 2 * math.pi) for _ in range(3))

    def rng(T):
        return (
            384400e3
            + 21000e3 * math.sin(2 * math.pi * T / (27.32 * 86400) + p1)
            + 20000e3 * math.sin(2 * math.pi * T / (6.56 * 86400) + p2)
            - DSN_ROTATION * math.cos(W_EARTH * T + p3)
        )

    return {"owlt": rng(1000.0) / C, "range_fn": rng}


def jupiter(seed):
    """A DSN station <-> a spacecraft at Jupiter, 45 min one way, in one
    8 h pass (hour angle within +-4 h). Earth's orbit gives a range rate
    of up to +-25 km/s and an acceleration of 5 mm/s^2; the station's
    rotation bends the range over the pass. The session starts at AOS."""
    g = random.Random(seed + 7919)
    vr = g.uniform(-25e3, 25e3)
    ar = g.choice((-5e-3, 5e-3))
    L = 2700.0 * C

    def rng(T):
        return L + vr * T + 0.5 * ar * T * T - DSN_ROTATION * math.cos(W_EARTH * T)

    def vis(T):
        h = (T + SIDEREAL_DAY / 2) % SIDEREAL_DAY - SIDEREAL_DAY / 2
        return abs(h) <= 4 * 3600.0

    return {
        "owlt": rng(-4 * 3600.0) / C,
        "range_fn": rng,
        "visible": vis,
        "start": lambda rnd: -4 * 3600.0,
    }


def thermal(seed, swing=0.5e-6):
    """The Mars orbiter at 13 min with a TCXO: 1 ppm off, and swinging
    by +-swing with the temperature once per orbit (eclipse), so the
    clock's frequency changes during the session."""
    g = random.Random(seed + 7919)
    phase = g.uniform(0, 2 * math.pi)
    P = MRO["orb_period"]

    def err(T):
        return (
            0.25
            + 1e-6 * T
            - swing * P / (2 * math.pi) * math.cos(2 * math.pi * T / P + phase)
        )

    return {"owlt": 800.0, "vs": 25e3, **MRO, "hidden": 1 / 3, "clock_err": err}


MISSIONS = [
    ("LEO pass, 500 km", pass_scenario(R_EARTH, MU_EARTH, 500e3)),
    ("Lunar lander<-LLO", pass_scenario(R_MOON, MU_MOON, 100e3)),
    ("Earth<-lunar NRHO", nrho),
    ("Jupiter 45 min, DSN", jupiter),
    ("Mars 13 min, TCXO", thermal),
]


def table(cases, runs):
    """Prints one line per case; returns whether every case's error is
    within twice the sigma it reports."""
    ok = True
    for name, make in cases:
        errs, sigs, ntp, rej = [], [], [], 0
        for seed in range(runs):
            try:
                est, truth, n, win, span = run(seed=seed, **make(seed))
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
    return ok


def check_rates(runs):
    """A slow command uplink against a fast downlink: a 150-byte reply
    takes 0.6 s at 2 kbit/s, a request 1.2 ms at 1 Mbit/s. Two-way timing
    can't tell this constant asymmetry from a clock offset: without the
    plan's rates the offset is off by (s_req - s_rsp)/2, whatever the
    sigma says. With them, the error must be within twice the sigma."""
    link = {
        "req_bytes": 150,
        "rate_up": 1e6 / 8,
        "rsp_bytes": 150,
        "rate_down": 2e3 / 8,
    }
    s_req = link["req_bytes"] / link["rate_up"]
    s_rsp = link["rsp_bytes"] / link["rate_down"]
    predicted = (s_req - s_rsp) / 2
    blind, errs, sigs = 0.0, [], []
    for seed in range(runs):
        kw = {"vs": 30.0, "ser_req": s_req, "ser_rsp": s_rsp, "seed": seed}
        est, truth, *_ = run(1.28, **kw)
        blind = max(blind, abs(est["offset"] - truth - predicted))
        est, truth, *_ = run(1.28, told=link, **kw)
        errs.append(est["offset"] - truth)
        sigs.append(est["sigma"])
    rms = math.sqrt(sum(e * e for e in errs) / runs)
    sig = math.sqrt(sum(x * x for x in sigs) / runs)
    print(
        f"asymmetric rates, 2 kbit/s up, 1 Mbit/s down: without the plan's "
        f"rates off by {predicted * 1e3:+.1f} ms (within {blind * 1e3:.2f} ms); "
        f"with them {rms * 1e3:.2f} ms RMS, sigma {sig * 1e3:.2f} ms"
    )
    return blind < 0.001 and rms <= 2 * max(sig, 0.0003)


def check_thermal(runs):
    """The TCXO's swing over an orbit, from +-0.5 to +-5 ppm: the sigma
    must stay honest, the error within twice it."""
    ok = True
    for swing in (0.5e-6, 1e-6, 2e-6, 5e-6):
        errs, sigs = [], []
        for seed in range(runs):
            est, truth, *_ = run(seed=seed, **thermal(seed, swing))
            errs.append(est["offset"] - truth)
            sigs.append(est["sigma"])
        rms = math.sqrt(sum(e * e for e in errs) / runs)
        sig = math.sqrt(sum(x * x for x in sigs) / runs)
        print(
            f"TCXO swinging +-{swing * 1e6:.1f} ppm: {rms * 1e3:.2f} ms RMS, "
            f"sigma {sig * 1e3:.2f} ms"
        )
        ok = ok and rms <= 2 * max(sig, 0.0003)
    return ok


def main(runs=20):
    header = (
        f"{'case':20s} {'win':>3s} {'n':>4s} {'session':>8s} {'err ms':>7s}"
        f" {'sigma':>6s} {'NTP ms':>7s}  model (last run)"
    )
    print(header)
    ok = table(
        [
            (name, lambda seed, o=owlt, g=geo, h=hidden: {"owlt": o, "hidden": h, **g})
            for name, owlt, geo, hidden in CASES
        ],
        runs,
    )
    print()
    print("Mission scenarios")
    print(header)
    ok = table(MISSIONS, runs) and ok
    print()
    ok = check_rates(runs) and ok
    ok = check_thermal(runs) and ok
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
