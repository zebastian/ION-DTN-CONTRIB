# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Sebastian Jennen
"""bptime's frame convention against the truth in an inertial frame.

Two-way timing measures the range between the nodes and how it changes,
never how each node moves on its own. The legs differ by the client's
motion along the line of sight alone, so the offset depends on how the
relative motion is split between the two nodes: in a frame in which the
server moves at u along the line, taking it as at rest is off by
rho*u/c. bptime takes the server as at rest.

Here both nodes move in an inertial frame: 2-D, circular coplanar
orbits, flat space, every light time solved in that frame. The offset
bptimed's estimator reports is compared with the true one, in each frame
that fits the scenario, for splits that need no ephemeris:

  server at rest   bptime's default
  symmetric        half the relative motion each
  client at rest   plain NTP's assumption
  period always    a sinusoid at the server's own period (its orbit, or
                   its body's rotation) taken as the server's motion,
                   whenever the session spans an eighth of the period
  period chosen    that, where it is the more certain (bptimed
                   --server-period)

The last two run on sessions that span the period, as bptimed
--server-period asks the probe for (up to 12 h, the probe's longest
session); the others on the probe's usual ones.

"frame term" is rho*u/c, u the server's speed along the line, averaged
over the session's exchanges: what "server at rest" is off by in theory.
Errors and sigma are RMS over the runs, in ms; "chosen" counts the runs
in which the period was used; "session" is the mean session length, the
usual and the one spanning the period.

    python3 bptime_frame_sim.py                 the checks below (12 runs)
    python3 bptime_frame_sim.py --table [runs]  the table alone

The checks: without noise, "server at rest" is off by the frame term,
within 0.2 ms + 1 % + a quarter of how much the term varies over the
session (the fit weights the exchanges unequally: where the server's
speed changes within a session, its mean depends on it); with noise, "period chosen" is never more than
10 % + 0.05 ms worse than "server at rest", and where the server
orbits, it is under a quarter of it.
"""

import math
import os
import random
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from bptime_sim_test import (
    DSN_ROTATION,
    R_EARTH,
    R_MOON,
    SIDEREAL_DAY,
    schedule,
)

BPTIMED = os.environ.get("BPTIMED") or os.path.join(HERE, "..", "src", "bptimed")
_bptimed = runpy.run_path(BPTIMED, run_name="bptimed")
estimate = _bptimed["estimate"]
fit = _bptimed["_fit"]
Reject = _bptimed["Reject"]
C = _bptimed["C"]
MAX_SPAN = _bptimed["MAX_SPAN"]

AU = 1.495978707e11
GM_SUN = 1.32712440018e20
GM_EARTH = 3.986004418e14
GM_MOON = 4.9048695e12
GM_MARS = 4.282837e13
R_MARS = 3389.5e3
MARS_DAY = 88642.7
MOON_DAY = 27.321661 * 86400

REST, CHOSEN = "server at rest", "period chosen"
VARIANTS = [  # name, function, frame, with the server's period
    (REST, estimate, "ground", False),
    ("symmetric", estimate, "symmetric", False),
    ("client at rest", estimate, "none", False),
    ("period always", fit, "ground", True),
    (CHOSEN, estimate, "ground", True),
]


# --- geometry: positions (x, y) in m against T in s -------------------


def still(T):
    return (0.0, 0.0)


def circle(center, radius, period, phase):
    w = 2 * math.pi / period

    def pos(T):
        cx, cy = center(T)
        return (
            cx + radius * math.cos(w * T + phase),
            cy + radius * math.sin(w * T + phase),
        )

    return pos


def orbit(center, radius, gm, phase):
    return circle(center, radius, 2 * math.pi * math.sqrt(radius**3 / gm), phase)


def planet(a_au, phase):
    return orbit(still, a_au * AU, GM_SUN, phase)


def sub(a, b):
    return (a[0] - b[0], a[1] - b[1])


def norm(a):
    return math.hypot(a[0], a[1])


def unit(a):
    n = norm(a)
    return (a[0] / n, a[1] / n)


def dot(a, b):
    return a[0] * b[0] + a[1] * b[1]


def sees(station, body, target, min_cos):
    """Whether 'station' on 'body' sees 'target': the angle between its
    zenith and the target's direction has a cosine of at least min_cos."""

    def vis(T):
        s = station(T)
        return dot(unit(sub(s, body(T))), unit(sub(target(T), s))) >= min_cos

    return vis


def unocculted(sat, body, radius, observer):
    """Whether 'sat' is not behind 'body' as seen from 'observer'."""

    def vis(T):
        o = sub(sat(T), body(T))
        d = unit(sub(observer(T), body(T)))
        along = dot(o, d)
        return along >= 0 or abs(o[0] * d[1] - o[1] * d[0]) >= radius

    return vis


def first(vis, t0, step=60.0, limit=3 * 86400):
    """The first time from t0 on at which vis turns true."""
    t = t0
    while vis(t):
        t += step
    while not vis(t):
        t += step
        if t - t0 > limit:
            raise RuntimeError("never visible")
    return t


# --- scenarios: client <- server --------------------------------------
# Each gives server and client trajectories in a primary's frame, the
# link's visibility, when the session starts, the server's rotation
# period, and the frames to judge in: name -> the origin's trajectory.


def leo(rnd):
    station = circle(still, R_EARTH, SIDEREAL_DAY, 0.0)
    sat = orbit(still, R_EARTH + 500e3, GM_EARTH, 0.0)
    vis = sees(station, still, sat, math.cos(math.radians(80)))
    half = 0.0
    while vis(half + 1.0):
        half += 1.0
    return {
        "server": station,
        "client": sat,
        "visible": vis,
        "start": rnd.uniform(-half, half - 30.0),
        "period": SIDEREAL_DAY,
        "frames": {"geocentric": still},
    }


def lunar_lander(rnd):
    orbiter = orbit(still, R_MOON + 100e3, GM_MOON, 0.0)
    lander = circle(still, R_MOON, MOON_DAY, 0.0)
    vis = sees(lander, still, orbiter, math.cos(math.radians(80)))
    half = 0.0
    while vis(half + 1.0):
        half += 1.0
    return {
        "server": orbiter,
        "client": lander,
        "visible": vis,
        "start": rnd.uniform(-half, half - 30.0),
        "period": 2 * math.pi * math.sqrt((R_MOON + 100e3) ** 3 / GM_MOON),
        "frames": {"selenocentric": still},
    }


def nrho(rnd):
    station = circle(still, DSN_ROTATION, SIDEREAL_DAY, rnd.uniform(0, 2 * math.pi))
    moon = orbit(still, 384400e3, GM_EARTH, rnd.uniform(0, 2 * math.pi))
    halo = circle(moon, 20000e3, 6.56 * 86400, rnd.uniform(0, 2 * math.pi))
    vis = sees(station, still, halo, 0.5)
    return {
        "server": station,
        "client": halo,
        "visible": vis,
        "start": first(vis, 0.0) + rnd.uniform(0, 7 * 3600),
        "period": SIDEREAL_DAY,
        "frames": {"geocentric": still},
    }


def deep_space(a_au, orbiter):
    """A DSN station <- a spacecraft at a planet (in a low orbit around
    it, if 'orbiter'), from AOS. Judged in the barycentric frame and in
    the Earth's."""

    def make(rnd):
        earth = planet(1.0, rnd.uniform(0, 2 * math.pi))
        body = planet(a_au, rnd.uniform(0, 2 * math.pi))
        station = circle(earth, DSN_ROTATION, SIDEREAL_DAY, rnd.uniform(0, 2 * math.pi))
        craft, vis = body, sees(station, earth, body, 0.5)
        if orbiter:
            craft = orbit(body, R_MARS + 300e3, GM_MARS, rnd.uniform(0, 2 * math.pi))
            up = sees(station, earth, craft, 0.5)
            clear = unocculted(craft, body, R_MARS, earth)

            def vis(T):
                return up(T) and clear(T)

        return {
            "server": station,
            "client": craft,
            "visible": vis,
            "start": first(sees(station, earth, body, 0.5), 0.0),
            "period": SIDEREAL_DAY,
            "frames": {"barycentric": still, "Earth-centred": earth},
        }

    return make


def mars_server(rnd):
    """The other way round: a Mars orbiter serves time to a DSN station.
    Judged in the barycentric frame and in Mars's."""
    earth = planet(1.0, rnd.uniform(0, 2 * math.pi))
    mars = planet(1.523679, rnd.uniform(0, 2 * math.pi))
    station = circle(earth, DSN_ROTATION, SIDEREAL_DAY, rnd.uniform(0, 2 * math.pi))
    radius = R_MARS + 300e3
    craft = orbit(mars, radius, GM_MARS, rnd.uniform(0, 2 * math.pi))
    up = sees(station, earth, craft, 0.5)
    clear = unocculted(craft, mars, R_MARS, earth)
    return {
        "server": craft,
        "client": station,
        "visible": lambda T: up(T) and clear(T),
        "start": first(sees(station, earth, mars, 0.5), 0.0),
        "period": 2 * math.pi * math.sqrt(radius**3 / GM_MARS),
        "frames": {"barycentric": still, "Mars-centred": mars},
    }


SCENARIOS = [
    ("LEO 500 km <- station", leo),
    ("lunar lander <- LLO", lunar_lander),
    ("lunar NRHO <- DSN", nrho),
    ("Mars orbiter <- DSN", deep_space(1.523679, True)),
    ("Jupiter <- DSN", deep_space(5.2026, False)),
    ("DSN <- Mars orbiter", mars_server),
]


# --- one session -------------------------------------------------------


def session(
    sc, origin, seed, off=0.25, drift=2e-7, dwell=0.004, jitter=0.0005, min_span=0.0
):
    """Samples of one session in the frame whose origin moves as
    'origin', the client's clock off by off + drift*(T - T0), spanning at
    least min_span; the frame term rho*u/c of each exchange; the one-way
    light time."""
    rnd = random.Random(seed * 7 + 1)

    def server(T):
        return sub(sc["server"](T), origin(T))

    def client(T):
        return sub(sc["client"](T), origin(T))

    T0 = sc["start"]
    rho0 = norm(sub(server(T0), client(T0))) / C
    times, _ = schedule(
        2 * rho0 + dwell, lambda t: sc["visible"](T0 + t), min_span=min_span
    )

    def clk(T):
        return T + off + drift * (T - T0)

    def j():
        return rnd.gauss(0, jitter)

    samples, terms = [], []
    for ts in times:
        T1 = T0 + ts
        p1 = client(T1)
        d1 = rho0
        for _ in range(8):
            d1 = norm(sub(server(T1 + d1), p1)) / C
        T2 = T1 + d1
        T3 = T2 + dwell
        p3 = server(T3)
        d2 = d1
        for _ in range(8):
            d2 = norm(sub(client(T3 + d2), p3)) / C
        T4 = T3 + d2
        samples.append(
            {
                "t1": round((clk(T1) + j()) * 1e9),
                "t2": round((T2 + j()) * 1e9),
                "t3": round((T3 + j()) * 1e9),
                "t4": round((clk(T4) + j()) * 1e9),
            }
        )
        los = unit(sub(server(T2), p1))  # from the client
        v = sub(server(T2 + 1.0), server(T2 - 1.0))
        terms.append((d1 + d2) / 2 * dot(v, los) / 2 / C)
    return samples, (off, drift, T0), terms, rho0


def truth(est, clock):
    off, drift, T0 = clock
    T = (est["tag_local"] - off + drift * T0) / (1 + drift)
    return -(off + drift * (T - T0))


def hours(samples):
    return (samples[-1]["t4"] - samples[0]["t1"]) / 3600e9


def length(h):
    if h < 1 / 30:
        return f"{h * 3600:.0f} s"
    return f"{h * 60:.0f} min" if h < 2 else f"{h:.1f} h"


def run(sc, fname, seed, jitter, variants):
    """One session judged in frame 'fname': the frame term's mean over
    the exchanges and how much it varies, the one-way light time, per
    variant (error, sigma, period used) or None, and the session lengths
    (h), the usual and the one spanning the server's period."""
    origin = sc["frames"][fname]
    samples, clock, terms, rho = session(sc, origin, seed, jitter=jitter)
    longer = samples
    if sc["period"] <= MAX_SPAN and any(p for *_, p in variants):
        longer = session(sc, origin, seed, jitter=jitter, min_span=sc["period"])[0]
    term = sum(terms) / len(terms)
    spread = math.sqrt(sum((t - term) ** 2 for t in terms) / len(terms))
    out = {}
    for v, f, frame, period in variants:
        try:
            est = f(
                longer if period else samples,
                frame=frame,
                server_period=sc["period"] if period else None,
                max_sigma=1.0,
                timestamp_sigma=max(jitter, 1e-6),
                max_rtt_resid=1.0,
                max_offset_resid=1.0,
            )
        except Reject:
            out[v] = None
            continue
        used = est.get("server_period_used", est["server_period_fitted"])
        out[v] = (est["offset"] - truth(est, clock), est["sigma"], used)
    out["hours"] = (hours(samples), hours(longer))
    return (term, spread), rho, out


def rms(xs):
    return math.sqrt(sum(x * x for x in xs) / len(xs)) if xs else math.nan


def table(runs, jitter=0.0005, variants=VARIANTS):
    """{(scenario, frame): {"term": RMS, "owlt": (lo, hi), "runs": [...],
    variant: (RMS error, RMS sigma, runs used the period, rejected)}}"""
    out = {}
    for name, make in SCENARIOS:
        for fname in make(random.Random(0))["frames"]:
            res = [
                run(make(random.Random(k)), fname, k, jitter, variants)
                for k in range(runs)
            ]
            row = {
                "term": rms([t for (t, _), _, _ in res]),
                "owlt": (min(r for _, r, _ in res), max(r for _, r, _ in res)),
                "runs": res,
            }
            for v, *_ in variants:
                got = [o[v] for _, _, o in res if o[v] is not None]
                row[v] = (
                    rms([e for e, _, _ in got]),
                    rms([s for _, s, _ in got]),
                    sum(1 for *_, u in got if u),
                    len(res) - len(got),
                )
            row["hours"] = tuple(
                sum(o["hours"][i] for _, _, o in res) / len(res) for i in (0, 1)
            )
            out[(name, fname)] = row
    return out


def owlt(lo, hi):
    if hi < 60:
        return f"{lo:.1f} s" if hi - lo < 0.05 else f"{lo:.1f}-{hi:.1f} s"
    if hi - lo < 60:
        return f"{lo / 60:.0f} min"
    return f"{lo / 60:.0f}-{hi / 60:.0f} min"


def show(rows, runs):
    print(f"RMS over {runs} runs, ms; sigma for {REST!r} and {CHOSEN!r}")
    print(
        f"{'client <- server':22s} {'frame':13s} {'OWLT':>9s} {'term':>7s}"
        + "".join(f" {v:>14s}" for v, *_ in VARIANTS)
        + f" {'sigma':>7s} {'sigma':>7s} {'chosen':>6s} {'session':>15s}"
    )
    for (name, fname), row in rows.items():
        line = (
            f"{name:22s} {fname:13s} {owlt(*row['owlt']):>9s} {row['term'] * 1e3:7.3f}"
        )
        for v, *_ in VARIANTS:
            err, _, _, rej = row[v]
            line += f" {err * 1e3:14.3f}" if not rej else f" {str(rej) + ' rej.':>14s}"
        line += f" {row[REST][1] * 1e3:7.3f} {row[CHOSEN][1] * 1e3:7.3f}"
        line += f" {row[CHOSEN][2]:3d}/{runs}"
        line += " {:>7s}/{:>7s}".format(*map(length, row["hours"]))
        print(line)


def check(runs):
    fails = 0

    def judge(ok, what):
        nonlocal fails
        print(f"{'PASS' if ok else 'FAIL'}: {what}")
        fails += 0 if ok else 1

    for (name, fname), row in table(runs, 0.0, VARIANTS[:1]).items():
        worst = -math.inf
        for (term, spread), _, out in row["runs"]:
            err = out[REST][0] if out[REST] else math.inf
            worst = max(worst, abs(err - term) - 0.01 * abs(term) - spread / 4)
        judge(
            worst <= 2e-4,
            f"no noise, {name}, {fname}: server at rest off by the frame "
            f"term (RMS {row['term'] * 1e3:.3f} ms) within "
            f"{worst * 1e3:+.3f} ms + 1 % + a quarter of its spread",
        )
    rows = table(runs)
    show(rows, runs)
    for (name, fname), row in rows.items():
        rest, chosen = row[REST][0], row[CHOSEN][0]
        judge(
            chosen <= 1.1 * rest + 5e-5,
            f"{name}, {fname}: period chosen {chosen * 1e3:.3f} ms RMS, "
            f"server at rest {rest * 1e3:.3f}",
        )
    for key in (("DSN <- Mars orbiter", "Mars-centred"),):
        rest, chosen = rows[key][REST][0], rows[key][CHOSEN][0]
        judge(
            chosen <= 0.25 * rest,
            f"{', '.join(key)}: sessions spanning the orbit, which is taken "
            f"out, {chosen * 1e3:.3f} ms RMS against {rest * 1e3:.3f}",
        )
    return 1 if fails else 0


def main(argv):
    if argv and argv[0] == "--table":
        runs = int(argv[1]) if len(argv) > 1 else 10
        show(table(runs), runs)
        return 0
    return check(int(argv[0]) if argv else 12)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
