# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Sebastian Jennen
"""Checks of bptime's tests, on the JSON that bptime and bptimed print.

    check.py neighbors <bptime neighbors> <node> <owlt>
    check.py rejected  <bptime probe> <reason>
    check.py accepted  <bptime probe>
    check.py offplan   <bptime probe> <seq>
    check.py fitted    <bptime probe> <bptimed> <max error> [truth]
    check.py sized     <bptime probe> <requests> <max round trip>
    check.py session   <bptimed log> <min contacts> <max error> [truth]
    check.py spans     <bptimed log> <seconds>
    check.py retried   <bptimed log> <reason> <min contacts> <max error> [truth]
    check.py cold      <bptimed log> listen|probe <utcdelta> <max error>
    check.py biased    <bptimed log> <sizes> <up B/s> <down B/s> <max error> [truth]
    check.py chrony    <chronysock.py output> <max error> [truth]
    check.py dropped   <sizes>
    check.py corrupted <sizes>

A max error of "-" measures only (under vgcheck): a session must still
complete, every request answered over enough contacts, and if it was
rejected, then by the fit, not by the contact rules. truth is the true
offset (server minus client, s), 0 by default.

Exits 0 if the check holds.
"""

import json
import re
import runpy
import statistics
import sys
import time

SOCK_MAGIC = 0x534F434B


def load(path):
    with open(path) as f:
        return json.load(f)


def lines(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def session_ends(path):
    return [r for r in lines(path) if r.get("event") == "session_end"]


def judge(end, min_windows, max_offset, truth):
    """Whether one bptimed session meets the limits (see above)."""
    print(json.dumps(end))
    complete = end["received"] == end["sent"] and end["windows"] >= int(min_windows)
    if not end["ok"]:
        return max_offset == "-" and complete and end.get("stage") == "fit"
    err = end["offset"] - float(truth)
    print(
        f"offset {end['offset'] * 1e3:+.3f} ms (error {err * 1e3:+.3f} ms), "
        f"sigma {end['sigma'] * 1e3:.3f} ms, "
        f"plain NTP {end['plain_ntp_offset'] * 1e3:+.3f} ms, "
        f"{end['windows']} contact(s), {end['sent']} exchanges, "
        f"{end.get('off_plan_dropped', 0)} off the plan and "
        f"{end.get('delayed_dropped', 0)} far off the fit left out"
    )
    return complete and (max_offset == "-" or abs(err) <= float(max_offset))


def neighbors(path, node, owlt):
    report = load(path)
    for n in report["neighbors"]:
        if n["node"] == int(node):
            print(f"neighbor {node}: {n}")
            return (
                n["owlt"] == float(owlt)
                and n["out_until"] > report["now"]
                and n["in_until"] > report["now"]
            )
    print(f"no neighbor {node} in {report}")
    return False


def rejected(path, reason):
    report = load(path)
    print(f"ok={report['ok']} reasons={report['reasons']}")
    return not report["ok"] and any(reason in r for r in report["reasons"])


def accepted(path):
    report = load(path)
    print(
        f"ok={report['ok']} reasons={report['reasons']} "
        f"plan_changes={report['plan_changes']} "
        f"{report['received']} of {report['sent']} answered"
    )
    return report["ok"] and report["plan_changes"] == 0


def offplan(path, seq):
    """The probe accepted the session, and left out exchange 'seq' alone,
    its round trip off the plan."""
    report = load(path)
    out = [x for x in report["samples"] if not x["ok"]]
    print(f"ok={report['ok']} reasons={report['reasons']} left out:")
    for x in out:
        print(f"  seq {x['seq']}: {x.get('fault')}")
    return (
        report["ok"]
        and [x["seq"] for x in out] == [int(seq)]
        and "round trip" in out[0].get("fault", "")
    )


def fitted(path, bptimed, max_offset, truth="0"):
    """A probe's exchanges, fitted with bptimed's own estimator."""
    report = load(path)
    print(
        f"ok={report['ok']} reasons={report['reasons']} "
        f"{report['received']} of {report['sent']} answered"
    )
    if not report["ok"]:
        return False
    bt = runpy.run_path(bptimed, run_name="bptimed")
    try:
        est = bt["estimate"](report["samples"])
    except bt["Reject"] as e:
        print(f"fit rejected: {e}")
        for x in report["samples"]:
            up = (x["t2"] - x["t1"]) / 1e9
            down = (x["t4"] - x["t3"]) / 1e9
            print(f"  seq {x['seq']:3d}: up {up:.4f} s, down {down:.4f} s")
        return max_offset == "-"
    end = {
        "ok": True,
        "sent": report["sent"],
        "received": report["received"],
        "windows": report["windows"],
        "offset": est["offset"],
        "sigma": est["sigma"],
        "plain_ntp_offset": est["plain_ntp_offset_mean"],
        "off_plan_dropped": est["off_plan_dropped"],
        "delayed_dropped": est["delayed_dropped"],
    }
    return judge(end, 1, max_offset, truth)


def sized(path, count, max_rtt):
    """A session with no light time: 'count' requests, every one answered
    within max_rtt (s), at least the least interval apart.  Sized for a
    round trip so short, the burst takes the least interval between them,
    not an eighth of the round trip, and when timely, no more."""
    report = load(path)
    xs = report["samples"]
    least = report["min_interval"]
    gaps = [(xs[i + 1]["t1"] - xs[i]["t1"]) / 1e9 for i in range(len(xs) - 1)]
    rtts = [x["rtt"] for x in xs]
    print(
        f"{report['received']} of {report['sent']} answered, round trips "
        f"{min(rtts) * 1e3:.3f} to {max(rtts) * 1e3:.3f} ms, requests "
        f"{min(gaps):.3f} to {max(gaps):.3f} s apart, {least:.3f} s the least"
    )
    if not report["ok"] or report["sent"] != int(count):
        return False
    if report["received"] != report["sent"] or min(gaps) < 0.9 * least:
        return False
    return max_rtt == "-" or (max(rtts) <= float(max_rtt) and max(gaps) <= 1.1 * least)


def session(path, min_windows, max_offset, truth="0"):
    ends = session_ends(path)
    if len(ends) != 1:
        print(f"{len(ends)} sessions in {path}")
        return False
    return judge(ends[0], min_windows, max_offset, truth)


def spans(path, seconds):
    """The one session was asked to span 'seconds' and did, less a
    second: the probe stops once less than one interval is left."""
    ends = session_ends(path)
    if len(ends) != 1:
        print(f"{len(ends)} sessions in {path}")
        return False
    end = ends[0]
    print(
        f"span {end['span']:.1f} s, {end['min_span']} s asked; the server's "
        f"period {'used' if end.get('server_period_used') else 'not used'}"
    )
    return end["min_span"] == float(seconds) and end["span"] >= float(seconds) - 1


def retried(path, reason, min_windows, max_offset, truth="0"):
    """The first session rejected for 'reason', a later one accepted."""
    ends = session_ends(path)
    if len(ends) < 2:
        print(f"{len(ends)} sessions in {path}")
        return False
    first = ends[0]
    print(json.dumps(first))
    reasons = first.get("reasons", [])
    if first["ok"] or not any(reason in r for r in reasons):
        print(f"the first session was not rejected for '{reason}'")
        return False
    return judge(ends[-1], min_windows, max_offset, truth)


def cold(path, way, delta, max_offset):
    """A cold start with --utcdelta: node 2's utcdelta was 'delta' (s
    behind); a beacon put the offset within 2 s of it, between sessions
    ('listen') or ending one that had no reply ('probe'); utcdelta was
    corrected by it, and the next session, at the corrected utcdelta,
    was accepted within the limit."""
    events = lines(path)
    at = [i for i, e in enumerate(events) if e.get("event") == "coarse"]
    if not at:
        print(f"no coarse correction in {path}")
        return False
    c = events[at[0]]
    print(json.dumps(c))
    m = re.fullmatch(r"utcdelta (-?\d+) -> (-?\d+)", c["action"])
    if not m or int(m[1]) != int(delta) or abs(c["offset"] - int(delta)) > 2:
        print(f"not a correction of utcdelta {delta} by about {delta} s")
        return False
    if int(m[2]) != int(m[1]) - round(c["offset"]):
        print("utcdelta not corrected by the beacon's offset")
        return False
    before = [e for e in events[: at[0]] if e.get("event") == "session_end"]
    after = [e for e in events[at[0] :] if e.get("event") == "session_end"]
    if way == "listen" and before:
        print(f"{len(before)} session(s) before the beacon, none expected")
        return False
    if way == "probe" and (
        len(before) != 1
        or before[0]["ok"]
        or not any("beacon puts" in r for r in before[0].get("reasons", []))
    ):
        print(f"not one session ended by the beacon: {before}")
        return False
    if not after:
        print("no session after the correction")
        return False
    return judge(after[0], 1, max_offset, m[2])


def sizes(path):
    """Mean size of the datagrams the proxy passed, per direction, of
    those within 10 B of the median, and how many it dropped. A beacon on
    the way down, some 45 B short, is not a reply."""
    seen = {"up": [], "down": []}
    drops = 0
    with open(path) as f:
        for line in f:
            way, size, *rest = line.split()
            if rest == ["drop"]:
                drops += 1
            else:
                seen[way].append(int(size))
    typical = {}
    for way, v in seen.items():
        mid = statistics.median(v) if v else 0.0
        near = [x for x in v if abs(x - mid) <= 10]
        typical[way] = sum(near) / len(near) if near else 0.0
    return typical, drops


def biased(path, sizes_path, up_rate, down_rate, max_offset, truth="0"):
    """Uncorrected, the offset would be off by half the difference of the
    two legs' sending times, which two-way timing cannot see. bptimed
    corrects it from the plan's rates and ION's reckoning of the bytes;
    what is left is what that reckoning misses of the datagrams the proxy
    sent."""
    typical, _ = sizes(sizes_path)
    s_up = typical["up"] / float(up_rate) if float(up_rate) else 0.0
    s_down = typical["down"] / float(down_rate) if float(down_rate) else 0.0
    bias = (s_up - s_down) / 2
    ends = session_ends(path)
    if len(ends) != 1:
        print(f"{len(ends)} sessions in {path}")
        return False
    fix = ends[0].get("send_time_correction", 0.0)
    print(
        f"requests {typical['up']:.0f} B, {s_up * 1e3:.1f} ms to send; "
        f"replies {typical['down']:.0f} B, {s_down * 1e3:.1f} ms: "
        f"{bias * 1e3:+.1f} ms uncorrected, bptimed corrected "
        f"{fix * 1e3:+.1f} ms, {(bias + fix) * 1e3:+.1f} ms left"
    )
    return judge(ends[0], 1, max_offset, float(truth) + bias + fix)


def chrony(path, max_offset, truth="0"):
    sample = load(path)
    print(json.dumps(sample))
    if "error" in sample:
        return False
    return (
        sample["magic"] == SOCK_MAGIC
        and sample["pulse"] == 0
        and sample["leap"] == 0
        and abs(sample["time"] - time.time()) < 600
        and (
            max_offset == "-"
            or abs(sample["offset"] - float(truth)) <= float(max_offset)
        )
    )


def dropped(sizes_path):
    _, drops = sizes(sizes_path)
    print(f"{drops} datagram(s) dropped")
    return drops > 0


def corrupted(sizes_path):
    """The proxy corrupted one datagram, and passed it."""
    with open(sizes_path) as f:
        hits = [x for x in f if "corrupt@" in x]
    print(f"{len(hits)} datagram(s) corrupted: {''.join(hits).strip()}")
    return len(hits) == 1


CHECKS = {
    "neighbors": neighbors,
    "rejected": rejected,
    "accepted": accepted,
    "offplan": offplan,
    "fitted": fitted,
    "sized": sized,
    "session": session,
    "spans": spans,
    "retried": retried,
    "cold": cold,
    "biased": biased,
    "chrony": chrony,
    "dropped": dropped,
    "corrupted": corrupted,
}

if __name__ == "__main__":
    sys.exit(0 if CHECKS[sys.argv[1]](*sys.argv[2:]) else 1)
