# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Sebastian Jennen
"""Checks for the bptime-2node test; each prints what it found and exits 0
if it holds, 1 if not.

    python3 check.py neighbors FILE NODE OWLT
        `bptime neighbors` lists NODE, in contact both ways, at OWLT.
    python3 check.py rejected FILE REASON
        `bptime probe` rejected the session, with REASON among its reasons.
    python3 check.py session FILE MIN_WINDOWS MAX_OFFSET
        bptimed's one session was accepted, over at least MIN_WINDOWS
        contacts, with |offset| at most MAX_OFFSET seconds.
    python3 check.py chrony FILE MAX_OFFSET
        the sample chronysock.py took is chrony's SOCK format, recent,
        with |offset| at most MAX_OFFSET seconds.
"""

import json
import sys
import time

SOCK_MAGIC = 0x534F434B


def load(path):
    with open(path) as f:
        return json.load(f)


def lines(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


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


def session(path, min_windows, max_offset):
    ends = [r for r in lines(path) if r.get("event") == "session_end"]
    if len(ends) != 1:
        print(f"{len(ends)} sessions in {path}")
        return False
    end = ends[0]
    print(json.dumps(end))
    if not end["ok"]:
        return False
    print(
        f"offset {end['offset'] * 1e3:+.3f} ms, sigma {end['sigma'] * 1e3:.3f} ms, "
        f"plain NTP {end['plain_ntp_offset'] * 1e3:+.3f} ms, "
        f"{end['windows']} contact(s), {end['sent']} exchanges"
    )
    return end["windows"] >= int(min_windows) and abs(end["offset"]) <= float(
        max_offset
    )


def chrony(path, max_offset):
    sample = load(path)
    print(json.dumps(sample))
    if "error" in sample:
        return False
    return (
        sample["magic"] == SOCK_MAGIC
        and sample["pulse"] == 0
        and sample["leap"] == 0
        and abs(sample["time"] - time.time()) < 600
        and abs(sample["offset"]) <= float(max_offset)
    )


CHECKS = {
    "neighbors": neighbors,
    "rejected": rejected,
    "session": session,
    "chrony": chrony,
}

if __name__ == "__main__":
    sys.exit(0 if CHECKS[sys.argv[1]](*sys.argv[2:]) else 1)
