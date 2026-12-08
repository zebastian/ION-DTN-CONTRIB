#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Sebastian Jennen
"""Checks linkimpair on real packets, in namespaces of its own.

    selftest.py [LINKIMPAIR]

Runs itself again as root of new user and network namespaces, queues a
UDP port's traffic both ways with iptables, and sends numbered
datagrams through linkimpair:

  1. -l 25 -s 7 drops the very packets random() picks after srandom(7),
     as linkimpair always has: a seed replays the losses it did
  2. -p, with -d and -l per direction: each way its own delay and loss
  3. -g: the losses come in fades as long as asked for, and take the
     share of the time that linkimpair reports faded
  4. -L: the fades' lengths are lognormal, of the mean and spread asked
     for (from -S, without packets)

Needs unshare, ip, iptables and the kernel's NFQUEUE. Exits 0 if every
check holds, 77 (skipped) if the namespaces or the queue can't be had.
"""

import ctypes
import ctypes.util
import math
import os
import socket
import statistics
import struct
import subprocess
import sys
import threading
import time

PORT = 40100  # -p: up is towards it
PEER = 40101
QUEUE = 5
SKIP = 77
SO_TIMESTAMPNS = getattr(socket, "SO_TIMESTAMPNS", 35)


def namespaced():
    """Runs this script again in its namespaces; its exit status."""
    env = dict(os.environ, LINKIMPAIR_SELFTEST_NS="1")
    cmd = ["unshare", "--user", "--map-root-user", "--net"]
    try:
        if subprocess.call([*cmd, "true"], stderr=subprocess.DEVNULL):
            print("SKIP: no user and network namespaces")
            return SKIP
    except OSError:
        print("SKIP: no unshare")
        return SKIP
    return subprocess.call([*cmd, sys.executable, *sys.argv], env=env)


def setup():
    subprocess.check_call(["ip", "link", "set", "lo", "up"])
    for match in ("--dport", "--sport"):
        subprocess.check_call(
            ["iptables", "-I", "OUTPUT", "-p", "udp", match, str(PORT)]
            + ["-j", "NFQUEUE", "--queue-num", str(QUEUE)]
        )


class Receiver(threading.Thread):
    """Takes the datagrams one socket gets: seq -> one-way delay, s."""

    def __init__(self, sock):
        super().__init__(daemon=True)
        self.sock = sock
        self.got = {}
        self.sock.settimeout(0.1)
        # The kernel's time of arrival: this thread may get to a
        # datagram late, while the sender holds the interpreter.
        self.sock.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        self.stop = False

    def run(self):
        while not self.stop:
            try:
                data, cmsgs, _, _ = self.sock.recvmsg(64, 64)
            except socket.timeout:  # noqa: UP041
                continue
            seq, sent = struct.unpack("!Id", data[:12])
            for level, kind, stamp in cmsgs:
                if (level, kind) == (socket.SOL_SOCKET, SO_TIMESTAMPNS):
                    sec, nsec = struct.unpack("@ll", stamp[:16])
                    self.got[seq] = sec + nsec * 1e-9 - sent


def run(args, sends, wait):
    """Runs linkimpair with args and sends (way, seq, at) datagrams, at
    seconds from the start; what each way received, and its report."""
    up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    up.bind(("127.0.0.1", PEER))
    down = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    down.bind(("127.0.0.1", PORT))
    rx = {"up": Receiver(down), "down": Receiver(up)}
    for r in rx.values():
        r.start()
    proc = subprocess.Popen(
        [LINKIMPAIR, "-q", str(QUEUE), "-v", *args],
        stderr=subprocess.PIPE,
        text=True,
    )
    line = proc.stderr.readline()
    if "linkimpair: queue" not in line:
        proc.wait()
        print(f"SKIP: linkimpair can't run: {line.strip()}")
        sys.exit(SKIP)
    if "-p" in args:
        proc.stderr.readline()
    t0 = time.time()
    for way, seq, at in sends:
        delay = t0 + at - time.time()
        if delay > 0.0005:
            time.sleep(delay - 0.0005)
        while time.time() < t0 + at:
            pass
        sock, to = (up, PORT) if way == "up" else (down, PEER)
        sock.sendto(struct.pack("!Id", seq, time.time()), ("127.0.0.1", to))
    time.sleep(wait)
    proc.terminate()
    report = proc.stderr.read()
    proc.wait()
    for r in rx.values():
        r.stop = True
        r.join()
    up.close()
    down.close()
    return {w: r.got for w, r in rx.items()}, report


FAILED = []


def check(what, ok, detail):
    print(f"  {'PASS' if ok else 'FAIL'}: {what}: {detail}")
    if not ok:
        FAILED.append(what)


def legacy():
    print("1: -l 25 -s 7, as random() has always drawn it...")
    n = 2000
    libc = ctypes.CDLL(ctypes.util.find_library("c"))
    libc.random.restype = ctypes.c_long
    libc.srandom(7)
    want = {i for i in range(n) if libc.random() % 100 < 25}
    got, _ = run(["-l", "25", "-s", "7"], [("up", i, i * 2e-4) for i in range(n)], 0.5)
    lost = set(range(n)) - set(got["up"])
    check(
        "the packets random() picks are dropped, and only those",
        lost == want,
        f"{len(lost)} of {n} dropped, {len(lost ^ want)} unlike random()",
    )


def per_way():
    print("2: -p, -d 10/40 and -l 0/50: each way its own...")
    n = 1000
    sends = []
    for i in range(n):
        sends += [("up", i, i * 1e-3), ("down", i, i * 1e-3 + 5e-4)]
    got, _ = run(["-p", str(PORT), "-d", "10/40", "-l", "0/50", "-s", "3"], sends, 0.5)
    for way, ms, pct in (("up", 10, 0), ("down", 40, 50)):
        delay = statistics.median(got[way].values()) * 1e3
        lost = 100.0 * (n - len(got[way])) / n
        check(
            f"{way}: {ms} ms, {pct}% lost",
            abs(delay - ms) < 3 and abs(lost - pct) < 5,
            f"{delay:.1f} ms (median), {lost:.1f}% lost",
        )


def fades():
    print("3: -g 200:50, fades of 50 ms every 250 ms...")
    n = 20000  # one each ms
    got, report = run(
        ["-g", "200:50", "-s", "5"], [("up", i, i * 1e-3) for i in range(n)], 0.5
    )
    seen = got["up"]
    runs = []
    length = 0
    for i in range(n):
        if i in seen:
            if length:
                runs.append(length)
            length = 0
        else:
            length += 1
    if length:
        runs.append(length)
    lost = 100.0 * (n - len(seen)) / n
    faded = [x for x in report.splitlines() if "fades in" in x]
    pct = float(faded[0].split("%")[0].split()[-1]) if faded else -1.0
    print(f"  {faded[0] if faded else report.strip()}")
    check(
        "the losses take the share of the time faded",
        abs(lost - pct) < 3,
        f"{lost:.1f}% of the packets lost, {pct:.1f}% of the time faded",
    )
    mean = statistics.mean(runs) if runs else 0.0
    check(
        "they come in fades of about 50 ms, not one by one",
        30 < mean < 70,
        f"{len(runs)} runs of losses, {mean:.1f} ms each on average",
    )


def lognormal():
    print("4: -g 200:50 -L 0.67, lognormal fades of 50 ms...")
    out = subprocess.run(
        [LINKIMPAIR, "-S", "3600", "-v", "-g", "200:50", "-L", "0.67", "-s", "5"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    ms = [
        float(x.split(", ")[-1].split()[0])
        for x in out.splitlines()
        if " fade at " in x
    ]
    logs = [math.log(x) for x in ms if x > 0]
    mean = statistics.mean(ms) if ms else 0.0
    sigma = statistics.stdev(logs) if len(logs) > 1 else 0.0
    check(
        "they are 50 ms long on average, sigma 0.67 of their log",
        abs(mean - 50) < 2.5 and abs(sigma - 0.67) < 0.03,
        f"{len(ms)} fades, {mean:.1f} ms on average, sigma {sigma:.3f}",
    )


if __name__ == "__main__":
    if os.environ.get("LINKIMPAIR_SELFTEST_NS") != "1":
        sys.exit(namespaced())
    LINKIMPAIR = os.path.abspath(
        sys.argv[1]
        if len(sys.argv) > 1
        else os.path.join(os.path.dirname(__file__), "linkimpair")
    )
    setup()
    legacy()
    per_way()
    fades()
    lognormal()
    print("FAILED: " + ", ".join(FAILED) if FAILED else "All checks passed.")
    sys.exit(1 if FAILED else 0)
