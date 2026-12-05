# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Sebastian Jennen
"""UDP proxy that puts a moving light time between two ION nodes.

Ground-frame geometry: a signal the client emits at t takes the one-way
light time rho(t) = RHO0 + K*(t - T0) to the ground. A signal the ground
emits at T3 takes rho(T3)/(1 - K) back, as the client keeps receding
while it travels. The legs differ, so plain NTP is off by about K*rho;
bptime's estimator corrects for it.

    python3 delayproxy.py RHO0 K UP_PORT UP_TO DOWN_PORT DOWN_TO [options]

Datagrams to 127.0.0.1:UP_PORT go to 127.0.0.1:UP_TO (client to ground),
those to DOWN_PORT go to DOWN_TO (ground to client). Options:

    --up-rate B, --down-rate B   the link's rate in bytes/s: a datagram
                                 waits for the ones before it, takes
                                 its length / rate to send, then
                                 travels (a radio's serialization)
    --outage FILE                drop every datagram while FILE exists
    --loss P --seed N            drop each datagram with probability P
    --drop WAY:N[:BYTES]         drop the N-th datagram up or down,
                                 from 1, counting only those of at
                                 least BYTES (to pick out data from
                                 control traffic); may be repeated
    --sizes FILE                 append "up|down <bytes> [drop]" per
                                 datagram
"""

import argparse
import asyncio
import os
import random
import time


class Link(asyncio.DatagramProtocol):
    def __init__(self, name, delay, dst, out, args, rnd):
        self.name = name
        self.delay = delay
        self.dst = dst
        self.out = out
        self.args = args
        self.rnd = rnd
        self.rate = args.up_rate if name == "up" else args.down_rate
        self.free_at = 0.0  # when the link has sent what it holds
        # [n, min bytes, seen so far] per --drop rule for this way
        self.rules = []
        for rule in args.drop:
            way, n, *least = rule.split(":")
            if way == name:
                self.rules.append([int(n), int(least[0]) if least else 0, 0])

    def picked(self, size):
        """Whether a --drop rule picks this datagram."""
        hit = False
        for rule in self.rules:
            if size >= rule[1]:
                rule[2] += 1
                hit = hit or rule[2] == rule[0]
        return hit

    def datagram_received(self, data, addr):
        args = self.args
        picked = self.picked(len(data))
        drop = (
            (args.outage and os.path.exists(args.outage))
            or (args.loss and self.rnd.random() < args.loss)
            or picked
        )
        if args.sizes:
            with open(args.sizes, "a") as f:
                f.write(f"{self.name} {len(data)}{' drop' if drop else ''}\n")
        if drop:
            return
        now = time.time()
        sent = now
        if self.rate:
            sent = max(now, self.free_at) + len(data) / self.rate
            self.free_at = sent
        at = sent + self.delay(sent)
        loop = asyncio.get_running_loop()
        loop.call_later(at - now, self.out.sendto, data, self.dst)


async def serve(args):
    t0 = time.time()
    rnd = random.Random(args.seed)

    def up(t):
        return args.rho0 + args.k * (t - t0)

    def down(t):
        return up(t) / (1 - args.k)

    loop = asyncio.get_running_loop()
    out, _ = await loop.create_datagram_endpoint(
        asyncio.DatagramProtocol, local_addr=("127.0.0.1", 0)
    )
    for name, port, dst, delay in (
        ("up", args.up_port, ("127.0.0.1", args.up_to), up),
        ("down", args.down_port, ("127.0.0.1", args.down_to), down),
    ):
        await loop.create_datagram_endpoint(
            lambda n=name, d=delay, a=dst: Link(n, d, a, out, args, rnd),
            local_addr=("127.0.0.1", port),
        )
    print(f"delayproxy rho0={args.rho0} K={args.k}", flush=True)
    await asyncio.Event().wait()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("rho0", type=float)
    ap.add_argument("k", type=float)
    for a in ("up_port", "up_to", "down_port", "down_to"):
        ap.add_argument(a, type=int)
    ap.add_argument("--up-rate", type=float, default=0.0)
    ap.add_argument("--down-rate", type=float, default=0.0)
    ap.add_argument("--outage")
    ap.add_argument("--loss", type=float, default=0.0)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--drop", action="append", default=[])
    ap.add_argument("--sizes")
    asyncio.run(serve(ap.parse_args()))


if __name__ == "__main__":
    main()
