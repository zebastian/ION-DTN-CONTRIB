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
                                 travels (a radio's serialization); a
                                 datagram lost on the way took its
                                 time to send all the same
    --outage FILE                drop every datagram on the air while
                                 FILE exists: as its sending starts or
                                 as it ends
    --loss [WAY:]P               drop each datagram with probability P,
                                 up, down or (no WAY) both ways
    --drop WAY:N[:BYTES]         drop the N-th datagram up or down,
                                 from 1, counting only those of at
                                 least BYTES (to pick out data from
                                 control traffic); may be repeated
    --corrupt [WAY:]P            corrupt each datagram with probability
                                 P, up, down or both ways
    --corrupt-nth WAY:N[:BYTES]  corrupt the N-th datagram up or down,
                                 counted as for --drop; may be repeated
    --errors MODEL               what corrupting does (default burst):
                                   bit          one bit flipped
                                   burst[:MEAN] a burst of MEAN bits on
                                                average (5), its first
                                                and last bit flipped and
                                                half of those between,
                                                as a Viterbi decoder
                                                leaves them
                                   byte[:N]     N bytes (1), anywhere,
                                                each XORed with a random
                                                non-zero value, as
                                                Reed-Solomon symbols
    --skip B                     corrupt only past the datagram's first
                                 B bytes, its headers (default 0)
    --seed N                     seeds loss and corruption: each way
                                 draws each from a stream of its own,
                                 so that one leaves the other alone
    --sizes FILE                 append "up|down <bytes> [drop]" per
                                 datagram, or "corrupt@<bit>+<bits>":
                                 the first bit hit, counted from 0
                                 (most significant first), and how
                                 many bits the errors span

A corrupted datagram travels with a valid UDP checksum: the proxy sends
it anew, so the node's own checks are what is tested. On a real link a
frame's CRC turns nearly every error into a lost frame; corruption is
for testing what gets through a link that doesn't check.
"""

import argparse
import asyncio
import os
import random
import time

WAYS = ("up", "down")


def way_prob(text):
    """A [WAY:]P option."""
    way, _, p = text.rpartition(":")
    if way not in ("", *WAYS):
        raise argparse.ArgumentTypeError(f"'{way}' is neither up nor down")
    return way, float(p)


def way_nth(text):
    """A WAY:N[:BYTES] option."""
    way, n, *least = text.split(":")
    if way not in WAYS or len(least) > 1:
        raise argparse.ArgumentTypeError(f"'{text}' is not WAY:N[:BYTES]")
    return way, int(n), int(least[0]) if least else 0


def error_model(text):
    """An --errors option: the model, and its mean bits or bytes."""
    model, _, size = text.partition(":")
    if model == "bit" and not size:
        return model, 1
    if model == "burst":
        return model, float(size) if size else 5.0
    if model == "byte":
        return model, int(size) if size else 1
    raise argparse.ArgumentTypeError(f"no error model '{text}'")


def for_way(options, name):
    """The probability [WAY:]P options give this way: the last one."""
    p = 0.0
    for way, value in options:
        if way in ("", name):
            p = value
    return p


class Picker:
    """The WAY:N[:BYTES] rules of one option, for one way."""

    def __init__(self, rules, name):
        # [n, min bytes, seen so far] per rule for this way
        self.rules = [[n, least, 0] for way, n, least in rules if way == name]

    def picks(self, size):
        hit = False
        for rule in self.rules:
            if size >= rule[1]:
                rule[2] += 1
                hit = hit or rule[2] == rule[0]
        return hit


def corrupt(data, model, size, skip, rnd):
    """data with errors put in past its first skip bytes, and the first
    bit hit and how many bits the errors span; data as it was, and
    None, if it has nothing past them."""
    buf = bytearray(data)
    bits = (len(buf) - skip) * 8
    if bits <= 0:
        return data, None
    if model == "byte":
        n = min(size, len(buf) - skip)
        where = rnd.sample(range(skip, len(buf)), n)
        for i in where:
            buf[i] ^= rnd.randrange(1, 256)
        first = min(where) * 8
        return bytes(buf), (first, max(where) * 8 + 8 - first)
    span = 1
    if model == "burst":
        # Geometric, as Viterbi bursts are: mean size bits.
        while span < bits and rnd.random() >= 1.0 / size:
            span += 1
    first = skip * 8 + rnd.randrange(bits - span + 1)
    for i in range(first, first + span):
        if i in (first, first + span - 1) or rnd.random() < 0.5:
            buf[i // 8] ^= 0x80 >> (i % 8)
    return bytes(buf), (first, span)


class Link(asyncio.DatagramProtocol):
    def __init__(self, name, delay, dst, out, args):
        self.name = name
        self.delay = delay
        self.dst = dst
        self.out = out
        self.args = args
        self.rate = args.up_rate if name == "up" else args.down_rate
        self.free_at = 0.0  # when the link has sent what it holds
        self.loss = for_way(args.loss, name)
        self.corrupt = for_way(args.corrupt, name)
        self.loss_rnd = random.Random(f"{args.seed}:{name}:loss")
        self.corrupt_rnd = random.Random(f"{args.seed}:{name}:corrupt")
        self.drops = Picker(args.drop, name)
        self.corrupts = Picker(args.corrupt_nth, name)

    def down(self):
        return os.path.exists(self.args.outage)

    def datagram_received(self, data, addr):
        args = self.args
        size = len(data)
        now = time.time()
        start = end = now
        if self.rate:
            start = max(now, self.free_at)
            end = start + size / self.rate
            self.free_at = end

        # Every draw is made, whatever the others decide, so that each
        # stream goes as the datagrams do.
        lost = self.loss > 0 and self.loss_rnd.random() < self.loss
        lost = self.drops.picks(size) or lost
        hit = self.corrupt > 0 and self.corrupt_rnd.random() < self.corrupt
        hit = self.corrupts.picks(size) or hit
        tag = ""
        if hit:
            data, where = corrupt(data, *args.errors, args.skip, self.corrupt_rnd)
            if where:
                tag = f" corrupt@{where[0]}+{where[1]}"

        tx = [data, end, lost, tag]
        if not args.outage:
            self.sent(tx)
            return
        loop = asyncio.get_running_loop()
        if start <= now:
            self.on_air(tx)
        else:
            loop.call_later(start - now, self.on_air, tx)
        loop.call_later(end - now, self.sent, tx)

    def on_air(self, tx):
        tx[2] = tx[2] or self.down()

    def sent(self, tx):
        data, end, lost, tag = tx
        if self.args.outage:
            lost = lost or self.down()
        if self.args.sizes:
            with open(self.args.sizes, "a") as f:
                f.write(f"{self.name} {len(data)}{' drop' if lost else tag}\n")
        if lost:
            return
        at = end + self.delay(end)
        loop = asyncio.get_running_loop()
        loop.call_later(at - time.time(), self.out.sendto, data, self.dst)


async def serve(args):
    t0 = time.time()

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
            lambda n=name, d=delay, a=dst: Link(n, d, a, out, args),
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
    ap.add_argument("--loss", type=way_prob, action="append", default=[])
    ap.add_argument("--drop", type=way_nth, action="append", default=[])
    ap.add_argument("--corrupt", type=way_prob, action="append", default=[])
    ap.add_argument("--corrupt-nth", type=way_nth, action="append", default=[])
    ap.add_argument("--errors", type=error_model, default=("burst", 5.0))
    ap.add_argument("--skip", type=int, default=0)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--sizes")
    asyncio.run(serve(ap.parse_args()))


if __name__ == "__main__":
    main()
