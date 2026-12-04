# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Sebastian Jennen
"""UDP proxy that puts a moving light time between two ION nodes.

Ground-frame geometry: a signal the client (node 2) emits at t takes the
one-way light time rho(t) = RHO0 + K*(t - T0) to the ground (node 1). A
signal the ground emits at T3 takes rho(T3)/(1 - K) back, as the client
keeps receding while it travels. The legs differ, so plain NTP is off by
about K*rho; bptime's estimator corrects for it.

    python3 delayproxy.py RHO0 K UP_PORT UP_TO DOWN_PORT DOWN_TO

Datagrams to 127.0.0.1:UP_PORT go to 127.0.0.1:UP_TO (client to ground),
those to DOWN_PORT go to DOWN_TO (ground to client).
"""

import asyncio
import sys
import time


class Forward(asyncio.DatagramProtocol):
    def __init__(self, delay, dst, out):
        self.delay = delay
        self.dst = dst
        self.out = out

    def datagram_received(self, data, addr):
        loop = asyncio.get_running_loop()
        loop.call_later(self.delay(time.time()), self.out.sendto, data, self.dst)


async def serve(rho0, k, up_port, up_to, down_port, down_to):
    t0 = time.time()

    def up(t):
        return rho0 + k * (t - t0)

    def down(t):
        return up(t) / (1 - k)

    loop = asyncio.get_running_loop()
    out, _ = await loop.create_datagram_endpoint(
        asyncio.DatagramProtocol, local_addr=("127.0.0.1", 0)
    )
    for port, dst, delay in (
        (up_port, ("127.0.0.1", up_to), up),
        (down_port, ("127.0.0.1", down_to), down),
    ):
        await loop.create_datagram_endpoint(
            lambda delay=delay, dst=dst: Forward(delay, dst, out),
            local_addr=("127.0.0.1", port),
        )
    print(f"delayproxy rho0={rho0} K={k}", flush=True)
    await asyncio.Event().wait()


def main():
    rho0, k = float(sys.argv[1]), float(sys.argv[2])
    ports = [int(a) for a in sys.argv[3:7]]
    asyncio.run(serve(rho0, k, *ports))


if __name__ == "__main__":
    main()
