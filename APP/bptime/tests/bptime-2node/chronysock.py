# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Sebastian Jennen
"""Stands in for chronyd's SOCK refclock: creates the Unix datagram socket,
as chronyd does on start, takes one sample from it and prints it as JSON.

    python3 chronysock.py PATH TIMEOUT

The sample is chrony's struct sock_sample in the native layout:
{ struct timeval tv; double offset; int pulse; int leap; int _pad;
int magic; }, magic 0x534f434b ("SOCK").
"""

import contextlib
import json
import os
import socket
import struct
import sys

SAMPLE = "@lldiiii"


def main():
    path, timeout = sys.argv[1], float(sys.argv[2])
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.bind(path)
        s.settimeout(timeout)
        try:
            data = s.recv(256)
        except socket.timeout:  # noqa: UP041
            print(json.dumps({"error": "no sample"}), flush=True)
            return 1
        finally:
            os.unlink(path)
    if len(data) != struct.calcsize(SAMPLE):
        print(json.dumps({"error": f"{len(data)} bytes"}), flush=True)
        return 1
    sec, usec, offset, pulse, leap, _pad, magic = struct.unpack(SAMPLE, data)
    print(
        json.dumps(
            {
                "time": sec + usec / 1e6,
                "offset": offset,
                "pulse": pulse,
                "leap": leap,
                "magic": magic,
            }
        ),
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
