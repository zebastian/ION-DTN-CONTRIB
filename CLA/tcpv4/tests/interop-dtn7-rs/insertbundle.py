#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Sebastian Jennen
#
# Build a BPv7 bundle (RFC 9171) carrying a file, and hand it to a dtn7-rs
# node through its HTTP API (POST /insert), which routes and forwards it as
# if one of its own applications had sent it.
#
# The bundle is built here rather than by dtn7-rs because every bundle
# builder dtn7-rs has - dtnsend, its /send API, the bp7 tool - gives the
# primary block no CRC.  RFC 9171 4.3.1 requires one unless a BIB covers the
# primary block, and ION enforces that: it discards such a bundle as
# inauthentic ("No primary block BIB or primary block CRC").  This one has a
# CRC-32C on the primary block, which dtn7-rs keeps when it re-encodes the
# bundle to forward it.  Everything after the POST - routing, the TCPCL
# session, segmentation - is dtn7-rs's own.
#
# Standard library only: the few CBOR items a bundle needs are encoded by
# hand.
#
# usage: insertbundle.py PORT SRC DST LIFETIME_S FILE
#        e.g. insertbundle.py 3764 ipn:2.0 ipn:1.2 300 payload

import sys
import time
import urllib.request

DTN_EPOCH_UNIX_MS = 946684800 * 1000  # 2000-01-01T00:00:00Z


def cbor_head(major, value):
    if value < 24:
        return bytes([(major << 5) | value])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < (1 << (8 * size)):
            return bytes([(major << 5) | ai]) + value.to_bytes(size, "big")
    raise ValueError("CBOR value too large")


def cbor_uint(value):
    return cbor_head(0, value)


def cbor_bytes(data):
    return cbor_head(2, len(data)) + data


def cbor_array(items):
    return cbor_head(4, len(items)) + b"".join(items)


def ipn_eid(text):
    # ipn:N.S -> [2, [N, S]] (RFC 9171 4.2.5.1.2)
    node, service = text[len("ipn:") :].split(".")
    return cbor_array(
        [cbor_uint(2), cbor_array([cbor_uint(int(node)), cbor_uint(int(service))])]
    )


def crc32c(data):
    crc = 0xFFFFFFFF
    for octet in data:
        crc ^= octet
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def primary_block(src, dst, lifetime_ms):
    created = int(time.time() * 1000) - DTN_EPOCH_UNIX_MS
    fields = [
        cbor_uint(7),  # version
        cbor_uint(0x04),  # bundle must not be fragmented
        cbor_uint(2),  # CRC type: CRC-32C
        ipn_eid(dst),
        ipn_eid(src),
        ipn_eid(src),  # report-to
        cbor_array([cbor_uint(created), cbor_uint(0)]),
        cbor_uint(lifetime_ms),
    ]

    # RFC 9171 4.2.1: the CRC is computed over the block with the CRC
    # field present and zeroed, then put in its place.
    zeroed = cbor_array(fields + [cbor_bytes(bytes(4))])
    crc = crc32c(zeroed).to_bytes(4, "big")
    return cbor_array(fields + [cbor_bytes(crc)])


def payload_block(data):
    # type 1, block number 1, no flags, no CRC
    return cbor_array(
        [cbor_uint(1), cbor_uint(1), cbor_uint(0), cbor_uint(0), cbor_bytes(data)]
    )


def main():
    if len(sys.argv) != 6:
        sys.exit("usage: insertbundle.py PORT SRC DST LIFETIME_S FILE")

    port, src, dst, lifetime, path = sys.argv[1:]
    assert crc32c(b"123456789") == 0xE3069283

    with open(path, "rb") as f:
        data = f.read()

    # A bundle is an indefinite-length array (RFC 9171 4.1).
    bundle = (
        b"\x9f"
        + primary_block(src, dst, int(lifetime) * 1000)
        + payload_block(data)
        + b"\xff"
    )

    # Straight to the local node, whatever proxy the environment names.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/insert", data=bundle, method="POST"
    )
    with opener.open(request, timeout=10) as response:
        if response.status != 200:
            sys.exit(f"dtnd refused the bundle: {response.status}")


if __name__ == "__main__":
    main()
