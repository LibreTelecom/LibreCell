"""System information broadcast: cell id, carriers (CA), neighbours, TDD pattern,
power mode and the operator's signed network descriptor."""
from __future__ import annotations

import struct


def encode(cell_id: int, carriers: list[tuple[int, int]], neighbours: list[tuple[int, int, int]],
           descriptor: bytes, tdd: str, power_mode: str) -> bytes:
    b = struct.pack(">BHB", 1, cell_id, len(carriers))
    for ch, bw in carriers:
        b += struct.pack(">HH", ch, bw)
    b += struct.pack(">B", len(neighbours))
    for c, ch, bw in neighbours:
        b += struct.pack(">HHH", c, ch, bw)
    t = tdd.encode()[:8]
    b += bytes([len(t)]) + t + power_mode.encode()[:3].ljust(3, b" ")
    return b + struct.pack(">H", len(descriptor)) + descriptor


def decode(b: bytes) -> dict:
    v, cell, n = struct.unpack_from(">BHB", b)
    off = 4
    carriers = []
    for _ in range(n):
        carriers.append(struct.unpack_from(">HH", b, off))
        off += 4
    nn = b[off]; off += 1
    neigh = []
    for _ in range(nn):
        neigh.append(struct.unpack_from(">HHH", b, off))
        off += 6
    tl = b[off]; off += 1
    tdd = b[off:off + tl].decode(); off += tl
    pm = b[off:off + 3].decode().strip(); off += 3
    dl = struct.unpack_from(">H", b, off)[0]; off += 2
    return {"cell_id": cell, "carriers": [tuple(c) for c in carriers], "neighbours": [tuple(x) for x in neigh],
            "tdd": tdd, "power_mode": pm, "descriptor": b[off:off + dl]}
