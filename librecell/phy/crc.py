"""CRC24A / CRC16 (3GPP polynomials) on bit lists, plus byte<->bit helpers."""
from __future__ import annotations

CRC24A = (24, 0x864CFB)
CRC16 = (16, 0x1021)


def bytes_to_bits(data: bytes) -> list[int]:
    out = []
    for byte in data:
        for i in range(7, -1, -1):
            out.append((byte >> i) & 1)
    return out


def bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray()
    for p in range(0, len(bits) - len(bits) % 8, 8):
        v = 0
        for b in bits[p:p + 8]:
            v = (v << 1) | b
        out.append(v)
    return bytes(out)


def crc_bits(bits: list[int], poly=CRC24A) -> list[int]:
    n, p = poly
    reg = 0
    top = 1 << n
    mask = top - 1
    for b in bits:
        reg = ((reg << 1) | b)
        if reg & top:
            reg ^= (top | p)
    for _ in range(n):
        reg <<= 1
        if reg & top:
            reg ^= (top | p)
    return [(reg >> (n - 1 - i)) & 1 for i in range(n)]


def attach(bits: list[int], poly=CRC24A) -> list[int]:
    return bits + crc_bits(bits, poly)


def check(bits_with_crc: list[int], poly=CRC24A) -> bool:
    n = poly[0]
    return crc_bits(bits_with_crc[:-n], poly) == bits_with_crc[-n:]
