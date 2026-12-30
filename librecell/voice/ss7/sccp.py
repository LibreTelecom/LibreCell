"""SCCP connectionless (ITU-T Q.713): UDT / XUDT with Global Title (GTI 4,
E.164) and SSN addressing. Enough to carry TCAP/MAP for SMS."""
from __future__ import annotations

import struct

from ..sms import bcd, unbcd

UDT, UDTS, XUDT, XUDTS = 0x09, 0x0A, 0x11, 0x12
SSN_HLR, SSN_VLR, SSN_MSC, SSN_SGSN = 6, 7, 8, 149


def address(gt: str = "", ssn: int | None = None, pc: int | None = None, route_on_gt: bool = True,
            tt: int = 0) -> bytes:
    ai = (0 if route_on_gt else 0x40) | (0x01 if pc is not None else 0) | (0x02 if ssn is not None else 0)
    out = b""
    if pc is not None:
        out += struct.pack("<H", pc & 0x3FFF)
    if ssn is not None:
        out += bytes([ssn])
    if gt:
        digits = gt.lstrip("+")
        ai |= 4 << 2                                          # GTI 4
        es = 1 if len(digits) % 2 else 2
        out += bytes([tt, 0x10 | es, 0x04]) + bcd(digits)     # NP=E.164, NAI=international
    return bytes([ai]) + out


def parse_address(b: bytes) -> dict:
    ai = b[0]
    i = 1
    d = {"route_on_gt": not (ai & 0x40)}
    if ai & 0x01:
        d["pc"] = struct.unpack_from("<H", b, i)[0] & 0x3FFF
        i += 2
    if ai & 0x02:
        d["ssn"] = b[i]
        i += 1
    gti = (ai >> 2) & 0x0F
    if gti == 4:
        es = b[i + 1] & 0x0F
        digits = unbcd(b[i + 3:])
        if es == 1 and digits:
            digits = digits[:len(b[i + 3:]) * 2 - 1]
        d["gt"] = digits
    elif gti in (1, 2, 3):
        skip = {1: 1, 2: 1, 3: 2}[gti]
        d["gt"] = unbcd(b[i + skip:])
    return d


def udt(called: bytes, calling: bytes, data: bytes, return_on_error: bool = True) -> bytes:
    # pointers are relative to their own octet
    p1 = 3
    p2 = p1 - 1 + 1 + len(called)
    p3 = p2 - 1 + 1 + len(calling)
    return bytes([UDT, 0x80 if return_on_error else 0x00, p1, p2, p3, len(called)]) + called + \
        bytes([len(calling)]) + calling + bytes([len(data)]) + data


def parse(b: bytes) -> dict | None:
    t = b[0]
    if t in (UDT, UDTS):
        base = 2
        ptrs = [base + b[base] , base + 1 + b[base + 1], base + 2 + b[base + 2]]
    elif t in (XUDT, XUDTS):
        base = 3                                               # type, class, hop counter
        ptrs = [base + b[base], base + 1 + b[base + 1], base + 2 + b[base + 2]]
    else:
        return None
    f = [b[p + 1:p + 1 + b[p]] for p in ptrs]
    return {"type": t, "class": b[1], "called": parse_address(f[0]), "calling": parse_address(f[1]), "data": f[2]}
