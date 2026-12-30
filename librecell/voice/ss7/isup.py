"""ISUP (ITU-T Q.763) call control messages: IAM, ACM, CPG, ANM, CON, REL, RLC,
RSC, GRS/GRA. Codec plus SIP <-> ISUP cause mapping (RFC 3398)."""
from __future__ import annotations

import struct

from ..sms import bcd, unbcd

IAM, SAM, ACM, CON, ANM, REL, RLC, RSC, GRS, CPG, GRA = 0x01, 0x02, 0x06, 0x07, 0x09, 0x0C, 0x10, 0x12, 0x17, 0x2C, 0x29
NAMES = {IAM: "IAM", SAM: "SAM", ACM: "ACM", CON: "CON", ANM: "ANM", REL: "REL", RLC: "RLC", RSC: "RSC",
         GRS: "GRS", CPG: "CPG", GRA: "GRA"}
P_CALLING, P_CAUSE, P_RANGE, P_EVENT = 0x0A, 0x12, 0x16, 0x24

# RFC 3398 mappings
ISUP_TO_SIP = {1: 404, 2: 404, 3: 404, 16: 487, 17: 486, 18: 408, 19: 480, 20: 480, 21: 603, 22: 410, 27: 502,
               28: 484, 29: 501, 31: 480, 34: 503, 38: 503, 41: 503, 42: 503, 47: 503, 55: 403, 57: 403,
               58: 503, 65: 488, 79: 501, 88: 488, 102: 504, 111: 500, 127: 500}
SIP_TO_ISUP = {400: 41, 401: 21, 403: 21, 404: 1, 405: 63, 406: 79, 407: 21, 408: 102, 410: 22, 413: 127,
               414: 28, 415: 79, 416: 127, 420: 127, 480: 18, 481: 41, 482: 25, 483: 25, 484: 28, 485: 1,
               486: 17, 487: 16, 488: 65, 500: 41, 501: 79, 502: 38, 503: 41, 504: 102, 505: 127, 513: 127,
               600: 17, 603: 21, 604: 1, 606: 65}


def _number(num: str, calling: bool = False) -> bytes:
    intl = num.startswith("+")
    digits = num.lstrip("+")
    nai = 4 if intl else 3                          # international / national
    oe = 0x80 if len(digits) % 2 else 0
    second = 0x11 if calling else 0x10             # NPI=ISDN (E.164); calling: screening "user provided, verified"
    return bytes([oe | nai, second]) + bcd(digits)


def _parse_number(b: bytes) -> str:
    if len(b) < 2:
        return ""
    odd, nai = b[0] & 0x80, b[0] & 0x7F
    d = unbcd(b[2:])
    if odd and d:
        d = d[:len(b[2:]) * 2 - 1]
    return ("+" if nai == 4 else "") + d


def _cause(cause: int, location: int = 0) -> bytes:
    return bytes([0x80 | (location & 0x0F), 0x80 | (cause & 0x7F)])


def _hdr(cic: int, typ: int) -> bytes:
    return struct.pack("<H", cic & 0x0FFF) + bytes([typ])


def _opt(params: list[tuple[int, bytes]]) -> bytes:
    return b"".join(bytes([t, len(v)]) + v for t, v in params) + (b"\x00" if params else b"")


# ---------------------------------------------------------------------------- encoders
def iam(cic: int, called: str, calling: str = "") -> bytes:
    fixed = bytes([0x00,          # nature of connection: no satellite, no continuity check
                   0x60, 0x01,    # forward call ind.: national, ISUP all the way, ISDN preferred, originating access ISDN
                   0x0A,          # calling party's category: ordinary subscriber
                   0x03])         # transmission medium requirement: 3.1 kHz audio
    called_p = _number(called)
    opt = _opt([(P_CALLING, _number(calling, True))] if calling else [])
    p1 = 2
    p2 = (1 + 1 + len(called_p)) if opt else 0
    return _hdr(cic, IAM) + fixed + bytes([p1, p2, len(called_p)]) + called_p + opt


def acm(cic: int) -> bytes:
    return _hdr(cic, ACM) + bytes([0x16, 0x14, 0x00])   # BCI: charge, subscriber free, ordinary, ISUP all the way


def cpg(cic: int, event: int = 1) -> bytes:              # 1 = alerting, 2 = progress
    return _hdr(cic, CPG) + bytes([event, 0x00])


def anm(cic: int) -> bytes:
    return _hdr(cic, ANM) + b"\x00"


def con(cic: int) -> bytes:
    return _hdr(cic, CON) + bytes([0x16, 0x14, 0x00])


def rel(cic: int, cause: int = 16) -> bytes:
    c = _cause(cause)
    return _hdr(cic, REL) + bytes([2, 0, len(c)]) + c


def rlc(cic: int) -> bytes:
    return _hdr(cic, RLC) + b"\x00"


def rsc(cic: int) -> bytes:
    return _hdr(cic, RSC)


def gra(cic: int, rng: int) -> bytes:
    status = bytes((rng + 8) // 8)                       # all circuits unblocked
    v = bytes([rng]) + status
    return _hdr(cic, GRA) + bytes([1, len(v)]) + v


# ---------------------------------------------------------------------------- decoder
def decode(b: bytes) -> dict:
    cic = struct.unpack_from("<H", b)[0] & 0x0FFF
    typ = b[2]
    d = {"cic": cic, "type": typ, "name": NAMES.get(typ, hex(typ))}
    body = b[3:]
    try:
        if typ == IAM:
            d["category"] = body[3]
            p = 5
            called_ptr, opt_ptr = body[p], body[p + 1]
            o = p + called_ptr
            d["called"] = _parse_number(body[o + 1:o + 1 + body[o]])
            if opt_ptr:
                d.update(_parse_opt(body[p + 1 + opt_ptr:]))
        elif typ in (ACM, CON):
            d["bci"] = body[:2]
            if len(body) > 2 and body[2]:
                d.update(_parse_opt(body[2 + body[2]:]))
        elif typ == CPG:
            d["event"] = body[0] & 0x7F
        elif typ == REL:
            o = body[0]
            c = body[o + 1:o + 1 + body[o]]
            d["cause"] = c[-1] & 0x7F if c else 16
            d["location"] = c[0] & 0x0F if c else 0
        elif typ in (GRS, GRA):
            o = body[0]
            d["range"] = body[o + 1] if len(body) > o + 1 else 0
    except IndexError:
        d["malformed"] = True
    return d


def _parse_opt(b: bytes) -> dict:
    out, i = {}, 0
    while i < len(b) and b[i]:
        t, ln = b[i], b[i + 1]
        v = b[i + 2:i + 2 + ln]
        if t == P_CALLING:
            out["calling"] = _parse_number(v)
        elif t == P_CAUSE:
            out["cause"] = v[-1] & 0x7F
        elif t == P_EVENT:
            out["event"] = v[0] & 0x7F
        i += 2 + ln
    return out
