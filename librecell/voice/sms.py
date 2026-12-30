"""SMS TPDUs (3GPP TS 23.040 wire format, used on SS7/MAP interconnects):
SMS-SUBMIT / SMS-DELIVER, GSM 7-bit default alphabet and UCS-2 (Turkish
characters such as ğ, ş, ı automatically select UCS-2), concatenation UDH."""
from __future__ import annotations

import secrets
import time

GSM7 = ("@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
        "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà")
GSM7_EXT = {"^": 0x14, "{": 0x28, "}": 0x29, "\\": 0x2F, "[": 0x3C, "~": 0x3D, "]": 0x3E, "|": 0x40, "€": 0x65}
_G7 = {c: i for i, c in enumerate(GSM7)}
_G7_EXT_R = {v: k for k, v in GSM7_EXT.items()}


def gsm7_ok(text: str) -> bool:
    return all(c in _G7 or c in GSM7_EXT for c in text)


def gsm7_septets(text: str) -> list[int]:
    out = []
    for c in text:
        if c in _G7:
            out.append(_G7[c])
        else:
            out += [0x1B, GSM7_EXT[c]]
    return out


def pack7(septets: list[int], fill_bits: int = 0) -> bytes:
    acc, nbits, out = 0, fill_bits, bytearray()
    for s in septets:
        acc |= (s & 0x7F) << nbits
        nbits += 7
        while nbits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            nbits -= 8
    if nbits:
        out.append(acc & 0xFF)
    return bytes(out)


def unpack7(b: bytes, n: int, fill_bits: int = 0) -> list[int]:
    acc = int.from_bytes(b, "little")
    return [(acc >> (fill_bits + 7 * i)) & 0x7F for i in range(n)]


def gsm7_text(septets: list[int]) -> str:
    out, esc = [], False
    for s in septets:
        if esc:
            out.append(_G7_EXT_R.get(s, " "))
            esc = False
        elif s == 0x1B:
            esc = True
        else:
            out.append(GSM7[s] if s < len(GSM7) else "?")
    return "".join(out)


# ---------------------------------------------------------------------------- addresses
def bcd(digits: str) -> bytes:
    d = [c for c in digits if c in "0123456789*#abc"]
    if len(d) % 2:
        d.append("f")
    m = {"*": 10, "#": 11, "a": 12, "b": 13, "c": 14, "f": 15}
    return bytes((m.get(d[i + 1], 0) if not d[i + 1].isdigit() else int(d[i + 1])) << 4 |
                 (m.get(d[i]) if not d[i].isdigit() else int(d[i])) for i in range(0, len(d), 2))


def unbcd(b: bytes) -> str:
    s = []
    for x in b:
        for n in (x & 0x0F, x >> 4):
            if n == 15:
                break
            s.append("0123456789*#abc"[n])
    return "".join(s)


def tp_address(number: str) -> bytes:
    intl = number.startswith("+")
    digits = number.lstrip("+")
    return bytes([len(digits), 0x91 if intl else 0x81]) + bcd(digits)


def parse_tp_address(b: bytes, off: int) -> tuple[str, int]:
    n, ton = b[off], b[off + 1]
    nb = (n + 1) // 2
    if (ton & 0x70) == 0x50:                         # alphanumeric
        txt = gsm7_text(unpack7(b[off + 2:off + 2 + nb], n * 4 // 7))
        return txt, off + 2 + nb
    num = unbcd(b[off + 2:off + 2 + nb])[:n]
    return ("+" if (ton & 0x70) == 0x10 else "") + num, off + 2 + nb


def scts(t: float | None = None) -> bytes:
    tm = time.gmtime(t or time.time())
    vals = [tm.tm_year % 100, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, 0]
    return bytes(((v % 10) << 4) | (v // 10) for v in vals)


# ---------------------------------------------------------------------------- user data
def _ud(text: str, ref: int | None = None, part: int = 0, total: int = 1):
    """Returns (dcs, udl, ud_bytes, udhi)."""
    udh = b"" if total == 1 else bytes([5, 0, 3, ref & 0xFF, total, part])
    if gsm7_ok(text):
        sep = gsm7_septets(text)
        if udh:
            fill = (7 - (len(udh) * 8) % 7) % 7
            return 0x00, len(sep) + (len(udh) * 8 + fill) // 7, udh + pack7(sep, fill), True
        return 0x00, len(sep), pack7(sep), False
    data = udh + text.encode("utf-16-be")
    return 0x08, len(data), data, bool(udh)


def split(text: str) -> list[str]:
    if gsm7_ok(text):
        if len(gsm7_septets(text)) <= 160:
            return [text]
        size = 153
    else:
        if len(text) <= 70:
            return [text]
        size = 67
    parts, cur = [], ""
    for c in text:
        if (len(gsm7_septets(cur + c)) if size == 153 else len(cur + c)) > size:
            parts.append(cur)
            cur = ""
        cur += c
    return parts + [cur]


def submit(dest: str, text: str, mr: int = 0) -> list[bytes]:
    """SMS-SUBMIT TPDUs (one per segment)."""
    parts = split(text)
    ref = secrets.randbelow(256)
    out = []
    for i, t in enumerate(parts):
        dcs, udl, ud, udhi = _ud(t, ref, i + 1, len(parts))
        fo = 0x01 | (0x40 if udhi else 0)
        out.append(bytes([fo, (mr + i) & 0xFF]) + tp_address(dest) + bytes([0, dcs, udl]) + ud)
    return out


def deliver(orig: str, text: str) -> list[bytes]:
    parts = split(text)
    ref = secrets.randbelow(256)
    out = []
    for i, t in enumerate(parts):
        dcs, udl, ud, udhi = _ud(t, ref, i + 1, len(parts))
        fo = 0x04 | (0x40 if udhi else 0)
        out.append(bytes([fo]) + tp_address(orig) + bytes([0, dcs]) + scts() + bytes([udl]) + ud)
    return out


def parse(tpdu: bytes, mo: bool | None = None) -> dict:
    """Parse SMS-SUBMIT (MO) or SMS-DELIVER (MT). ``mo`` forces the direction
    (the MTI bits are shared between directions)."""
    fo = tpdu[0]
    mti = fo & 0x03
    udhi = bool(fo & 0x40)
    is_submit = mo if mo is not None else mti == 1
    if is_submit:
        mr = tpdu[1]
        addr, off = parse_tp_address(tpdu, 2)
        pid, dcs = tpdu[off], tpdu[off + 1]
        off += 2
        vpf = (fo >> 3) & 3
        off += {0: 0, 2: 1, 1: 7, 3: 7}[vpf]
        kind = "submit"
    else:
        mr = None
        addr, off = parse_tp_address(tpdu, 1)
        pid, dcs = tpdu[off], tpdu[off + 1]
        off += 2 + 7
        kind = "deliver"
    udl = tpdu[off]
    ud = tpdu[off + 1:]
    concat = None
    if dcs & 0x0C == 0x08:                                # UCS-2
        hl = ud[0] + 1 if udhi else 0
        if udhi:
            concat = _concat(ud[1:hl])
        text = ud[hl:udl].decode("utf-16-be", "replace")
    else:
        if udhi:
            hl = ud[0] + 1
            concat = _concat(ud[1:hl])
            fill = (7 - (hl * 8) % 7) % 7
            skip = (hl * 8 + fill) // 7
            text = gsm7_text(unpack7(ud, udl)[skip:])
        else:
            text = gsm7_text(unpack7(ud, udl))
    return {"kind": kind, "addr": addr, "text": text, "mr": mr, "pid": pid, "dcs": dcs, "concat": concat}


def _concat(h: bytes):
    i = 0
    while i + 1 < len(h):
        iei, ln = h[i], h[i + 1]
        if iei == 0 and ln == 3:
            return {"ref": h[i + 2], "total": h[i + 3], "part": h[i + 4]}
        if iei == 8 and ln == 4:
            return {"ref": h[i + 2] << 8 | h[i + 3], "total": h[i + 4], "part": h[i + 5]}
        i += 2 + ln
    return None


class Reassembly:
    def __init__(self):
        self.parts: dict = {}

    def push(self, sender: str, p: dict) -> str | None:
        c = p.get("concat")
        if not c:
            return p["text"]
        k = (sender, c["ref"])
        d = self.parts.setdefault(k, {"t": time.time(), "total": c["total"], "p": {}})
        d["p"][c["part"]] = p["text"]
        if len(d["p"]) == d["total"]:
            self.parts.pop(k)
            return "".join(d["p"][i] for i in sorted(d["p"]))
        for kk in [k for k, v in self.parts.items() if time.time() - v["t"] > 600]:
            self.parts.pop(kk, None)
        return None
