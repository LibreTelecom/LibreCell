"""TCAP (Q.773) + MAP (TS 29.002) for SMS: minimal BER codec, dialogue
portion (AARQ/AARE), MO-ForwardSM, MT-ForwardSM, SendRoutingInfoForSM."""
from __future__ import annotations

import secrets

from ..sms import bcd, unbcd

# TCAP
BEGIN, END, CONTINUE, ABORT = 0x62, 0x64, 0x65, 0x67
OTID, DTID, DIALOGUE, COMPONENTS = 0x48, 0x49, 0x6B, 0x6C
INVOKE, RESULT_L, ERROR, REJECT = 0xA1, 0xA2, 0xA3, 0xA4
# MAP operations
OP_MT_FSM, OP_SRI_SM, OP_MO_FSM, OP_REPORT_SM = 44, 45, 46, 47
ERR_UNKNOWN_SUB, ERR_ABSENT_SUB_SM, ERR_SYSTEM_FAILURE = 1, 6, 34
DIALOGUE_AS = bytes.fromhex("0011860501010" + "1")          # 0.0.17.773.1.1.1
ACN = {"mo": bytes([4, 0, 0, 1, 0, 21, 3]), "mt": bytes([4, 0, 0, 1, 0, 25, 3]), "gw": bytes([4, 0, 0, 1, 0, 20, 3])}


# ---------------------------------------------------------------------------- BER
def tlv(tag: int, v: bytes) -> bytes:
    n = len(v)
    if n < 0x80:
        ln = bytes([n])
    elif n < 0x100:
        ln = bytes([0x81, n])
    else:
        ln = bytes([0x82, n >> 8, n & 0xFF])
    return bytes([tag]) + ln + v


def ber(b: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 0
    while i < len(b):
        tag = b[i]
        i += 1
        if tag & 0x1F == 0x1F:                     # multi-byte tag
            while b[i] & 0x80:
                i += 1
            i += 1
        n = b[i]
        i += 1
        if n & 0x80:
            k = n & 0x7F
            n = int.from_bytes(b[i:i + k], "big")
            i += k
        out.append((tag, b[i:i + n]))
        i += n
    return out


def first(items, tag):
    return next((v for t, v in items if t == tag), None)


def integer(n: int) -> bytes:
    return tlv(0x02, n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True))


def addr_string(number: str) -> bytes:
    intl = number.startswith("+") or len(number.lstrip("+")) > 10
    return bytes([0x91 if intl else 0x81]) + bcd(number.lstrip("+"))


def parse_addr_string(v: bytes) -> str:
    if not v:
        return ""
    d = unbcd(v[1:])
    return ("+" if (v[0] & 0x70) == 0x10 else "") + d


def tbcd(digits: str) -> bytes:
    return bcd(digits)


# ---------------------------------------------------------------------------- dialogue portion
def _aarq(acn: bytes) -> bytes:
    inner = tlv(0x60, tlv(0x80, b"\x07\x80") + tlv(0xA1, tlv(0x06, acn)))
    return tlv(DIALOGUE, tlv(0x28, tlv(0x06, DIALOGUE_AS) + tlv(0xA0, inner)))


def _aare(acn: bytes) -> bytes:
    inner = tlv(0x61, tlv(0x80, b"\x07\x80") + tlv(0xA1, tlv(0x06, acn)) + tlv(0xA2, integer(0)) +
                tlv(0xA3, tlv(0xA1, integer(0))))
    return tlv(DIALOGUE, tlv(0x28, tlv(0x06, DIALOGUE_AS) + tlv(0xA0, inner)))


def _acn_of(dialogue: bytes | None) -> bytes | None:
    try:
        ext = ber(dialogue)[0][1]
        single = first(ber(ext), 0xA0)
        aarq = ber(single)[0][1]
        name = first(ber(aarq), 0xA1)
        return first(ber(name), 0x06)
    except (IndexError, TypeError):
        return None


# ---------------------------------------------------------------------------- messages
def new_tid() -> bytes:
    return secrets.token_bytes(4)


def invoke(op: int, param: bytes, invoke_id: int = 1) -> bytes:
    return tlv(INVOKE, integer(invoke_id) + integer(op) + param)


def result(op: int, param: bytes, invoke_id: int = 1) -> bytes:
    return tlv(RESULT_L, integer(invoke_id) + (tlv(0x30, integer(op) + param) if param or op else b""))


def error(code: int, invoke_id: int = 1) -> bytes:
    return tlv(ERROR, integer(invoke_id) + integer(code))


def begin(otid: bytes, components: bytes, acn: bytes | None = None) -> bytes:
    return tlv(BEGIN, tlv(OTID, otid) + (_aarq(acn) if acn else b"") + tlv(COMPONENTS, components))


def end(dtid: bytes, components: bytes = b"", acn: bytes | None = None) -> bytes:
    return tlv(END, tlv(DTID, dtid) + (_aare(acn) if acn else b"") + (tlv(COMPONENTS, components) if components else b""))


def mo_forward_sm(smsc: str, msisdn: str, tpdu: bytes) -> bytes:
    return tlv(0x30, tlv(0x84, addr_string(smsc)) + tlv(0x82, addr_string(msisdn)) + tlv(0x04, tpdu))


def mt_forward_sm(imsi: str, smsc: str, tpdu: bytes) -> bytes:
    return tlv(0x30, tlv(0x80, tbcd(imsi)) + tlv(0x84, addr_string(smsc)) + tlv(0x04, tpdu))


def sri_sm(msisdn: str, smsc: str) -> bytes:
    return tlv(0x30, tlv(0x80, addr_string(msisdn)) + tlv(0x81, b"\xff") + tlv(0x82, addr_string(smsc)))


def sri_sm_result(imsi: str, msc_gt: str) -> bytes:
    return tlv(0x30, tlv(0x04, tbcd(imsi)) + tlv(0xA0, tlv(0x81, addr_string(msc_gt))))


def decode(b: bytes) -> dict:
    """TCAP message -> {kind, otid, dtid, acn, components:[{type, id, op, param, error}]}"""
    top = ber(b)
    if not top:
        return {}
    kind, body = top[0]
    items = ber(body)
    d = {"kind": {BEGIN: "begin", END: "end", CONTINUE: "continue", ABORT: "abort"}.get(kind, hex(kind)),
         "otid": first(items, OTID), "dtid": first(items, DTID), "acn": _acn_of(first(items, DIALOGUE)),
         "components": []}
    comps = first(items, COMPONENTS)
    for t, v in ber(comps or b""):
        f = ber(v)
        c = {"type": {INVOKE: "invoke", RESULT_L: "result", ERROR: "error", REJECT: "reject"}.get(t, hex(t)),
             "id": int.from_bytes(f[0][1], "big", signed=True) if f else 0}
        if t == INVOKE and len(f) >= 2:
            c["op"] = int.from_bytes(f[1][1], "big")
            c["param"] = tlv(f[2][0], f[2][1]) if len(f) > 2 else b""
        elif t == RESULT_L and len(f) >= 2:
            seq = ber(f[1][1])
            c["op"] = int.from_bytes(seq[0][1], "big") if seq else 0
            c["param"] = tlv(seq[1][0], seq[1][1]) if len(seq) > 1 else b""
        elif t == ERROR and len(f) >= 2:
            c["error"] = int.from_bytes(f[1][1], "big")
        d["components"].append(c)
    return d


def parse_forward_sm(param: bytes) -> dict:
    """MO- or MT-ForwardSM argument."""
    items = ber(ber(param)[0][1])
    d = {}
    for t, v in items:
        if t == 0x80:
            d["imsi"] = unbcd(v)
        elif t == 0x82:
            d["msisdn"] = parse_addr_string(v)
        elif t == 0x84:
            d.setdefault("smsc", parse_addr_string(v))
        elif t == 0x04:
            d["tpdu"] = v
    return d


def parse_sri_sm(param: bytes) -> dict:
    items = ber(ber(param)[0][1])
    return {"msisdn": parse_addr_string(first(items, 0x80) or b""), "smsc": parse_addr_string(first(items, 0x82) or b"")}


def parse_sri_sm_result(param: bytes) -> dict:
    items = ber(ber(param)[0][1])
    li = ber(first(items, 0xA0) or b"")
    return {"imsi": unbcd(first(items, 0x04) or b""), "msc": parse_addr_string(first(li, 0x81) or b"")}
