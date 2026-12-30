"""MAC PDU multiplexing, control elements, RLC-UM segmentation and link encryption.

MAC PDU = repeated [LCID:1][LEN:2][payload]. LCID 0 = padding (end).
Logical channels carry RLC-UM segments [SN:2][SEG:1][FLAGS:1 (bit0 = last)].
After attach, DCCH/DTCH SDUs are sealed with ChaCha20-Poly1305 using keys that
come out of the Noise attach handshake (one key per direction, 64-bit counter).
"""
from __future__ import annotations

import struct

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

PAD, CCCH, DCCH, DTCH, VOICE = 0, 1, 2, 3, 4      # VOICE: DSCP-EF traffic, scheduled first
DATA_LCIDS = (DTCH, VOICE)
PRIO_ORDER = (CCCH, DCCH, VOICE, DTCH)
PRIO_DSCP = (46, 40, 24)          # EF (voice media), CS5, CS3 (call signalling) -> VOICE channel


def is_priority(pkt: bytes) -> bool:
    return len(pkt) > 1 and (pkt[1] >> 2) in PRIO_DSCP
CE_HARQ, CE_CQI, CE_BEAM, CE_BSR, CE_MEAS, CE_HO_DONE, CE_KEEPALIVE = 32, 33, 34, 35, 36, 37, 38
CE_HO_CMD, CE_RELEASE, CE_CA_CFG, CE_TA = 40, 41, 42, 43

SUB = struct.Struct(">BH")
RLC = struct.Struct(">HBB")


def mux(items: list[tuple[int, bytes]], size: int) -> tuple[bytes, list[tuple[int, bytes]]]:
    """Pack (lcid, payload) items into a TB of ``size`` bytes.
    Returns (tb, items that did not fit)."""
    out = bytearray()
    left = []
    for lcid, payload in items:
        need = SUB.size + len(payload)
        if len(out) + need <= size and not left:
            out += SUB.pack(lcid, len(payload)) + payload
        else:
            left.append((lcid, payload))
    if len(out) < size:
        out += bytes(size - len(out))          # LCID 0 padding
    return bytes(out), left


def demux(tb: bytes) -> list[tuple[int, bytes]]:
    out, off = [], 0
    while off + SUB.size <= len(tb):
        lcid, ln = SUB.unpack_from(tb, off)
        if lcid == PAD:
            break
        off += SUB.size
        out.append((lcid, tb[off:off + ln]))
        off += ln
    return out


# ---------------------------------------------------------------------------- control elements
def ce_harq(entries: list[tuple[int, int, bool, int]]) -> bytes:
    """(carrier, pid, ack, nack_mask)"""
    return b"".join(bytes([c, p, 1 if a else 0, m & 0xFF]) for c, p, a, m in entries)


def parse_harq(b: bytes):
    return [(b[i], b[i + 1], bool(b[i + 2]), b[i + 3]) for i in range(0, len(b) - 3, 4)]


def ce_cqi(carrier: int, wideband: int, per_sb: list[int], snr_db: float) -> bytes:
    return bytes([carrier, wideband, max(0, min(255, int((snr_db + 20) * 4)))]) + bytes(max(0, min(15, c)) for c in per_sb)


def parse_cqi(b: bytes):
    return {"carrier": b[0], "wideband": b[1], "snr_db": b[2] / 4 - 20, "per_sb": list(b[3:])}


def ce_beam(carrier: int, beam: int, rsrp_db: float, per_beam: dict | None = None) -> bytes:
    """Best beam + RSRP, then the RSRP of every swept beam (int8 dB) for MU-MIMO pairing."""
    out = struct.pack(">BBh", carrier, beam & 0xFF, int(rsrp_db * 10))
    if per_beam:
        n = max(per_beam) + 1
        out += bytes([n]) + bytes((max(-128, min(127, int(round(per_beam.get(i, -128))))) & 0xFF) for i in range(n))
    return out


def parse_beam(b: bytes):
    c, beam, r = struct.unpack(">BBh", b[:4])
    d = {"carrier": c, "beam": beam, "rsrp_db": r / 10, "per_beam": {}}
    if len(b) > 4:
        n = b[4]
        for i in range(n):
            v = b[5 + i]
            v = v - 256 if v > 127 else v
            if v > -128:
                d["per_beam"][i] = v
    return d


def ce_bsr(nbytes: int) -> bytes:
    return struct.pack(">I", min(nbytes, 0xFFFFFFFF))


def ce_meas(cells: list[tuple[int, float]]) -> bytes:
    return b"".join(struct.pack(">Hh", c, int(r * 10)) for c, r in cells)


def parse_meas(b: bytes):
    return [(struct.unpack_from(">Hh", b, i)[0], struct.unpack_from(">Hh", b, i)[1] / 10) for i in range(0, len(b) - 3, 4)]


def ce_ho_cmd(target_cell: int, channel: int, rnti: int) -> bytes:
    return struct.pack(">HHH", target_cell, channel, rnti)


def parse_ho_cmd(b: bytes):
    c, ch, r = struct.unpack(">HHH", b[:6])
    return {"cell": c, "channel": ch, "rnti": r}


# ---------------------------------------------------------------------------- RLC UM
class RlcTx:
    def __init__(self):
        self.sn = 0
        self.queue: list[list] = []          # [sn, sdu, offset, next segment index]

    def push(self, sdu: bytes):
        self.queue.append([self.sn, sdu, 0, 0])
        self.sn = (self.sn + 1) & 0xFFFF

    def pending(self) -> int:
        return sum(len(q[1]) - q[2] for q in self.queue)

    def pull(self, room: int) -> list[bytes]:
        """Segments fitting ``room`` bytes of MAC payload (incl. MAC subheaders)."""
        out = []
        while self.queue and room > SUB.size + RLC.size:
            q = self.queue[0]
            sn, sdu, off, idx = q
            if idx > 255:                          # cannot be segmented further: drop
                self.queue.pop(0)
                continue
            chunk = sdu[off:off + room - SUB.size - RLC.size]
            last = off + len(chunk) >= len(sdu)
            out.append(RLC.pack(sn, idx, 1 if last else 0) + chunk)
            room -= SUB.size + RLC.size + len(chunk)
            if last:
                self.queue.pop(0)
            else:
                q[2], q[3] = off + len(chunk), idx + 1
        return out


class RlcRx:
    def __init__(self):
        self.parts: dict[int, dict[int, bytes]] = {}
        self.last: dict[int, int] = {}

    def push(self, seg: bytes) -> list[bytes]:
        if len(seg) < RLC.size:
            return []
        sn, idx, fl = RLC.unpack_from(seg)
        self.parts.setdefault(sn, {})[idx] = seg[RLC.size:]
        if fl & 1:
            self.last[sn] = idx
        out = []
        if sn in self.last and len(self.parts[sn]) == self.last[sn] + 1:
            p = self.parts.pop(sn)
            self.last.pop(sn)
            out.append(b"".join(p[i] for i in range(len(p))))
        if len(self.parts) > 64:                         # drop stale partial SDUs
            for k in sorted(self.parts)[:-32]:
                self.parts.pop(k, None)
                self.last.pop(k, None)
        return out


# ---------------------------------------------------------------------------- link security
class LinkCipher:
    def __init__(self, tx_key: bytes, rx_key: bytes):
        self.tx, self.rx = ChaCha20Poly1305(tx_key), ChaCha20Poly1305(rx_key)
        self.tx_ctr = 0
        self.rx_hi = -1
        self.window: set[int] = set()

    def seal(self, lcid: int, sdu: bytes) -> bytes:
        c = self.tx_ctr
        self.tx_ctr += 1
        n = c.to_bytes(8, "big")
        return n + self.tx.encrypt(bytes(4) + n, sdu, bytes([lcid]))

    def open(self, lcid: int, blob: bytes) -> bytes | None:
        if len(blob) < 24:
            return None
        c = int.from_bytes(blob[:8], "big")
        if c in self.window or c < self.rx_hi - 1024:
            return None                                  # replay
        try:
            p = self.rx.decrypt(bytes(4) + blob[:8], blob[8:], bytes([lcid]))
        except Exception:
            return None
        self.window.add(c)
        self.rx_hi = max(self.rx_hi, c)
        if len(self.window) > 2048:
            self.window = {x for x in self.window if x > self.rx_hi - 1024}
        return p


def link_keys(keys: dict, cell_id: int) -> tuple[bytes, bytes]:
    """Per-cell link keys (dl, ul) from the attach keys, so a handover never reuses
    a (key, nonce) pair: each cell's link starts its counters under fresh keys."""
    import hashlib
    import hmac
    tag = b"cell" + cell_id.to_bytes(2, "big")
    return (hmac.new(bytes.fromhex(keys["dl"]), tag, hashlib.sha256).digest(),
            hmac.new(bytes.fromhex(keys["ul"]), tag, hashlib.sha256).digest())
