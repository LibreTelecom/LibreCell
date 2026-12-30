"""Shared-channel transport: TB -> CRC -> CBs -> LDPC -> rate match -> QAM -> REs, and back.

Supports code-block-group (CBG) HARQ: a retransmission only carries the CB
groups the receiver NACKed, and the receiver soft-combines them (IR).
"""
from __future__ import annotations

import cmath
import math
from dataclasses import dataclass, field

from . import ldpc
from .amc import MCS_TABLE
from .crc import bytes_to_bits, bits_to_bytes, check, CRC24A
from .ofdm import GridLayout, alloc_dmrs, pilot_seq, cpe, evm_db
from .qam import QAM

MAX_CBG = 8


def alloc_sbs(d, active=None) -> list[int]:
    """Sub-bands of an allocation; punctured sub-bands inside the range are skipped
    (preamble puncturing: one allocation can straddle a busy 20 MHz hole)."""
    return [sb for sb in range(d.sb_start, d.sb_start + d.sb_len) if active is None or active[sb]]


def alloc_res(layout: GridLayout, d, active=None) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """(data REs, pilot REs) for an allocation; first allocation symbol is DMRS."""
    sbs = alloc_sbs(d, active)
    dsc = [u for sb in sbs for u in layout.data_sc(sb, 1)]
    psc = [u for sb in sbs for u in layout.pilot_sc(sb, 1)]
    data, pil = [], []
    for s in range(d.sym_start + 1, d.sym_start + d.sym_len):
        for u in dsc:
            data.append((s, u))
        for u in psc:
            pil.append((s, u))
    return data, pil


def tbs_bytes(layout: GridLayout, d, mcs: int | None = None, active=None) -> int:
    qm, r, _ = MCS_TABLE[d.mcs if mcs is None else mcs]
    n_re = (layout.sc_sb - 1) * len(alloc_sbs(d, active)) * max(0, d.sym_len - 1)
    info = int(n_re * qm * r)
    c = max(1, math.ceil(info / 1000))
    return max(0, (info - 24 * (c + 1)) // 8)


def cb_groups(n_cb: int) -> list[int]:
    g = min(MAX_CBG, n_cb)
    return [i * g // n_cb for i in range(n_cb)]


def full_cbg_mask(n_cb: int) -> int:
    return (1 << min(MAX_CBG, n_cb)) - 1


# ----------------------------------------------------------------------------
@dataclass
class TxTB:
    data: bytes
    cbs: list = field(default_factory=list)       # encoded codewords
    k: int = 0
    per: int = 0


def prepare_tb(data: bytes) -> TxTB:
    cbs, k, per = ldpc.segment(bytes_to_bits(data))
    code = ldpc.IRACode.get(k)
    return TxTB(data=data, cbs=[code.encode(cb) for cb in cbs], k=k, per=per)


def map_tb(layout: GridLayout, grid, tb: TxTB, d, cell_id: int, slot: int, gain: complex = 1,
           active=None):
    """Write DMRS, pilots and data of one allocation into ``grid`` (in place)."""
    qm = MCS_TABLE[d.mcs][0]
    data_re, pil_re = alloc_res(layout, d, active)
    dm = alloc_dmrs(layout, cell_id, slot, d.rnti, d.layer)
    for sb in alloc_sbs(d, active):
        for u in layout.sc_range(sb):
            grid[d.sym_start][u] += dm[u] * gain
    for (s, u) in pil_re:
        grid[s][u] += pilot_seq(layout, cell_id, slot, s)[u] * gain
    groups = cb_groups(len(tb.cbs))
    incl = [i for i, g in enumerate(groups) if d.cbg_mask >> g & 1]
    total_sym = len(data_re)
    if not incl or not total_sym:
        return
    per = (total_sym // len(incl)) * qm
    bits: list[int] = []
    for j, i in enumerate(incl):
        e = per if j < len(incl) - 1 else total_sym * qm - per * (len(incl) - 1)
        bits.extend(ldpc.rate_match(tb.cbs[i], e, d.rv, ldpc.filler_range(tb.k, tb.per)))
    syms = QAM(qm).modulate(bits)
    for (s, u), v in zip(data_re, syms):
        grid[s][u] += v * gain


# ----------------------------------------------------------------------------
@dataclass
class RxSoft:
    """HARQ soft buffer for one TB (per process)."""
    tbs: int = 0
    n_cb: int = 0
    k: int = 0
    per: int = 0
    soft: list = field(default_factory=list)
    payload: list = field(default_factory=list)     # decoded CB payload bits or None

    def reset(self, tbs: int):
        self.tbs = tbs
        self.n_cb, self.k, self.per = ldpc.n_code_blocks(tbs)
        n = ldpc.IRACode.get(self.k).n
        self.soft = [ldpc.new_soft(n, self.filler) for _ in range(self.n_cb)]
        self.payload = [None] * self.n_cb

    @property
    def filler(self):
        return ldpc.filler_range(self.k, self.per)

    def nack_mask(self) -> int:
        m = 0
        for i, g in enumerate(cb_groups(self.n_cb)):
            if self.payload[i] is None:
                m |= 1 << g
        return m


@dataclass
class RxResult:
    data: bytes | None
    ok: bool
    snr_db: float
    evm_db: float
    nack_mask: int
    iters: int
    const: list


def _estimate(layout, y_dmrs, dm, sbs, smooth_pairs=1):
    """OCC-aware pair-wise LS estimate. Returns (h_layer0, h_layer1, resid) dicts."""
    h0, h1 = {}, {}
    pairs = []
    for sb in sbs:
        r = list(layout.sc_range(sb))
        for i in range(0, len(r) - 1, 2):
            pairs.append((r[i], r[i + 1]))
    raw0, raw1 = [], []
    for a, b in pairs:
        za = y_dmrs[a] / dm[a]
        zb = y_dmrs[b] / dm[b]
        raw0.append(0.5 * (za + zb))
        raw1.append(0.5 * (za - zb))
    resid = 0.0
    for i, (a, b) in enumerate(pairs):
        lo, hi = max(0, i - smooth_pairs), min(len(pairs), i + smooth_pairs + 1)
        s0 = sum(raw0[lo:hi]) / (hi - lo)
        s1 = sum(raw1[lo:hi]) / (hi - lo)
        resid += abs(raw0[i] - s0) ** 2
        for u in (a, b):
            h0[u], h1[u] = s0, s1
    resid = resid / max(1, len(pairs)) * 2 * 1.5     # per-RE noise var, smoothing-corrected
    return h0, h1, resid


def decode_alloc(layout: GridLayout, grid, d, cell_id: int, slot: int, soft: RxSoft,
                 guard_noise: list[float], max_iter: int = 16, active=None) -> RxResult:
    qm = MCS_TABLE[d.mcs][0]
    data_re, pil_re = alloc_res(layout, d, active)
    if not data_re:
        return RxResult(None, False, -99.0, 0.0, 0xFF, 0, [])
    dm = alloc_dmrs(layout, cell_id, slot, d.rnti, 0)        # base (layer-0 view)
    sbs = alloc_sbs(d, active)
    h0, h1, resid = _estimate(layout, grid[d.sym_start], dm, sbs)
    hs, ho = (h0, h1) if d.layer == 0 else (h1, h0)
    gn = sum(guard_noise) / max(1, len(guard_noise))
    leak = sum(abs(v) ** 2 for v in ho.values()) / max(1, len(ho))
    nv = max(gn, resid) + leak
    sig = sum(abs(v) ** 2 for v in hs.values()) / max(1, len(hs))
    snr_db = 10 * math.log10(max(sig, 1e-12) / max(nv, 1e-12))
    # common phase error per symbol from pilots (both layers carry the same pilot)
    phis = {}
    by_sym: dict[int, list] = {}
    for (s, u) in pil_re:
        by_sym.setdefault(s, []).append(u)
    for s, us in by_sym.items():
        ps = pilot_seq(layout, cell_id, slot, s)
        phis[s] = cpe([grid[s][u] for u in us], [hs[u] + ho[u] for u in us], [ps[u] for u in us])
    eq, nvs = [], []
    for (s, u) in data_re:
        h = hs[u]
        rot = cmath.exp(-1j * phis.get(s, 0.0))
        g2 = abs(h) ** 2 + 1e-12
        eq.append(grid[s][u] * rot * h.conjugate() / g2)
        nvs.append(nv / g2)
    llr = QAM(qm).demodulate(eq, nvs)
    hard = QAM(qm).hard(eq[:256])
    evm = evm_db(eq[:256], hard)
    # ---- per-CB soft combining & decoding
    if soft.tbs != d.tbs or not soft.soft:
        soft.reset(d.tbs)
    groups = cb_groups(soft.n_cb)
    incl = [i for i, g in enumerate(groups) if d.cbg_mask >> g & 1]
    code = ldpc.IRACode.get(soft.k)
    total = len(data_re)
    per = (total // max(1, len(incl))) * qm
    pos = 0
    iters = 0
    for j, i in enumerate(incl):
        e = per if j < len(incl) - 1 else total * qm - per * (len(incl) - 1)
        seg = llr[pos:pos + e]
        pos += e
        if soft.payload[i] is not None:
            continue
        ldpc.rate_dematch(seg, code.n, d.rv, soft.soft[i], soft.filler)
        hb, it, _ = code.decode(soft.soft[i], max_iter=max_iter, crc=check)
        iters = max(iters, it)
        cb = hb[:soft.k]
        if check(cb, CRC24A):
            soft.payload[i] = cb[:-24]
    ok = all(p is not None for p in soft.payload)
    data = None
    if ok:
        data, ok = ldpc.desegment(soft.payload, soft.tbs, soft.per)
        if not ok:
            soft.payload = [None] * soft.n_cb      # TB CRC failed: flush
    return RxResult(data=data, ok=ok, snr_db=snr_db, evm_db=evm,
                    nack_mask=0 if ok else soft.nack_mask() or full_cbg_mask(soft.n_cb),
                    iters=iters, const=[(round(v.real, 3), round(v.imag, 3)) for v in eq[:96]])
