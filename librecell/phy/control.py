"""Common channels: omni DMRS, control region (header + DCIs) and measurements."""
from __future__ import annotations

import math

from . import ldpc
from .crc import attach, check, bytes_to_bits, bits_to_bytes, CRC24A
from .dci import SlotHeader
from .ofdm import (GridLayout, common_dmrs, pilot_seq, detect_active_subbands,
                   ls_estimate, cpe)
from .qam import QAM


def control_res(layout: GridLayout, active: list[bool], n_ctrl: int):
    res, pil = [], []
    for s in range(1, 1 + n_ctrl):
        for sb, a in enumerate(active):
            if not a:
                continue
            for u in layout.sc_range(sb):
                (pil if layout.is_pilot(u) else res).append((s, u))
    return res, pil


def control_k(n_res: int) -> int:
    cap = n_res * 2
    best = ldpc.K_SIZES[0]
    for k in ldpc.K_SIZES:
        if k <= 0.66 * cap:
            best = k
    return best


def control_payload_bytes(layout: GridLayout, active: list[bool], n_ctrl: int) -> int:
    res, _ = control_res(layout, active, n_ctrl)
    return (control_k(len(res)) - 24) // 8 - 1


def write_common(layout: GridLayout, grid, cell_id: int, slot: int, active: list[bool],
                 header: SlotHeader, n_ctrl: int):
    dm = common_dmrs(layout, cell_id, slot)
    for sb, a in enumerate(active):
        if a:
            for u in layout.sc_range(sb):
                grid[0][u] = dm[u]
    res, pil = control_res(layout, active, n_ctrl)
    for (s, u) in pil:
        grid[s][u] = pilot_seq(layout, cell_id, slot, s)[u]
    k = control_k(len(res))
    payload = header.pack()
    maxb = (k - 24) // 8 - 1
    if len(payload) > maxb:
        raise ValueError(f"control overflow {len(payload)}>{maxb}")
    raw = bytes([len(payload)]) + payload
    bits = bytes_to_bits(raw)
    bits += [0] * (k - 24 - len(bits))
    cw = ldpc.IRACode.get(k).encode(attach(bits, CRC24A))
    syms = QAM(2).modulate(ldpc.rate_match(cw, len(res) * 2, 0))
    for (s, u), v in zip(res, syms):
        grid[s][u] = v


class CommonMeas:
    def __init__(self):
        self.active: list[bool] = []
        self.h: dict = {}
        self.sb_snr_db: list[float] = []
        self.rsrp_db: float = -99.0
        self.wideband_snr_db: float = -99.0


def measure_common(layout: GridLayout, grid, guard_noise, cell_id: int, slot: int) -> CommonMeas:
    m = CommonMeas()
    dm = common_dmrs(layout, cell_id, slot)
    m.active = detect_active_subbands(layout, grid[0], dm)
    gn = max(1e-9, guard_noise[0])
    idx = [u for sb, a in enumerate(m.active) if a for u in layout.sc_range(sb)]
    if not idx:
        return m
    h, _ = ls_estimate(grid[0], dm, idx, smooth=1)
    m.h = h
    sig_tot = 0.0
    for sb in range(layout.n_sb):
        if not m.active[sb]:
            m.sb_snr_db.append(-99.0)
            continue
        r = list(layout.sc_range(sb))
        raw = [grid[0][u] / dm[u] for u in r]
        p = sum(abs(h[u]) ** 2 for u in r) / len(r)
        res = sum(abs(raw[i] - h[u]) ** 2 for i, u in enumerate(r)) / len(r) * 1.5
        nv = max(gn, res)
        sig_tot += p
        m.sb_snr_db.append(10 * math.log10(max(p, 1e-12) / nv))
    n_act = sum(m.active)
    m.rsrp_db = 10 * math.log10(max(sig_tot / n_act, 1e-12))
    m.wideband_snr_db = 10 * math.log10(max(sig_tot / n_act, 1e-12) / gn)
    return m


def read_control(layout: GridLayout, grid, meas: CommonMeas, cell_id: int, slot: int,
                 n_ctrl: int, guard_noise) -> SlotHeader | None:
    if not meas.h:
        return None
    res, pil = control_res(layout, meas.active, n_ctrl)
    if not res:
        return None
    k = control_k(len(res))
    code = ldpc.IRACode.get(k)
    phis = {}
    for s in range(1, 1 + n_ctrl):
        us = [u for (ss, u) in pil if ss == s]
        ps = pilot_seq(layout, cell_id, slot, s)
        phis[s] = cpe([grid[s][u] for u in us], [meas.h[u] for u in us], [ps[u] for u in us])
    import cmath
    eq, nvs = [], []
    nv = max(1e-9, sum(guard_noise) / len(guard_noise))
    for (s, u) in res:
        h = meas.h[u]
        g2 = abs(h) ** 2 + 1e-12
        eq.append(grid[s][u] * cmath.exp(-1j * phis[s]) * h.conjugate() / g2)
        nvs.append(nv / g2 * 2)
    llr = QAM(2).demodulate(eq, nvs)
    soft = ldpc.rate_dematch(llr, code.n, 0)
    hb, _, _ = code.decode(soft, max_iter=20, crc=check)
    bits = hb[:k]
    if not check(bits, CRC24A):
        return None
    raw = bits_to_bytes(bits[:-24])
    n = raw[0]
    try:
        return SlotHeader.unpack(raw[1:1 + n])
    except Exception:
        return None
