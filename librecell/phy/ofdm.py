"""OFDMA resource grid, OFDM (de)modulation, reference signals and preamble puncturing.

Slot structure (14 symbols)::

    DL:  [0] common DMRS (omni, all active sub-bands)  -> puncture detection, CQI, RSRP
         [1..C] control region (DCI, QPSK, omni)
         [C+1..13] mini-slot allocations, each with its own front-loaded DMRS
    UL:  [0] guard / LBT gap,  [1..13] mini-slot allocations

One pilot subcarrier per 20 MHz sub-band in every non-DMRS symbol tracks the
common phase error (phase noise is the main 4096-QAM killer).
Punctured sub-bands carry nothing at all.
"""
from __future__ import annotations

import cmath
import math

from .dsp import fft, ifft, qpsk_prbs
from .numerology import Numerology, SYMBOLS_PER_SLOT


class GridLayout:
    def __init__(self, num: Numerology):
        self.num = num
        self.N = num.fft_size
        self.n_used = num.n_used_sc
        self.sc_sb = num.sc_per_subband
        self.n_sb = num.n_subbands
        half = self.n_used // 2
        self.bin_of: list[int] = []
        for u in range(self.n_used):
            b = u - half
            if b >= 0:
                b += 1                 # skip DC
            self.bin_of.append(b % self.N)
        used = set(self.bin_of)
        self.guard_bins = [b for b in range(self.N) if b not in used]
        self.pilot_offset = self.sc_sb // 2
        self.cp = num.cp_len
        self.sps = self.N + self.cp

    def sb_of(self, u: int) -> int:
        return u // self.sc_sb

    def sc_range(self, sb: int) -> range:
        return range(sb * self.sc_sb, (sb + 1) * self.sc_sb)

    def is_pilot(self, u: int) -> bool:
        return u % self.sc_sb == self.pilot_offset

    def data_sc(self, sb_start: int, sb_len: int) -> list[int]:
        return [u for sb in range(sb_start, sb_start + sb_len)
                for u in self.sc_range(sb) if not self.is_pilot(u)]

    def pilot_sc(self, sb_start: int, sb_len: int) -> list[int]:
        return [sb * self.sc_sb + self.pilot_offset for sb in range(sb_start, sb_start + sb_len)]

    # ------------------------------------------------------------------
    def empty(self) -> list[list[complex]]:
        return [[0j] * self.n_used for _ in range(SYMBOLS_PER_SLOT)]

    def modulate(self, grid: list[list[complex]]) -> list[complex]:
        out: list[complex] = []
        N, cp = self.N, self.cp
        for sym in grid:
            if not any(sym):
                out.extend([0j] * self.sps)
                continue
            bins = [0j] * N
            for u, v in enumerate(sym):
                if v:
                    bins[self.bin_of[u]] = v
            t = ifft(bins)
            out.extend(t[N - cp:])
            out.extend(t)
        return out

    def demodulate(self, samples: list[complex]):
        """Returns (grid [14][n_used], guard-bin noise power per symbol)."""
        grid, noise = [], []
        N, cp, sps = self.N, self.cp, self.sps
        for s in range(SYMBOLS_PER_SLOT):
            seg = samples[s * sps + cp: s * sps + sps]
            if len(seg) < N:
                seg = list(seg) + [0j] * (N - len(seg))
            f = fft(seg)
            grid.append([f[b] for b in self.bin_of])
            g = self.guard_bins
            noise.append(sum(abs(f[b]) ** 2 for b in g) / max(1, len(g)))
        return grid, noise


# ----------------------------------------------------------------------------
# Reference signals
# ----------------------------------------------------------------------------
def common_dmrs(layout: GridLayout, cell_id: int, slot: int) -> list[complex]:
    return qpsk_prbs((cell_id << 20) ^ (slot & 0xFFFFF) ^ 0xD3, layout.n_used)


def pilot_seq(layout: GridLayout, cell_id: int, slot: int, sym: int) -> list[complex]:
    return qpsk_prbs((cell_id << 16) ^ (slot << 4) ^ sym ^ 0xA5A5, layout.n_used)


def alloc_dmrs(layout: GridLayout, cell_id: int, slot: int, rnti: int, layer: int):
    """UE-specific DMRS with a 2-length OCC over subcarrier pairs (2 MU-MIMO layers)."""
    base = qpsk_prbs((cell_id << 16) ^ (slot << 3) ^ 0x5EED, layout.n_used // 2 + 1)
    out = []
    for u in range(layout.n_used):
        occ = -1 if (layer == 1 and u % 2) else 1
        out.append(base[u // 2] * occ)
    return out


def brs_seq(layout: GridLayout, cell_id: int, beam: int) -> list[complex]:
    """Beam reference signal (last DL symbol, one beam per slot, swept)."""
    return qpsk_prbs((cell_id << 8) ^ beam ^ 0xB3A3, layout.n_used)


BRS_SYMBOL = SYMBOLS_PER_SLOT - 1


def coherence_metric(y: list[complex], x: list[complex]) -> float:
    """~1 when y is x through a smooth channel, ~1/len when y is noise/interference."""
    z = [a * b.conjugate() for a, b in zip(y, x)]
    num = abs(sum(z[i] * z[i + 1].conjugate() for i in range(len(z) - 1)))
    den = sum(abs(v) ** 2 for v in z) + 1e-12
    return num / den


def detect_active_subbands(layout: GridLayout, dmrs_sym: list[complex], ref: list[complex],
                           thresh: float = 0.35) -> list[bool]:
    act = []
    for sb in range(layout.n_sb):
        r = layout.sc_range(sb)
        act.append(coherence_metric([dmrs_sym[u] for u in r], [ref[u] for u in r]) > thresh)
    return act


def ls_estimate(y: list[complex], x: list[complex], idx: list[int], smooth: int = 1):
    """LS channel estimate on subcarriers idx with a small sliding average."""
    raw = {u: y[u] / x[u] for u in idx}
    if smooth <= 0:
        return raw, 0.0
    est = {}
    keys = idx
    resid = 0.0
    for i, u in enumerate(keys):
        lo, hi = max(0, i - smooth), min(len(keys), i + smooth + 1)
        acc = 0j
        n = 0
        for j in range(lo, hi):
            if abs(keys[j] - u) <= smooth:
                acc += raw[keys[j]]
                n += 1
        est[u] = acc / n
        resid += abs(raw[u] - est[u]) ** 2
    resid /= max(1, len(keys))
    # residual of a (2s+1) moving average under white noise = var*(1-1/(2s+1))
    w = 2 * smooth + 1
    return est, resid * w / max(1, w - 1)


def cpe(y_pilots: list[complex], h: list[complex], x: list[complex]) -> float:
    acc = 0j
    for a, hh, xx in zip(y_pilots, h, x):
        acc += a * (hh * xx).conjugate()
    return cmath.phase(acc) if abs(acc) > 0 else 0.0


def rotate(vals: list[complex], phi: float) -> list[complex]:
    r = cmath.exp(-1j * phi)
    return [v * r for v in vals]


def evm_db(eq: list[complex], ref: list[complex]) -> float:
    e = sum(abs(a - b) ** 2 for a, b in zip(eq, ref)) / max(1, len(eq))
    p = sum(abs(b) ** 2 for b in ref) / max(1, len(ref))
    return 10 * math.log10(max(e, 1e-12) / max(p, 1e-12))
