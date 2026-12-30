"""Gray-mapped square QAM from QPSK up to 4096-QAM with max-log soft demapping.

Each axis is a Gray-coded PAM with 2^(m/2) levels. Unit average symbol energy.
LLR sign convention: LLR > 0  <=>  bit 0 more likely.
"""
from __future__ import annotations

import math
from bisect import bisect_left

ORDERS = {2: "QPSK", 4: "16QAM", 6: "64QAM", 8: "256QAM", 10: "1024QAM", 12: "4096QAM"}


class QAM:
    _cache: dict[int, "QAM"] = {}

    def __new__(cls, bits_per_symbol: int):
        if bits_per_symbol not in cls._cache:
            obj = super().__new__(cls)
            obj._init(bits_per_symbol)
            cls._cache[bits_per_symbol] = obj
        return cls._cache[bits_per_symbol]

    def _init(self, m: int):
        if m not in ORDERS:
            raise ValueError(f"unsupported modulation order {m}")
        self.m = m
        self.k = m // 2                       # bits per axis
        L = 1 << self.k
        self.L = L
        scale = math.sqrt(2 * (L * L - 1) / 3)
        self.scale = scale
        # Gray code g -> level index; level amplitude = 2*i - (L-1)
        self.levels = [(2 * i - (L - 1)) / scale for i in range(L)]
        gray = [i ^ (i >> 1) for i in range(L)]
        self.bits_to_level = [0] * L
        for idx, g in enumerate(gray):
            self.bits_to_level[g] = idx
        # for each bit position b of the axis: which level indices have bit==0 / ==1
        self.level_bits = [[(gray[i] >> (self.k - 1 - b)) & 1 for b in range(self.k)] for i in range(L)]
        self.d_min = 2 / scale
        self.name = ORDERS[m]

    # ---- mapping -------------------------------------------------------------
    def modulate(self, bits: list[int]) -> list[complex]:
        k, m = self.k, self.m
        if len(bits) % m:
            bits = bits + [0] * (m - len(bits) % m)
        out = []
        lv, b2l = self.levels, self.bits_to_level
        for p in range(0, len(bits), m):
            gi = 0
            for b in bits[p:p + k]:
                gi = (gi << 1) | b
            gq = 0
            for b in bits[p + k:p + m]:
                gq = (gq << 1) | b
            out.append(complex(lv[b2l[gi]], lv[b2l[gq]]))
        return out

    # ---- demapping -----------------------------------------------------------
    @staticmethod
    def _nearest_sq(sorted_lv: list[float], y: float) -> float:
        j = bisect_left(sorted_lv, y)
        best = 1e30
        if j < len(sorted_lv):
            best = (sorted_lv[j] - y) ** 2
        if j > 0:
            best = min(best, (sorted_lv[j - 1] - y) ** 2)
        return best

    def _axis_llr(self, y: float, inv_n0: float, out: list[float]):
        if not hasattr(self, "_split"):
            self._split = []
            for b in range(self.k):
                z = sorted(a for i, a in enumerate(self.levels) if not self.level_bits[i][b])
                o = sorted(a for i, a in enumerate(self.levels) if self.level_bits[i][b])
                self._split.append((z, o))
        ns = self._nearest_sq
        for z, o in self._split:
            out.append((ns(o, y) - ns(z, y)) * inv_n0)

    def demodulate(self, symbols: list[complex], noise_var) -> list[float]:
        """Max-log LLRs. ``noise_var`` is per complex symbol (scalar or list)."""
        out: list[float] = []
        per = isinstance(noise_var, (list, tuple))
        for i, s in enumerate(symbols):
            n0 = noise_var[i] if per else noise_var
            inv = 1.0 / max(n0, 1e-9)
            self._axis_llr(s.real, inv, out)
            self._axis_llr(s.imag, inv, out)
        return out

    def hard(self, symbols: list[complex]) -> list[complex]:
        """Slice to nearest constellation point (for EVM / constellation display)."""
        lv, L = self.levels, self.L
        def q(x):
            i = int(round((x * self.scale + (L - 1)) / 2))
            return lv[min(L - 1, max(0, i))]
        return [complex(q(s.real), q(s.imag)) for s in symbols]
