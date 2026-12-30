"""LDPC channel coding: IRA (irregular repeat-accumulate) LDPC, mother rate 1/3.

H = [A | B]: A is a sparse column-weight-3 information part, B is the dual-diagonal
"staircase" (accumulator), the same parity structure as 802.11n / 5G NR base graphs.
That makes encoding linear-time (back-substitution) and lets the decoder run
normalised min-sum belief propagation with early termination.

Rate matching (puncturing / repetition from a circular buffer with redundancy
versions) turns the 1/3 mother code into any rate up to ~0.93, and gives
incremental-redundancy HARQ for free.
"""
from __future__ import annotations

import random

from .crc import CRC24A, attach, check

K_SIZES = (64, 128, 192, 256, 384, 512, 640, 768, 1024)   # info block sizes (incl. CB CRC)
MOTHER_PARITY = 2                      # m = 2k  -> R = 1/3


class IRACode:
    _cache: dict[int, "IRACode"] = {}

    @classmethod
    def get(cls, k: int) -> "IRACode":
        if k not in cls._cache:
            cls._cache[k] = cls(k)
        return cls._cache[k]

    def __init__(self, k: int, col_weight: int = 3, seed: int = 0x6E6):
        self.k = k
        self.m = MOTHER_PARITY * k
        self.n = self.k + self.m
        rng = random.Random(seed ^ k)
        # info bit -> distinct check rows; balanced row degree, avoid repeats
        rows_of_info: list[list[int]] = []
        pool: list[int] = []
        for j in range(k):
            chosen: set[int] = set()
            while len(chosen) < col_weight:
                if not pool:
                    pool = list(range(self.m))
                    rng.shuffle(pool)
                r = pool.pop()
                chosen.add(r)
            rows_of_info.append(sorted(chosen))
        self.info_rows = rows_of_info
        # check c -> info bits
        self.check_info: list[list[int]] = [[] for _ in range(self.m)]
        for j, rows in enumerate(rows_of_info):
            for r in rows:
                self.check_info[r].append(j)
        # full Tanner graph: variable index: info 0..k-1, parity k..k+m-1
        self.check_vars: list[list[int]] = []
        for c in range(self.m):
            vs = list(self.check_info[c]) + [k + c]
            if c > 0:
                vs.append(k + c - 1)
            self.check_vars.append(vs)
        # edge arrays
        self.edge_var: list[int] = []
        self.check_edges: list[list[int]] = []
        for c, vs in enumerate(self.check_vars):
            es = []
            for v in vs:
                es.append(len(self.edge_var))
                self.edge_var.append(v)
            self.check_edges.append(es)
        self.var_edges: list[list[int]] = [[] for _ in range(self.n)]
        for e, v in enumerate(self.edge_var):
            self.var_edges[v].append(e)

    # ------------------------------------------------------------------ encode
    def encode(self, u: list[int]) -> list[int]:
        assert len(u) == self.k
        p = [0] * self.m
        prev = 0
        for c in range(self.m):
            s = prev
            for j in self.check_info[c]:
                s ^= u[j]
            p[c] = s
            prev = s
        return list(u) + p

    def syndrome_ok(self, x: list[int]) -> bool:
        for vs in self.check_vars:
            s = 0
            for v in vs:
                s ^= x[v]
            if s:
                return False
        return True

    # ------------------------------------------------------------------ decode
    def decode(self, llr: list[float], max_iter: int = 20, alpha: float = 0.8, crc=None):
        """Normalised min-sum with syndrome- or CRC-aided early termination.

        ``crc``: optional callable(info_bits)->bool; when it passes, decoding stops
        (lets punctured high-rate blocks finish as soon as the payload is right).
        Returns (hard bits of the full codeword, iterations, ok)."""
        n, k = self.n, self.k
        hard = [0 if v >= 0 else 1 for v in llr]
        if self.syndrome_ok(hard) or (crc is not None and crc(hard[:k])):
            return hard, 0, True
        ev = self.edge_var
        q = [llr[v] for v in ev]               # var->check
        r = [0.0] * len(ev)                    # check->var
        total = list(llr)
        for it in range(1, max_iter + 1):
            for es in self.check_edges:
                min1 = min2 = 1e30
                idx = -1
                sgn = 1
                for e in es:
                    v = q[e]
                    a = -v if v < 0 else v
                    if v < 0:
                        sgn = -sgn
                    if a < min1:
                        min2 = min1
                        min1 = a
                        idx = e
                    elif a < min2:
                        min2 = a
                for e in es:
                    mag = alpha * (min2 if e == idx else min1)
                    s = sgn if q[e] >= 0 else -sgn
                    r[e] = mag if s > 0 else -mag
            for v in range(n):
                t = llr[v]
                ve = self.var_edges[v]
                for e in ve:
                    t += r[e]
                total[v] = t
                for e in ve:
                    q[e] = t - r[e]
            hard = [0 if t >= 0 else 1 for t in total]
            if self.syndrome_ok(hard) or (crc is not None and crc(hard[:k])):
                return hard, it, True
        return hard, max_iter, False


# ---------------------------------------------------------------------------
# Rate matching with redundancy versions (circular buffer, as in NR 38.212)
# ---------------------------------------------------------------------------
RV_START = (0, 0.25, 0.5, 0.75)
FILLER_LLR = 50.0             # filler bits are known zeros

_ORDER: dict[tuple, list[int]] = {}


def buffer_order(n: int, filler: tuple[int, int] = (0, 0)) -> list[int]:
    """Circular-buffer order: systematic bits first (filler bits are never sent),
    then parity bits in bit-reversed order so that any punctured prefix keeps
    parity spread uniformly along the accumulator (contiguous puncturing kills IRA)."""
    key = (n, filler)
    if key not in _ORDER:
        k = n // (1 + MOTHER_PARITY)
        m = n - k
        bits = max(1, (m - 1).bit_length())
        rev = sorted(range(1 << bits), key=lambda i: int(format(i, f"0{bits}b")[::-1], 2))
        f0, f1 = filler
        _ORDER[key] = [i for i in range(k) if not f0 <= i < f1] + [k + i for i in rev if i < m]
    return _ORDER[key]


def rv_offset(length: int, rv: int) -> int:
    return int(RV_START[rv % 4] * length)


def rate_match(cw: list[int], e_bits: int, rv: int, filler=(0, 0)) -> list[int]:
    order = buffer_order(len(cw), filler)
    n = len(order)
    start = rv_offset(n, rv)
    return [cw[order[(start + i) % n]] for i in range(e_bits)]


def rate_dematch(llr: list[float], n: int, rv: int, soft: list[float] | None = None,
                 filler=(0, 0)) -> list[float]:
    """Accumulate received LLRs into the soft buffer (Chase + IR combining)."""
    if soft is None:
        soft = new_soft(n, filler)
    order = buffer_order(n, filler)
    ln = len(order)
    start = rv_offset(ln, rv)
    for i, v in enumerate(llr):
        soft[order[(start + i) % ln]] += v
    return soft


def new_soft(n: int, filler=(0, 0)) -> list[float]:
    buf = [0.0] * n
    for i in range(*filler):
        buf[i] = FILLER_LLR
    return buf


# ---------------------------------------------------------------------------
# Transport-block segmentation into code blocks
# ---------------------------------------------------------------------------
KMAX = K_SIZES[-1]


def seg_params(tb_bits_with_crc: int) -> tuple[int, int, int]:
    """(number of CBs, k, payload bits per CB). CBs are equal-sized; the gap up to
    k-24 is zero filler that is never transmitted."""
    c = -(-tb_bits_with_crc // (KMAX - 24))
    per = -(-tb_bits_with_crc // c)
    k = next(kk for kk in K_SIZES if per + 24 <= kk)
    return c, k, per


def filler_range(k: int, per: int) -> tuple[int, int]:
    return (per, k - 24)


def segment(tb_bits: list[int]) -> tuple[list[list[int]], int, int]:
    """TB -> +CRC24A -> CBs of size k: payload(per) | zero filler | CRC24A."""
    tb = attach(tb_bits, CRC24A)
    c, k, per = seg_params(len(tb))
    tb = tb + [0] * (c * per - len(tb))
    cbs = []
    for i in range(c):
        chunk = tb[i * per:(i + 1) * per] + [0] * (k - 24 - per)
        cbs.append(attach(chunk, CRC24A))
    return cbs, k, per


def n_code_blocks(tb_bytes: int) -> tuple[int, int, int]:
    return seg_params(tb_bytes * 8 + 24)


def desegment(cb_payloads: list[list[int]], tb_bytes: int, per: int) -> tuple[bytes | None, bool]:
    from .crc import bits_to_bytes
    bits = []
    for cb in cb_payloads:
        bits.extend(cb[:per])
    tb = bits[:tb_bytes * 8 + 24]
    if not check(tb, CRC24A):
        return None, False
    return bits_to_bytes(tb[:-24]), True
