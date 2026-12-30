"""Small DSP kernel: unitary FFT/IFFT, Zadoff-Chu, PRBS. numpy is used if present."""
from __future__ import annotations

import cmath
import math
import random

try:                                  # optional acceleration
    import numpy as _np
except Exception:                     # pragma: no cover
    _np = None

_TW: dict[int, list[complex]] = {}
_REV: dict[int, list[int]] = {}


def _prep(n: int):
    if n not in _TW:
        _TW[n] = [cmath.exp(-2j * math.pi * k / n) for k in range(n // 2)]
        bits = n.bit_length() - 1
        _REV[n] = [int(format(i, f"0{bits}b")[::-1], 2) for i in range(n)]
    return _TW[n], _REV[n]


def _fft_core(x: list[complex], inverse: bool) -> list[complex]:
    n = len(x)
    tw, rev = _prep(n)
    a = [x[i] for i in rev]
    size = 2
    while size <= n:
        half = size // 2
        step = n // size
        for start in range(0, n, size):
            for k in range(half):
                w = tw[k * step]
                if inverse:
                    w = w.conjugate()
                i = start + k
                j = i + half
                t = w * a[j]
                a[j] = a[i] - t
                a[i] = a[i] + t
        size *= 2
    s = 1.0 / math.sqrt(n)
    return [v * s for v in a]


def fft(x):
    if _np is not None:
        return list(_np.fft.fft(_np.asarray(x, dtype=complex)) / math.sqrt(len(x)))
    return _fft_core(list(x), False)


def ifft(x):
    if _np is not None:
        return list(_np.fft.ifft(_np.asarray(x, dtype=complex)) * math.sqrt(len(x)))
    return _fft_core(list(x), True)


def zadoff_chu(root: int, length: int) -> list[complex]:
    """ZC sequence of odd length (CAZAC: constant amplitude, ideal autocorrelation)."""
    n_zc = length if length % 2 else length + 1
    seq = [cmath.exp(-1j * math.pi * root * k * (k + 1) / n_zc) for k in range(n_zc)]
    return seq[:length]


def qpsk_prbs(seed: int, length: int) -> list[complex]:
    """Deterministic unit-power QPSK pseudo-random sequence (DMRS / pilots)."""
    rng = random.Random(seed)
    r = 1 / math.sqrt(2)
    return [complex(r if rng.getrandbits(1) else -r, r if rng.getrandbits(1) else -r)
            for _ in range(length)]


def awgn(n: int, var: float, rng: random.Random) -> list[complex]:
    s = math.sqrt(var / 2)
    g = rng.gauss
    return [complex(g(0, s), g(0, s)) for _ in range(n)]


def db2lin(db: float) -> float:
    return 10 ** (db / 10)


def lin2db(x: float) -> float:
    return 10 * math.log10(max(x, 1e-30))


def mean_power(x) -> float:
    return sum((v.real * v.real + v.imag * v.imag) for v in x) / max(1, len(x))
