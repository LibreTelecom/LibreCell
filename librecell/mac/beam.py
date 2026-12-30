"""Beamforming, beam management and MU-MIMO pairing.

gNB: N-element half-wavelength ULA with a DFT codebook of N beams. One beam is
swept per DL slot on the beam reference signal (last symbol); UEs report the
best beam (and its RSRP) and the gNB tracks them as they move.

MU-MIMO: two UEs whose beams leak less than ``isolation_db`` into each other are
co-scheduled on the same REs as layers 0/1 (OCC-separated DMRS). A zero-forcing
precoder (``zf_weights``) is provided for arrays with per-element channel estimates.
"""
from __future__ import annotations

import cmath
import math
from dataclasses import dataclass, field


def steer_angle(beam: int, n: int) -> float:
    """DFT beam b points where sin(theta) = -1 + (2b+1)/N."""
    return math.asin(max(-1.0, min(1.0, -1 + (2 * beam + 1) / n)))


def array_response(theta: float, n: int) -> list[complex]:
    return [cmath.exp(1j * math.pi * k * math.sin(theta)) for k in range(n)]


def beam_weights(beam: int, n: int) -> list[complex]:
    a = array_response(steer_angle(beam, n), n)
    return [v.conjugate() / math.sqrt(n) for v in a]


def beam_gain(beam: int | None, theta: float, n: int) -> complex:
    """Complex amplitude gain toward theta (|g|^2 = power gain, peak N)."""
    if beam is None:
        return 1.0 + 0j
    w = beam_weights(beam, n)
    a = array_response(theta, n)
    return sum(wi * ai for wi, ai in zip(w, a))


def best_beam(theta: float, n: int) -> int:
    return max(range(n), key=lambda b: abs(beam_gain(b, theta, n)))


def cross_leak_db(b1: int, b2: int, n: int) -> float:
    """Power of beam b1 at beam b2's boresight relative to b2's own peak."""
    g = abs(beam_gain(b1, steer_angle(b2, n), n)) ** 2
    return 10 * math.log10(max(g, 1e-9) / n)


def zf_weights(H: list[list[complex]]) -> list[list[complex]]:
    """Zero-forcing precoder W = H^H (H H^H)^-1 for K users x N antennas (K <= 2..4)."""
    K = len(H)
    G = [[sum(H[i][k] * H[j][k].conjugate() for k in range(len(H[0]))) for j in range(K)] for i in range(K)]
    Ginv = _inv(G)
    N = len(H[0])
    W = [[sum(H[i][n].conjugate() * Ginv[i][j] for i in range(K)) for j in range(K)] for n in range(N)]
    for j in range(K):                                 # unit power per user stream
        p = math.sqrt(sum(abs(W[n][j]) ** 2 for n in range(N))) or 1.0
        for n in range(N):
            W[n][j] /= p
    return W


def _inv(A):
    n = len(A)
    M = [list(r) + [1.0 + 0j if i == j else 0j for j in range(n)] for i, r in enumerate(A)]
    for c in range(n):
        p = max(range(c, n), key=lambda r: abs(M[r][c]))
        M[c], M[p] = M[p], M[c]
        pv = M[c][c]
        if abs(pv) < 1e-12:
            raise ValueError("singular channel")
        M[c] = [v / pv for v in M[c]]
        for r in range(n):
            if r != c:
                f = M[r][c]
                M[r] = [a - f * b for a, b in zip(M[r], M[c])]
    return [r[n:] for r in M]


@dataclass
class BeamTracker:
    """UE side: filtered RSRP per beam, reports best beam with hysteresis."""
    n_beams: int
    alpha: float = 0.3
    hysteresis_db: float = 1.0
    rsrp: dict = field(default_factory=dict)
    current: int = -1

    def update(self, beam: int, rsrp_db: float):
        old = self.rsrp.get(beam)
        self.rsrp[beam] = rsrp_db if old is None else (1 - self.alpha) * old + self.alpha * rsrp_db
        best = max(self.rsrp, key=self.rsrp.get)
        if self.current < 0 or self.rsrp[best] > self.rsrp.get(self.current, -999) + self.hysteresis_db:
            self.current = best

    def report(self) -> tuple[int, float]:
        return self.current, self.rsrp.get(self.current, -99.0)


def mu_sinr_db(a, b, n_beams: int) -> float:
    """SINR UE ``a`` would see if co-scheduled with ``b``: its RSRP on its own beam
    minus its RSRP on b's beam (both measured from the beam sweep). Falls back to
    the array-factor leakage when no per-beam report exists."""
    pa = getattr(a, "beam_rsrp", None) or {}
    if a.beam in pa and b.beam in pa:
        return pa[a.beam] - pa[b.beam]
    return -cross_leak_db(b.beam, a.beam, n_beams)


def pair_mu_mimo(ues: list, n_beams: int, min_sinr_db: float = 22.0) -> list[tuple]:
    """Greedy pairing of UEs (objects with .beam) into MU-MIMO groups of <= 2.
    A pair is formed only if both UEs keep >= min_sinr_db under the other's layer."""
    left = [u for u in ues if getattr(u, "beam", -1) >= 0]
    groups, used = [], set()
    for u in ues:
        if getattr(u, "beam", -1) < 0:
            groups.append((u,))
    for i, a in enumerate(left):
        if id(a) in used:
            continue
        mate = None
        for b in left[i + 1:]:
            if id(b) in used or b.beam == a.beam:
                continue
            if min(mu_sinr_db(a, b, n_beams), mu_sinr_db(b, a, n_beams)) >= min_sinr_db:
                mate = b
                break
        used.add(id(a))
        if mate:
            used.add(id(mate))
            groups.append((a, mate))
        else:
            groups.append((a,))
    return groups
