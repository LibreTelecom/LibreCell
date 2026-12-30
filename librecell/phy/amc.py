"""Adaptive Modulation & Coding: MCS table QPSK..4096-QAM, CQI mapping, OLLA.

Required SNRs are the receiver-*estimated* SNR (what CQI reports) at 10% BLER,
measured with tools/calibrate_mcs.py through the full PHY (2-tap channel, AWGN,
Wiener phase noise 0.0005 rad/sample), +0.5 dB. With a worse oscillator
(0.002 rad/sample) inter-carrier interference caps the SNR near 36 dB and
4096-QAM never reaches 10% BLER: phase noise is the 4096-QAM bottleneck.
OLLA corrects the remaining mismatch at runtime.
"""
from __future__ import annotations

from dataclasses import dataclass

#          (Qm, code rate, required estimated SNR dB)
MCS_TABLE = [
    (2, 0.33, 5.0),
    (2, 0.50, 6.0),
    (2, 0.66, 9.5),
    (4, 0.50, 12.0),
    (4, 0.66, 17.0),
    (4, 0.75, 17.5),
    (6, 0.66, 21.5),
    (6, 0.75, 23.0),
    (8, 0.66, 27.5),
    (8, 0.75, 28.5),
    (10, 0.66, 31.0),
    (10, 0.75, 34.0),
    (12, 0.66, 37.0),
    (12, 0.75, 41.0),
    (12, 0.85, 43.0),
]
MAX_MCS = len(MCS_TABLE) - 1


def mcs_for_snr(snr_db: float) -> int:
    best = 0
    for i, (_, _, req) in enumerate(MCS_TABLE):
        if snr_db >= req:
            best = i
    return best


def spectral_eff(mcs: int) -> float:
    qm, r, _ = MCS_TABLE[mcs]
    return qm * r


def cqi_from_snr(snr_db: float) -> int:
    """CQI is reported as the MCS index the UE could sustain (0..14)."""
    return mcs_for_snr(snr_db)


@dataclass
class OLLA:
    """Outer loop: +step_up on ACK, -step_down on NACK -> converges to target BLER."""
    offset_db: float = 0.0
    target_bler: float = 0.1
    step_down: float = 1.0

    @property
    def step_up(self) -> float:
        return self.step_down * self.target_bler / (1 - self.target_bler)

    def update(self, ack: bool):
        self.offset_db += self.step_up if ack else -self.step_down
        self.offset_db = max(-15.0, min(6.0, self.offset_db))

    def select(self, snr_db: float) -> int:
        return mcs_for_snr(snr_db + self.offset_db)


def air_peak_rate_bps(num_air, mcs: int, n_layers: int = 1, dl_fraction: float = 0.5,
                      overhead: float = 0.2) -> float:
    """Peak rate of the *air* profile (e.g. 320 MHz 4096-QAM) for a given MCS."""
    re_per_s = num_air.n_used_sc * 14 / num_air.slot_duration_s
    return re_per_s * spectral_eff(mcs) * n_layers * dl_fraction * (1 - overhead)


def peak_rate_bps(n_used_sc: int, slot_s: float, layers: int, qm: int = 12, r: float = 0.85,
                  overhead: float = 0.2) -> float:
    """TS 38.306-style peak formula: layers * Qm * R * subcarriers * 14 / slot * (1 - OH), 100 % DL."""
    return layers * qm * r * n_used_sc * 14 / slot_s * (1 - overhead)


def nr_fr1_reference_bps(layers: int = 4) -> float:
    """5G NR FR1 single carrier: 100 MHz, 30 kHz SCS (273 PRB), 256-QAM, Rmax 948/1024, OH 0.14."""
    return layers * 8 * (948 / 1024) * 273 * 12 * 14 / 0.5e-3 * (1 - 0.14)


def peak_table(carriers_mhz: list[int], mu: int = 3) -> dict:
    """Peak rates for the configured carriers and for the whole 6 GHz band (1200 MHz)."""
    from .numerology import air_profile
    def total(bws, layers):
        return sum(peak_rate_bps(air_profile(bw, mu).n_used_sc, air_profile(bw, mu).slot_duration_s, layers)
                   for bw in bws)
    full = [320, 320, 320, 160, 80]
    return {"configured_mhz": sum(carriers_mhz),
            "rows": [{"layers": L, "configured_gbps": round(total(carriers_mhz, L) / 1e9, 2),
                      "full_band_gbps": round(total(full, L) / 1e9, 1),
                      "nr_fr1_gbps": round(nr_fr1_reference_bps(L) / 1e9, 2)} for L in (1, 2, 4, 8)]}
