"""6 GHz power rules: PSD (dBm/MHz) and EIRP caps, applied per subcarrier.

FCC 15.407 (U-NII-5..8) and ETSI EN 303 687 values. With TX beamforming the
EIRP limits *include* antenna/array gain, so conducted power is backed off by
the array gain: beamforming buys MU-MIMO reuse, RX gain and less interference,
not a higher EIRP. Standard Power needs an AFC grant (see mac/dcs.py).
"""
from __future__ import annotations

import math

#                         AP PSD dBm/MHz, AP EIRP dBm, client offset dB
LIMITS = {
    ("FCC", "LPI"): (5.0, 30.0, -6.0),
    ("FCC", "SP"): (23.0, 36.0, -6.0),
    ("FCC", "VLP"): (-5.0, 14.0, 0.0),
    ("ETSI", "LPI"): (10.0, 23.0, -9.0),    # EN 303 687 (5945-6425 MHz)
    ("ETSI", "VLP"): (1.0, 14.0, 0.0),
}


def limits(regulatory: str, mode: str, client: bool = False) -> tuple[float, float]:
    key = (regulatory, mode)
    if key not in LIMITS:
        raise ValueError(f"{mode} not allowed under {regulatory}")
    psd, eirp, off = LIMITS[key]
    return (psd + off, eirp + off) if client else (psd, eirp)


def per_sc_power_dbm(regulatory: str, mode: str, scs_hz: float, n_active_sc: int,
                     array_gain_db: float = 0.0, client: bool = False,
                     afc_psd_dbm_mhz: float | None = None, afc_eirp_dbm: float | None = None) -> float:
    """Conducted TX power per subcarrier so that PSD and EIRP limits hold."""
    psd, eirp = limits(regulatory, mode, client)
    if mode == "SP":
        if afc_psd_dbm_mhz is None:
            raise ValueError("Standard Power needs an AFC grant")
        psd, eirp = min(psd, afc_psd_dbm_mhz), min(eirp, afc_eirp_dbm if afc_eirp_dbm is not None else eirp)
    scs_mhz = scs_hz / 1e6
    by_psd = psd + 10 * math.log10(scs_mhz)
    by_eirp = eirp - 10 * math.log10(max(1, n_active_sc))
    return min(by_psd, by_eirp) - array_gain_db


def total_eirp_dbm(per_sc_dbm: float, n_active_sc: int, array_gain_db: float = 0.0) -> float:
    return per_sc_dbm + 10 * math.log10(max(1, n_active_sc)) + array_gain_db


def noise_per_sc_dbm(scs_hz: float, nf_db: float = 7.0) -> float:
    return -174.0 + 10 * math.log10(scs_hz) + nf_db
