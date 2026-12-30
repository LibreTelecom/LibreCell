"""Flexible numerology (SCS), slot / mini-slot timing and 6 GHz channelisation.

Two profiles share one code path:

* ``air``  - the real radio profile (e.g. 320 MHz, 120 kHz SCS, 4096-point FFT).
             Used for link-budget, rate and timing figures.
* ``sim``  - a scaled-down grid with the *same structure* (same number of
             20 MHz sub-bands, same slot/symbol layout) so the full DSP chain
             can run in pure Python in real time-ish.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict

SUBBAND_MHZ = 20            # puncturing / LBT granularity
SYMBOLS_PER_SLOT = 14

# U-NII-5..8 6 GHz band: 5925-7125 MHz. Channel centres follow the 802.11
# 6 GHz plan: f = 5950 + 5*n MHz, 20 MHz channels n = 1,5,9,...,233.
BAND_LOW_MHZ = 5925.0
BAND_HIGH_MHZ = 7125.0


def channel_center_mhz(ch: int) -> float:
    return 5950.0 + 5.0 * ch


def channels_for_bw(bw_mhz: int) -> list[int]:
    """Valid 6 GHz channel numbers (802.11-style) for a given bandwidth."""
    step = {20: 4, 40: 8, 80: 16, 160: 32, 320: 64}[bw_mhz]
    first = {20: 1, 40: 3, 80: 7, 160: 15, 320: 31}[bw_mhz]
    out = []
    ch = first
    while True:
        c = channel_center_mhz(ch)
        if c + bw_mhz / 2 > BAND_HIGH_MHZ:
            break
        out.append(ch)
        ch += step
    return out


@dataclass
class Numerology:
    mu: int = 3                     # SCS = 15 kHz * 2^mu
    bandwidth_mhz: int = 320
    fft_size: int = 4096
    sc_per_subband: int = 156       # used subcarriers per 20 MHz sub-band
    minislot_lengths: tuple = (2, 4, 7, 14)

    @property
    def scs_hz(self) -> float:
        return 15e3 * (2 ** self.mu)

    @property
    def n_subbands(self) -> int:
        return self.bandwidth_mhz // SUBBAND_MHZ

    @property
    def n_used_sc(self) -> int:
        return self.n_subbands * self.sc_per_subband

    @property
    def sample_rate(self) -> float:
        return self.fft_size * self.scs_hz

    @property
    def cp_len(self) -> int:
        # normal CP is ~7% of the useful symbol, as in NR
        return max(4, int(round(self.fft_size * 144 / 2048)))

    @property
    def slot_duration_s(self) -> float:
        return 1e-3 / (2 ** self.mu)

    @property
    def symbol_duration_s(self) -> float:
        return self.slot_duration_s / SYMBOLS_PER_SLOT

    def minislot_duration_s(self, n_sym: int) -> float:
        return n_sym * self.symbol_duration_s

    @property
    def samples_per_symbol(self) -> int:
        return self.fft_size + self.cp_len

    @property
    def samples_per_slot(self) -> int:
        return SYMBOLS_PER_SLOT * self.samples_per_symbol

    def summary(self) -> dict:
        d = asdict(self)
        d.update(scs_khz=self.scs_hz / 1e3, n_subbands=self.n_subbands,
                 n_used_sc=self.n_used_sc, sample_rate_msps=self.sample_rate / 1e6,
                 cp_len=self.cp_len, slot_us=self.slot_duration_s * 1e6,
                 symbol_us=round(self.symbol_duration_s * 1e6, 3),
                 occupied_mhz=round(self.n_used_sc * self.scs_hz / 1e6, 2))
        return d


def air_profile(bw_mhz: int = 320, mu: int = 3) -> Numerology:
    scs = 15e3 * 2 ** mu
    sc = int((SUBBAND_MHZ * 1e6 * 0.94) // scs)   # ~94% occupancy
    sc -= sc % 2
    n_used = sc * bw_mhz // SUBBAND_MHZ
    fft = 1
    while fft < n_used * 1.1:
        fft *= 2
    return Numerology(mu=mu, bandwidth_mhz=bw_mhz, fft_size=fft, sc_per_subband=sc)


def sim_profile(bw_mhz: int = 320, mu: int = 3, sc_per_subband: int = 12) -> Numerology:
    n_used = sc_per_subband * bw_mhz // SUBBAND_MHZ
    fft = 16
    while fft < n_used + 8:
        fft *= 2
    return Numerology(mu=mu, bandwidth_mhz=bw_mhz, fft_size=fft, sc_per_subband=sc_per_subband)


@dataclass
class CellConfig:
    cell_id: int = 1
    plmn: str = "00101"
    tac: int = 1
    channel: int = 31               # 6 GHz channel number (320 MHz ch 31 -> 6105 MHz)
    bandwidth_mhz: int = 320
    mu: int = 3
    sc_per_subband: int = 12
    tdd_pattern: str = "DU"         # per-slot direction, repeated
    control_symbols: int = 3        # symbols after DMRS carrying DCI
    primary_subband: int = 0
    n_beams: int = 8                # gNB ULA elements / DFT beams
    power_mode: str = "LPI"         # LPI | SP | VLP
    regulatory: str = "FCC"         # FCC | ETSI
    extra_carriers: list = field(default_factory=list)   # CA: more channel numbers

    def numerology(self) -> Numerology:
        return sim_profile(self.bandwidth_mhz, self.mu, self.sc_per_subband)

    def air(self) -> Numerology:
        return air_profile(self.bandwidth_mhz, self.mu)

    def center_mhz(self, ch: int | None = None) -> float:
        return channel_center_mhz(self.channel if ch is None else ch)

    def slot_dir(self, slot: int) -> str:
        return self.tdd_pattern[slot % len(self.tdd_pattern)]
