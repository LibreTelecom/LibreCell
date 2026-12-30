"""Simulated 6 GHz air: path loss, beam gains, multipath, phase noise, AWGN and
bursty Wi-Fi-like interferers with microsecond timelines (for LBT).

Units: every receiver gets samples in which the noise has unit variance, so a
received subcarrier power of P dBm becomes amplitude sqrt(10^((P - N_sc)/10)),
N_sc = thermal noise per subcarrier of the *air* numerology (120 kHz -> -116 dBm).
"""
from __future__ import annotations

import cmath
import math
import random
from dataclasses import dataclass, field

from ..mac.beam import beam_gain
from ..mac.regulatory import noise_per_sc_dbm
from ..phy.dsp import ifft
from ..phy.numerology import SUBBAND_MHZ, channel_center_mhz

C = 299792458.0


@dataclass
class Tx:
    node: str
    channel: int
    layers: dict                 # beam (None = omni) -> list[complex] samples
    power_sc_dbm: float          # conducted power per subcarrier (unit-power RE)
    n_ant: int = 1


@dataclass
class Node:
    name: str
    x: float
    y: float
    boresight_deg: float = 0.0
    n_ant: int = 1
    vx: float = 0.0              # m/s, for mobility demos
    vy: float = 0.0
    nf_db: float = 7.0


@dataclass
class Interferer:
    channel: int                 # 6 GHz channel number of the serving wide channel it overlaps
    subbands: list               # 20 MHz sub-band indices (relative to that channel) it occupies
    power_dbm: float = -55.0     # received level at our nodes (per 20 MHz)
    duty: float = 0.4
    mean_on_us: float = 1500.0   # Wi-Fi TXOP-like bursts
    enabled: bool = True
    label: str = "wifi"
    _iv: list = field(default_factory=list)      # [(start_us, end_us)]
    _t: float = 0.0
    _on: bool = False

    def _extend(self, until: float, rng: random.Random):
        while self._t < until:
            if self._on:
                d = rng.expovariate(1 / self.mean_on_us)
                self._iv.append((self._t, self._t + d))
            else:
                off = self.mean_on_us * (1 - self.duty) / max(self.duty, 1e-3)
                d = rng.expovariate(1 / max(off, 1.0))
            self._t += d
            self._on = not self._on
        if len(self._iv) > 4000:
            self._iv = self._iv[-2000:]

    def active(self, t0: float, t1: float, rng: random.Random) -> bool:
        if not self.enabled:
            return False
        self._extend(t1, rng)
        for a, b in reversed(self._iv):
            if b < t0 - 1e5:
                break
            if a < t1 and b > t0:
                return True
        return False


class Medium:
    def __init__(self, num_sim, num_air, seed: int = 1, path_loss_exp: float = 2.0,
                 phase_noise: float = 0.0005, n_taps: int = 2, shadow_db: float = 0.0):
        self.num, self.air = num_sim, num_air
        self.rng = random.Random(seed)
        self.n = path_loss_exp
        self.pn = phase_noise
        self.n_taps = n_taps
        self.shadow = shadow_db
        self.nodes: dict[str, Node] = {}
        self.interferers: list[Interferer] = []
        self._links: dict = {}
        self._pn_phase: dict[str, float] = {}
        self.noise_sc_dbm = noise_per_sc_dbm(num_air.scs_hz)
        self.slot_us = num_air.slot_duration_s * 1e6
        self.sym_us = num_air.symbol_duration_s * 1e6
        self.t_us = 0.0
        self.stats = {"slots": 0}

    # ----------------------------------------------------------- geometry
    def add_node(self, node: Node):
        self.nodes[node.name] = node

    def move(self, dt_s: float):
        for n in self.nodes.values():
            n.x += n.vx * dt_s
            n.y += n.vy * dt_s

    def distance(self, a: str, b: str) -> float:
        na, nb = self.nodes[a], self.nodes[b]
        return max(1.0, math.hypot(na.x - nb.x, na.y - nb.y))

    def angle(self, frm: str, to: str) -> float:
        """Angle of ``to`` as seen from ``frm``'s array boresight (radians, [-pi, pi])."""
        a, b = self.nodes[frm], self.nodes[to]
        ang = math.atan2(b.y - a.y, b.x - a.x) - math.radians(a.boresight_deg)
        return (ang + math.pi) % (2 * math.pi) - math.pi

    def path_loss_db(self, a: str, b: str, ch: int) -> float:
        f = channel_center_mhz(ch) * 1e6
        fspl1 = 20 * math.log10(4 * math.pi * f / C)
        return fspl1 + 10 * self.n * math.log10(self.distance(a, b))

    def _gain(self, node: str, beam, theta: float) -> complex:
        n = self.nodes[node].n_ant
        if beam is None or n <= 1:
            return 1.0 + 0j
        g = beam_gain(beam, theta, n)
        if abs(theta) > math.pi / 2:                     # back of the panel
            g *= 0.1
        return g

    def _link(self, a: str, b: str):
        key = tuple(sorted((a, b)))
        lk = self._links.get(key)
        if lk is None:
            taps = [cmath.exp(1j * self.rng.uniform(0, 2 * math.pi))]
            for i in range(1, self.n_taps):
                taps.append(0.3 / i * cmath.exp(1j * self.rng.uniform(0, 2 * math.pi)))
            p = math.sqrt(sum(abs(t) ** 2 for t in taps))
            lk = [t / p for t in taps]
            self._links[key] = lk
        else:                                            # slow fading: small random walk
            for i in range(len(lk)):
                lk[i] *= cmath.exp(1j * self.rng.gauss(0, 0.01))
        return lk

    # ----------------------------------------------------------- sensing (LBT)
    def sense(self, ch: int, sb: int, t_us: float, dur_us: float) -> float:
        """Energy in one 20 MHz sub-band of channel ``ch`` over [t, t+dur] (dBm)."""
        p_noise = self.noise_sc_dbm + 10 * math.log10(SUBBAND_MHZ * 1e6 / self.air.scs_hz)
        tot = 10 ** (p_noise / 10)
        for it in self.interferers:
            if self._overlaps(it, ch, sb) and it.active(t_us, t_us + dur_us, self.rng):
                tot += 10 ** (it.power_dbm / 10)
        return 10 * math.log10(tot)

    def busy_fraction(self, ch: int, n_sb: int, t_us: float, dur_us: float = 1000.0, thr: float = -72.0) -> float:
        busy = 0
        for sb in range(n_sb):
            for k in range(10):
                if self.sense(ch, sb, t_us + k * dur_us / 10, 9) > thr:
                    busy += 1
        return busy / (10 * n_sb)

    def _overlaps(self, it: Interferer, ch: int, sb: int) -> bool:
        if it.channel == ch:
            return sb in it.subbands
        # different wide channels: compare absolute 20 MHz blocks
        bw = self.num.bandwidth_mhz
        lo = channel_center_mhz(ch) - bw / 2 + sb * SUBBAND_MHZ
        ilo = channel_center_mhz(it.channel) - bw / 2
        return any(abs((ilo + s * SUBBAND_MHZ) - lo) < 1 for s in it.subbands)

    # ----------------------------------------------------------- propagation
    def _pn_rot(self, node: str, n: int) -> list[complex]:
        ph = self._pn_phase.get(node, self.rng.uniform(0, 2 * math.pi))
        out = []
        g = self.rng.gauss
        s = self.pn
        for _ in range(n):
            ph += g(0, s)
            out.append(cmath.exp(1j * ph))
        self._pn_phase[node] = ph
        return out

    def _interference(self, ch: int, n_samp: int) -> list[complex] | None:
        from ..phy.ofdm import GridLayout
        lay = getattr(self, "_lay", None) or GridLayout(self.num)
        self._lay = lay
        acc = None
        for it in self.interferers:
            for s in range(14):
                t0 = self.t_us + s * self.sym_us
                sbs = [sb for sb in range(lay.n_sb) if self._overlaps(it, ch, sb)]
                if not sbs or not it.active(t0, t0 + self.sym_us, self.rng):
                    continue
                p_sc = it.power_dbm - 10 * math.log10(SUBBAND_MHZ * 1e6 / self.air.scs_hz)
                amp = math.sqrt(10 ** ((p_sc - self.noise_sc_dbm) / 10) / 2)
                bins = [0j] * lay.N
                for sb in sbs:
                    for u in lay.sc_range(sb):
                        bins[lay.bin_of[u]] = complex(self.rng.gauss(0, amp), self.rng.gauss(0, amp))
                t = ifft(bins)
                if acc is None:
                    acc = [0j] * n_samp
                base = s * lay.sps
                seg = t[lay.N - lay.cp:] + t
                for i, v in enumerate(seg):
                    acc[base + i] += v
        return acc

    def step(self, txs: list[Tx], requests: list[tuple[str, int, object]]) -> dict:
        """requests: (node, channel, rx_beam or None). Returns {(node, ch, beam): samples}."""
        n_samp = self.num.samples_per_slot
        pn = {t.node: self._pn_rot(t.node, n_samp) for t in txs}
        intf = {}
        out = {}
        g = self.rng.gauss
        s = math.sqrt(0.5)
        for (rnode, ch, rbeam) in requests:
            acc = [complex(g(0, s), g(0, s)) for _ in range(n_samp)]
            for t in txs:
                if t.channel != ch or t.node == rnode:
                    continue
                pl = self.path_loss_db(t.node, rnode, ch)
                base_db = t.power_sc_dbm - pl - self.noise_sc_dbm
                th_tx, th_rx = self.angle(t.node, rnode), self.angle(rnode, t.node)
                grx = self._gain(rnode, rbeam, th_rx)
                taps = self._link(t.node, rnode)
                rot = pn[t.node]
                for beam, samp in t.layers.items():
                    amp = math.sqrt(10 ** (base_db / 10)) * self._gain(t.node, beam, th_tx) * grx
                    if abs(amp) < 1e-4:
                        continue
                    h = [amp * tp for tp in taps]
                    for i in range(min(n_samp, len(samp))):
                        v = h[0] * samp[i]
                        for k in range(1, len(h)):
                            if i >= k:
                                v += h[k] * samp[i - k]
                        acc[i] += v * rot[i]
            if ch not in intf:
                intf[ch] = self._interference(ch, n_samp)
            if intf[ch] is not None:
                acc = [a + b for a, b in zip(acc, intf[ch])]
            out[(rnode, ch, rbeam)] = acc
        self.t_us += self.slot_us
        self.stats["slots"] += 1
        return out

    def snr_estimate_db(self, tx: str, rx: str, ch: int, power_sc_dbm: float, gain_db: float = 0.0) -> float:
        return power_sc_dbm - self.path_loss_db(tx, rx, ch) - self.noise_sc_dbm + gain_db
