"""Over-the-air PHY test path: real SDR (SoapySDR) or IQ files.

The SDR path uses the *compact* profile (the same grid the simulator uses):
16 subbands x 12 subcarriers at 120 kHz = 23 MHz occupied, 30.72 Msps, which
fits common SDRs (USRP B2xx/N2xx, LimeSDR, bladeRF, Pluto at reduced rate).
Every structure is the real one: common DMRS, LDPC control channel with DCIs,
UE DMRS + CPE pilots, LDPC data with CRC, BRS. In front of each slot sits a
Schmidl-Cox sync symbol (even bins only -> two identical halves) for timing and
carrier-frequency-offset recovery.

    librecell sdr loopback [--snr 25] [--cfo 0.2] [--frames 5]     # no hardware
    librecell sdr tx --file dl.cf32 [--frames 50]                   # IQ file (cf32, GNU Radio compatible)
    librecell sdr rx --file dl.cf32
    librecell sdr tx --soapy "driver=uhd" --freq 6105e6 --gain 0 # needs SoapySDR + a license / test permit
    librecell sdr rx --soapy "driver=uhd" --freq 6105e6 --gain 30

Transmitting in 6 GHz requires authorisation (unlicensed LPI rules, a test
licence or a shielded box). Keep the gain at the minimum you need.
"""
from __future__ import annotations

import argparse
import array
import cmath
import math
import random
import sys
import time

from ..phy import control, transport
from ..phy.dci import DCI, KIND_DATA, SlotHeader
from ..phy.dsp import awgn, ifft, qpsk_prbs
from ..phy.numerology import sim_profile
from ..phy.ofdm import GridLayout

TEST_RNTI = 0x1234
GAP = 64                     # zero samples between frames


def _layout(bw: int = 320) -> GridLayout:
    return GridLayout(sim_profile(bw))


# ---------------------------------------------------------------------------- sync symbol
def sync_symbol(lay: GridLayout) -> list[complex]:
    """Schmidl-Cox preamble: PN on even bins only -> two identical halves (N/2)."""
    N = lay.N
    seq = qpsk_prbs(0x5C, lay.n_used)
    bins = [0j] * N
    for u, b in enumerate(lay.bin_of):
        if b % 2 == 0:
            bins[b] = seq[u] * math.sqrt(2)
    t = ifft(bins)
    return t[N - lay.cp:] + t


def build_frame(lay: GridLayout, frame: int, mcs: int, cell_id: int = 0, rng=None) -> tuple[list[complex], bytes]:
    """One sync symbol + one full DL slot carrying a random test TB to TEST_RNTI."""
    rng = rng or random.Random(frame)
    active = [True] * lay.n_sb
    d = DCI(rnti=TEST_RNTI, kind=KIND_DATA, mcs=mcs, sb_start=0, sb_len=lay.n_sb, sym_start=4, sym_len=9)
    d.tbs = transport.tbs_bytes(lay, d, active=active)
    payload = bytes(rng.getrandbits(8) for _ in range(d.tbs))
    grid = lay.empty()
    hdr = SlotHeader(frame=frame & 0xFFFF, slot=frame & 0xFF, cell_id=cell_id, punct=0, ssb_beam=0, flags=0, dcis=[d])
    control.write_common(lay, grid, 0, 0, active, hdr, 3)
    transport.map_tb(lay, grid, transport.prepare_tb(payload), d, 0, 0, active=active)
    return sync_symbol(lay) + lay.modulate(grid), payload


# ---------------------------------------------------------------------------- receiver
def _sc_metric(x, d: int, L: int):
    p = sum(x[d + m].conjugate() * x[d + m + L] for m in range(L))
    r = sum(abs(x[d + m + L]) ** 2 for m in range(L))
    return p, r


def find_frames(x: list[complex], lay: GridLayout, thresh: float = 0.6) -> list[tuple[int, float]]:
    """Schmidl-Cox detection. Returns [(start of sync symbol incl. CP, cfo in subcarriers)]."""
    N, cp, L = lay.N, lay.cp, lay.N // 2
    frame_len = lay.sps * 15
    out, d, step = [], 0, max(1, cp // 2)
    ref = sync_symbol(lay)[cp:]
    ref_e = math.sqrt(sum(abs(v) ** 2 for v in ref))
    while d + frame_len < len(x):
        p, r = _sc_metric(x, d, L)
        if r > 1e-12 and abs(p) ** 2 / r ** 2 > thresh:
            # climb to the top of the timing metric, then refine by cross-correlation
            top, tm = d, 0.0
            for t in range(d, min(d + N, len(x) - frame_len), step):
                pt, rt = _sc_metric(x, t, L)
                mt = abs(pt) ** 2 / rt ** 2 if rt > 1e-12 else 0
                if mt > tm:
                    top, tm, p = t, mt, pt
                elif mt < 0.5 * tm:
                    break
            d = top
            eps = cmath.phase(p) / math.pi
            best, bd = -1.0, d
            for t in range(max(0, d - 2 * cp), d + 2 * cp):
                seg = x[t:t + N]
                if len(seg) < N:
                    break
                c = abs(sum(seg[n] * cmath.exp(-2j * math.pi * eps * (t + n) / N) * ref[n].conjugate()
                            for n in range(0, N, 2)))
                e = math.sqrt(sum(abs(seg[n]) ** 2 for n in range(0, N, 2))) * ref_e / math.sqrt(2)
                if e and c / e > best:
                    best, bd = c / e, t
            out.append((bd - cp, eps))
            d = bd - cp + frame_len
            continue
        d += step
    return out


def decode_frame(x: list[complex], start: int, eps: float, lay: GridLayout) -> dict:
    N, cp = lay.N, lay.cp
    n0 = start + lay.sps                                   # slot begins after the sync symbol
    seg = x[n0:n0 + lay.sps * 14]
    seg = [v * cmath.exp(-2j * math.pi * eps * (n0 + i) / N) for i, v in enumerate(seg)]   # CFO correction
    grid, gn = lay.demodulate(seg)
    m = control.measure_common(lay, grid, gn, 0, 0)
    hdr = control.read_control(lay, grid, m, 0, 0, 3, gn)
    res = {"start": start, "cfo_khz": round(eps * lay.num.scs_hz / 1e3, 2), "snr_db": round(m.wideband_snr_db, 1),
           "control": hdr is not None}
    if not hdr:
        return res
    res["frame"] = hdr.frame
    for d in hdr.dcis:
        if d.rnti != TEST_RNTI:
            continue
        soft = transport.RxSoft()
        soft.reset(d.tbs)
        r = transport.decode_alloc(lay, grid, d, 0, 0, soft, gn, active=m.active)
        res.update(mcs=d.mcs, tbs=d.tbs, ok=r.ok, data_snr_db=round(r.snr_db, 1), evm_db=round(r.evm_db, 1),
                   iters=r.iters, data=r.data)
    return res


# ---------------------------------------------------------------------------- IQ I/O
def write_cf32(path: str, x: list[complex], scale: float):
    a = array.array("f")
    for v in x:
        a.append(v.real * scale)
        a.append(v.imag * scale)
    if sys.byteorder != "little":
        a.byteswap()
    with open(path, "wb") as f:
        a.tofile(f)


def read_cf32(path: str) -> list[complex]:
    a = array.array("f")
    with open(path, "rb") as f:
        a.frombytes(f.read())
    if sys.byteorder != "little":
        a.byteswap()
    return [complex(a[i], a[i + 1]) for i in range(0, len(a) - 1, 2)]


def channel(x: list[complex], snr_db: float, cfo_sc: float, N: int, delay: int, seed: int = 7) -> list[complex]:
    """Loopback impairments: delay, 2-tap multipath, CFO (in subcarriers), AWGN at the given SNR."""
    rng = random.Random(seed)
    y = [0j] * delay + x
    h1 = 0.3 * cmath.exp(1j * rng.uniform(0, 6.28))
    y = [y[n] + (h1 * y[n - 3] if n >= 3 else 0) for n in range(len(y))]
    y = [v * cmath.exp(2j * math.pi * cfo_sc * n / N) for n, v in enumerate(y)]
    sig = sum(abs(v) ** 2 for v in x if v) / max(1, sum(1 for v in x if v))
    noise = awgn(len(y), sig / 10 ** (snr_db / 10), rng)
    return [a + b for a, b in zip(y, noise)]


def _stream(lay, frames, mcs):
    out, payloads = [], []
    for f in range(frames):
        s, p = build_frame(lay, f, mcs)
        out += s + [0j] * GAP
        payloads.append(p)
    return out, payloads


def _scale(x):
    pk = max(abs(v) for v in x) or 1
    return 0.7 / pk


# ---------------------------------------------------------------------------- SoapySDR
def _soapy(args: str):
    try:
        import SoapySDR  # noqa: F401
        from SoapySDR import SOAPY_SDR_CF32, SOAPY_SDR_RX, SOAPY_SDR_TX
    except ImportError:
        raise SystemExit("SoapySDR Python bindings not found (install SoapySDR + your device module)")
    return SoapySDR.Device(args), SOAPY_SDR_CF32, SOAPY_SDR_RX, SOAPY_SDR_TX


def soapy_tx(args, freq, gain, rate, x: list[complex], seconds: float):
    dev, CF32, _, TX = _soapy(args)
    dev.setSampleRate(TX, 0, rate)
    dev.setBandwidth(TX, 0, rate)
    dev.setFrequency(TX, 0, freq)
    dev.setGain(TX, 0, gain)
    st = dev.setupStream(TX, CF32)
    dev.activateStream(st)
    buf = array.array("f", [c for v in x for c in (v.real, v.imag)])
    t_end = time.time() + seconds
    try:
        while time.time() < t_end:
            dev.writeStream(st, [buf], len(x))
    finally:
        dev.deactivateStream(st)
        dev.closeStream(st)


def soapy_rx(args, freq, gain, rate, n: int) -> list[complex]:
    dev, CF32, RX, _ = _soapy(args)
    dev.setSampleRate(RX, 0, rate)
    dev.setBandwidth(RX, 0, rate)
    dev.setFrequency(RX, 0, freq)
    dev.setGain(RX, 0, gain)
    st = dev.setupStream(RX, CF32)
    dev.activateStream(st)
    buf = array.array("f", [0.0] * (2 * 65536))
    out: list[complex] = []
    try:
        while len(out) < n:
            r = dev.readStream(st, [buf], 65536)
            k = r.ret if hasattr(r, "ret") else r[0]
            if k > 0:
                out += [complex(buf[2 * i], buf[2 * i + 1]) for i in range(k)]
    finally:
        dev.deactivateStream(st)
        dev.closeStream(st)
    return out


# ---------------------------------------------------------------------------- CLI
def _report(x, lay, expected=None):
    found = find_frames(x, lay)
    ok = 0
    for i, (st, eps) in enumerate(found):
        r = decode_frame(x, st, eps, lay)
        good = r.get("ok", False)
        if expected is not None and good and r.get("frame") is not None and r["frame"] < len(expected):
            good = r["data"] == expected[r["frame"]]
        ok += bool(good)
        r.pop("data", None)
        print(" ", r)
    print(f"frames found {len(found)}, decoded OK {ok}")
    return found, ok


def main(argv=None):
    ap = argparse.ArgumentParser(prog="librecell sdr", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["loopback", "tx", "rx"])
    ap.add_argument("--file"); ap.add_argument("--soapy", help='SoapySDR device args, e.g. "driver=uhd"')
    ap.add_argument("--freq", type=float, default=6105e6); ap.add_argument("--gain", type=float, default=0)
    ap.add_argument("--frames", type=int, default=4); ap.add_argument("--mcs", type=int, default=6)
    ap.add_argument("--snr", type=float, default=30); ap.add_argument("--cfo", type=float, default=0.15,
                                                                      help="loopback CFO in subcarriers")
    ap.add_argument("--seconds", type=float, default=10); ap.add_argument("--bw", type=int, default=320)
    a = ap.parse_args(argv)
    lay = _layout(a.bw)
    rate = lay.num.sample_rate
    print(f"profile: {lay.num.n_subbands} subbands, {lay.n_used} sc @ {lay.num.scs_hz / 1e3:.0f} kHz, "
          f"FFT {lay.N}, {rate / 1e6:.2f} Msps, occupied {lay.n_used * lay.num.scs_hz / 1e6:.1f} MHz, MCS {a.mcs}")
    if a.mode == "loopback":
        x, payloads = _stream(lay, a.frames, a.mcs)
        y = channel(x, a.snr, a.cfo, lay.N, delay=137)
        _, ok = _report(y, lay, payloads)
        return 0 if ok == a.frames else 1
    if a.mode == "tx":
        x, _ = _stream(lay, a.frames, a.mcs)
        if a.file:
            write_cf32(a.file, x, _scale(x))
            print(f"wrote {len(x)} samples to {a.file}")
        elif a.soapy:
            soapy_tx(a.soapy, a.freq, a.gain, rate, [v * _scale(x) for v in x], a.seconds)
        else:
            ap.error("tx needs --file or --soapy")
        return 0
    if a.file:
        x = read_cf32(a.file)
    elif a.soapy:
        x = soapy_rx(a.soapy, a.freq, a.gain, rate, (lay.sps * 15 + GAP) * (a.frames + 1))
    else:
        ap.error("rx needs --file or --soapy")
    _, ok = _report(x, lay)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
