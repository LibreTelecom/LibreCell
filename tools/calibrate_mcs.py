"""Link-level MCS calibration: finds, per MCS, the *estimated* SNR (as the receiver
reports it) at which BLER <= 10%, through the full PHY chain (2-tap channel,
Wiener phase noise, AWGN). Output feeds phy/amc.py MCS_TABLE."""
import cmath, math, random, sys, json
sys.path.insert(0, __file__.rsplit("/tools/", 1)[0])
from librecell.phy.numerology import CellConfig
from librecell.phy.ofdm import GridLayout
from librecell.phy.dci import DCI
from librecell.phy import transport
from librecell.phy.amc import MCS_TABLE

L = GridLayout(CellConfig().numerology())
rng = random.Random(7)

PN = float(sys.argv[1]) if len(sys.argv) > 1 else 0.002
START = int(sys.argv[2]) if len(sys.argv) > 2 else 0


def trial(mcs, snr_db, pn=None):
    pn = PN if pn is None else pn
    d = DCI(rnti=1, mcs=mcs, sb_start=0, sb_len=4, sym_start=3, sym_len=11)
    d.tbs = transport.tbs_bytes(L, d)
    data = bytes(rng.getrandbits(8) for _ in range(d.tbs))
    g = L.empty(); transport.map_tb(L, g, transport.prepare_tb(data), d, 1, 2)
    x = L.modulate(g)
    h = [0.95 * cmath.exp(1j * rng.uniform(0, 6.28)), 0.3 * cmath.exp(1j * rng.uniform(0, 6.28))]
    nv = 10 ** (-snr_db / 10); s = math.sqrt(nv / 2); ph = 0; out = []
    for n in range(len(x)):
        v = h[0] * x[n] + (h[1] * x[n - 1] if n else 0)
        ph += rng.gauss(0, pn)
        out.append(v * cmath.exp(1j * ph) + complex(rng.gauss(0, s), rng.gauss(0, s)))
    grid, gn = L.demodulate(out)
    r = transport.decode_alloc(L, grid, d, 1, 2, transport.RxSoft(), gn)
    return r.ok, r.snr_db

res = {}
for mcs in range(START, len(MCS_TABLE)):
    snr = MCS_TABLE[mcs][2] - 2
    while snr < 56:
        oks, ests = [], []
        for _ in range(12):
            ok, est = trial(mcs, snr); oks.append(ok); ests.append(est)
        bler = 1 - sum(oks) / len(oks)
        if bler <= 0.1:
            res[mcs] = (round(snr, 1), round(sum(ests) / len(ests), 1))
            break
        snr += 1.0
    print(mcs, MCS_TABLE[mcs][:2], "true/est SNR @10%BLER:", res.get(mcs), flush=True)
print(json.dumps(res))
