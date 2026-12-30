"""OFDMA scheduler: proportional fair across UEs, HARQ retransmissions first,
MU-MIMO pairing on isolated beams, mini-slot sizing to the data actually queued,
and UL grants (with a RACH occasion reserved on the top sub-bands).

UE context duck type (see ran/gnb.py UeCtx):
    rnti, beam, connected, harq[carrier] (HarqTx), olla_dl, olla_ul, snr_dl[carrier],
    snr_ul, avg_thr, dl_pending() -> bytes, ul_bsr, carriers (set of carrier idx)
"""
from __future__ import annotations

import math
from dataclasses import dataclass

from ..phy import transport
from ..phy.amc import MCS_TABLE, MAX_MCS
from ..phy.dci import DCI
from .beam import mu_sinr_db, pair_mu_mimo

DL_SYM_START = 4            # after DMRS + 3 control symbols
DL_SYM_END = 13             # symbol 13 = beam reference signal
MINISLOT_LENS = (3, 5, 7, 9)    # incl. front-loaded DMRS -> 2/4/6/8 data symbols
UL_SYM_START, UL_SYM_LEN = 1, 13
RACH_SBS = 4
RACH_PERIOD = 4             # every 4th UL slot carries a RACH occasion
_GRANT_SEQ = 0


@dataclass
class Alloc:
    ue: object
    dci: DCI
    beam: int | None
    gain: float = 1.0
    proc: object = None
    retx: bool = False


def _ranges(active: list[bool], n_groups: int, reserved: set[int] = frozenset()) -> list[tuple[int, int]]:
    """Split [first active .. last active] into n contiguous ranges with ~equal active sub-bands.
    Ranges may contain punctured sub-bands; the PHY skips them."""
    sbs = [i for i, a in enumerate(active) if a and i not in reserved]
    if not sbs or n_groups <= 0:
        return []
    n_groups = min(n_groups, len(sbs))
    out = []
    for g in range(n_groups):
        part = sbs[g * len(sbs) // n_groups:(g + 1) * len(sbs) // n_groups]
        out.append((part[0], part[-1] - part[0] + 1))
    return out


def _capacity_bits(layout, d, active) -> int:
    return len(transport.alloc_res(layout, d, active)[0]) * MCS_TABLE[d.mcs][0]


def schedule_dl(layout, carrier: int, active: list[bool], ues: list, max_dcis: int,
                n_beams: int, slot: int) -> list[Alloc]:
    cands = []
    for u in ues:
        if not u.connected or carrier not in u.carriers:
            continue
        h = u.harq[carrier]
        retx = h.retx_ready()
        if retx or (u.dl_pending() > 0 and h.free() is not None):
            cands.append((u, retx[0] if retx else None))
    if not cands:
        return []
    # retransmissions first, then proportional fair
    def pf(c):
        u, r = c
        rate = 2 ** (u.olla_dl.select(u.snr_dl.get(carrier, 0)) / 3)
        voice = getattr(u, "voice_pending", False)                 # delay-critical traffic first
        return (0 if r else 1, 0 if voice else 1, -rate / max(u.avg_thr, 1e-3))
    cands.sort(key=pf)
    by_ue = {id(u): r for u, r in cands}
    groups = pair_mu_mimo([u for u, _ in cands], n_beams)
    out: list[Alloc] = []
    n_dci = 0
    chosen = []
    for g in groups:
        if n_dci + len(g) > max_dcis:
            break
        chosen.append(g)
        n_dci += len(g)
    ranges = _ranges(active, len(chosen))
    for g, (sb0, sbl) in zip(chosen, ranges):
        mimo = len(g) == 2
        for layer, u in enumerate(g):
            proc = by_ue[id(u)]
            snr = u.snr_dl.get(carrier, 0)
            if mimo:                                    # interference from the co-scheduled layer
                mate = g[1 - layer]
                sinr = mu_sinr_db(u, mate, n_beams)
                snr = -10 * math.log10(10 ** (-snr / 10) + 10 ** (-sinr / 10)) - 3.0
            mcs = u.olla_dl.select(snr)
            d = DCI(rnti=u.rnti, mcs=mcs, sb_start=sb0, sb_len=sbl, sym_start=DL_SYM_START,
                    sym_len=DL_SYM_END - DL_SYM_START, layer=layer if mimo else 0, carrier=carrier)
            if proc is not None:
                # retransmission: same TB, only NACKed CB groups; pick MCS with enough room
                d.tbs, d.harq, d.ndi, d.cbg_mask = proc.tbs, proc.pid, proc.ndi, proc.cbg_mask
                need = _retx_bits(proc)
                for m in range(MAX_MCS + 1):
                    d.mcs = m
                    if _capacity_bits(layout, d, active) * MCS_TABLE[m][1] >= need or m == mcs:
                        break
                d.rv = (0, 2, 3, 1)[proc.tx_count % 4]          # RV of the upcoming transmission
                out.append(Alloc(u, d, u.beam if u.beam >= 0 else None, 0.7071 if mimo else 1.0, proc, True))
                continue
            # new data: shortest mini-slot that carries what is queued
            pending = u.dl_pending()
            for ln in MINISLOT_LENS:
                d.sym_len = ln
                d.tbs = transport.tbs_bytes(layout, d, active=active)
                if d.tbs >= pending + 16:
                    break
            if d.tbs < 32:
                continue
            out.append(Alloc(u, d, u.beam if u.beam >= 0 else None, 0.7071 if mimo else 1.0))
    return out


def _retx_bits(proc) -> int:
    n = len(proc.tb.cbs)
    groups = transport.cb_groups(n)
    incl = sum(1 for g in groups if proc.cbg_mask >> g & 1)
    return incl * (proc.tb.per + 24)


def is_rach_slot(ul_index: int) -> bool:
    return ul_index % RACH_PERIOD == 0


def rach_dci(layout, n_sb: int) -> DCI:
    from ..phy.dci import RA_RNTI
    d = DCI(rnti=RA_RNTI, ul=True, mcs=1, sb_start=n_sb - RACH_SBS, sb_len=RACH_SBS,
            sym_start=UL_SYM_START, sym_len=UL_SYM_LEN)
    d.tbs = transport.tbs_bytes(layout, d)
    return d


def schedule_ul(layout, carrier: int, ues: list, max_dcis: int, n_sb: int, rach: bool) -> list[Alloc]:
    cands = [u for u in ues if u.connected and carrier == 0]   # UL on the primary carrier
    if not cands:
        return []
    reserved = set(range(n_sb - RACH_SBS, n_sb)) if rach else set()
    # UEs with buffered data get more; everyone gets at least a small grant (feedback, BSR)
    # data first, then round-robin by last grant so nobody starves
    cands.sort(key=lambda u: (-(u.ul_bsr > 0) - (u.state == "attaching"), getattr(u, "last_grant", -1)))
    cands = cands[:max_dcis]
    global _GRANT_SEQ
    for u in cands:
        _GRANT_SEQ += 1
        u.last_grant = _GRANT_SEQ
    active = [True] * n_sb
    weights = [max(1, min(8, u.ul_bsr // 400 + 1)) for u in cands]
    sbs = [i for i in range(n_sb) if i not in reserved]
    total_w = sum(weights)
    out, pos = [], 0
    for u, w in zip(cands, weights):
        n = max(1, round(len(sbs) * w / total_w))
        part = sbs[pos:pos + n]
        if not part:
            break
        pos += n
        mcs = u.olla_ul.select(u.snr_ul)
        d = DCI(rnti=u.rnti, ul=True, mcs=mcs, sb_start=part[0], sb_len=len(part),
                sym_start=UL_SYM_START, sym_len=UL_SYM_LEN, carrier=carrier)
        h = u.ul_harq
        if h.retx_pid is not None:
            d.harq, d.ndi, d.tbs, d.rv = h.retx_pid, h.ndi[h.retx_pid], h.tbs[h.retx_pid], h.next_rv()
        else:
            d.harq = h.next_pid()
            h.ndi[d.harq] ^= 1
            d.ndi = h.ndi[d.harq]
            d.tbs = transport.tbs_bytes(layout, d, active=active)
            h.tbs[d.harq] = d.tbs
        out.append(Alloc(u, d, u.beam if u.beam >= 0 else None))
    return out


class UlHarqState:
    """gNB-side bookkeeping for adaptive synchronous UL HARQ."""

    def __init__(self):
        self.ndi = [0] * 16
        self.tbs = [0] * 16
        self.tx = [0] * 16
        self.retx_pid: int | None = None
        self._pid = 0

    def next_pid(self) -> int:
        self._pid = (self._pid + 1) % 16
        self.tx[self._pid] = 1
        return self._pid

    def next_rv(self) -> int:
        p = self.retx_pid
        self.tx[p] += 1
        return (0, 2, 3, 1)[(self.tx[p] - 1) % 4]

    def result(self, pid: int, ok: bool):
        if ok or self.tx[pid] >= 4:
            if self.retx_pid == pid:
                self.retx_pid = None
        else:
            self.retx_pid = pid
