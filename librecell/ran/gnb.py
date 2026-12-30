"""LibreCell base station (gNB): PHY carriers + MAC scheduler + RRC-lite + N2/N3.

Per slot:
  D slot: poll core, LBT per carrier (Cat 4 primary, Cat 2 secondaries -> puncture mask),
          build control (header + DCIs), SIB, 2-step RACH responses, DL data (HARQ/CBG,
          MU-MIMO beams), UL grants for the next U slot, beam reference sweep.
  U slot: receive on the beams of the granted UEs (+ omni for RACH), decode, process
          MAC CEs (HARQ ACK/NACK, CQI, beam, BSR, measurements) and SDUs.
"""
from __future__ import annotations

import base64
import math
import os
import random
import secrets
import socket
import struct
import threading
import time
from dataclasses import dataclass, field

from ..core import n2 as n2mod
from ..core.upf import gtpu_decap, gtpu_encap
from ..mac import pdu
from ..mac.harq import HarqRx, HarqTx
from ..mac.lbt import ChannelAccess
from ..mac.regulatory import per_sc_power_dbm
from ..mac.scheduler import (UlHarqState, is_rach_slot, rach_dci, schedule_dl, schedule_ul,
                             DL_SYM_START, DL_SYM_END)
from ..phy import control, transport
from ..phy.amc import OLLA
from ..phy.dci import DCI, KIND_RAR, KIND_SIB, RA_RNTI, SI_RNTI, SlotHeader
from ..phy.numerology import CellConfig, air_profile, sim_profile
from ..phy.ofdm import BRS_SYMBOL, GridLayout, brs_seq
from ..radio.medium import Tx
from . import sib as sibmod

b64 = lambda b: base64.b64encode(b).decode()      # noqa: E731


@dataclass
class Carrier:
    idx: int
    channel: int
    bw: int
    num: object
    air: object
    layout: GridLayout
    lbt: ChannelAccess
    active: list = field(default_factory=list)
    stats: dict = field(default_factory=lambda: {"tx_slots": 0, "lbt_fail": 0, "punct": 0, "dl_bytes": 0})


class UeCtx:
    def __init__(self, rnti: int, n_carriers: int):
        self.rnti = rnti
        self.state = "attaching"          # attaching | connected | ho_in | releasing
        self.carriers = {0}
        self.harq = [HarqTx() for _ in range(n_carriers)]
        self.harq_rx = HarqRx(transport.RxSoft)
        self.ul_harq = UlHarqState()
        self.olla_dl, self.olla_ul = OLLA(), OLLA()
        self.snr_dl: dict[int, float] = {0: 8.0}
        self.snr_ul = 10.0
        self.beam = -1
        self.rlc = {l: pdu.RlcTx() for l in pdu.PRIO_ORDER}
        self.rlc_rx = {l: pdu.RlcRx() for l in pdu.PRIO_ORDER}
        self.ces: list[tuple[int, bytes]] = []
        self.cipher: pdu.LinkCipher | None = None
        self.dl_teid = secrets.randbits(31) | 1
        self.ul_teid = 0
        self.upf = None
        self.sub = ""
        self.ip = ""
        self.ho_id = None
        self.ho_sent = False
        self.avg_thr = 1.0
        self.ul_bsr = 0
        self.last_ul = 0
        self.meas: list = []
        self.stats = {"dl_ok": 0, "dl_nack": 0, "ul_ok": 0, "ul_fail": 0, "dl_bytes": 0, "ul_bytes": 0,
                      "mcs_dl": 0, "mcs_ul": 0, "cqi_snr": 0.0, "ul_snr": 0.0, "evm_ul": 0.0, "rsrp": -99.0,
                      "mu_mimo": 0, "cbg_retx": 0}

    @property
    def connected(self) -> bool:
        return self.state in ("attaching", "connected", "ho_in")

    def dl_pending(self) -> int:
        return sum(r.pending() + 7 for r in self.rlc.values() if r.pending()) + sum(len(c) + 3 for _, c in self.ces)

    def push_sdu(self, lcid: int, sdu: bytes):
        if lcid in (pdu.DCCH, pdu.DTCH, pdu.VOICE) and self.cipher:
            sdu = self.cipher.seal(lcid, sdu)
        self.rlc[lcid].push(sdu)

    @property
    def voice_pending(self) -> bool:
        return self.rlc[pdu.VOICE].pending() > 0


class GNB:
    def __init__(self, name: str, cfg: CellConfig, medium, core_addr=("127.0.0.1", 38412),
                 n3_bind=("127.0.0.1", 0), afc_grant=None, seed: int = 0):
        self.name, self.cfg, self.medium = name, cfg, medium
        self.rng = random.Random(seed or hash(name) & 0xFFFF)
        self.afc = afc_grant
        self.carriers: list[Carrier] = []
        for i, (ch, bw) in enumerate([(cfg.channel, cfg.bandwidth_mhz)] + list(cfg.extra_carriers)):
            num = sim_profile(bw, cfg.mu, cfg.sc_per_subband)
            lay = GridLayout(num)
            self.carriers.append(Carrier(i, ch, bw, num, air_profile(bw, cfg.mu), lay,
                                         ChannelAccess(num.n_subbands, cfg.primary_subband, 3, rng=self.rng)))
        self.ues: dict[int, UeCtx] = {}
        self.by_core_ue: dict[int, UeCtx] = {}
        self.rar_queue: list[tuple[bytes, int]] = []
        self.recent_tid: dict[bytes, int] = {}
        self.ul_grants: dict[int, list] = {}           # slot -> allocations
        self.descriptor = b""
        self.net = ""
        self.neighbours: list = []
        self.events: list = []
        self.slot = 0
        self.ul_index = 0
        self.const_dl: list = []
        self.const_ul: list = []
        self.stats = {"rach": 0, "rar": 0, "ho_out": 0, "ho_in": 0}
        # N3 (GTP-U) socket
        self.n3 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.n3.bind(n3_bind)
        self.n3_addr = self.n3.getsockname()
        threading.Thread(target=self._n3_loop, daemon=True, name=f"{name}-n3").start()
        # N2
        self.core = n2mod.connect(*core_addr, name=name)
        self.core.send({"t": "ng_setup", "gnb": name, "n3": list(self.n3_addr),
                        "cells": [{"cell_id": cfg.cell_id, "channel": cfg.channel, "bw": cfg.bandwidth_mhz,
                                   "carriers": [[c.channel, c.bw] for c in self.carriers]}]})
        self._next_rnti = 0x4600 + (cfg.cell_id << 8 & 0xF00)

    # ------------------------------------------------------------------ helpers
    def log(self, kind, **kw):
        self.events = (self.events + [{"ts": time.time(), "kind": kind, **kw}])[-200:]

    def new_rnti(self) -> int:
        while True:
            self._next_rnti = 0x0100 + (self._next_rnti + 1 - 0x0100) % 0xF000
            if self._next_rnti not in self.ues:
                return self._next_rnti

    def power(self, c: Carrier, n_active: int) -> float:
        afc_psd = self.afc.channel_psd(c.channel, c.bw) if self.afc else None
        mode = self.cfg.power_mode if (self.cfg.power_mode != "SP" or afc_psd is not None) else "LPI"
        return per_sc_power_dbm(self.cfg.regulatory, mode, c.air.scs_hz,
                                c.air.sc_per_subband * max(1, n_active), afc_psd_dbm_mhz=afc_psd)

    def _n3_loop(self):
        while True:
            try:
                b, _ = self.n3.recvfrom(65535)
            except OSError:
                return
            teid, pkt = gtpu_decap(b)
            for u in list(self.ues.values()):
                if u.dl_teid == teid and u.state in ("connected", "ho_in"):
                    if pdu.is_priority(pkt):                       # voice / call signalling: priority bearer
                        u.push_sdu(pdu.VOICE, pkt)
                    elif u.rlc[pdu.DTCH].pending() < 2_000_000:   # bounded buffer
                        u.push_sdu(pdu.DTCH, pkt)
                    break

    # ------------------------------------------------------------------ core messages
    def _core(self):
        for m in self.core.poll():
            t = m["t"]
            if t == "ng_setup_ok":
                self.descriptor = base64.b64decode(m["descriptor"])
                self.net = m["net"]
                self.neighbours = m.get("neighbours", [])
                self.log("ng_setup_ok", net=self.net)
            elif t == "neighbours":
                self.neighbours = m["cells"]
            elif t == "ue_setup":
                u = self.by_core_ue.get(m["ue"])
                if not u:
                    continue
                u.accept = b"\x02" + base64.b64decode(m["nas"])                # attach accept (Noise msg2)
                u.accept_tx, u.accept_at = 1, self.slot
                u.push_sdu(pdu.CCCH, u.accept)
                u.cipher = pdu.LinkCipher(*pdu.link_keys(m["keys"], self.cfg.cell_id))
                u.ul_teid, u.upf, u.sub, u.ip = m["ul_teid"], tuple(m["upf"]), m["sub"], m["ip"]
                u.state = "connected"
                self.core.send({"t": "ue_setup_done", "ue": u.rnti, "cell_id": self.cfg.cell_id,
                                "dl_teid": u.dl_teid, "n3": list(self.n3_addr)})
                if len(self.carriers) > 1:        # configure CA; SCells go live once the UE reports CQI on them
                    u.ca_cfg = b"".join(struct.pack(">HH", c.channel, c.bw) for c in self.carriers[1:])
                    u.ca_cfg_at = self.slot
                    u.ces.append((pdu.CE_CA_CFG, u.ca_cfg))
                self.log("ue_connected", rnti=u.rnti, sub=u.sub, ip=u.ip)
            elif t == "ue_reject":
                u = self.by_core_ue.get(m["ue"])
                if u:
                    u.push_sdu(pdu.CCCH, b"\x03" + m["cause"].encode())
                    u.state = "releasing"
                    self.log("ue_rejected", rnti=u.rnti, cause=m["cause"])
            elif t == "dl_nas":
                u = self.by_core_ue.get(m["ue"])
                if u:
                    u.push_sdu(pdu.DCCH, base64.b64decode(m["nas"]))
            elif t == "ue_release":
                u = self.by_core_ue.get(m["ue"])
                if u:
                    u.ces.append((pdu.CE_RELEASE, b""))
                    u.state = "releasing"
                    u.release_at = self.slot + 6
                    self.log("ue_release", rnti=u.rnti, cause=m.get("cause"))
            elif t == "ho_request":
                rnti = self.new_rnti()
                u = UeCtx(rnti, len(self.carriers))
                u.state = "ho_in"
                u.cipher = pdu.LinkCipher(*pdu.link_keys(m["keys"], self.cfg.cell_id))
                u.ul_teid, u.upf, u.sub, u.ip, u.ho_id = m["ul_teid"], tuple(m["upf"]), m["sub"], m["ip"], m["ho_id"]
                self.ues[rnti] = u
                self.by_core_ue[rnti] = u
                self.core.send({"t": "ho_request_ack", "ho_id": m["ho_id"], "ue": rnti, "rnti": rnti,
                                "channel": self.cfg.channel})
                self.log("ho_prepared", rnti=rnti, sub=u.sub)
            elif t == "ho_command":
                u = self.by_core_ue.get(m["ue"])
                if u:
                    u.ces.append((pdu.CE_HO_CMD, pdu.ce_ho_cmd(m["target"], m["channel"], m["rnti"])))
                    self.stats["ho_out"] += 1
                    self.log("ho_command", rnti=u.rnti, target=m["target"])
            elif t == "ho_cancel":
                u = self.by_core_ue.get(m["ue"])
                if u:
                    u.ho_sent = False

    # ------------------------------------------------------------------ node interface
    def tx(self, slot: int) -> list[Tx]:
        self.slot = slot
        self._core()
        for r, u in list(self.ues.items()):
            if u.state == "releasing" and slot >= getattr(u, "release_at", slot + 1):
                self.ues.pop(r, None)
                self.by_core_ue.pop(r, None)
                continue
            if getattr(u, "ca_cfg", None) and len(u.carriers) < len(self.carriers) and slot - u.ca_cfg_at > 80:
                u.ca_cfg_at = slot                                   # CEs ride on UM: repeat until confirmed
                u.ces.append((pdu.CE_CA_CFG, u.ca_cfg))
            if getattr(u, "accept", None) and slot - u.accept_at > 48:
                # RLC UM has no ARQ: repeat the accept until the UE's first ciphered PDU arrives
                if u.accept_tx >= 6:
                    u.accept = None
                else:
                    u.accept_tx, u.accept_at = u.accept_tx + 1, slot
                    u.push_sdu(pdu.CCCH, u.accept)
            if r not in self.ues:
                continue
            stale = u.state == "attaching" and not u.sub and slot - u.last_ul > 600
            if stale or (slot - u.last_ul > 4000 and u.state != "ho_in"):  # abandoned RACH / radio link failure
                self.core.send({"t": "ue_release", "ue": r, "cell_id": self.cfg.cell_id, "cause": "rlf"})
                self.ues.pop(r, None)
                self.by_core_ue.pop(r, None)
        if self.cfg.slot_dir(slot) != "D":
            return []
        out = []
        next_ul = self.cfg.slot_dir(slot + 1) == "U"
        for c in self.carriers:
            t = self._dl_carrier(c, slot, next_ul)
            if t:
                out.append(t)
        return out

    def _dl_carrier(self, c: Carrier, slot: int, next_ul: bool):
        m = self.medium
        ok, active = c.lbt.acquire(lambda sb, t, d: m.sense(c.channel, sb, t, d), m.t_us)
        for u in self.ues.values():
            if c.idx in u.carriers:
                u.harq[c.idx].timeout(slot)
        if not ok:
            c.stats["lbt_fail"] += 1
            c.active = active
            return None
        c.active = active
        c.stats["tx_slots"] += 1
        c.stats["punct"] += active.count(False)
        lay = c.layout
        n_ctrl = self.cfg.control_symbols
        max_dcis = SlotHeader.max_dcis(control.control_payload_bytes(lay, active, n_ctrl))
        hdr = SlotHeader(frame=slot // 80, slot=slot & 0xFF, cell_id=self.cfg.cell_id,
                         punct=sum(1 << i for i, a in enumerate(active) if not a),
                         ssb_beam=(slot // 2) % self.cfg.n_beams)
        allocs: list[tuple[DCI, bytes | object, object]] = []      # (dci, TxTB, beam)
        ues = list(self.ues.values())
        # --- broadcast & random access (primary carrier only)
        if c.idx == 0:
            if self.descriptor and (slot // 2) % 16 == 0 and len(allocs) < max_dcis:
                sb = sibmod.encode(self.cfg.cell_id, [(x.channel, x.bw) for x in self.carriers],
                                   [(n["cell_id"], n["channel"], n.get("bw") or 0) for n in self.neighbours
                                    if n["cell_id"] != self.cfg.cell_id], self.descriptor,
                                   self.cfg.tdd_pattern, self.cfg.power_mode)
                d = DCI(rnti=SI_RNTI, kind=KIND_SIB, sb_start=0, sb_len=lay.n_sb,
                        sym_start=DL_SYM_START, sym_len=DL_SYM_END - DL_SYM_START)
                for d.mcs in (1, 2, 3, 4, 5):                 # most robust MCS that fits the SIB
                    d.tbs = transport.tbs_bytes(lay, d, active=active)
                    if d.tbs >= len(sb) + 2:
                        break
                if d.tbs >= len(sb) + 2:
                    allocs.append((d, transport.prepare_tb(struct.pack(">H", len(sb)) + sb + bytes(d.tbs - len(sb) - 2)), None))
                    max_dcis -= 1
            if self.rar_queue and max_dcis > 0:
                body = b"".join(tid + struct.pack(">H", r) for tid, r in self.rar_queue[:8])
                self.rar_queue = self.rar_queue[8:]
                d = DCI(rnti=RA_RNTI, kind=KIND_RAR, mcs=0, sb_start=0, sb_len=lay.n_sb,
                        sym_start=DL_SYM_START, sym_len=5)
                d.tbs = transport.tbs_bytes(lay, d, active=active)
                allocs.append((d, transport.prepare_tb(bytes([len(body) // 8]) + body + bytes(d.tbs - len(body) - 1)), None))
                max_dcis -= 1
                self.stats["rar"] += 1
        # --- UL grants for the next slot (decided now, signalled in this control region)
        ul_allocs = []
        if next_ul and c.idx == 0:
            rach = is_rach_slot(((slot + 1) & 0xFF) // len(self.cfg.tdd_pattern))
            reserve = max(0, max_dcis // 2)
            ul_allocs = schedule_ul(lay, 0, ues, reserve, lay.n_sb, rach)
            max_dcis -= len(ul_allocs)
            self.ul_grants[slot + 1] = ul_allocs + ([("rach", rach_dci(lay, lay.n_sb))] if rach else [])
        # --- DL data (broadcast slots carry SIB / msgB on the full band instead)
        data_dcis = 0 if allocs else max(0, max_dcis)
        for a in schedule_dl(lay, c.idx, active, ues, data_dcis, self.cfg.n_beams, slot):
            u = a.ue
            h = u.harq[c.idx]
            if a.retx:
                h.retransmit(a.proc, slot)
                tb = a.proc.tb
                u.stats["cbg_retx"] += a.dci.cbg_mask != 0xFF
            else:
                items = list(u.ces)
                u.ces = []
                room = a.dci.tbs - sum(3 + len(x) for _, x in items)
                for lcid in pdu.PRIO_ORDER:
                    for seg in u.rlc[lcid].pull(room):
                        items.append((lcid, seg))
                        room -= 3 + len(seg)
                data, left = pdu.mux(items, a.dci.tbs)
                u.ces = [x for x in left if x[0] >= 32] + u.ces
                tb = transport.prepare_tb(data)
                p = h.free()
                h.start(p, tb, a.dci.tbs, a.dci.mcs, slot)
                a.dci.harq, a.dci.ndi, a.dci.rv = p.pid, p.ndi, 0
            u.stats["mcs_dl"] = a.dci.mcs
            u.stats["mu_mimo"] += a.dci.layer == 1
            allocs.append((a.dci, tb, a.beam, a.gain))
        hdr.dcis = [x[0] for x in allocs] + [a.dci for a in ul_allocs]
        # --- grids: omni (DMRS, control, broadcast) + one per beam
        grids = {None: lay.empty()}
        control.write_common(lay, grids[None], 0, 0, active, hdr, n_ctrl)
        beam_scale = 1 / math.sqrt(self.cfg.n_beams)                      # EIRP back-off (FCC/ETSI)
        for x in allocs:
            d, tb, beam = x[0], x[1], x[2]
            gain = x[3] if len(x) > 3 else 1.0
            g = grids.setdefault(beam, lay.empty())
            transport.map_tb(lay, g, tb, d, self.cfg.cell_id, hdr.slot, gain, active)
        brs_beam = hdr.ssb_beam
        g = grids.setdefault(brs_beam, lay.empty())
        seq = brs_seq(lay, self.cfg.cell_id, brs_beam)
        for sb, a_ in enumerate(active):
            if a_:
                for u in lay.sc_range(sb):
                    g[BRS_SYMBOL][u] = seq[u]
        layers = {}
        for beam, grid in grids.items():
            s = lay.modulate(grid)
            if beam is not None:
                s = [v * beam_scale for v in s]
            layers[beam] = s
        self.const_dl = []
        return Tx(self.name, c.channel, layers, self.power(c, active.count(True)), self.cfg.n_beams)

    def rx_requests(self, slot: int) -> list:
        if self.cfg.slot_dir(slot) != "U":
            return []
        grants = self.ul_grants.get(slot, [])
        beams = {None}
        for a in grants:
            if not isinstance(a, tuple) and a.beam is not None:
                beams.add(a.beam)
        return [(self.name, self.carriers[0].channel, b) for b in beams]

    def rx(self, slot: int, samples: dict):
        if self.cfg.slot_dir(slot) != "U":
            return
        self.ul_index += 1
        grants = self.ul_grants.pop(slot, [])
        c = self.carriers[0]
        lay = c.layout
        cache = {}
        for a in grants:
            if isinstance(a, tuple):                                          # RACH occasion
                d = a[1]
                key = (self.name, c.channel, None)
                if key not in samples:
                    continue
                grid, gn = cache.get(None) or lay.demodulate(samples[key])
                cache[None] = (grid, gn)
                r = transport.decode_alloc(lay, grid, d, self.cfg.cell_id, slot & 0xFF, transport.RxSoft(), gn)
                if r.ok:
                    self._msg_a(r.data)
                continue
            u, d = a.ue, a.dci
            key = (self.name, c.channel, a.beam)
            if key not in samples or u.rnti not in self.ues:
                continue
            if a.beam not in cache:
                cache[a.beam] = lay.demodulate(samples[key])
            grid, gn = cache[a.beam]
            soft = u.harq_rx.get(d.harq, d.ndi, d.tbs)
            r = transport.decode_alloc(lay, grid, d, self.cfg.cell_id, slot & 0xFF, soft, gn)
            u.snr_ul = 0.7 * u.snr_ul + 0.3 * r.snr_db if r.snr_db > -50 else u.snr_ul
            u.stats["ul_snr"], u.stats["evm_ul"], u.stats["mcs_ul"] = round(u.snr_ul, 1), round(r.evm_db, 1), d.mcs
            u.olla_ul.update(r.ok)
            u.ul_harq.result(d.harq, r.ok)
            self.const_ul = r.const[:64]
            if not r.ok:
                u.stats["ul_fail"] += 1
                continue
            u.stats["ul_ok"] += 1
            u.last_ul = slot
            self._ul_pdu(u, r.data)

    # ------------------------------------------------------------------ UL processing
    def _msg_a(self, data: bytes):
        """2-step RACH msgA: [0xA1][tmp id 6]. Answer with msgB (tmp id -> C-RNTI)."""
        if len(data) < 7 or data[0] != 0xA1:
            return
        tid = data[1:7]
        for tq, r in self.rar_queue:
            if tq == tid:
                return
        old = self.recent_tid.get(tid)
        if old is not None and old in self.ues and self.ues[old].state == "attaching":
            self.rar_queue.append((tid, old))     # UE missed msgB: answer again with the same RNTI
            return
        rnti = self.new_rnti()
        u = UeCtx(rnti, len(self.carriers))
        u.last_ul = self.slot
        self.ues[rnti] = u
        self.by_core_ue[rnti] = u
        self.rar_queue.append((tid, rnti))
        self.recent_tid[tid] = rnti
        if len(self.recent_tid) > 256:
            self.recent_tid.pop(next(iter(self.recent_tid)))
        self.stats["rach"] += 1
        self.log("rach", rnti=rnti)

    def _ul_pdu(self, u: UeCtx, tb: bytes):
        for lcid, payload in pdu.demux(tb):
            if lcid == pdu.CE_HARQ:
                for car, pid, ack, mask in pdu.parse_harq(payload):
                    if car < len(u.harq) and pid < len(u.harq[car].procs):
                        tbs = u.harq[car].procs[pid].tbs
                        res = u.harq[car].feedback(pid, ack, mask)
                        if res != "stale":
                            u.olla_dl.update(ack)
                            u.stats["dl_ok" if ack else "dl_nack"] += 1
                            if ack:
                                u.stats["dl_bytes"] += tbs
                                self.carriers[car].stats["dl_bytes"] += tbs
                c_ = self.carriers[0]
                fb = pdu.parse_harq(payload)
                if fb:
                    c_.lbt.update_cw(sum(1 for x in fb if not x[2]) / len(fb))
            elif lcid == pdu.CE_CQI:
                q = pdu.parse_cqi(payload)
                u.snr_dl[q["carrier"]] = q["snr_db"]
                if q["carrier"] < len(self.carriers) and q["carrier"] not in u.carriers:
                    u.carriers.add(q["carrier"])                     # SCell activated
                    self.log("scell_active", rnti=u.rnti, carrier=self.carriers[q["carrier"]].channel)
                u.stats["cqi_snr"] = round(q["snr_db"], 1)
            elif lcid == pdu.CE_BEAM:
                b = pdu.parse_beam(payload)
                u.beam = b["beam"]
                u.beam_rsrp = b["per_beam"]
                u.stats["rsrp"] = b["rsrp_db"]
            elif lcid == pdu.CE_BSR:
                u.ul_bsr = struct.unpack(">I", payload[:4])[0]
            elif lcid == pdu.CE_MEAS:
                u.meas = pdu.parse_meas(payload)
                self._ho_decision(u)
            elif lcid == pdu.CE_HO_DONE and u.state == "ho_in":
                u.state = "connected"
                self.stats["ho_in"] += 1
                self.core.send({"t": "path_switch", "ho_id": u.ho_id, "ue": u.rnti, "dl_teid": u.dl_teid,
                                "n3": list(self.n3_addr)})
                self.log("ho_complete", rnti=u.rnti, sub=u.sub)
            elif lcid in pdu.PRIO_ORDER:
                for sdu in u.rlc_rx[lcid].push(payload):
                    self._sdu(u, lcid, sdu)

    def _sdu(self, u: UeCtx, lcid: int, sdu: bytes):
        if lcid == pdu.CCCH:
            if sdu[:1] == b"\x01" and u.state == "attaching":          # attach request (Noise msg1)
                self.core.send({"t": "initial_ue", "ue": u.rnti, "cell_id": self.cfg.cell_id, "nas": b64(sdu[1:])})
            return
        if not u.cipher:
            return
        plain = u.cipher.open(lcid, sdu)
        if plain is None:
            return
        u.accept = None                                    # UE has the keys: attach confirmed
        if lcid == pdu.DCCH:
            self.core.send({"t": "ul_nas", "ue": u.rnti, "cell_id": self.cfg.cell_id, "nas": b64(plain)})
        elif lcid in pdu.DATA_LCIDS and u.upf:
            u.stats["ul_bytes"] += len(plain)
            self.n3.sendto(gtpu_encap(u.ul_teid, plain), u.upf)

    def _ho_decision(self, u: UeCtx):
        """A3 event: neighbour better than serving by 3 dB -> handover (make-before-break)."""
        if u.state != "connected" or u.ho_sent or not u.meas:
            return
        serving = next((r for cid, r in u.meas if cid == self.cfg.cell_id), None)
        best = max(((cid, r) for cid, r in u.meas if cid != self.cfg.cell_id), key=lambda x: x[1], default=None)
        if serving is None or best is None:
            return
        if best[1] > serving + 3.0:
            u.ho_sent = True
            self.core.send({"t": "ho_required", "ue": u.rnti, "cell_id": self.cfg.cell_id, "target": best[0]})
            self.log("ho_required", rnti=u.rnti, target=best[0], gain=round(best[1] - serving, 1))

    # ------------------------------------------------------------------ status
    def status(self) -> dict:
        return {
            "name": self.name, "cell_id": self.cfg.cell_id, "net": self.net,
            "carriers": [{"idx": c.idx, "channel": c.channel, "bw": c.bw, "active": c.active,
                          "cw": c.lbt.cw, **c.stats, "lbt": vars(c.lbt.stats) | {"cw_history": None}}
                         for c in self.carriers],
            "ues": [{"rnti": u.rnti, "state": u.state, "sub": u.sub, "ip": u.ip, "beam": u.beam,
                     "carriers": sorted(u.carriers), "olla": round(u.olla_dl.offset_db, 1),
                     "harq": u.harq[0].stats, **u.stats} for u in self.ues.values()],
            "const_ul": self.const_ul, "stats": self.stats, "events": self.events[-30:],
        }
