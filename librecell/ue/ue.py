"""LibreCell UE (SDR client).

Idle:      blind cell search on the scan list (common DMRS + control are cell-agnostic),
           read SIB (signed network descriptor), pick the best cell the SoftSIM
           wallet holds a credential for, 2-step RACH (msgA -> msgB).
Attaching: Noise IK msg1 over CCCH, msg2 = attach accept (IP, plan) -> link keys.
Connected: DL decode with HARQ soft combining (CBG), UL with HARQ, CQI / beam /
           BSR / neighbour-measurement reports, encrypted DCCH/DTCH.
Handover:  make-before-break (DAPS): on HO command the UE brings up the target
           link while still receiving the source, sends HO-done on the target,
           and drops the source only when the source releases it.
"""
from __future__ import annotations

import base64
import json
import math
import random
import secrets
import struct
import time
from dataclasses import dataclass, field

from ..core import ip as ipmod
from ..identity.credential import CredentialError, SoftSIM, descriptor_from_bytes
from ..mac import pdu
from ..mac.beam import BeamTracker
from ..mac.harq import HarqRx
from ..mac.regulatory import per_sc_power_dbm
from ..mac.scheduler import is_rach_slot, rach_dci
from ..phy import control, transport
from ..phy.amc import cqi_from_snr
from ..phy.dci import KIND_RAR, KIND_SIB, RA_RNTI, SI_RNTI
from ..phy.numerology import air_profile, sim_profile
from ..phy.ofdm import BRS_SYMBOL, GridLayout, brs_seq
from ..radio.medium import Tx
from . import app as appmod
from ..ran import sib as sibmod


@dataclass
class CellSeen:
    cell_id: int
    channel: int
    bw: int
    rsrp: float = -999.0
    snr: float = -99.0
    sib: dict | None = None
    desc: dict | None = None
    seen_slot: int = 0


@dataclass
class Link:
    cell_id: int
    channel: int
    bw: int
    rnti: int = 0
    state: str = "rach"             # rach | attaching | connected | ho
    tmp_id: bytes = field(default_factory=lambda: secrets.token_bytes(6))
    carriers: dict = field(default_factory=dict)       # idx -> (channel, bw)
    harq_rx: dict = field(default_factory=dict)
    ul_tb: dict = field(default_factory=dict)          # pid -> (ndi, TxTB)
    feedback: list = field(default_factory=list)
    grants: dict = field(default_factory=dict)         # slot -> (dci, channel)
    rlc: dict = field(default_factory=lambda: {l: pdu.RlcTx() for l in pdu.PRIO_ORDER})
    rlc_rx: dict = field(default_factory=lambda: {l: pdu.RlcRx() for l in pdu.PRIO_ORDER})
    cipher: object = None
    attach: object = None
    beams: dict = field(default_factory=dict)
    cqi: dict = field(default_factory=dict)            # carrier idx -> (snr, per_sb)
    rach_wait: int = 0
    is_source: bool = False
    last_dl: int = 0
    stats: dict = field(default_factory=lambda: {"dl_ok": 0, "dl_fail": 0, "ul_tx": 0, "retx": 0, "mcs": 0,
                                                 "snr": 0.0, "evm": 0.0, "lbt_skip": 0, "dl_bytes": 0})

    def push(self, lcid: int, sdu: bytes):
        if lcid in (pdu.DCCH, pdu.DTCH, pdu.VOICE) and self.cipher:
            sdu = self.cipher.seal(lcid, sdu)
        self.rlc[lcid].push(sdu)


class UE:
    def __init__(self, name: str, wallet: SoftSIM, medium, scan: list[tuple[int, int]], mu: int = 3,
                 sc_per_subband: int = 12, regulatory: str = "FCC", app: "appmod.TrafficApp | None" = None,
                 n_ctrl: int = 3):
        self.name, self.wallet, self.medium = name, wallet, medium
        self.scan = scan
        self.mu, self.scsb, self.reg, self.n_ctrl = mu, sc_per_subband, regulatory, n_ctrl
        self.lay: dict[int, GridLayout] = {}
        self.cells: dict[int, CellSeen] = {}
        self.links: list[Link] = []
        self.session = None
        self.ip = ""
        self.plan: dict = {}
        self.app = app or appmod.TrafficApp()
        self.events: list = []
        self.const: list = []
        self.slot = 0
        self.rng = random.Random(hash(name) & 0xFFFF)
        self.state = "idle"
        self.reject_until = 0
        self._scan_i = 0

    def log(self, kind, **kw):
        self.events = (self.events + [{"ts": time.time(), "kind": kind, **kw}])[-100:]

    def layout(self, bw: int) -> GridLayout:
        if bw not in self.lay:
            self.lay[bw] = GridLayout(sim_profile(bw, self.mu, self.scsb))
        return self.lay[bw]

    @property
    def serving(self) -> Link | None:
        for l in self.links:
            if not l.is_source and l.state != "rach":
                return l
        return self.links[0] if self.links else None

    # ------------------------------------------------------------------ listening
    def listen(self) -> list[tuple[int, int]]:
        chans = {}
        for l in self.links:
            chans[l.channel] = l.bw
            for ch, bw in l.carriers.values():
                chans[ch] = bw
        if self.links and self.links[0].state in ("connected", "ho"):
            for c in self.cells.values():                         # neighbours for measurements
                if c.sib:
                    for (cid, ch, bw) in c.sib["neighbours"]:
                        chans.setdefault(ch, bw or c.bw)
        if not self.links:                                        # idle: round-robin scan, 2 per slot
            for k in range(min(2, len(self.scan))):
                ch, bw = self.scan[(self._scan_i + k) % len(self.scan)]
                chans[ch] = bw
            self._scan_i += 2
        return list(chans.items())

    def rx_requests(self, slot: int) -> list:
        self._listening = self.listen()
        return [(self.name, ch, None) for ch, _ in self._listening]

    def rx(self, slot: int, samples: dict):
        self.slot = slot
        for ch, bw in getattr(self, "_listening", []):
            s = samples.get((self.name, ch, None))
            if s is not None:
                self._rx_channel(slot, ch, bw, s)
        self._cell_selection(slot)
        for l in list(self.links):
            if slot - l.last_dl > 2000 and l.state != "rach":     # radio link failure
                self.log("rlf", cell=l.cell_id)
                self._drop(l)
            elif l.is_source and slot >= getattr(l, "release_at", 1 << 60):
                self.log("source_released", cell=l.cell_id)
                self._drop(l)
            elif l.state == "attaching" and slot - getattr(l, "attach_at", slot) > 800:
                self.log("attach_timeout", cell=l.cell_id)      # start over with a fresh RACH
                self._drop(l)

    def _rx_channel(self, slot, ch, bw, samples):
        lay = self.layout(bw)
        grid, gn = lay.demodulate(samples)
        meas = control.measure_common(lay, grid, gn, 0, 0)
        if not meas.h:
            return
        hdr = control.read_control(lay, grid, meas, 0, 0, self.n_ctrl, gn)
        if hdr is None:
            return
        c = self.cells.get(hdr.cell_id)
        if c is None or c.channel != ch:
            if c is None or not any(ch == cc for cc, _ in (c.sib or {}).get("carriers", [])[1:]):
                c = self.cells.setdefault(hdr.cell_id, CellSeen(hdr.cell_id, ch, bw))
        primary = c.channel == ch
        if primary:
            c.rsrp = meas.rsrp_db if c.rsrp < -900 else 0.8 * c.rsrp + 0.2 * meas.rsrp_db
            c.snr, c.seen_slot = meas.wideband_snr_db, slot
        link = next((l for l in self.links if l.cell_id == hdr.cell_id), None)
        cidx = 0
        if link:
            cidx = next((i for i, (cch, _) in link.carriers.items() if cch == ch), 0 if primary else None)
            if cidx is None:
                return
            link.last_dl = slot
            # beam reference signal -> beam tracking
            seq = brs_seq(lay, hdr.cell_id, hdr.ssb_beam)
            idx = [u for sb, a in enumerate(meas.active) if a for u in lay.sc_range(sb)]
            if idx:
                z = sum(grid[BRS_SYMBOL][u] * seq[u].conjugate() for u in idx) / len(idx)
                link.beams.setdefault(cidx, BeamTracker(8)).update(hdr.ssb_beam, 10 * math.log10(abs(z) ** 2 + 1e-12))
            link.cqi[cidx] = (meas.wideband_snr_db, [cqi_from_snr(x) for x in meas.sb_snr_db])
        for d in hdr.dcis:
            if d.rnti == SI_RNTI and d.kind == KIND_SIB and primary and (c.sib is None or slot % 64 == 0):
                r = transport.decode_alloc(lay, grid, d, hdr.cell_id, hdr.slot, transport.RxSoft(), gn, active=meas.active)
                if r.ok:
                    self._sib(c, r.data)
            elif d.rnti == RA_RNTI and d.kind == KIND_RAR and link and link.state == "rach":
                r = transport.decode_alloc(lay, grid, d, hdr.cell_id, hdr.slot, transport.RxSoft(), gn, active=meas.active)
                if r.ok:
                    self._msg_b(link, r.data)
            elif link and d.rnti == link.rnti and link.rnti:
                if d.ul:
                    link.grants[slot + 1] = (d, ch, bw)
                    continue
                h = link.harq_rx.setdefault(cidx, HarqRx(transport.RxSoft))
                soft = h.get(d.harq, d.ndi, d.tbs)
                r = transport.decode_alloc(lay, grid, d, hdr.cell_id, hdr.slot, soft, gn, active=meas.active)
                link.feedback.append((cidx, d.harq, r.ok, r.nack_mask))
                link.stats.update(mcs=d.mcs, snr=round(r.snr_db, 1), evm=round(r.evm_db, 1))
                self.const = r.const[:96]
                if r.ok:
                    link.stats["dl_ok"] += 1
                    link.stats["dl_bytes"] += d.tbs
                    self._dl_pdu(link, r.data)
                else:
                    link.stats["dl_fail"] += 1

    def _sib(self, c: CellSeen, data: bytes):
        try:
            ln = struct.unpack(">H", data[:2])[0]
            s = sibmod.decode(data[2:2 + ln])
            c.sib = s
            c.bw = s["carriers"][0][1]
            if c.desc is None:
                c.desc = descriptor_from_bytes(s["descriptor"])
                self.log("sib", cell=c.cell_id, net=c.desc["net"], name=c.desc["name"])
        except (CredentialError, struct.error, ValueError, IndexError) as e:
            self.log("sib_bad", cell=c.cell_id, err=str(e))

    # ------------------------------------------------------------------ access
    def _cell_selection(self, slot):
        if self.links or slot < self.reject_until:
            return
        best = None
        for c in self.cells.values():
            if c.desc and slot - c.seen_slot < 400 and self.wallet.credential_for(c.desc["net"]):
                if best is None or c.rsrp > best.rsrp:
                    best = c
        if best:
            self.links.append(Link(best.cell_id, best.channel, best.bw, carriers={0: (best.channel, best.bw)}, last_dl=slot))
            self.state = "rach"
            self.log("select", cell=best.cell_id, rsrp=round(best.rsrp, 1), net=best.desc["net"])

    def _msg_b(self, link: Link, data: bytes):
        n = data[0]
        for i in range(n):
            tid, rnti = data[1 + 8 * i:7 + 8 * i], struct.unpack(">H", data[7 + 8 * i:9 + 8 * i])[0]
            if tid == link.tmp_id:
                link.rnti, link.state = rnti, "attaching"
                link.attach_at = self.slot
                c = self.cells[link.cell_id]
                link.attach, msg1 = self.wallet.begin_attach(c.desc)
                link.push(pdu.CCCH, b"\x01" + msg1)
                self.state = "attaching"
                self.log("rach_ok", cell=link.cell_id, rnti=rnti)
                return

    # ------------------------------------------------------------------ DL MAC
    def _dl_pdu(self, link: Link, tb: bytes):
        for lcid, payload in pdu.demux(tb):
            if lcid in pdu.PRIO_ORDER:
                for sdu in link.rlc_rx[lcid].push(payload):
                    self._sdu(link, lcid, sdu)
            elif lcid == pdu.CE_HO_CMD:
                cmd = pdu.parse_ho_cmd(payload)
                if not any(l.cell_id == cmd["cell"] for l in self.links):
                    c = self.cells.get(cmd["cell"])
                    bw = c.bw if c else link.bw
                    t = Link(cmd["cell"], cmd["channel"], bw, rnti=cmd["rnti"], state="ho",
                             carriers={0: (cmd["channel"], bw)}, last_dl=self.slot)
                    t.cipher = pdu.LinkCipher(*reversed(pdu.link_keys(self._keys, cmd["cell"])))
                    link.is_source = True                     # keep receiving on the source (DAPS)
                    self.links.append(t)
                    self.log("ho_command", target=cmd["cell"], rnti=cmd["rnti"])
            elif lcid == pdu.CE_RELEASE:
                self.log("released", cell=link.cell_id)
                self._drop(link)
            elif lcid == pdu.CE_CA_CFG and len(link.carriers) < 1 + len(payload) // 4:
                for i in range(0, len(payload) - 3, 4):
                    ch, bw = struct.unpack(">HH", payload[i:i + 4])
                    link.carriers[1 + i // 4] = (ch, bw)
                self.log("ca_activated", carriers=[v for v in link.carriers.values()])

    def _sdu(self, link: Link, lcid: int, sdu: bytes):
        if lcid == pdu.CCCH:
            if sdu[:1] == b"\x02" and link.attach:
                try:
                    acc, sess = link.attach.finish(sdu[1:])
                except Exception as e:                       # corrupt / foreign msg2
                    self.log("attach_error", cause=str(e)[:60])
                    return
                link.attach = None                           # repeats of the accept are ignored
                self.session = sess
                self._keys = {"dl": sess.export_key(b"librecell radio dl").hex(),
                              "ul": sess.export_key(b"librecell radio ul").hex()}
                link.cipher = pdu.LinkCipher(*reversed(pdu.link_keys(self._keys, link.cell_id)))
                link.state, self.state = "connected", "connected"
                self.ip, self.plan = acc["ip"], acc.get("plan", {})
                self.app.start(self, acc)
                self.log("attached", ip=self.ip, net=acc.get("net"), roaming=acc.get("roaming"))
            elif sdu[:1] == b"\x03":
                self.log("attach_reject", cause=sdu[1:].decode(errors="replace"))
                self._drop(link)
                self.reject_until = self.slot + 4000
            return
        if not link.cipher:
            return
        plain = link.cipher.open(lcid, sdu)
        if plain is None:
            return
        if lcid in pdu.DATA_LCIDS:
            self.app.on_packet(self, plain)
        elif lcid == pdu.DCCH and self.session:
            try:
                self.log("nas", msg=json.loads(self.session.decrypt(plain)))
            except Exception:
                pass

    def _drop(self, link: Link):
        if link in self.links:
            self.links.remove(link)
        if link.is_source and self.links:
            return                                   # handover finished: target stays
        if not self.links:
            self.state = "idle"
            self.session, self.ip = None, ""

    def send_ip(self, pkt: bytes):
        """App -> network. During DAPS the target link carries new UL data once it is up."""
        l = self.serving
        if l and l.state in ("connected", "ho") and l.cipher:
            if pdu.is_priority(pkt):                              # voice / signalling -> priority bearer
                l.push(pdu.VOICE, pkt)
            elif l.rlc[pdu.DTCH].pending() < 500_000:
                l.push(pdu.DTCH, pkt)

    # ------------------------------------------------------------------ UL
    def tx(self, slot: int) -> list[Tx]:
        self.slot = slot
        self.app.tick(self, slot)
        out = []
        for l in list(self.links):
            g = l.grants.pop(slot, None)
            for k in [k for k in l.grants if k < slot]:
                del l.grants[k]
            if l.state == "rach":
                t = self._msg_a(l, slot)
                if t:
                    out.append(t)
                continue
            if not g:
                continue
            d, ch, bw = g
            lay = self.layout(bw)
            m = self.medium
            if m.sense(ch, 0, m.t_us - 25, 25) > -72.0:            # Cat 2 (25 us) inside the gNB COT
                l.stats["lbt_skip"] += 1
                continue
            prev = l.ul_tb.get(d.harq)
            if prev and prev[0] == d.ndi:
                tb = prev[1]
                l.stats["retx"] += 1
            else:
                tb = transport.prepare_tb(self._build_ul(l, d.tbs))
                l.ul_tb[d.harq] = (d.ndi, tb)
            grid = lay.empty()
            transport.map_tb(lay, grid, tb, d, l.cell_id, (slot & 0xFF))
            l.stats["ul_tx"] += 1
            out.append(Tx(self.name, ch, {None: lay.modulate(grid)}, self._power(lay, d.sb_len)))
        return out

    def _power(self, lay, n_sb):
        air = air_profile(lay.num.bandwidth_mhz, self.mu)
        mode = "LPI"
        c = self.cells.get(self.links[0].cell_id) if self.links else None
        if c and c.sib:
            mode = c.sib["power_mode"] or "LPI"
        return per_sc_power_dbm(self.reg, mode, air.scs_hz, air.sc_per_subband * n_sb, client=True,
                                afc_psd_dbm_mhz=23.0 if mode == "SP" else None)

    def _build_ul(self, l: Link, size: int) -> bytes:
        items = []
        if l.feedback:
            items.append((pdu.CE_HARQ, pdu.ce_harq(l.feedback[-32:])))
            l.feedback = []
        for cidx, (snr, per_sb) in l.cqi.items():
            items.append((pdu.CE_CQI, pdu.ce_cqi(cidx, cqi_from_snr(snr), per_sb, snr)))
        for cidx, bt in l.beams.items():
            b, r = bt.report()
            if b >= 0:
                items.append((pdu.CE_BEAM, pdu.ce_beam(cidx, b, r, bt.rsrp)))
        pend = sum(r.pending() for r in l.rlc.values())
        items.append((pdu.CE_BSR, pdu.ce_bsr(pend)))
        if l.state in ("connected",) and self.slot % 16 == 1:
            cells = [(c.cell_id, c.rsrp) for c in self.cells.values() if self.slot - c.seen_slot < 100]
            if len(cells) > 1:
                items.append((pdu.CE_MEAS, pdu.ce_meas(cells)))
        if l.state == "ho":
            items.append((pdu.CE_HO_DONE, b""))
            l.state = "connected"
            for s in self.links:                      # new UL traffic moves to the target now
                if s is not l and s.is_source:
                    moved = s.rlc[pdu.DTCH]
                    s.rlc[pdu.DTCH] = pdu.RlcTx()
                    s.release_at = self.slot + 160        # DAPS window, then break the source leg
                    del moved
            self.log("ho_done", cell=l.cell_id)
        room = size - sum(3 + len(x) for _, x in items)
        for lcid in pdu.PRIO_ORDER:
            for seg in l.rlc[lcid].pull(room):
                items.append((lcid, seg))
                room -= 3 + len(seg)
        data, _ = pdu.mux(items, size)
        return data

    def _msg_a(self, l: Link, slot: int):
        """2-step RACH: msgA on the RACH occasion, random backoff on collision."""
        if self.cells.get(l.cell_id) is None or not self.cells[l.cell_id].sib:
            return None
        pattern = self.cells[l.cell_id].sib["tdd"] or "DU"
        if pattern[slot % len(pattern)] != "U" or not is_rach_slot((slot & 0xFF) // len(pattern)):
            return None
        if l.rach_wait > 0:
            l.rach_wait -= 1
            return None
        l.rach_wait = self.rng.randint(0, 2)
        lay = self.layout(l.bw)
        d = rach_dci(lay, lay.n_sb)
        tb = transport.prepare_tb(b"\xA1" + l.tmp_id + bytes(d.tbs - 7))
        grid = lay.empty()
        transport.map_tb(lay, grid, tb, d, l.cell_id, slot & 0xFF)
        return Tx(self.name, l.channel, {None: lay.modulate(grid)}, self._power(lay, d.sb_len))

    # ------------------------------------------------------------------ status
    def status(self) -> dict:
        return {"name": self.name, "state": self.state, "ip": self.ip, "plan": self.plan,
                "device_key": self.wallet.device_pub[:16],
                "links": [{"cell": l.cell_id, "channel": l.channel, "rnti": l.rnti, "state": l.state,
                           "source": l.is_source, "carriers": list(l.carriers.values()),
                           "beam": {k: v.report() for k, v in l.beams.items()}, **l.stats} for l in self.links],
                "cells": [{"cell_id": c.cell_id, "channel": c.channel, "rsrp": round(c.rsrp, 1), "snr": round(c.snr, 1),
                           "net": c.desc["net"] if c.desc else None, "name": c.desc["name"] if c.desc else None}
                          for c in self.cells.values()],
                "app": self.app.status(), "const": self.const, "events": self.events[-20:]}
