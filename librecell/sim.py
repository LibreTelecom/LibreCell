"""Scenario runner: core + cells + UEs on the simulated medium, one slot clock.

Each slot:  nodes.tx(slot) -> medium.step(txs, rx requests) -> nodes.rx(slot, samples)
"""
from __future__ import annotations

import os
import threading
import time

from .core.core import Core
from .identity.credential import Operator, SoftSIM
from .mac.dcs import AfcClient, DCS, MockAFC, afc_request
from .phy.numerology import CellConfig, air_profile, sim_profile
from .radio.medium import Interferer, Medium, Node
from .ran.gnb import GNB
from .phy.amc import peak_table
from .ue.app import TrafficApp
from .ue.phone import Phone
from .voice.switch import Switch
from .ue.ue import UE


class Simulation:
    def __init__(self, state_dir: str | None = None, seed: int = 1, power_mode: str = "SP",
                 regulatory: str = "FCC", phase_noise: float = 0.0005, sip_bind=("127.0.0.1", 0),
                 public_ip: str | None = None):
        self.state_dir = state_dir
        op_path = os.path.join(state_dir, "operator.json") if state_dir else None
        if op_path and os.path.exists(op_path):
            self.op = Operator.load(op_path)
        else:
            self.op = Operator.create("LibreCell Demo", op_path)
            self.op.save()
        self.core = Core(self.op, n2=("127.0.0.1", 0), n3=("127.0.0.1", 0),
                         db_path=os.path.join(state_dir, "core.db") if state_dir else ":memory:")
        self.core.voice = Switch(self.core, sip_bind=sip_bind, public_ip=public_ip)
        self.power_mode, self.reg = power_mode, regulatory
        num = sim_profile(320)
        self.medium = Medium(num, air_profile(320), seed=seed, phase_noise=phase_noise)
        self.afc = MockAFC()
        self.afc_client = AfcClient(local=self.afc)
        self.gnbs: list[GNB] = []
        self.ues: list[UE] = []
        self.slot = 0
        self.running = False
        self.speed = 1.0
        self.lock = threading.RLock()
        self.slot_time_ms = 0.0
        self.dcs: dict[str, DCS] = {}

    # ---------------------------------------------------------------- building
    def add_cell(self, name: str, cell_id: int, channel: int, bw: int = 320, x: float = 0, y: float = 0,
                 boresight: float = 0, extra_carriers=(), n_beams: int = 8, lat=40.0, lon=29.0) -> GNB:
        cfg = CellConfig(cell_id=cell_id, channel=channel, bandwidth_mhz=bw, n_beams=n_beams,
                         power_mode=self.power_mode, regulatory=self.reg, extra_carriers=list(extra_carriers),
                         control_symbols=3)
        grant = None
        if self.power_mode == "SP":
            grant = self.afc_client.query(afc_request(name, lat, lon, 15, bw))
        self.medium.add_node(Node(name, x, y, boresight, n_beams))
        g = GNB(name, cfg, self.medium, core_addr=self.core.n2_addr, afc_grant=grant)
        self.gnbs.append(g)
        self.dcs[name] = DCS(bw, self.reg, self.power_mode, self.afc_client)
        return g

    def add_ue(self, name: str, x: float, y: float, vx: float = 0, vy: float = 0,
               credential: bool = True, plan=None, app: TrafficApp | None = None) -> UE:
        path = os.path.join(self.state_dir, f"softsim-{name}.json") if self.state_dir else None
        if path and os.path.exists(path):
            w = SoftSIM.load(path)
        else:
            w = SoftSIM.create(name, path)
            if credential:
                w.add(self.op.issue(w.device_pub, plan=plan or {"dl_mbps": 500, "ul_mbps": 100}, label=name))
            w.save()
        self.medium.add_node(Node(name, x, y, vx=vx, vy=vy))
        scan = [(g.cfg.channel, g.cfg.bandwidth_mhz) for g in self.gnbs]
        # media timing is compressed in the simulator: one 20 ms voice frame every 16 slots
        u = UE(name, w, self.medium, scan, regulatory=self.reg,
               app=app or TrafficApp(phone=Phone(auto_answer_slots=60, frame_slots=16)))
        self.ues.append(u)
        return u

    def add_interferer(self, channel: int, subbands, power_dbm=-50.0, duty=0.5, label="wifi") -> Interferer:
        it = Interferer(channel, list(subbands), power_dbm, duty, label=label)
        self.medium.interferers.append(it)
        return it

    # ---------------------------------------------------------------- clock
    def step(self):
        with self.lock:
            t0 = time.perf_counter()
            s = self.slot
            nodes = self.gnbs + self.ues
            txs = []
            for n in nodes:
                txs.extend(n.tx(s))
            reqs = []
            for n in nodes:
                reqs.extend(n.rx_requests(s))
            out = self.medium.step(txs, reqs)
            for n in nodes:
                n.rx(s, {k: v for k, v in out.items() if k[0] == n.name})
            self.medium.move(self.medium.slot_us * 1e-6 * self.speed * 1000)   # mobility in "demo time"
            self.slot += 1
            self.slot_time_ms = 0.9 * self.slot_time_ms + 0.1 * (time.perf_counter() - t0) * 1000
            if s % 400 == 0:
                self._dcs_tick()

    def _dcs_tick(self):
        for g in self.gnbs:
            d = self.dcs[g.name]
            c = g.carriers[0]
            for ch in d.candidates()[:4] + [c.channel]:
                d.observe(ch, self.medium.busy_fraction(ch, c.layout.n_sb, self.medium.t_us))
            g.dcs_scores = {ch: round(d.score(ch), 1) for ch in d.candidates()}

    def run(self, n: int | None = None, realtime_ms: float = 0.0):
        self.running = True
        i = 0
        while self.running and (n is None or i < n):
            self.step()
            i += 1
            if realtime_ms:
                time.sleep(realtime_ms / 1000)

    def start_thread(self, realtime_ms: float = 0.0):
        th = threading.Thread(target=self.run, kwargs={"realtime_ms": realtime_ms}, daemon=True, name="sim")
        th.start()
        return th

    def stop(self):
        self.running = False

    def close(self):
        self.stop()
        self.core.close()

    # ---------------------------------------------------------------- status
    def status(self) -> dict:
        air = air_profile(320)
        return {"slot": self.slot, "air_time_ms": round(self.slot * air.slot_duration_s * 1e3, 2),
                "slot_compute_ms": round(self.slot_time_ms, 1), "power_mode": self.power_mode,
                "regulatory": self.reg, "numerology": air.summary(),
                "nodes": {n: {"x": round(v.x, 1), "y": round(v.y, 1), "vx": v.vx, "vy": v.vy}
                          for n, v in self.medium.nodes.items()},
                "interferers": [{"i": i, "channel": it.channel, "subbands": it.subbands, "power": it.power_dbm,
                                 "duty": it.duty, "enabled": it.enabled, "label": it.label}
                                for i, it in enumerate(self.medium.interferers)],
                "gnbs": [dict(g.status(), dcs=getattr(g, "dcs_scores", {})) for g in self.gnbs],
                "ues": [u.status() for u in self.ues], "core": self.core.snapshot(),
                "peak": peak_table([c.bw for g in self.gnbs[:1] for c in g.carriers] or [320])}

    def ue(self, name: str) -> UE:
        return next(u for u in self.ues if u.name == name)


def demo(state_dir: str | None = None, handover: bool = True, ca: bool = True, sip_bind=("127.0.0.1", 5070),
         public_ip: str | None = None) -> Simulation:
    """Two cells (cell A with carrier aggregation), three UEs, one Wi-Fi interferer."""
    sim = Simulation(state_dir, sip_bind=sip_bind, public_ip=public_ip)
    sim.add_cell("gnb-A", 1, 31, 320, x=0, y=0, extra_carriers=[(127, 160)] if ca else [])
    if handover:
        sim.add_cell("gnb-B", 2, 95, 320, x=120, y=0, boresight=180)
    time.sleep(0.2)
    sim.add_ue("ue-near", 7, 5, app=TrafficApp(dl_mbps=200))   # ~35 deg: 4096-QAM range, bulk DL
    sim.add_ue("ue-mid", 22, -20)                  # ~-42 deg: angularly separated -> MU-MIMO with ue-near
    if handover:
        sim.add_ue("ue-walker", 30, 8, vx=1.0)
    sim.add_interferer(31, [9, 10], -55, 0.5, "Wi-Fi AP")
    return sim
