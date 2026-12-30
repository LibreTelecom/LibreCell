"""LibreCell core: attach/authentication (Noise IK + operator credentials),
session management (IP, tunnels, plan enforcement), mobility (handover with
path switch), usage accounting and an event log. One process, any number of cells."""
from __future__ import annotations

import base64
import json
import os
import secrets
import sqlite3
import threading
import time

from ..identity.credential import (Authenticator, CredentialError, Operator,
                                   descriptor_to_bytes)
from .ip import IpPool
from .n2 import Server
from .upf import UPF, Session

b64 = lambda b: base64.b64encode(b).decode()      # noqa: E731
unb64 = base64.b64decode


class UeContext:
    def __init__(self, sub: str, info: dict, ip: str, ul_teid: int, keys: dict, nas_sess):
        self.sub, self.info, self.ip, self.ul_teid, self.keys = sub, info, ip, ul_teid, keys
        self.nas = nas_sess
        self.cell = None          # (peer, cell_id, gnb_ue_id)
        self.state = "attaching"
        self.since = time.time()
        self.handovers = 0


class Core:
    def __init__(self, operator: Operator, n2=("127.0.0.1", 38412), n3=("127.0.0.1", 2152),
                 db_path: str = ":memory:", ip_pool: str = "10.45.0.0/16", tun: str | None = None):
        self.op = operator
        self.auth = Authenticator(operator)
        self.pool = IpPool(ip_pool)
        self.upf = UPF(n3, tun=tun, gw_ip=self.pool.gw)
        self.lock = threading.RLock()
        self.cells: dict[int, dict] = {}            # cell_id -> {peer, channel, name, ...}
        self.ues: dict[str, UeContext] = {}         # sub -> ctx
        self.by_cell_ue: dict[tuple, UeContext] = {}
        self.pending_ho: dict[str, dict] = {}
        self.events: list[dict] = []
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS usage(sub TEXT PRIMARY KEY, ul INTEGER DEFAULT 0, dl INTEGER DEFAULT 0,
                                             attaches INTEGER DEFAULT 0, last_seen REAL);
            CREATE TABLE IF NOT EXISTS events(ts REAL, kind TEXT, detail TEXT);""")
        self.server = Server(*n2, self._on_msg)
        self.n2_addr = self.server.addr
        self.log("core_start", net=operator.net, name=operator.name, n2=list(self.n2_addr), n3=list(self.upf.addr))

    # ------------------------------------------------------------------ util
    def log(self, kind: str, **kw):
        e = {"ts": time.time(), "kind": kind, **kw}
        self.events = (self.events + [e])[-500:]
        with self.lock:
            self.db.execute("INSERT INTO events VALUES(?,?,?)", (e["ts"], kind, json.dumps(kw)))
            self.db.commit()

    def _account(self):
        with self.lock:
            for s in self.upf.stats():
                self.db.execute("INSERT INTO usage(sub, ul, dl, last_seen) VALUES(?,?,?,?) "
                                "ON CONFLICT(sub) DO UPDATE SET ul=excluded.ul, dl=excluded.dl, last_seen=excluded.last_seen",
                                (s["sub"], s["ul_bytes"], s["dl_bytes"], time.time()))
            self.db.commit()

    # ------------------------------------------------------------------ N2
    def _on_msg(self, peer, m: dict):
        try:
            getattr(self, "_h_" + m["t"].lstrip("_"))(peer, m)
        except AttributeError:
            self.log("n2_unknown", msg=m.get("t"))
        except Exception as e:                      # never let one bad message kill the thread
            self.log("n2_error", msg=m.get("t"), error=repr(e))

    def _h_ng_setup(self, peer, m):
        with self.lock:
            for c in m["cells"]:
                self.cells[c["cell_id"]] = {**c, "peer": peer, "gnb": m["gnb"], "n3": m["n3"]}
        peer.send({"t": "ng_setup_ok", "net": self.op.net, "name": self.op.name,
                   "descriptor": b64(descriptor_to_bytes(self.op.descriptor())),
                   "upf": list(self.upf.addr),
                   "neighbours": [{"cell_id": c, "channel": v["channel"], "bw": v.get("bw")} for c, v in self.cells.items()]})
        for c, v in self.cells.items():                 # tell every cell about the new neighbours
            if v["peer"] is not peer:
                v["peer"].send({"t": "neighbours", "cells": [{"cell_id": cc, "channel": vv["channel"], "bw": vv.get("bw")}
                                                             for cc, vv in self.cells.items()]})
        self.log("ng_setup", gnb=m["gnb"], cells=[c["cell_id"] for c in m["cells"]])

    def _h_closed(self, peer, m):
        with self.lock:
            gone = [c for c, v in self.cells.items() if v["peer"] is peer]
            for c in gone:
                del self.cells[c]
        if gone:
            self.log("cell_lost", cells=gone)

    def _h_cell_status(self, peer, m):
        with self.lock:
            if m["cell_id"] in self.cells:
                self.cells[m["cell_id"]]["status"] = m["status"]

    def _h_initial_ue(self, peer, m):
        msg1 = unb64(m["nas"])
        cell, gue = m["cell_id"], m["ue"]
        try:
            ip_holder = {}

            def accept_payload(info):
                ip = self.pool.alloc(info["sub"] + "@" + info["net"])
                ip_holder["ip"] = ip
                return {"result": "ok", "ip": ip, "gw": self.pool.gw, "dns": "9.9.9.9",
                        "plan": info["plan"], "net": self.op.net, "roaming": not info["home"]}
            info, msg2, sess = self.auth.accept(msg1, accept_payload)
        except CredentialError as e:
            peer.send({"t": "ue_reject", "ue": gue, "cell_id": cell, "cause": str(e)})
            self.log("attach_reject", cell=cell, cause=str(e))
            return
        key = info["sub"] + "@" + info["net"]
        with self.lock:
            old = self.ues.pop(key, None)
            if old:                                      # re-attach: drop the old context
                self.upf.remove(old.ul_teid)
                if old.cell:
                    old.cell[0].send({"t": "ue_release", "ue": old.cell[2], "cell_id": old.cell[1]})
            ul_teid = secrets.randbits(31) | 1
            keys = {"dl": sess.export_key(b"librecell radio dl").hex(), "ul": sess.export_key(b"librecell radio ul").hex()}
            ctx = UeContext(key, info, ip_holder["ip"], ul_teid, keys, sess)
            ctx.cell = (peer, cell, gue)
            self.ues[key] = ctx
            self.by_cell_ue[(cell, gue)] = ctx
            self.upf.add(Session(key, ctx.ip, ul_teid, info["plan"]))
            self.db.execute("INSERT INTO usage(sub, attaches, last_seen) VALUES(?,1,?) ON CONFLICT(sub) DO UPDATE "
                            "SET attaches=attaches+1, last_seen=excluded.last_seen", (key, time.time()))
            self.db.commit()
        peer.send({"t": "ue_setup", "ue": gue, "cell_id": cell, "nas": b64(msg2), "keys": keys, "ip": ctx.ip,
                   "ul_teid": ul_teid, "upf": list(self.upf.addr), "plan": info["plan"], "sub": key})
        self.log("attach", sub=key, ip=ctx.ip, cell=cell, home=info["home"])

    def _h_ue_setup_done(self, peer, m):
        ctx = self.by_cell_ue.get((m["cell_id"], m["ue"]))
        if ctx:
            self.upf.set_dl(ctx.ul_teid, tuple(m["n3"]), m["dl_teid"])
            ctx.state = "connected"

    def _h_ul_nas(self, peer, m):
        ctx = self.by_cell_ue.get((m["cell_id"], m["ue"]))
        if not ctx:
            return
        try:
            req = json.loads(ctx.nas.decrypt(unb64(m["nas"])))
        except Exception:
            self.log("nas_integrity_fail", sub=ctx.sub)
            return
        if req.get("t") == "detach":
            self._release(ctx, "detach")
        elif req.get("t") == "status":
            s = next((x for x in self.upf.stats() if x["sub"] == ctx.sub), {})
            peer.send({"t": "dl_nas", "ue": m["ue"], "cell_id": m["cell_id"],
                       "nas": b64(ctx.nas.encrypt(json.dumps({"t": "status", **s}).encode()))})

    def _release(self, ctx: UeContext, cause: str):
        with self.lock:
            self.ues.pop(ctx.sub, None)
            for k, v in list(self.by_cell_ue.items()):
                if v is ctx:
                    del self.by_cell_ue[k]
            self.upf.remove(ctx.ul_teid)
            self.pool.release(ctx.sub)
        if ctx.cell:
            ctx.cell[0].send({"t": "ue_release", "ue": ctx.cell[2], "cell_id": ctx.cell[1]})
        self.log("release", sub=ctx.sub, cause=cause)

    def _h_ue_release(self, peer, m):
        ctx = self.by_cell_ue.get((m["cell_id"], m["ue"]))
        if ctx and ctx.cell and ctx.cell[1] == m["cell_id"]:
            self._release(ctx, m.get("cause", "cell"))

    # ------------------------------------------------------------------ mobility
    def _h_ho_required(self, peer, m):
        ctx = self.by_cell_ue.get((m["cell_id"], m["ue"]))
        tgt = self.cells.get(m["target"])
        if not ctx or not tgt:
            peer.send({"t": "ho_cancel", "ue": m["ue"], "cell_id": m["cell_id"]})
            return
        ho_id = secrets.token_hex(4)
        self.pending_ho[ho_id] = {"ctx": ctx, "src": (peer, m["cell_id"], m["ue"]), "target": m["target"]}
        tgt["peer"].send({"t": "ho_request", "ho_id": ho_id, "cell_id": m["target"], "keys": ctx.keys,
                          "ip": ctx.ip, "ul_teid": ctx.ul_teid, "upf": list(self.upf.addr),
                          "plan": ctx.info["plan"], "sub": ctx.sub})
        self.log("ho_required", sub=ctx.sub, src=m["cell_id"], dst=m["target"])

    def _h_ho_request_ack(self, peer, m):
        ho = self.pending_ho.get(m["ho_id"])
        if not ho:
            return
        sp, sc, su = ho["src"]
        ho["target_ue"] = m["ue"]
        sp.send({"t": "ho_command", "ue": su, "cell_id": sc, "target": ho["target"], "rnti": m["rnti"],
                 "channel": m["channel"]})

    def _h_path_switch(self, peer, m):
        ho = self.pending_ho.pop(m["ho_id"], None)
        if not ho:
            return
        ctx = ho["ctx"]
        sp, sc, su = ho["src"]
        self.upf.set_dl(ctx.ul_teid, tuple(m["n3"]), m["dl_teid"])     # DL now goes to target
        with self.lock:
            self.by_cell_ue.pop((sc, su), None)
            ctx.cell = (peer, ho["target"], m["ue"])
            self.by_cell_ue[(ho["target"], m["ue"])] = ctx
            ctx.handovers += 1
        sp.send({"t": "ue_release", "ue": su, "cell_id": sc, "cause": "handover"})    # source drops (after DAPS)
        self.log("handover", sub=ctx.sub, src=sc, dst=ho["target"])

    # ------------------------------------------------------------------ API for the WebUI
    def snapshot(self) -> dict:
        self._account()
        stats = {s["sub"]: s for s in self.upf.stats()}
        return {
            "net": self.op.net, "name": self.op.name,
            "cells": [{"cell_id": c, "channel": v["channel"], "bw": v.get("bw"), "gnb": v["gnb"],
                       "status": v.get("status", {})} for c, v in self.cells.items()],
            "ues": [{"sub": k, "ip": c.ip, "state": c.state, "cell": c.cell[1] if c.cell else None,
                     "home": c.info["home"], "plan": c.info["plan"], "handovers": c.handovers,
                     "since": c.since, **{x: stats.get(k, {}).get(x) for x in ("ul_bytes", "dl_bytes", "dropped")}}
                    for k, c in self.ues.items()],
            "events": self.events[-60:],
            "partners": self.op.partners,
            "voice": self.voice.status() if getattr(self, "voice", None) else None,
        }

    def subscribers(self) -> list[dict]:
        rows = {r[0]: r for r in self.db.execute("SELECT sub, ul, dl, attaches, last_seen FROM usage")}
        out = []
        for sub, r in self.op.issued.items():
            u = rows.get(sub + "@" + self.op.net)
            out.append({"sub": sub, "label": r.get("label", ""), "plan": r.get("plan", {}), "exp": r["exp"],
                        "revoked": sub in self.op.revoked, "online": (sub + "@" + self.op.net) in self.ues,
                        "ul": u[1] if u else 0, "dl": u[2] if u else 0, "attaches": u[3] if u else 0})
        return out

    def revoke(self, sub: str):
        self.op.revoke(sub)
        ctx = self.ues.get(sub + "@" + self.op.net)
        if ctx:
            self._release(ctx, "revoked")

    def close(self):
        if getattr(self, "voice", None):
            self.voice.close()
        self.server.close()
        self.upf.close()
