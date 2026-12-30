"""WebUI + management API (stdlib only).

GET  /                      dashboard
GET  /api/status            full status (sim or core-only)
GET  /api/stream            Server-Sent Events, status every 0.5 s
GET  /api/subscribers       issued credentials + usage
POST /api/subscribers       {"request": {...device request...}, "days", "dl_mbps", "ul_mbps", "quota_gb", "roam": []}
                            or {"provision": "label"}  -> new SoftSIM file (contains the device private key)
POST /api/revoke            {"sub": "..."}
GET  /api/descriptor        this network's signed descriptor
POST /api/partners          {"descriptor": {...}}   trust a roaming partner
POST /api/control           sim controls: interferer / ue / sim
POST /afc                   WInnForum AFC request -> local MockAFC (testing)
GET  /api/voice             softswitch: registrations, calls, CDR, SMS, interconnects, routes, numbers
POST /api/voice/interconnect      {"kind": "sip"|"ss7", "cfg": {...}}   add / replace a SIP trunk or SS7 link
POST /api/voice/interconnect/del  {"name": ...}
POST /api/voice/route             {"prefix": "+49", "target": "sip:itsp" | "ss7:stp1"}
POST /api/voice/route/del         {"prefix", "target"}
POST /api/voice/settings          {"country_code", "number_prefix", "number_len", "imsi_prefix", "our_gt", "smsc"}
POST /api/voice/number            {"sub": "...", "msisdn": "+..."}

Every /api call needs the admin token: header ``X-Token`` or ``?token=``.
"""
from __future__ import annotations

import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from ..identity.credential import SoftSIM, CredentialError

STATIC = os.path.join(os.path.dirname(__file__), "static")


class App:
    def __init__(self, core, sim=None, token: str | None = None):
        self.core, self.sim = core, sim
        self.token = token or secrets.token_urlsafe(16)

    def status(self) -> dict:
        if self.sim:
            return self.sim.status()
        from ..phy.amc import peak_table
        return {"core": self.core.snapshot(), "gnbs": [], "ues": [], "nodes": {}, "interferers": [],
                "peak": peak_table([320])}

    def voice(self, path: str, req: dict) -> dict:
        sw = getattr(self.core, "voice", None)
        if not sw:
            raise ValueError("voice switch not running")
        if path == "interconnect":
            sw.add_interconnect(req["kind"], req["cfg"])
        elif path == "interconnect/del":
            sw.remove_interconnect(req["name"])
        elif path == "route":
            if not str(req.get("target", "")).startswith(("sip:", "ss7:", "local")):
                raise ValueError("target must be sip:<name>, ss7:<name> or local")
            sw.add_route(req["prefix"], req["target"])
        elif path == "route/del":
            sw.del_route(req["prefix"], req["target"])
        elif path == "settings":
            sw.set_settings(**req)
        elif path == "number":
            sw.set_number(req["sub"], req["msisdn"])
        else:
            raise ValueError("unknown voice action")
        return sw.status()

    def control(self, req: dict) -> dict:
        sim = self.sim
        if not sim:
            raise ValueError("no simulation attached")
        a = req.get("action")
        with sim.lock:
            if a == "interferer":
                it = sim.medium.interferers[int(req["i"])]
                for k in ("enabled", "power_dbm", "duty"):
                    if k in req:
                        setattr(it, k, req[k] if k == "enabled" else float(req[k]))
            elif a == "add_interferer":
                sim.add_interferer(int(req["channel"]), [int(x) for x in req["subbands"]],
                                   float(req.get("power_dbm", -55)), float(req.get("duty", 0.5)))
            elif a == "ue":
                n = sim.medium.nodes[req["name"]]
                for k in ("x", "y", "vx", "vy"):
                    if k in req:
                        setattr(n, k, float(req[k]))
                if "dl_mbps" in req:
                    u = next(x for x in sim.ues if x.name == req["name"])
                    u.app.set_dl(u, float(req["dl_mbps"]))
            elif a == "add_ue":
                sim.add_ue(req["name"], float(req.get("x", 20)), float(req.get("y", 0)),
                           credential=req.get("credential", True))
            elif a in ("dial", "hangup", "answer", "sms"):
                u = sim.ue(req["name"])
                ph = u.app.phone
                if a == "dial":
                    if not ph.dial(u, req["number"]):
                        raise ValueError("phone busy or not registered")
                elif a == "hangup":
                    ph.hangup(u)
                elif a == "answer":
                    ph.answer(u)
                elif not ph.send_sms(u, req["number"], req.get("text", "")):
                    raise ValueError("phone not registered")
            elif a == "pause":
                sim.running = False
            elif a == "resume":
                if not sim.running:
                    sim.start_thread()
            elif a == "speed":
                sim.speed = float(req["speed"])
            else:
                raise ValueError(f"unknown action {a}")
        return {"ok": True}


def make_handler(app: App):
    class H(BaseHTTPRequestHandler):
        server_version = "LibreCell"

        def log_message(self, *a):
            pass

        def _send(self, code: int, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)

        def _auth(self, q) -> bool:
            tok = self.headers.get("X-Token") or (q.get("token") or [""])[0]
            if not secrets.compare_digest(tok, app.token):
                self._send(401, {"error": "token required"})
                return False
            return True

        def _body(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 1 << 20:
                raise ValueError("body too large")
            return json.loads(self.rfile.read(n) or b"{}")

        def do_GET(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            if u.path in ("/", "/index.html"):
                with open(os.path.join(STATIC, "index.html"), "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            if not u.path.startswith("/api/") or not self._auth(q):
                return None if u.path.startswith("/api/") else self._send(404, {"error": "not found"})
            if u.path == "/api/status":
                return self._send(200, app.status())
            if u.path == "/api/subscribers":
                return self._send(200, app.core.subscribers())
            if u.path == "/api/voice":
                sw = getattr(app.core, "voice", None)
                return self._send(200, sw.status() if sw else {})
            if u.path == "/api/descriptor":
                return self._send(200, app.core.op.descriptor())
            if u.path == "/api/stream":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                try:
                    while True:
                        self.wfile.write(b"data: " + json.dumps(app.status(), default=str).encode() + b"\n\n")
                        self.wfile.flush()
                        time.sleep(0.5)
                except (BrokenPipeError, ConnectionResetError):
                    return None
            return self._send(404, {"error": "not found"})

        def do_POST(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            try:
                if u.path == "/afc":
                    if not app.sim:
                        return self._send(404, {"error": "no AFC"})
                    return self._send(200, app.sim.afc.handle(self._body()))
                if not self._auth(q):
                    return None
                req = self._body()
                if u.path == "/api/subscribers":
                    return self._send(200, self._issue(req))
                if u.path == "/api/revoke":
                    app.core.revoke(req["sub"])
                    return self._send(200, {"ok": True})
                if u.path == "/api/partners":
                    app.core.op.trust(req["descriptor"])
                    return self._send(200, app.core.op.partners)
                if u.path == "/api/control":
                    return self._send(200, app.control(req))
                if u.path.startswith("/api/voice/"):
                    return self._send(200, app.voice(u.path[len("/api/voice/"):], req))
                return self._send(404, {"error": "not found"})
            except (ValueError, KeyError, CredentialError, StopIteration, IndexError, OSError, TypeError) as e:
                return self._send(400, {"error": str(e)})

        def _issue(self, req):
            op = app.core.op
            plan = {k: float(req[k]) for k in ("dl_mbps", "ul_mbps", "quota_gb") if req.get(k)}
            days = float(req.get("days") or 365)
            roam = req.get("roam") or []
            if "provision" in req:
                w = SoftSIM.create(req["provision"] or "device")
                w.add(op.issue(w.device_pub, days=days, plan=plan, roam=roam, label=w.label))
                w.learn_network(op.descriptor())
                return {"softsim": w.to_dict(), "warning": "contains the device private key - deliver it securely"}
            r = req["request"]
            return {"credential": op.issue(r["key"], days=days, plan=plan, roam=roam, label=r.get("label", ""))}

    return H


def serve(app: App, host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer((host, port), make_handler(app))
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True, name="webui").start()
    return httpd
