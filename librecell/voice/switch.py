"""LibreCell softswitch: voice calls and SMS for subscribers, with operator-
configurable interconnects.

* Subscribers get a phone number (MSISDN) on first registration. Their SIP
  signalling and RTP travel inside the authenticated LibreCell data bearer to
  the gateway address (10.45.0.1:5060). The bearer is already bound to the
  device key by the Noise attach, so no SIP password is needed and a UE cannot
  spoof another subscriber.
* Calls are bridged by a B2BUA with an RTP relay (PCMA/PCMU transcoding).
* Interconnects, added at runtime by the operator:
    - ``sip``  SIP trunk (ITSP, Asterisk/FreeSWITCH/Kamailio, another LibreCell
      core): digest REGISTER, INVITE in/out, MESSAGE for SMS, IP allowlist.
    - ``ss7``  SIGTRAN link (M3UA over SCTP/TCP): ISUP for calls (media through a
      media gateway, one RTP port per CIC), MAP over SCCP/TCAP for SMS (MO/MT-
      ForwardSM, and SRI-for-SM answered for our own number range).
* Routing: longest-prefix match over operator routes, after own subscribers.
* SMS store-and-forward when the subscriber is offline. CDRs in SQLite.
"""
from __future__ import annotations

import json
import secrets
import socket
import threading
import time

from ..core import ip as ipmod
from . import sip, sms
from .media import PT_PCMA, PT_PCMU, BearerMedia, UdpMedia
from .ss7 import isup, m3ua, sccp
from .ss7 import map as mapmod

SIP_PORT = 5060
RTP_RANGE = (20000, 29998)


def norm_number(num: str, cc: str) -> str:
    """Dialled string -> E.164 with '+' (national '0' prefix and '00' handled)."""
    n = "".join(c for c in num if c.isdigit() or c == "+")
    if n.startswith("+"):
        return n
    if n.startswith("00"):
        return "+" + n[2:]
    if n.startswith("0"):
        return "+" + cc + n[1:]
    return "+" + n if len(n) > 8 else n


# ============================================================================ legs
class Leg:
    kind = "leg"

    def __init__(self, sw: "Switch", number: str):
        self.sw, self.number = sw, number
        self.call: Call | None = None
        self.media = None
        self.state = "init"          # init | early | confirmed | ended

    # called by Call
    def ringing(self, code: int = 180): ...
    def answer(self): ...
    def fail(self, status: int): ...
    def hangup(self, cause: int = 16): ...

    def describe(self) -> str:
        return f"{self.kind}:{self.number}"


class SipLeg(Leg):
    kind = "sip"

    def __init__(self, sw, number, transport, dst: tuple, domain: str, media, trunk: dict | None = None,
                 uas_invite: sip.Msg | None = None):
        super().__init__(sw, number)
        self.tp, self.dst, self.domain, self.media, self.trunk = transport, dst, domain, media, trunk
        self.kind = "trunk" if trunk else "ue"
        self.invite = uas_invite
        self.call_id = uas_invite.call_id if uas_invite else secrets.token_hex(12) + "@librecell"
        self.local_tag = sip.new_tag()
        self.remote_tag = sip.tag_of(uas_invite.get("from")) if uas_invite else ""
        self.local_uri = self.remote_uri = ""
        self.remote_target = sip.uri_of(uas_invite.get("contact")) if uas_invite and uas_invite.get("contact") else ""
        self.cseq = 1
        self.auth_tried = False
        self.last_invite: sip.Msg | None = None
        self.last_resp: sip.Msg | None = None     # UAS: retransmitted on INVITE repeats / until ACK
        self.acked = True
        self.resp_tx = 0
        self.resp_at = 0.0
        self.codec = PT_PCMA
        if uas_invite:
            self.local_uri, self.remote_uri = uas_invite.get("to"), uas_invite.get("from")
            self._take_sdp(uas_invite.body)

    # ------------------------------------------------------------- helpers
    def _take_sdp(self, body: bytes):
        if not body:
            return
        d = sip.sdp_parse(body)
        if d["port"]:
            if isinstance(self.media, BearerMedia):
                self.media.remote = (self.media.ue_ip, d["port"])
            else:
                self.media.remote = (d["ip"], d["port"])
        for c in d["codecs"]:
            if c in (PT_PCMA, PT_PCMU):
                self.codec = self.media.pt = c
                break

    def _sdp(self) -> bytes:
        return sip.sdp_offer(self.media.ip, self.media.port, (self.codec, PT_PCMU if self.codec == PT_PCMA else PT_PCMA))

    def _contact(self) -> str:
        user = self.sw.trunk_user(self.trunk) if self.trunk else "switch"
        return f"<sip:{user}@{self.tp.public_ip}:{self.tp.addr[1]}>"

    def _req(self, method: str, body: bytes = b"", cseq: int | None = None) -> sip.Msg:
        uri = self.remote_target or (sip.uri_of(self.remote_uri) if self.remote_uri else "")
        m = sip.Msg(method=method, uri=uri)
        m.headers = [["Via", self.tp.via(sip.new_branch())], ["Max-Forwards", "70"],
                     ["From", self._from_hdr()], ["To", self._to_hdr()], ["Call-ID", self.call_id],
                     ["CSeq", f"{cseq or self.cseq} {method}"], ["Contact", self._contact()],
                     ["User-Agent", "LibreCell"]]
        if body:
            m.headers.append(["Content-Type", "application/sdp" if body.startswith(b"v=0") else "text/plain"])
        m.body = body
        return m

    def _from_hdr(self):
        h = self.local_uri if self.invite else self.local_uri
        if "tag=" not in h:
            h += f";tag={self.local_tag}"
        return h

    def _to_hdr(self):
        h = self.remote_uri
        if self.remote_tag and "tag=" not in h:
            h += f";tag={self.remote_tag}"
        return h

    # ------------------------------------------------------------- UAC
    def start(self, caller: str):
        """Outgoing INVITE (this leg is the B side)."""
        callee = self.number
        if self.trunk:
            callee = self.sw.format_out(self.trunk, callee)
            caller = self.sw.format_out(self.trunk, caller)
            self.remote_target = f"sip:{callee}@{self.domain}"
            self.remote_uri = f"<sip:{callee}@{self.domain}>"
            self.local_uri = f"<sip:{caller}@{self.trunk.get('from_domain') or self.domain}>"
        else:
            reg = self.sw.registrations.get(self.number)
            self.remote_target = f"sip:{callee}@{reg['ip']}:{reg['port']}"
            self.remote_uri = f"<sip:{callee}@{self.domain}>"
            self.local_uri = f"<sip:{caller}@{self.domain}>"
        self.state = "early"
        self._send_invite()

    def _send_invite(self, auth: str | None = None, auth_hdr: str = "Authorization"):
        m = self._req("INVITE", self._sdp())
        if self.trunk and self.trunk.get("username"):
            m.headers.append(["P-Asserted-Identity", self.local_uri])
        if auth:
            m.headers.append([auth_hdr, auth])
        self.last_invite = m
        self.tp.request(m, self.dst)

    def on_response(self, r: sip.Msg):
        n, method = r.cseq
        if method == "INVITE":
            if r.status < 200:
                if r.status in (180, 183) and self.call:
                    self.call.on_progress(self, r.status)
                return
            if r.status < 300:
                self.remote_tag = sip.tag_of(r.get("to"))
                if r.get("contact"):
                    self.remote_target = sip.uri_of(r.get("contact"))
                self._take_sdp(r.body)
                ack = self._req("ACK", cseq=n)
                self.tp.send(ack, self.dst)
                if self.state == "early":
                    self.state = "confirmed"
                    if self.call:
                        self.call.on_answer(self)
                elif self.state == "ended":          # answered after we cancelled: hang up
                    self.cseq += 1
                    self.tp.request(self._req("BYE"), self.dst)
                return
            # non-2xx final: ACK on the same branch
            ack = sip.Msg(method="ACK", uri=self.last_invite.uri if self.last_invite else self.remote_target)
            ack.headers = [["Via", self.last_invite.get("via") if self.last_invite else self.tp.via(sip.new_branch())],
                           ["Max-Forwards", "70"], ["From", self._from_hdr()], ["To", r.get("to")],
                           ["Call-ID", self.call_id], ["CSeq", f"{n} ACK"]]
            self.tp.send(ack, self.dst)
            if r.status in (401, 407) and self.trunk and self.trunk.get("username") and not self.auth_tried:
                self.auth_tried = True
                hdr = "www-authenticate" if r.status == 401 else "proxy-authenticate"
                chal = sip.parse_challenge(r.get(hdr))
                self.cseq += 1
                cred = sip.digest(chal, "INVITE", self.remote_target, self.trunk["username"], self.trunk.get("password", ""))
                self._send_invite(cred, "Authorization" if r.status == 401 else "Proxy-Authorization")
                return
            if self.state != "ended":
                self.state = "ended"
                if self.call:
                    self.call.on_fail(self, r.status)

    # ------------------------------------------------------------- UAS
    def ringing(self, code: int = 180):
        if self.invite and self.state in ("init", "early"):
            self.state = "early"
            body = self._sdp() if code == 183 else b""
            self.last_resp = sip.response(self.invite, code, to_tag=self.local_tag, body=body)
            self.tp.send(self.last_resp, self.dst)

    def answer(self):
        if self.invite and self.state in ("init", "early"):
            self.state = "confirmed"
            self.last_resp = sip.response(self.invite, 200, to_tag=self.local_tag, body=self._sdp(),
                                          extra=[["Contact", self._contact()]])
            self.acked, self.resp_tx, self.resp_at = False, 1, time.time()
            self.tp.send(self.last_resp, self.dst)

    def fail(self, status: int):
        if self.invite and self.state in ("init", "early"):
            self.state = "ended"
            self.tp.send(sip.response(self.invite, status, to_tag=self.local_tag), self.dst)

    def hangup(self, cause: int = 16):
        if self.state == "confirmed":
            self.state = "ended"
            self.cseq += 1
            bye = self._req("BYE")
            bye.headers.append(["Reason", f"Q.850;cause={cause}"])
            self.tp.request(bye, self.dst)
        elif self.state in ("init", "early"):
            if self.invite:                                  # UAS: reject
                self.fail(isup.ISUP_TO_SIP.get(cause, 487) if cause != 16 else 487)
            elif self.last_invite:                           # UAC: CANCEL
                c = sip.Msg(method="CANCEL", uri=self.last_invite.uri)
                c.headers = [["Via", self.last_invite.get("via")], ["Max-Forwards", "70"],
                             ["From", self._from_hdr()], ["To", self._to_hdr()], ["Call-ID", self.call_id],
                             ["CSeq", f"{self.cseq} CANCEL"]]
                self.tp.request(c, self.dst)
            self.state = "ended"
        if self.media and hasattr(self.media, "close"):
            self.media.close()

    def on_request(self, m: sip.Msg):
        """In-dialog request (BYE, CANCEL, ACK, re-INVITE, OPTIONS, INFO)."""
        if m.method == "ACK":
            self.acked = True
            return
        if m.method == "INVITE" and not sip.tag_of(m.get("to")) and self.invite and m.cseq == self.invite.cseq:
            if self.last_resp:                               # retransmitted initial INVITE
                self.tp.send(self.last_resp, self.dst)
            return
        if m.method == "BYE":
            self.tp.send(sip.response(m, 200), self.dst)
            was = self.state
            self.state = "ended"
            cause = 16
            if "cause=" in m.get("reason"):
                try:
                    cause = int(m.get("reason").split("cause=")[1].split(";")[0])
                except ValueError:
                    pass
            if self.call and was != "ended":
                self.call.on_hangup(self, cause)
        elif m.method == "CANCEL":
            self.tp.send(sip.response(m, 200), self.dst)
            if self.invite and self.state in ("init", "early"):
                self.tp.send(sip.response(self.invite, 487, to_tag=self.local_tag), self.dst)
                self.state = "ended"
                if self.call:
                    self.call.on_hangup(self, 16)
        elif m.method == "INVITE":                           # re-INVITE (hold / media change)
            self._take_sdp(m.body)
            self.tp.send(sip.response(m, 200, to_tag=self.local_tag, body=self._sdp(),
                                      extra=[["Contact", self._contact()]]), self.dst)
        else:
            self.tp.send(sip.response(m, 200), self.dst)


class IsupLeg(Leg):
    kind = "ss7"

    def __init__(self, sw, number, link: "Ss7Link", cic: int, incoming: bool):
        super().__init__(sw, number)
        self.link, self.cic, self.incoming = link, cic, incoming
        base = link.cfg.get("local_media_base")             # fixed RTP port per CIC (TDM-less SIGTRAN / MGW pairing)
        self.media = UdpMedia(sw.media_bind, public_ip=sw.public_ip, port=int(base) + 2 * cic if base else None)
        self.media.remote = link.mgw_addr(cic)
        self.media.latch = False
        self.media.pt = PT_PCMA

    def start(self, caller: str):
        self.state = "early"
        self.link.send_isup(self.cic, isup.iam(self.cic, self.number, caller))

    def on_isup(self, d: dict):
        t = d["type"]
        if t in (isup.ACM, isup.CPG) and self.call:
            self.call.on_progress(self, 180)
        elif t in (isup.ANM, isup.CON):
            if self.state == "early":
                self.state = "confirmed"
                if self.call:
                    self.call.on_answer(self)
        elif t == isup.REL:
            self.link.send_isup(self.cic, isup.rlc(self.cic))
            self.link.free(self.cic)
            was = self.state
            self.state = "ended"
            self.media.close()
            if self.call and was != "ended":
                if was == "early" and not self.incoming:
                    self.call.on_fail(self, isup.ISUP_TO_SIP.get(d.get("cause", 16), 480))
                else:
                    self.call.on_hangup(self, d.get("cause", 16))
        elif t == isup.RLC:
            self.link.free(self.cic)

    def ringing(self, code: int = 180):
        if self.incoming and self.state in ("init", "early"):
            self.state = "early"
            self.link.send_isup(self.cic, isup.acm(self.cic))

    def answer(self):
        if self.incoming and self.state in ("init", "early"):
            self.state = "confirmed"
            self.link.send_isup(self.cic, isup.anm(self.cic))

    def fail(self, status: int):
        self.hangup(isup.SIP_TO_ISUP.get(status, 31))

    def hangup(self, cause: int = 16):
        if self.state != "ended":
            self.state = "ended"
            self.link.send_isup(self.cic, isup.rel(self.cic, cause))
            self.media.close()

    def describe(self):
        return f"ss7:{self.link.name}/cic{self.cic}:{self.number}"


# ============================================================================ call
class Call:
    def __init__(self, sw: "Switch", a: Leg, caller: str, callee: str):
        self.sw, self.a, self.b = sw, a, None
        self.id = secrets.token_hex(4)
        self.caller, self.callee = caller, callee
        self.t_start, self.t_answer, self.t_end = time.time(), None, None
        self.route = ""
        self.cause = None
        a.call = self

    def connect(self, b: Leg, route: str):
        self.b, self.route = b, route
        b.call = self
        if hasattr(b, "start"):
            b.start(self.caller)

    def on_progress(self, leg, code):
        if leg is self.b:
            self.a.ringing(code)

    def on_answer(self, leg):
        if leg is self.b:
            self.t_answer = time.time()
            self.a.media.on_rtp = lambda ep, pkt: self.b.media.send(pkt)
            self.b.media.on_rtp = lambda ep, pkt: self.a.media.send(pkt)
            self.a.answer()
            self.sw.log("call_answered", call=self.id, a=self.a.describe(), b=self.b.describe())

    def on_fail(self, leg, status):
        if leg is self.b:
            self.a.fail(status)
            self.finish(f"sip {status}")

    def on_hangup(self, leg, cause=16):
        other = self.b if leg is self.a else self.a
        if other:
            other.hangup(cause)
        self.finish(f"q850 {cause}")

    def finish(self, cause):
        if self.t_end:
            return
        self.t_end, self.cause = time.time(), cause
        self.sw.end_call(self)

    def status(self) -> dict:
        def m(leg):
            return {"rx": getattr(leg.media, "rx", 0), "tx": getattr(leg.media, "tx", 0)} if leg and leg.media else {}
        return {"id": self.id, "from": self.caller, "to": self.callee, "route": self.route,
                "a": self.a.describe(), "b": self.b.describe() if self.b else None,
                "state": "talking" if self.t_answer else "setup",
                "duration": round(time.time() - self.t_answer, 1) if self.t_answer else 0,
                "media_a": m(self.a), "media_b": m(self.b)}


# ============================================================================ transports
class BearerSip:
    """SIP towards UEs, carried inside their bearer via the UPF (no retransmission:
    the radio link has HARQ, and the simulator runs far slower than real time)."""

    def __init__(self, upf, gw: str):
        self.upf, self.public_ip, self.addr = upf, gw, (gw, SIP_PORT)

    def via(self, branch: str) -> str:
        return f"SIP/2.0/UDP {self.public_ip}:{SIP_PORT};branch={branch}"

    def send(self, m: sip.Msg, dst: tuple):
        self.upf.downlink(ipmod.udp(self.public_ip, dst[0], SIP_PORT, dst[1], m.encode(), tos=0x60))

    request = send


class Ss7Link:
    def __init__(self, sw: "Switch", cfg: dict):
        self.sw, self.cfg, self.name = sw, cfg, cfg["name"]
        self.cic_base = int(cfg.get("cic_base", 1))
        self.cic_count = int(cfg.get("cic_count", 30))
        self.busy: set[int] = set()
        self.legs: dict[int, IsupLeg] = {}
        self.tcap: dict[bytes, dict] = {}            # our otid -> pending
        self.our_gt = cfg.get("our_gt") or sw.settings.get("our_gt", "")
        self.smsc_gt = cfg.get("smsc_gt", "")
        self.m3ua = m3ua.M3uaLink(self.name, cfg.get("host", "127.0.0.1"), int(cfg.get("port", 2905)),
                                  cfg.get("mode", "client"), cfg.get("transport", "sctp"),
                                  cfg.get("local_pc", 1), cfg.get("remote_pc", 2), int(cfg.get("ni", 2)),
                                  cfg.get("routing_context"), on_data=self.on_data,
                                  on_state=lambda l, s: sw.log("ss7_link", link=self.name, state=s),
                                  bind=cfg.get("bind", "0.0.0.0"))

    def mgw_addr(self, cic: int) -> tuple:
        return (self.cfg.get("mgw_host", "127.0.0.1"), int(self.cfg.get("mgw_port_base", 40000)) + 2 * cic)

    def alloc(self) -> int | None:
        # odd/even split avoids glare with the peer (we take even CICs as "client")
        par = 0 if self.cfg.get("mode", "client") == "client" else 1
        for c in range(self.cic_base, self.cic_base + self.cic_count):
            if c not in self.busy and c % 2 == par:
                self.busy.add(c)
                return c
        for c in range(self.cic_base, self.cic_base + self.cic_count):
            if c not in self.busy:
                self.busy.add(c)
                return c
        return None

    def free(self, cic: int):
        self.busy.discard(cic)
        self.legs.pop(cic, None)

    def send_isup(self, cic: int, data: bytes):
        self.m3ua.send(m3ua.SI_ISUP, data, sls=cic)

    def send_sccp(self, called_gt: str, called_ssn: int, data: bytes, calling_ssn: int = sccp.SSN_MSC):
        u = sccp.udt(sccp.address(called_gt, called_ssn), sccp.address(self.our_gt, calling_ssn), data)
        self.m3ua.send(m3ua.SI_SCCP, u, sls=secrets.randbelow(16))

    def on_data(self, si, opc, dpc, sls, data):
        try:
            if si == m3ua.SI_ISUP:
                self.sw.on_isup(self, isup.decode(data))
            elif si == m3ua.SI_SCCP:
                p = sccp.parse(data)
                if p:
                    self.sw.on_tcap(self, p)
        except Exception as e:                       # noqa: BLE001
            self.sw.log("ss7_error", link=self.name, error=repr(e))

    def status(self):
        return {**self.m3ua.status(), "cics_busy": len(self.busy), "cics": self.cic_count,
                "our_gt": self.our_gt, "smsc_gt": self.smsc_gt}

    def close(self):
        self.m3ua.close()


# ============================================================================ switch
class Switch:
    DEFAULTS = {"country_code": "90", "number_prefix": "+99910", "number_len": 12, "imsi_prefix": "00101",
                "our_gt": "", "smsc": "+99910000000"}

    def __init__(self, core, sip_bind=("0.0.0.0", 5070), public_ip: str | None = None, media_bind: str = "0.0.0.0"):
        self.core, self.upf, self.gw = core, core.upf, core.pool.gw
        self.db, self.dblock = core.db, core.lock
        self.lock = threading.RLock()
        self.media_bind = media_bind
        self.public_ip = public_ip or (sip_bind[0] if sip_bind[0] not in ("0.0.0.0", "") else "127.0.0.1")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS numbers(sub TEXT PRIMARY KEY, msisdn TEXT UNIQUE);
            CREATE TABLE IF NOT EXISTS interconnects(name TEXT PRIMARY KEY, kind TEXT, cfg TEXT);
            CREATE TABLE IF NOT EXISTS routes(prefix TEXT, target TEXT, PRIMARY KEY(prefix, target));
            CREATE TABLE IF NOT EXISTS voice_settings(k TEXT PRIMARY KEY, v TEXT);
            CREATE TABLE IF NOT EXISTS sms_queue(id INTEGER PRIMARY KEY, dst TEXT, src TEXT, text TEXT, ts REAL);
            CREATE TABLE IF NOT EXISTS cdr(id TEXT, ts REAL, caller TEXT, callee TEXT, route TEXT,
                                           answered REAL, ended REAL, cause TEXT);
            CREATE TABLE IF NOT EXISTS sms_log(ts REAL, src TEXT, dst TEXT, route TEXT, status TEXT, text TEXT);""")
        self.settings = dict(self.DEFAULTS)
        self.settings.update({k: json.loads(v) for k, v in self.db.execute("SELECT k, v FROM voice_settings")})
        self.registrations: dict[str, dict] = {}     # msisdn -> {ip, port, sub, ts}
        self.legs_by_cid: dict[tuple, SipLeg] = {}   # (side, call-id) -> leg
        self.calls: dict[str, Call] = {}
        self.bearer_ports: dict[int, BearerMedia] = {}
        self.next_port = RTP_RANGE[0]
        self.trunks: dict[str, dict] = {}
        self.trunk_reg: dict[str, dict] = {}
        self.links: dict[str, Ss7Link] = {}
        self.reasm = sms.Reassembly()
        self.events: list[dict] = []
        self.bearer = BearerSip(self.upf, self.gw)
        self.sip = sip.UdpTransport(sip_bind, self.on_trunk_msg, public_ip=self.public_ip)
        self.upf.local_handler = self.on_bearer_packet
        for name, kind, cfg in self.db.execute("SELECT name, kind, cfg FROM interconnects").fetchall():
            try:
                self._start_interconnect(kind, json.loads(cfg))
            except Exception as e:                    # noqa: BLE001
                self.log("interconnect_error", name=name, error=repr(e))
        self.running = True
        threading.Thread(target=self._housekeeping, daemon=True, name="switch-hk").start()

    # ------------------------------------------------------------------ util
    def log(self, kind, **kw):
        e = {"ts": time.time(), "kind": kind, **kw}
        self.events = (self.events + [e])[-300:]

    def _db(self, q, args=()):
        with self.dblock:
            cur = self.db.execute(q, args)
            self.db.commit()
            return cur

    def set_settings(self, **kw):
        for k, v in kw.items():
            if k in self.DEFAULTS:
                self.settings[k] = type(self.DEFAULTS[k])(v)
                self._db("INSERT OR REPLACE INTO voice_settings VALUES(?,?)", (k, json.dumps(self.settings[k])))

    # ------------------------------------------------------------------ numbering
    def number_of(self, sub: str) -> str:
        r = self._db("SELECT msisdn FROM numbers WHERE sub=?", (sub,)).fetchone()
        if r:
            return r[0]
        pre, ln = self.settings["number_prefix"], int(self.settings["number_len"])
        used = {x[0] for x in self._db("SELECT msisdn FROM numbers")}
        width = max(1, ln - len(pre.lstrip("+")))
        for i in range(1, 10 ** width):
            n = pre + str(i).zfill(width)
            if n not in used:
                self._db("INSERT INTO numbers VALUES(?,?)", (sub, n))
                return n
        raise RuntimeError("number range exhausted")

    def set_number(self, sub: str, msisdn: str):
        self._db("INSERT OR REPLACE INTO numbers VALUES(?,?)", (sub, msisdn))

    def sub_of_number(self, msisdn: str) -> str | None:
        r = self._db("SELECT sub FROM numbers WHERE msisdn=?", (msisdn,)).fetchone()
        return r[0] if r else None

    def imsi_of(self, msisdn: str) -> str:
        digits = msisdn.lstrip("+")
        p = self.settings["imsi_prefix"]
        return p + digits[-(15 - len(p)):].zfill(15 - len(p))

    def number_of_imsi(self, imsi: str) -> str | None:
        for (n,) in self._db("SELECT msisdn FROM numbers"):
            if self.imsi_of(n) == imsi:
                return n
        return None

    # ------------------------------------------------------------------ routing
    def add_route(self, prefix: str, target: str):
        self._db("INSERT OR REPLACE INTO routes VALUES(?,?)", (prefix, target))

    def del_route(self, prefix: str, target: str):
        self._db("DELETE FROM routes WHERE prefix=? AND target=?", (prefix, target))

    def routes(self) -> list[dict]:
        return [{"prefix": p, "target": t} for p, t in self._db("SELECT prefix, target FROM routes ORDER BY length(prefix) DESC")]

    def route(self, number: str) -> list[str]:
        if self.sub_of_number(number):
            return ["local"]
        out = []
        for r in self.routes():
            if number.startswith(r["prefix"]) or number.lstrip("+").startswith(r["prefix"].lstrip("+")):
                out.append(r["target"])
        return out

    # ------------------------------------------------------------------ interconnects
    def add_interconnect(self, kind: str, cfg: dict):
        if kind not in ("sip", "ss7") or not cfg.get("name"):
            raise ValueError("kind must be sip or ss7, name required")
        self.remove_interconnect(cfg["name"], persist=False)
        self._start_interconnect(kind, cfg)
        self._db("INSERT OR REPLACE INTO interconnects VALUES(?,?,?)", (cfg["name"], kind, json.dumps(cfg)))
        self.log("interconnect_added", name=cfg["name"], type=kind)

    def remove_interconnect(self, name: str, persist: bool = True):
        self.trunks.pop(name, None)
        self.trunk_reg.pop(name, None)
        l = self.links.pop(name, None)
        if l:
            l.close()
        if persist:
            self._db("DELETE FROM interconnects WHERE name=?", (name,))

    def _start_interconnect(self, kind: str, cfg: dict):
        if kind == "sip":
            t = dict(cfg)
            t["port"] = int(t.get("port", 5060))
            t["addr"] = (socket.gethostbyname(t["host"]), t["port"])
            t["allow"] = set(t.get("allow") or []) | {t["addr"][0]}
            self.trunks[t["name"]] = t
            if t.get("register") and t.get("username"):
                self.trunk_reg[t["name"]] = {"state": "registering", "next": 0, "cseq": 0, "call_id":
                                             secrets.token_hex(10), "expires": int(t.get("expires", 300)), "tried": 0}
        else:
            self.links[cfg["name"]] = Ss7Link(self, cfg)

    def trunk_user(self, t: dict) -> str:
        return t.get("username") or "librecell"

    def format_out(self, t: dict, number: str) -> str:
        n = number
        if t.get("number_format") == "national" and n.startswith("+" + self.settings["country_code"]):
            n = "0" + n[1 + len(self.settings["country_code"]):]
        elif t.get("strip_plus", True):
            n = n.lstrip("+")
        return t.get("tech_prefix", "") + n

    def interconnects(self) -> list[dict]:
        out = []
        for name, t in self.trunks.items():
            r = self.trunk_reg.get(name)
            out.append({"name": name, "kind": "sip", "peer": f"{t['host']}:{t['port']}",
                        "state": r["state"] if r else "static", "register": bool(r),
                        "username": t.get("username", "")})
        for l in self.links.values():
            out.append({"kind": "ss7", **l.status()})
        return out

    # ------------------------------------------------------------------ bearer side (UEs)
    def on_bearer_packet(self, session, pkt: bytes) -> bool:
        """UPF hook for packets a UE sends to the gateway. True = consumed."""
        p = ipmod.parse(pkt)
        if not p or p["proto"] != 17:
            return False
        if p["dport"] == SIP_PORT:
            try:
                m = sip.Msg.parse(p["data"])
            except (ValueError, IndexError):
                return True
            m.src = (p["src"], p["sport"])
            with self.lock:
                self._on_ue_sip(session, m)
            return True
        ep = self.bearer_ports.get(p["dport"])
        if ep and ep.ue_ip == p["src"]:
            ep.deliver(pkt[28:] if len(pkt) > 28 else b"", p["sport"])     # IP(20)+UDP(8)
            return True
        return False

    def _alloc_port(self) -> int:
        for _ in range(RTP_RANGE[1] - RTP_RANGE[0]):
            p = self.next_port
            self.next_port = p + 2 if p + 2 < RTP_RANGE[1] else RTP_RANGE[0]
            if p not in self.bearer_ports:
                return p
        raise RuntimeError("no RTP ports")

    def _bearer_media(self, ue_ip: str) -> BearerMedia:
        port = self._alloc_port()
        bm = BearerMedia(self.upf, self.gw, port, ue_ip)
        bm.close = lambda p=port: self.bearer_ports.pop(p, None)
        self.bearer_ports[port] = bm
        return bm

    def _on_ue_sip(self, session, m: sip.Msg):
        sub = session.sub
        my = self.number_of(sub)
        if not m.is_request:
            leg = self.legs_by_cid.get(("ue", m.call_id))
            if leg:
                leg.on_response(m)
            return
        if m.method == "REGISTER":
            exp = int(m.get("expires") or 3600)
            if exp:
                c = sip.uri_of(m.get("contact")) if m.get("contact") else ""
                host, port = sip.hostport(c) if c else m.src
                self.registrations[my] = {"ip": session.ip, "port": port or m.src[1], "sub": sub, "ts": time.time(),
                                          "expires": exp}
                self.log("ue_registered", number=my, sub=sub)
            else:
                self.registrations.pop(my, None)
            r = sip.response(m, 200, to_tag=sip.new_tag(), extra=[["Contact", m.get("contact") + f";expires={exp}"],
                                                                  ["P-Associated-URI", f"<sip:{my}@{self.gw}>"]])
            self.bearer.send(r, m.src)
            if exp:
                self._flush_sms(my)
            return
        leg = self.legs_by_cid.get(("ue", m.call_id))
        if leg:
            leg.on_request(m)
            return
        if m.method == "INVITE":
            callee = norm_number(sip.uri_user(m.uri), self.settings["country_code"])
            a = SipLeg(self, my, self.bearer, m.src, self.gw, self._bearer_media(session.ip), uas_invite=m)
            self.legs_by_cid[("ue", m.call_id)] = a
            self.bearer.send(sip.response(m, 100), m.src)
            self._place_call(a, my, callee)
        elif m.method == "MESSAGE":
            dst = norm_number(sip.uri_user(m.uri), self.settings["country_code"])
            text = m.body.decode("utf-8", "replace")
            ok = self.send_sms(my, dst, text)
            self.bearer.send(sip.response(m, 202 if ok else 404), m.src)
        elif m.method in ("OPTIONS", "SUBSCRIBE", "PUBLISH", "NOTIFY", "INFO"):
            self.bearer.send(sip.response(m, 200), m.src)
        elif m.method in ("BYE", "CANCEL"):
            self.bearer.send(sip.response(m, 481), m.src)

    # ------------------------------------------------------------------ trunk side
    def on_trunk_msg(self, m: sip.Msg):
        with self.lock:
            if not m.is_request:
                if m.cseq[1] == "REGISTER":
                    self._on_register_resp(m)
                    return
                if m.cseq[1] == "MESSAGE":
                    self.log("sms_trunk_result", status=m.status)
                    return
                leg = self.legs_by_cid.get(("trunk", m.call_id))
                if leg:
                    leg.on_response(m)
                return
            trunk = next((t for t in self.trunks.values() if m.src[0] in t["allow"]), None)
            if not trunk:
                self.sip.send(sip.response(m, 403), m.src)
                self.log("trunk_rejected", src=m.src[0], method=m.method)
                return
            leg = self.legs_by_cid.get(("trunk", m.call_id))
            if leg:
                leg.on_request(m)
                return
            if m.method == "INVITE":
                callee = norm_number(sip.uri_user(m.uri) or sip.uri_user(m.get("to")), self.settings["country_code"])
                caller = norm_number(sip.uri_user(m.get("p-asserted-identity") or m.get("from")), self.settings["country_code"])
                media = UdpMedia(self.media_bind, public_ip=trunk.get("media_ip") or self.public_ip)
                a = SipLeg(self, caller, self.sip, m.src, trunk.get("domain") or trunk["host"], media, trunk=trunk,
                           uas_invite=m)
                self.legs_by_cid[("trunk", m.call_id)] = a
                self.sip.send(sip.response(m, 100), m.src)
                self._place_call(a, caller, callee, inbound=trunk["name"])
            elif m.method == "MESSAGE":
                dst = norm_number(sip.uri_user(m.uri), self.settings["country_code"])
                src = norm_number(sip.uri_user(m.get("from")), self.settings["country_code"])
                ok = bool(self.sub_of_number(dst))
                if ok:
                    self.deliver_local(dst, src, m.body.decode("utf-8", "replace"), route=f"sip:{trunk['name']}")
                self.sip.send(sip.response(m, 202 if ok else 404), m.src)
            elif m.method == "OPTIONS":
                self.sip.send(sip.response(m, 200, extra=[["Allow", "INVITE, ACK, BYE, CANCEL, OPTIONS, MESSAGE"]]), m.src)
            else:
                self.sip.send(sip.response(m, 481 if m.method in ("BYE", "CANCEL") else 405), m.src)

    def _register_trunk(self, name: str, auth: str | None = None, hdr: str = "Authorization"):
        t, r = self.trunks[name], self.trunk_reg[name]
        r["cseq"] += 1
        dom = t.get("domain") or t["host"]
        user = t["username"]
        m = sip.Msg(method="REGISTER", uri=f"sip:{dom}")
        m.headers = [["Via", self.sip.via(sip.new_branch())], ["Max-Forwards", "70"],
                     ["From", f"<sip:{user}@{dom}>;tag={sip.new_tag()}"], ["To", f"<sip:{user}@{dom}>"],
                     ["Call-ID", r["call_id"]], ["CSeq", f"{r['cseq']} REGISTER"],
                     ["Contact", f"<sip:{user}@{self.sip.public_ip}:{self.sip.addr[1]}>"],
                     ["Expires", str(r["expires"])], ["User-Agent", "LibreCell"]]
        if auth:
            m.headers.append([hdr, auth])
        r["uri"] = m.uri
        self.sip.request(m, t["addr"])

    def _on_register_resp(self, m: sip.Msg):
        name = next((n for n, r in self.trunk_reg.items() if r["call_id"] == m.call_id), None)
        if not name:
            return
        t, r = self.trunks[name], self.trunk_reg[name]
        if m.status in (401, 407) and r["tried"] < 2:
            r["tried"] += 1
            chal = sip.parse_challenge(m.get("www-authenticate" if m.status == 401 else "proxy-authenticate"))
            self._register_trunk(name, sip.digest(chal, "REGISTER", r["uri"], t["username"], t.get("password", "")),
                                 "Authorization" if m.status == 401 else "Proxy-Authorization")
        elif 200 <= m.status < 300:
            r.update(state="registered", tried=0, next=time.time() + r["expires"] * 0.5)
            self.log("trunk_registered", trunk=name)
        elif m.status >= 300:
            r.update(state=f"failed {m.status}", tried=0, next=time.time() + 60)
            self.log("trunk_register_failed", trunk=name, status=m.status)

    def _housekeeping(self):
        while self.running:
            time.sleep(0.5)
            now = time.time()
            with self.lock:
                for name, r in list(self.trunk_reg.items()):
                    if now >= r["next"] and name in self.trunks:
                        r["next"] = now + 30
                        r["tried"] = 0
                        self._register_trunk(name)
                for leg in list(self.legs_by_cid.values()):     # 2xx retransmission until ACK (timer G)
                    if not leg.acked and leg.last_resp and now - leg.resp_at > 0.5 * 2 ** min(leg.resp_tx, 3):
                        if leg.resp_tx >= 10 or leg.state != "confirmed":
                            leg.acked = True
                        else:
                            leg.resp_tx, leg.resp_at = leg.resp_tx + 1, now
                            leg.tp.send(leg.last_resp, leg.dst)
                for n, reg in list(self.registrations.items()):
                    if now - reg["ts"] > reg["expires"] * 1.5:
                        self.registrations.pop(n, None)

    # ------------------------------------------------------------------ calls
    def _place_call(self, a: Leg, caller: str, callee: str, inbound: str | None = None):
        call = Call(self, a, caller, callee)
        self.calls[call.id] = call
        self.log("call_setup", call=call.id, caller=caller, callee=callee, via=a.describe())
        targets = self.route(callee)
        if inbound:                                       # never send a call back out where it came from
            targets = [t for t in targets if t != f"sip:{inbound}"]
        for target in targets:
            b = self._make_leg(target, callee)
            if b:
                call.connect(b, target)
                return
        a.fail(404 if not targets else 480)
        call.finish("no route" if not targets else "unavailable")

    def _make_leg(self, target: str, callee: str) -> Leg | None:
        if target == "local":
            reg = self.registrations.get(callee)
            if not reg:
                return None
            b = SipLeg(self, callee, self.bearer, (reg["ip"], reg["port"]), self.gw, self._bearer_media(reg["ip"]))
            self.legs_by_cid[("ue", b.call_id)] = b
            return b
        kind, _, name = target.partition(":")
        if kind == "sip" and name in self.trunks:
            t = self.trunks[name]
            media = UdpMedia(self.media_bind, public_ip=t.get("media_ip") or self.public_ip)
            b = SipLeg(self, callee, self.sip, t["addr"], t.get("domain") or t["host"], media, trunk=t)
            self.legs_by_cid[("trunk", b.call_id)] = b
            return b
        if kind == "ss7" and name in self.links:
            link = self.links[name]
            if link.m3ua.state != "active":
                return None
            cic = link.alloc()
            if cic is None:
                return None
            b = IsupLeg(self, callee, link, cic, incoming=False)
            link.legs[cic] = b
            return b
        return None

    def end_call(self, call: Call):
        self.calls.pop(call.id, None)
        for leg in (call.a, call.b):
            if isinstance(leg, SipLeg):
                self.legs_by_cid.pop((leg.kind, leg.call_id), None)
            if leg and leg.media is not None and hasattr(leg.media, "close"):
                leg.media.close()
        self._db("INSERT INTO cdr VALUES(?,?,?,?,?,?,?,?)", (call.id, call.t_start, call.caller, call.callee,
                                                            call.route, call.t_answer, call.t_end, call.cause))
        self.log("call_end", call=call.id, cause=call.cause,
                 duration=round(call.t_end - call.t_answer, 1) if call.t_answer else 0)

    def on_isup(self, link: Ss7Link, d: dict):
        with self.lock:
            cic, t = d["cic"], d["type"]
            leg = link.legs.get(cic)
            if t == isup.IAM:
                if leg:                                 # glare / dual seizure: back off
                    return
                link.busy.add(cic)
                caller = d.get("calling", "")
                a = IsupLeg(self, caller, link, cic, incoming=True)
                link.legs[cic] = a
                self._place_call(a, caller, d.get("called", ""), inbound=f"ss7:{link.name}")
            elif t == isup.RSC:
                if leg:
                    leg.on_isup({"type": isup.REL, "cause": 41})
                link.free(cic)
                link.send_isup(cic, isup.rlc(cic))
            elif t == isup.GRS:
                rng = d.get("range", 0)
                for c in range(cic, cic + rng + 1):
                    if c in link.legs:
                        link.legs[c].on_isup({"type": isup.REL, "cause": 41})
                    link.free(c)
                link.send_isup(cic, isup.gra(cic, rng))
            elif leg:
                leg.on_isup(d)
            elif t == isup.REL:
                link.send_isup(cic, isup.rlc(cic))

    # ------------------------------------------------------------------ SMS
    def send_sms(self, src: str, dst: str, text: str) -> bool:
        targets = self.route(dst)
        for target in targets:
            if target == "local":
                self.deliver_local(dst, src, text, route="local")
                return True
            kind, _, name = target.partition(":")
            if kind == "sip" and name in self.trunks:
                t = self.trunks[name]
                dom = t.get("domain") or t["host"]
                m = sip.Msg(method="MESSAGE", uri=f"sip:{self.format_out(t, dst)}@{dom}")
                m.headers = [["Via", self.sip.via(sip.new_branch())], ["Max-Forwards", "70"],
                             ["From", f"<sip:{self.format_out(t, src)}@{t.get('from_domain') or dom}>;tag={sip.new_tag()}"],
                             ["To", f"<sip:{self.format_out(t, dst)}@{dom}>"], ["Call-ID", secrets.token_hex(10)],
                             ["CSeq", "1 MESSAGE"], ["Content-Type", "text/plain;charset=UTF-8"]]
                m.body = text.encode()
                self.sip.request(m, t["addr"])
                self._sms_log(src, dst, target, "sent", text)
                return True
            if kind == "ss7" and name in self.links and self.links[name].m3ua.state == "active":
                link = self.links[name]
                smsc = link.smsc_gt or self.settings["smsc"]
                for tp in sms.submit(dst, text):
                    otid = mapmod.new_tid()
                    link.tcap[otid] = {"op": "mo", "dst": dst, "src": src, "ts": time.time()}
                    tc = mapmod.begin(otid, mapmod.invoke(mapmod.OP_MO_FSM, mapmod.mo_forward_sm(smsc, src, tp)),
                                      mapmod.ACN["mo"])
                    link.send_sccp(smsc.lstrip("+"), sccp.SSN_MSC, tc)
                self._sms_log(src, dst, target, "sent", text)
                return True
        self._sms_log(src, dst, "-", "no route", text)
        return False

    def deliver_local(self, dst: str, src: str, text: str, route: str = "local"):
        reg = self.registrations.get(dst)
        if not reg:
            self._db("INSERT INTO sms_queue(dst, src, text, ts) VALUES(?,?,?,?)", (dst, src, text, time.time()))
            self._sms_log(src, dst, route, "queued", text)
            return
        self._send_message_to_ue(reg, dst, src, text)
        self._sms_log(src, dst, route, "delivered", text)

    def _send_message_to_ue(self, reg, dst, src, text):
        m = sip.Msg(method="MESSAGE", uri=f"sip:{dst}@{reg['ip']}:{reg['port']}")
        m.headers = [["Via", self.bearer.via(sip.new_branch())], ["Max-Forwards", "70"],
                     ["From", f"<sip:{src}@{self.gw}>;tag={sip.new_tag()}"], ["To", f"<sip:{dst}@{self.gw}>"],
                     ["Call-ID", secrets.token_hex(10)], ["CSeq", "1 MESSAGE"],
                     ["Content-Type", "text/plain;charset=UTF-8"]]
        m.body = text.encode()
        self.bearer.send(m, (reg["ip"], reg["port"]))

    def _flush_sms(self, number: str):
        rows = self._db("SELECT id, src, text FROM sms_queue WHERE dst=? ORDER BY id", (number,)).fetchall()
        reg = self.registrations.get(number)
        for i, src, text in rows:
            self._send_message_to_ue(reg, number, src, text)
            self._db("DELETE FROM sms_queue WHERE id=?", (i,))
            self._sms_log(src, number, "queue", "delivered", text)

    def _sms_log(self, src, dst, route, status, text):
        self._db("INSERT INTO sms_log VALUES(?,?,?,?,?,?)", (time.time(), src, dst, route, status, text[:160]))
        self.log("sms", src=src, dst=dst, route=route, status=status)

    def on_tcap(self, link: Ss7Link, p: dict):
        d = mapmod.decode(p["data"])
        if not d:
            return
        calling_gt = p["calling"].get("gt", "")
        if d["kind"] in ("end", "continue") and d.get("dtid") in link.tcap:
            pend = link.tcap.pop(d["dtid"])
            ok = not any(c["type"] == "error" for c in d["components"])
            self.log("sms_ss7_result", dst=pend["dst"], ok=ok)
            return
        if d["kind"] != "begin":
            return
        for c in d["components"]:
            if c["type"] != "invoke":
                continue
            if c["op"] == mapmod.OP_SRI_SM:                 # we are the HLR for our number range
                q = mapmod.parse_sri_sm(c["param"])
                num = q["msisdn"] if q["msisdn"].startswith("+") else "+" + q["msisdn"]
                if self.sub_of_number(num):
                    comp = mapmod.result(mapmod.OP_SRI_SM, mapmod.sri_sm_result(self.imsi_of(num), link.our_gt), c["id"])
                else:
                    comp = mapmod.error(mapmod.ERR_UNKNOWN_SUB, c["id"])
                link.send_sccp(calling_gt, p["calling"].get("ssn", sccp.SSN_MSC),
                               mapmod.end(d["otid"], comp, mapmod.ACN["gw"] if d["acn"] else None), sccp.SSN_HLR)
            elif c["op"] in (mapmod.OP_MT_FSM, mapmod.OP_MO_FSM):
                f = mapmod.parse_forward_sm(c["param"])
                num = self.number_of_imsi(f.get("imsi", "")) if f.get("imsi") else None
                if c["op"] == mapmod.OP_MO_FSM and not num:          # peer core relaying MO to us as SMSC
                    tp = sms.parse(f["tpdu"], mo=True)
                    num = tp["addr"] if self.sub_of_number(tp["addr"]) else None
                    src = f.get("msisdn", "")
                else:
                    tp = sms.parse(f["tpdu"], mo=False) if f.get("tpdu") else None
                    src = tp["addr"] if tp else ""
                if num and tp:
                    text = self.reasm.push(src, tp)
                    if text is not None:
                        self.deliver_local(num, src, text, route=f"ss7:{link.name}")
                    comp = mapmod.result(0, b"", c["id"])
                else:
                    comp = mapmod.error(mapmod.ERR_UNKNOWN_SUB, c["id"])
                link.send_sccp(calling_gt, p["calling"].get("ssn", sccp.SSN_MSC),
                               mapmod.end(d["otid"], comp, d["acn"]))

    # ------------------------------------------------------------------ status
    def status(self) -> dict:
        regs = [{"number": n, "sub": r["sub"], "ip": r["ip"]} for n, r in self.registrations.items()]
        cdr = [dict(zip(("id", "ts", "caller", "callee", "route", "answered", "ended", "cause"), r))
               for r in self._db("SELECT * FROM cdr ORDER BY ts DESC LIMIT 30")]
        smsl = [dict(zip(("ts", "src", "dst", "route", "status", "text"), r))
                for r in self._db("SELECT * FROM sms_log ORDER BY ts DESC LIMIT 30")]
        return {"settings": self.settings, "registrations": regs, "calls": [c.status() for c in self.calls.values()],
                "cdr": cdr, "sms": smsl, "interconnects": self.interconnects(), "routes": self.routes(),
                "numbers": [{"sub": s, "msisdn": n} for s, n in self._db("SELECT sub, msisdn FROM numbers")],
                "sip_addr": f"{self.sip.public_ip}:{self.sip.addr[1]}", "events": self.events[-40:]}

    def close(self):
        self.running = False
        self.sip.close()
        for l in self.links.values():
            l.close()
