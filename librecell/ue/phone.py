"""UE phone: SIP user agent over the LibreCell bearer (to the gateway's
softswitch), G.711 RTP with a test tone, SMS inbox. Voice packets are marked
DSCP EF so the radio schedules them ahead of best-effort data."""
from __future__ import annotations

import secrets

from ..core import ip as ipmod
from ..voice import media, sip

SIP_PORT, RTP_PORT = 5060, 4000
EF, CS3 = 0xB8, 0x60


class Phone:
    def __init__(self, auto_answer_slots: int | None = 80, frame_slots: int = 160, tone_hz: float = 440.0):
        self.auto_answer = auto_answer_slots      # None: ring until answer() is called
        self.frame_slots = frame_slots            # 160 slots x 125 us = 20 ms
        self.tone_hz = tone_hz
        self.number = ""
        self.registered = False
        self.state = "idle"                       # idle | dialing | ringing_out | ringing_in | talking
        self.peer = ""
        self.call_id = ""
        self.local_tag = self.remote_tag = ""
        self.remote_target = ""
        self.invite: sip.Msg | None = None
        self.cseq = 1
        self.rtp_remote: tuple | None = None
        self.seq, self.ts, self.ssrc = 0, 0, secrets.randbits(32)
        self.rtp_tx = self.rtp_rx = 0
        self.rx_tone_hz = 0.0
        self.ring_at = 0
        self.inbox: list[dict] = []
        self.sms_sent = 0
        self.history: list[dict] = []
        self.gw = ""
        self.reg_at = -10 ** 9
        self.slot = 0
        self.inv_at = self.inv_tx = 0

    # ------------------------------------------------------------------ plumbing
    def _send(self, ue, m: sip.Msg):
        ue.send_ip(ipmod.udp(ue.ip, self.gw, SIP_PORT, SIP_PORT, m.encode(), tos=CS3))

    def _req(self, ue, method: str, uri: str, to: str, body: bytes = b"", ctype: str = "") -> sip.Msg:
        m = sip.Msg(method=method, uri=uri)
        me = self.number or "ue"
        m.headers = [["Via", f"SIP/2.0/UDP {ue.ip}:{SIP_PORT};branch={sip.new_branch()}"], ["Max-Forwards", "70"],
                     ["From", f"<sip:{me}@{self.gw}>;tag={self.local_tag or sip.new_tag()}"], ["To", to],
                     ["Call-ID", self.call_id if method in ("INVITE", "BYE", "ACK", "CANCEL") else secrets.token_hex(8)],
                     ["CSeq", f"{self.cseq} {method}"], ["Contact", f"<sip:{me}@{ue.ip}:{SIP_PORT}>"],
                     ["User-Agent", "LibreCell-UE"]]
        if body:
            m.headers.append(["Content-Type", ctype or ("application/sdp" if body.startswith(b"v=0") else "text/plain")])
        m.body = body
        return m

    def start(self, ue, gw: str):
        self.gw = gw
        self.register(ue)

    def register(self, ue):
        self.reg_at = self.slot
        self.cseq += 1
        self._send(ue, self._req(ue, "REGISTER", f"sip:{self.gw}", f"<sip:ue@{self.gw}>"))

    # ------------------------------------------------------------------ user actions
    def dial(self, ue, number: str) -> bool:
        if self.state != "idle" or not self.registered:
            return False
        self.call_id, self.local_tag, self.remote_tag = secrets.token_hex(10), sip.new_tag(), ""
        self.peer, self.cseq = number, self.cseq + 1
        self.remote_target = f"sip:{number}@{self.gw}"
        m = self._req(ue, "INVITE", self.remote_target, f"<sip:{number}@{self.gw}>",
                      sip.sdp_offer(ue.ip, RTP_PORT, (media.PT_PCMA, media.PT_PCMU)))
        self.invite = m
        self.state = "dialing"
        self.inv_at, self.inv_tx = self.slot, 1
        self.history.append({"dir": "out", "peer": number, "slot": self.slot})
        self._send(ue, m)
        return True

    def answer(self, ue):
        if self.state == "ringing_in" and self.invite:
            r = sip.response(self.invite, 200, to_tag=self.local_tag,
                             body=sip.sdp_offer(ue.ip, RTP_PORT, (media.PT_PCMA,)),
                             extra=[["Contact", f"<sip:{self.number}@{ue.ip}:{SIP_PORT}>"]])
            self._send(ue, r)
            self.state = "talking"

    def answer_resend(self, ue):
        if self.invite:
            self._send(ue, sip.response(self.invite, 200, to_tag=self.local_tag,
                                        body=sip.sdp_offer(ue.ip, RTP_PORT, (media.PT_PCMA,)),
                                        extra=[["Contact", f"<sip:{self.number}@{ue.ip}:{SIP_PORT}>"]]))

    def hangup(self, ue):
        if self.state == "talking":
            self.cseq += 1
            self._send(ue, self._dialog_req(ue, "BYE"))
        elif self.state in ("dialing", "ringing_out") and self.invite:
            c = self._req(ue, "CANCEL", self.invite.uri, self.invite.get("to"))
            c.set("Via", self.invite.get("via"))
            c.set("CSeq", f"{self.invite.cseq[0]} CANCEL")
            self._send(ue, c)
        elif self.state == "ringing_in" and self.invite:
            self._send(ue, sip.response(self.invite, 486, to_tag=self.local_tag))
        self._idle()

    def send_sms(self, ue, number: str, text: str) -> bool:
        if not self.registered:
            return False
        self.cseq += 1
        self._send(ue, self._req(ue, "MESSAGE", f"sip:{number}@{self.gw}", f"<sip:{number}@{self.gw}>",
                                 text.encode(), "text/plain;charset=UTF-8"))
        self.sms_sent += 1
        return True

    def _dialog_req(self, ue, method):
        to = f"<sip:{self.peer}@{self.gw}>" + (f";tag={self.remote_tag}" if self.remote_tag else "")
        m = self._req(ue, method, self.remote_target or f"sip:{self.peer}@{self.gw}", to)
        if self.invite and self.invite.get("from") and self.state == "talking" and self.invite.method == "INVITE" \
                and not self.invite.get("from").startswith(f"<sip:{self.number}@"):
            # we were called: our identity is the To of the original INVITE
            m.set("From", self.invite.get("to").split(";tag=")[0] + f";tag={self.local_tag}")
            m.set("To", self.invite.get("from"))
        return m

    def _idle(self):
        self.state, self.invite, self.rtp_remote = "idle", None, None

    # ------------------------------------------------------------------ clock
    def tick(self, ue, slot: int):
        self.slot = slot
        if not self.gw:
            return
        if (not self.registered and slot - self.reg_at > 800) or slot - self.reg_at > 400_000:
            self.register(ue)
        if self.state == "dialing" and self.invite and slot - self.inv_at > 400:   # no response: retransmit
            if self.inv_tx >= 5:
                self._idle()
            else:
                self.inv_at, self.inv_tx = slot, self.inv_tx + 1
                self._send(ue, self.invite)
        if self.state == "ringing_in" and self.auto_answer is not None and slot >= self.ring_at + self.auto_answer:
            self.answer(ue)
        if self.state == "talking" and self.rtp_remote and slot % self.frame_slots == 0:
            pcm = media.tone(self.tone_hz, media.FRAME, self.ts)
            pkt = media.rtp_pack(media.PT_PCMA, self.seq, self.ts, self.ssrc, media.encode(pcm, media.PT_PCMA))
            self.seq, self.ts = self.seq + 1, self.ts + media.FRAME
            ue.send_ip(ipmod.udp(ue.ip, self.rtp_remote[0], RTP_PORT, self.rtp_remote[1], pkt, tos=EF))
            self.rtp_tx += 1

    # ------------------------------------------------------------------ rx
    def on_packet(self, ue, p: dict) -> bool:
        if p.get("proto") != 17:
            return False
        if p.get("sport") == SIP_PORT and p.get("dport") == SIP_PORT:
            try:
                m = sip.Msg.parse(p["data"])
            except (ValueError, IndexError):
                return True
            self._on_sip(ue, m)
            return True
        if p.get("dport") == RTP_PORT:
            r = media.rtp_parse(p["data"])
            if r and r["pt"] in (media.PT_PCMA, media.PT_PCMU):
                self.rtp_rx += 1
                self.rx_tone_hz = round(media.tone_freq(media.decode(r["payload"], r["pt"])))
            return True
        return False

    def _on_sip(self, ue, m: sip.Msg):
        if not m.is_request:
            n, method = m.cseq
            if method == "REGISTER" and m.status == 200:
                self.registered = True
                pau = m.get("p-associated-uri")
                if pau:
                    self.number = sip.uri_user(pau)
            elif method == "INVITE" and m.call_id == self.call_id:
                if m.status in (180, 183):
                    self.state = "ringing_out"
                elif 200 <= m.status < 300 and self.state == "talking":        # repeated 2xx: ACK again
                    to = f"<sip:{self.peer}@{self.gw}>;tag={self.remote_tag}"
                    ack = self._req(ue, "ACK", self.remote_target, to)
                    ack.set("CSeq", f"{n} ACK")
                    self._send(ue, ack)
                elif 200 <= m.status < 300 and self.state in ("dialing", "ringing_out"):
                    self.remote_tag = sip.tag_of(m.get("to"))
                    if m.get("contact"):
                        self.remote_target = sip.uri_of(m.get("contact"))
                    d = sip.sdp_parse(m.body)
                    self.rtp_remote = (d["ip"] or self.gw, d["port"])
                    to = f"<sip:{self.peer}@{self.gw}>;tag={self.remote_tag}"
                    ack = self._req(ue, "ACK", self.remote_target, to)
                    ack.set("CSeq", f"{n} ACK")
                    self._send(ue, ack)
                    self.state = "talking"
                elif m.status >= 300:
                    self.history[-1:] and self.history[-1].update(result=m.status)
                    self._idle()
            return
        if m.method == "INVITE":
            if m.call_id == self.call_id and self.invite is not None:   # retransmission of the current INVITE
                code = 200 if self.state == "talking" else 180
                if code == 200:
                    self.answer_resend(ue)
                else:
                    self._send(ue, sip.response(m, 180, to_tag=self.local_tag))
                return
            if self.state != "idle":
                self._send(ue, sip.response(m, 486, to_tag=sip.new_tag()))
                return
            self.invite, self.call_id = m, m.call_id
            self.local_tag, self.remote_tag = sip.new_tag(), sip.tag_of(m.get("from"))
            self.peer = sip.uri_user(m.get("from"))
            self.remote_target = sip.uri_of(m.get("contact")) if m.get("contact") else ""
            d = sip.sdp_parse(m.body)
            self.rtp_remote = (d["ip"] or self.gw, d["port"])
            self.state, self.ring_at = "ringing_in", self.slot
            self._send(ue, sip.response(m, 180, to_tag=self.local_tag))
            self.history.append({"dir": "in", "peer": self.peer, "slot": self.slot})
        elif m.method == "ACK":
            pass
        elif m.method in ("BYE", "CANCEL"):
            self._send(ue, sip.response(m, 200))
            if m.method == "CANCEL" and self.invite:
                self._send(ue, sip.response(self.invite, 487, to_tag=self.local_tag))
            self._idle()
        elif m.method == "MESSAGE":
            self.inbox.append({"from": sip.uri_user(m.get("from")), "text": m.body.decode("utf-8", "replace"),
                               "slot": self.slot})
            self.inbox = self.inbox[-50:]
            self._send(ue, sip.response(m, 200))
        else:
            self._send(ue, sip.response(m, 200))

    def status(self) -> dict:
        return {"number": self.number, "registered": self.registered, "state": self.state, "peer": self.peer,
                "rtp_tx": self.rtp_tx, "rtp_rx": self.rtp_rx, "rx_tone_hz": self.rx_tone_hz,
                "inbox": self.inbox[-10:], "sms_sent": self.sms_sent}
