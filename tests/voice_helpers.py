"""Test doubles for the voice tests: fake UEs on the bearer hook and a fake ITSP."""
import threading
import time

from librecell.core import ip as ipmod
from librecell.core.upf import Session
from librecell.ue.phone import Phone
from librecell.voice import media, sip


class FakeUE:
    def __init__(self, core, sub, ip_addr):
        self.ip, self.slot, self.core = ip_addr, 0, core
        self.sess = Session(sub, ip_addr, (hash(sub) & 0xFFFF) | 1, {})
        core.upf.add(self.sess)
        self.phone = Phone(auto_answer_slots=3, frame_slots=2)

    def send_ip(self, pkt):
        self.core.voice.on_bearer_packet(self.sess, pkt)


def wire(core, ues):
    by_ip = {u.ip: u for u in ues}

    def downlink(pkt):
        p = ipmod.parse(pkt)
        u = by_ip.get(p["dst"])
        if u:
            u.phone.on_packet(u, p)
        return True
    core.upf.downlink = downlink
    for u in ues:
        u.phone.start(u, core.pool.gw)


def run(ues, slots, sleep=0.0):
    for _ in range(slots):
        for u in ues:
            u.slot += 1
            u.phone.tick(u, u.slot)
        if sleep:
            time.sleep(sleep)


class FakeItsp:
    """Minimal ITSP: digest-protected REGISTER/INVITE, answers calls with a
    1000 Hz tone, records MESSAGEs, can place calls towards the switch."""

    def __init__(self, user="trunkuser", password="s3cret", realm="itsp.test"):
        self.user, self.password, self.realm = user, password, realm
        self.nonce = "abc123"
        self.tp = sip.UdpTransport(("127.0.0.1", 0), self.on_msg)
        self.port = self.tp.addr[1]
        self.registered = False
        self.messages, self.invites = [], []
        self.media = media.UdpMedia("127.0.0.1")
        self.media.on_rtp = self._rtp
        self.rx_rtp = 0
        self.rx_tone = 0
        self.calls = {}
        self.out_state = ""
        self.out_leg = None
        self.lock = threading.Lock()

    def _rtp(self, ep, pkt):
        r = media.rtp_parse(pkt)
        if r:
            self.rx_rtp += 1
            self.rx_tone = round(media.tone_freq(media.decode(r["payload"], r["pt"])))
            pcm = media.tone(1000, 160, self.rx_rtp * 160)
            ep.send(media.rtp_pack(r["pt"], self.rx_rtp, self.rx_rtp * 160, 99, media.encode(pcm, r["pt"])))

    def _auth_ok(self, m):
        a = m.get("authorization") or m.get("proxy-authorization")
        return a and sip.check_digest(a, m.method, self.user, self.password, self.realm, self.nonce)

    def on_msg(self, m):
        if not m.is_request:
            if m.cseq[1] == "INVITE" and m.status == 200:
                self.out_state = "answered"
                d = sip.sdp_parse(m.body)
                self.media.remote = (d["ip"], d["port"])
                ack = sip.Msg(method="ACK", uri=sip.uri_of(m.get("contact")))
                ack.headers = [["Via", self.tp.via(sip.new_branch())], ["From", m.get("from")], ["To", m.get("to")],
                               ["Call-ID", m.call_id], ["CSeq", f"{m.cseq[0]} ACK"]]
                self.tp.send(ack, m.src)
                self.media.send(media.rtp_pack(8, 1, 160, 99, media.encode(media.tone(1000, 160), 8)))
            elif m.cseq[1] == "INVITE" and m.status in (180, 183):
                self.out_state = "ringing"
            elif m.cseq[1] == "INVITE" and m.status >= 300:
                self.out_state = f"failed {m.status}"
            return
        if m.method in ("REGISTER", "INVITE") and not self._auth_ok(m):
            self.tp.send(sip.response(m, 401, extra=[["WWW-Authenticate",
                                                      f'Digest realm="{self.realm}", nonce="{self.nonce}", qop="auth", algorithm=MD5']]), m.src)
            return
        if m.method == "REGISTER":
            self.registered = True
            self.tp.send(sip.response(m, 200, to_tag="r1", extra=[["Contact", m.get("contact")]]), m.src)
        elif m.method == "INVITE":
            self.invites.append(m)
            d = sip.sdp_parse(m.body)
            self.media.remote = (d["ip"], d["port"])
            self.tp.send(sip.response(m, 180, to_tag="t1"), m.src)
            self.tp.send(sip.response(m, 200, to_tag="t1", body=sip.sdp_offer("127.0.0.1", self.media.port, (8,)),
                                      extra=[["Contact", f"<sip:itsp@127.0.0.1:{self.port}>"]]), m.src)
        elif m.method == "MESSAGE":
            self.messages.append((sip.uri_user(m.uri), m.body.decode()))
            self.tp.send(sip.response(m, 202), m.src)
        elif m.method in ("BYE", "CANCEL", "ACK"):
            if m.method != "ACK":
                self.tp.send(sip.response(m, 200), m.src)
                self.calls["bye"] = True

    def call(self, switch_addr, number, caller="+4930123456"):
        m = sip.Msg(method="INVITE", uri=f"sip:{number}@{switch_addr[0]}:{switch_addr[1]}")
        m.headers = [["Via", self.tp.via(sip.new_branch())], ["Max-Forwards", "70"],
                     ["From", f"<sip:{caller}@itsp.test>;tag=x1"], ["To", f"<sip:{number}@librecell>"],
                     ["Call-ID", "inbound-1"], ["CSeq", "1 INVITE"], ["Contact", f"<sip:itsp@127.0.0.1:{self.port}>"]]
        m.headers.append(["Content-Type", "application/sdp"])
        m.body = sip.sdp_offer("127.0.0.1", self.media.port, (8,))
        self.tp.request(m, switch_addr)

    def message(self, switch_addr, number, text, caller="+4930123456"):
        m = sip.Msg(method="MESSAGE", uri=f"sip:{number}@{switch_addr[0]}")
        m.headers = [["Via", self.tp.via(sip.new_branch())], ["From", f"<sip:{caller}@itsp.test>;tag=m1"],
                     ["To", f"<sip:{number}@librecell>"], ["Call-ID", "msg-1"], ["CSeq", "1 MESSAGE"],
                     ["Content-Type", "text/plain"]]
        m.body = text.encode()
        self.tp.request(m, switch_addr)

    def close(self):
        self.tp.close()
        self.media.close()
