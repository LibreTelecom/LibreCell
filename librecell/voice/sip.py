"""Minimal SIP (RFC 3261) for the LibreCell softswitch: message parsing and
building, digest authentication (RFC 2617 / 8760 MD5), a UDP transport with
client-transaction retransmission for trunks, and SDP helpers."""
from __future__ import annotations

import hashlib
import secrets
import socket
import threading
import time

COMPACT = {"v": "via", "f": "from", "t": "to", "i": "call-id", "m": "contact", "l": "content-length",
           "c": "content-type", "k": "supported", "s": "subject"}
REASONS = {100: "Trying", 180: "Ringing", 183: "Session Progress", 200: "OK", 202: "Accepted",
           400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
           407: "Proxy Authentication Required", 408: "Request Timeout", 480: "Temporarily Unavailable",
           481: "Call/Transaction Does Not Exist", 486: "Busy Here", 487: "Request Terminated",
           488: "Not Acceptable Here", 500: "Server Internal Error", 503: "Service Unavailable"}


class Msg:
    def __init__(self, method: str = "", uri: str = "", status: int = 0, reason: str = "",
                 headers: list | None = None, body: bytes = b""):
        self.method, self.uri, self.status, self.reason = method, uri, status, reason
        self.headers: list[list[str]] = headers or []
        self.body = body
        self.src: tuple | None = None

    @property
    def is_request(self) -> bool:
        return not self.status

    def get(self, name: str, default: str = "") -> str:
        name = name.lower()
        for k, v in self.headers:
            if k.lower() == name:
                return v
        return default

    def get_all(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k.lower() == name.lower()]

    def set(self, name: str, value: str):
        for h in self.headers:
            if h[0].lower() == name.lower():
                h[1] = value
                return
        self.headers.append([name, value])

    def remove(self, name: str):
        self.headers = [h for h in self.headers if h[0].lower() != name.lower()]

    @property
    def call_id(self) -> str:
        return self.get("call-id")

    @property
    def cseq(self) -> tuple[int, str]:
        n, _, m = self.get("cseq").partition(" ")
        return int(n or 0), m.strip()

    def encode(self) -> bytes:
        first = f"SIP/2.0 {self.status} {self.reason or REASONS.get(self.status, '')}" if self.status \
            else f"{self.method} {self.uri} SIP/2.0"
        hs = [h for h in self.headers if h[0].lower() != "content-length"]
        lines = [first] + [f"{k}: {v}" for k, v in hs] + [f"Content-Length: {len(self.body)}", "", ""]
        return "\r\n".join(lines).encode() + self.body

    @classmethod
    def parse(cls, data: bytes) -> "Msg":
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.decode("utf-8", "replace").split("\r\n")
        first = lines[0].split(" ", 2)
        if len(first) < 3:
            raise ValueError("bad start line")
        m = cls()
        if first[0].startswith("SIP/2.0"):
            m.status, m.reason = int(first[1]), first[2]
        else:
            m.method, m.uri = first[0].upper(), first[1]
        for ln in lines[1:]:
            if not ln:
                continue
            if ln[0] in " \t" and m.headers:                 # folded header
                m.headers[-1][1] += " " + ln.strip()
                continue
            k, _, v = ln.partition(":")
            k = k.strip()
            m.headers.append([COMPACT.get(k.lower(), k) if len(k) == 1 else k, v.strip()])
        n = m.get("content-length")
        m.body = body[:int(n)] if n.isdigit() else body
        return m


# ---------------------------------------------------------------------------- helpers
def uri_user(v: str) -> str:
    """'"Bob" <sip:+90555@host;x>;tag=1' -> '+90555'"""
    if "<" in v:
        v = v[v.index("<") + 1:v.index(">")]
    v = v.split(";")[0]
    if ":" in v:
        v = v.split(":", 1)[1]
    return v.split("@")[0]


def uri_of(v: str) -> str:
    if "<" in v:
        return v[v.index("<") + 1:v.index(">")]
    return v.split(";")[0].strip()


def tag_of(v: str) -> str:
    for p in v.split(";")[1:]:
        if p.strip().startswith("tag="):
            return p.strip()[4:]
    return ""


def hostport(uri: str, default_port: int = 5060) -> tuple[str, int]:
    u = uri.split(";")[0]
    if ":" in u and u.split(":", 1)[0] in ("sip", "sips", "tel"):
        u = u.split(":", 1)[1]
    u = u.split("@")[-1]
    h, _, p = u.partition(":")
    return h, int(p) if p.isdigit() else default_port


def new_tag() -> str:
    return secrets.token_hex(5)


def new_branch() -> str:
    return "z9hG4bK" + secrets.token_hex(8)


def response(req: Msg, status: int, reason: str = "", to_tag: str = "", body: bytes = b"",
             extra: list | None = None) -> Msg:
    r = Msg(status=status, reason=reason or REASONS.get(status, ""))
    for v in req.get_all("via"):
        r.headers.append(["Via", v])
    r.headers.append(["From", req.get("from")])
    to = req.get("to")
    if to_tag and "tag=" not in to:
        to += f";tag={to_tag}"
    r.headers += [["To", to], ["Call-ID", req.call_id], ["CSeq", req.get("cseq")]]
    for h in extra or []:
        r.headers.append(list(h))
    if body:
        r.headers.append(["Content-Type", "application/sdp" if body.startswith(b"v=0") else "text/plain"])
    r.body = body
    return r


# ---------------------------------------------------------------------------- digest auth
def parse_challenge(v: str) -> dict:
    v = v.split(" ", 1)[1] if " " in v else v
    out, cur, q = {}, "", False
    parts = []
    for ch in v:
        if ch == '"':
            q = not q
        if ch == "," and not q:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    for p in parts:
        k, _, val = p.strip().partition("=")
        out[k.strip().lower()] = val.strip().strip('"')
    return out


def digest(chal: dict, method: str, uri: str, user: str, password: str) -> str:
    realm, nonce = chal.get("realm", ""), chal.get("nonce", "")
    algo = chal.get("algorithm", "MD5").upper()
    h = (lambda s: hashlib.sha256(s.encode()).hexdigest()) if algo.startswith("SHA-256") \
        else (lambda s: hashlib.md5(s.encode()).hexdigest())
    ha1, ha2 = h(f"{user}:{realm}:{password}"), h(f"{method}:{uri}")
    parts = [f'username="{user}"', f'realm="{realm}"', f'nonce="{nonce}"', f'uri="{uri}"', f"algorithm={algo}"]
    if "auth" in chal.get("qop", "").split(","):
        cnonce, nc = secrets.token_hex(8), "00000001"
        resp = h(f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}")
        parts += ["qop=auth", f"nc={nc}", f'cnonce="{cnonce}"']
    else:
        resp = h(f"{ha1}:{nonce}:{ha2}")
    parts.append(f'response="{resp}"')
    if chal.get("opaque"):
        parts.append(f'opaque="{chal["opaque"]}"')
    return "Digest " + ", ".join(parts)


def check_digest(auth: str, method: str, user: str, password: str, realm: str, nonce: str) -> bool:
    a = parse_challenge(auth)
    if a.get("username") != user or a.get("nonce") != nonce:
        return False
    h = lambda s: hashlib.md5(s.encode()).hexdigest()          # noqa: E731
    ha1, ha2 = h(f"{user}:{realm}:{password}"), h(f"{method}:{a.get('uri', '')}")
    if a.get("qop") == "auth":
        exp = h(f"{ha1}:{nonce}:{a.get('nc')}:{a.get('cnonce')}:auth:{ha2}")
    else:
        exp = h(f"{ha1}:{nonce}:{ha2}")
    return secrets.compare_digest(exp, a.get("response", ""))


# ---------------------------------------------------------------------------- SDP
def sdp_offer(ip: str, port: int, codecs=(8, 0), sess: int | None = None, dtmf: bool = True) -> bytes:
    sess = sess or int(time.time())
    fmts = list(codecs) + ([101] if dtmf else [])
    lines = ["v=0", f"o=librecell {sess} {sess} IN IP4 {ip}", "s=LibreCell", f"c=IN IP4 {ip}", "t=0 0",
             f"m=audio {port} RTP/AVP {' '.join(map(str, fmts))}"]
    names = {0: "PCMU/8000", 8: "PCMA/8000", 9: "G722/8000"}
    lines += [f"a=rtpmap:{c} {names[c]}" for c in codecs if c in names]
    if dtmf:
        lines += ["a=rtpmap:101 telephone-event/8000", "a=fmtp:101 0-15"]
    lines += ["a=ptime:20", "a=sendrecv"]
    return ("\r\n".join(lines) + "\r\n").encode()


def sdp_parse(body: bytes) -> dict:
    ip, port, fmts = "", 0, []
    for ln in body.decode("utf-8", "replace").splitlines():
        if ln.startswith("c=IN IP4 "):
            ip = ln.split()[-1]
        elif ln.startswith("m=audio "):
            p = ln.split()
            port, fmts = int(p[1]), [int(x) for x in p[3:] if x.isdigit()]
    return {"ip": ip, "port": port, "codecs": [f for f in fmts if f != 101]}


# ---------------------------------------------------------------------------- UDP transport
class UdpTransport:
    """SIP over UDP. ``on_msg(msg)`` gets every parsed message (``msg.src`` set).
    Requests sent with ``request()`` are retransmitted (timer A/E) until a
    response with the same branch arrives."""

    T1 = 0.5

    def __init__(self, bind=("0.0.0.0", 5060), on_msg=None, public_ip: str | None = None):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(bind)
        self.addr = self.sock.getsockname()
        self.public_ip = public_ip or (self.addr[0] if self.addr[0] != "0.0.0.0" else "127.0.0.1")
        self.on_msg = on_msg
        self.pending: dict[str, list] = {}       # branch -> [data, dst, next_t, interval, deadline, invite]
        self.lock = threading.Lock()
        self.running = True
        threading.Thread(target=self._rx, daemon=True, name="sip-rx").start()
        threading.Thread(target=self._timers, daemon=True, name="sip-timers").start()

    def via(self, branch: str) -> str:
        return f"SIP/2.0/UDP {self.public_ip}:{self.addr[1]};branch={branch};rport"

    def send(self, m: Msg, dst: tuple):
        try:
            self.sock.sendto(m.encode(), dst)
        except OSError:
            pass

    def request(self, m: Msg, dst: tuple):
        branch = m.get("via").split("branch=")[-1].split(";")[0]
        data = m.encode()
        with self.lock:
            if m.method != "ACK":
                now = time.monotonic()
                self.pending[branch] = [data, dst, now + self.T1, self.T1, now + 32 * self.T1, m.method == "INVITE"]
        try:
            self.sock.sendto(data, dst)
        except OSError:
            pass

    def _rx(self):
        while self.running:
            try:
                data, src = self.sock.recvfrom(65535)
            except OSError:
                return
            if len(data) < 12:                          # keep-alive CRLF
                continue
            try:
                m = Msg.parse(data)
            except (ValueError, IndexError):
                continue
            m.src = src
            if not m.is_request:
                branch = m.get("via").split("branch=")[-1].split(";")[0]
                with self.lock:
                    p = self.pending.get(branch)
                    if p and (m.status >= 200 or not p[5]):
                        self.pending.pop(branch, None)
                    elif p and m.status >= 100:         # provisional for INVITE: stop retransmitting
                        p[2] = p[4] + 1
            if self.on_msg:
                try:
                    self.on_msg(m)
                except Exception:                       # noqa: BLE001 - keep the socket alive
                    import traceback
                    traceback.print_exc()

    def _timers(self):
        while self.running:
            time.sleep(0.1)
            now = time.monotonic()
            with self.lock:
                for b, p in list(self.pending.items()):
                    if now > p[4]:
                        self.pending.pop(b)
                    elif now >= p[2]:
                        p[3] = p[3] * 2 if p[5] else min(p[3] * 2, 4.0)
                        p[2] = now + p[3]
                        try:
                            self.sock.sendto(p[0], p[1])
                        except OSError:
                            pass

    def close(self):
        self.running = False
        self.sock.close()
