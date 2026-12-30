"""User plane: GTP-U (v1, UDP 2152-style) tunnels between cells and the UPF,
per-subscriber AMBR token buckets from the credential plan, usage counters,
and the N6 side: a TUN device when running as root, otherwise a built-in data
network that answers ICMP echo and UDP echo (port 7) and can generate
downlink test traffic (UDP port 5001, iperf-like)."""
from __future__ import annotations

import os
import socket
import struct
import threading
import time

from . import ip as ipmod

GTPU_HDR = struct.Struct("!BBHI")


def gtpu_encap(teid: int, payload: bytes) -> bytes:
    return GTPU_HDR.pack(0x30, 0xFF, len(payload), teid) + payload


def gtpu_decap(b: bytes):
    if len(b) < 8:
        return None, None
    fl, mt, ln, teid = GTPU_HDR.unpack_from(b)
    if fl >> 5 != 1 or mt != 0xFF:
        return None, None
    off = 12 if fl & 0x07 else 8            # E/S/PN flags -> 4 optional bytes
    return teid, b[off:8 + ln]


class TokenBucket:
    def __init__(self, mbps: float | None):
        self.rate = (mbps or 0) * 1e6 / 8
        self.cap = max(self.rate * 0.05, 64000)
        self.tokens = self.cap
        self.t = time.monotonic()

    def allow(self, n: int) -> bool:
        if not self.rate:
            return True
        now = time.monotonic()
        self.tokens = min(self.cap, self.tokens + (now - self.t) * self.rate)
        self.t = now
        if self.tokens >= n:
            self.tokens -= n
            return True
        return False


class Session:
    def __init__(self, sub: str, ue_ip: str, ul_teid: int, plan: dict):
        self.sub, self.ip, self.ul_teid = sub, ue_ip, ul_teid
        self.dl: tuple | None = None          # (gnb addr, gnb teid)
        self.ul_bucket = TokenBucket(plan.get("ul_mbps"))
        self.dl_bucket = TokenBucket(plan.get("dl_mbps"))
        self.quota = plan.get("quota_gb", 0) * 1e9
        self.ul_bytes = self.dl_bytes = 0
        self.dropped = 0
        self.gen_rate = 0.0                   # built-in DL generator, Mbit/s
        self._gen_t = time.monotonic()


class UPF:
    def __init__(self, bind=("127.0.0.1", 2152), tun: str | None = None, gw_ip: str = "10.45.0.1"):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(bind)
        self.addr = self.sock.getsockname()
        self.by_teid: dict[int, Session] = {}
        self.by_ip: dict[str, Session] = {}
        self.gw = gw_ip
        self.gw_b = socket.inet_aton(gw_ip)
        self.local_handler = None             # softswitch hook: packets UE -> gateway (SIP / RTP)
        self.lock = threading.Lock()
        self.tun_fd = self._open_tun(tun) if tun else None
        self.running = True
        self.events: list = []
        threading.Thread(target=self._n3_loop, daemon=True, name="upf-n3").start()
        threading.Thread(target=self._gen_loop, daemon=True, name="upf-gen").start()
        if self.tun_fd is not None:
            threading.Thread(target=self._tun_loop, daemon=True, name="upf-tun").start()

    # --------------------------------------------------------- sessions
    def add(self, s: Session):
        with self.lock:
            self.by_teid[s.ul_teid] = s
            self.by_ip[s.ip] = s

    def set_dl(self, ul_teid: int, gnb_addr: tuple, gnb_teid: int):
        """Create or *switch* the DL tunnel (handover path switch)."""
        with self.lock:
            s = self.by_teid[ul_teid]
            old = s.dl
            s.dl = (tuple(gnb_addr), gnb_teid)
        if old and old != s.dl:
            self.events.append(("path_switch", s.sub, old, s.dl))

    def remove(self, ul_teid: int):
        with self.lock:
            s = self.by_teid.pop(ul_teid, None)
            if s:
                self.by_ip.pop(s.ip, None)

    # --------------------------------------------------------- uplink
    def _n3_loop(self):
        while self.running:
            try:
                b, _ = self.sock.recvfrom(65535)
            except OSError:
                return
            teid, pkt = gtpu_decap(b)
            s = self.by_teid.get(teid) if teid is not None else None
            if not s or not pkt:
                continue
            if not s.ul_bucket.allow(len(pkt)) or (s.quota and s.ul_bytes + s.dl_bytes > s.quota):
                s.dropped += 1
                continue
            if len(pkt) < 20 or pkt[12:16] != socket.inet_aton(s.ip):   # anti-spoofing: source must be the UE
                s.dropped += 1
                continue
            s.ul_bytes += len(pkt)
            if self.local_handler and pkt[16:20] == self.gw_b:
                try:
                    if self.local_handler(s, pkt):
                        continue
                except Exception:                                   # noqa: BLE001
                    pass
            if self.tun_fd is not None:
                os.write(self.tun_fd, pkt)
            else:
                self._dn(s, pkt)

    def _dn(self, s: Session, pkt: bytes):
        """Built-in data network: ICMP echo + UDP echo; UDP 5001 control sets a DL generator."""
        p = ipmod.parse(pkt)
        if not p or not p["ok"]:
            return
        if p["proto"] == 1 and p.get("type") == 8:
            self.downlink(ipmod.icmp_echo(p["dst"], p["src"], p["ident"], p["seq"], p["data"], reply=True))
        elif p["proto"] == 17 and p.get("dport") == 7:
            self.downlink(ipmod.udp(p["dst"], p["src"], 7, p["sport"], p["data"]))
        elif p["proto"] == 17 and p.get("dport") == 5001:
            try:
                s.gen_rate = float(p["data"].decode() or 0)
            except ValueError:
                pass

    # --------------------------------------------------------- downlink
    def downlink(self, pkt: bytes) -> bool:
        p = ipmod.parse(pkt)
        if not p:
            return False
        s = self.by_ip.get(p["dst"])
        if not s or not s.dl:
            return False
        if not s.dl_bucket.allow(len(pkt)):
            s.dropped += 1
            return False
        s.dl_bytes += len(pkt)
        try:
            self.sock.sendto(gtpu_encap(s.dl[1], pkt), s.dl[0])
        except OSError:
            return False
        return True

    def _gen_loop(self):
        seq = 0
        while self.running:
            time.sleep(0.02)
            now = time.monotonic()
            for s in list(self.by_ip.values()):
                if s.gen_rate <= 0:
                    s._gen_t = now
                    continue
                budget = s.gen_rate * 1e6 / 8 * (now - s._gen_t)
                s._gen_t = now
                while budget > 1200:
                    seq += 1
                    self.downlink(ipmod.udp(self.gw, s.ip, 5001, 5001, struct.pack("!Id", seq, time.time()) + bytes(1160), seq))
                    budget -= 1200

    # --------------------------------------------------------- TUN (root)
    @staticmethod
    def _open_tun(name: str):
        import fcntl
        fd = os.open("/dev/net/tun", os.O_RDWR)
        ifr = struct.pack("16sH", name.encode(), 0x0001 | 0x1000)    # IFF_TUN | IFF_NO_PI
        fcntl.ioctl(fd, 0x400454CA, ifr)                               # TUNSETIFF
        return fd

    def _tun_loop(self):
        while self.running:
            self.downlink(os.read(self.tun_fd, 65535))

    def stats(self) -> list[dict]:
        return [{"sub": s.sub, "ip": s.ip, "ul_bytes": s.ul_bytes, "dl_bytes": s.dl_bytes,
                 "dropped": s.dropped, "dl_tunnel": f"{s.dl[0][0]}:{s.dl[0][1]}/{s.dl[1]:#x}" if s.dl else None}
                for s in self.by_ip.values()]

    def close(self):
        self.running = False
        self.sock.close()
