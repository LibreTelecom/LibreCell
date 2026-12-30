"""RTP (RFC 3550) packets, G.711 A-law / mu-law codecs (pure Python), a test
tone generator and the media relay endpoints used by the softswitch."""
from __future__ import annotations

import math
import socket
import struct
import threading

RTP = struct.Struct("!BBHII")
PT_PCMU, PT_PCMA = 0, 8
FRAME = 160                    # 20 ms at 8 kHz


def rtp_pack(pt: int, seq: int, ts: int, ssrc: int, payload: bytes, marker: bool = False) -> bytes:
    return RTP.pack(0x80, (0x80 if marker else 0) | pt, seq & 0xFFFF, ts & 0xFFFFFFFF, ssrc) + payload


def rtp_parse(b: bytes) -> dict | None:
    if len(b) < 12 or b[0] >> 6 != 2:
        return None
    v, mpt, seq, ts, ssrc = RTP.unpack_from(b)
    off = 12 + 4 * (v & 0x0F)
    if v & 0x10 and len(b) >= off + 4:                       # header extension
        off += 4 + 4 * struct.unpack("!H", b[off + 2:off + 4])[0]
    return {"pt": mpt & 0x7F, "marker": bool(mpt & 0x80), "seq": seq, "ts": ts, "ssrc": ssrc, "payload": b[off:]}


# ---------------------------------------------------------------------------- G.711
def _alaw_enc(s: int) -> int:
    sign = 0x80 if s >= 0 else 0
    s = min(32767, abs(s)) >> 3
    if s < 32:
        v = s >> 1
    else:
        exp = s.bit_length() - 5
        v = (exp << 4) | ((s >> exp) & 0x0F)
    return (v | sign) ^ 0x55


def _alaw_dec(a: int) -> int:
    a ^= 0x55
    exp, man = (a >> 4) & 7, a & 0x0F
    s = (man << 4) + 8 if exp == 0 else ((man << 4) + 0x108) << (exp - 1)
    return s if a & 0x80 else -s


def _ulaw_enc(s: int) -> int:
    sign = 0 if s >= 0 else 0x80
    s = min(32635, abs(s)) + 0x84
    exp = s.bit_length() - 8
    return ~(sign | (exp << 4) | ((s >> (exp + 3)) & 0x0F)) & 0xFF


def _ulaw_dec(u: int) -> int:
    u = ~u & 0xFF
    exp, man = (u >> 4) & 7, u & 0x0F
    s = (((man << 3) + 0x84) << exp) - 0x84
    return -s if u & 0x80 else s


ALAW_ENC = bytes(_alaw_enc(i - 32768) for i in range(0, 65536, 8))      # index: (s+32768)>>3
ALAW_DEC = [_alaw_dec(i) for i in range(256)]
ULAW_DEC = [_ulaw_dec(i) for i in range(256)]
ULAW_ENC = bytes(_ulaw_enc(i - 32768) for i in range(0, 65536, 8))
A2U = bytes(ULAW_ENC[(ALAW_DEC[i] + 32768) >> 3] for i in range(256))
U2A = bytes(ALAW_ENC[(ULAW_DEC[i] + 32768) >> 3] for i in range(256))


def encode(pcm: list[int], pt: int) -> bytes:
    t = ALAW_ENC if pt == PT_PCMA else ULAW_ENC
    return bytes(t[(max(-32768, min(32767, s)) + 32768) >> 3] for s in pcm)


def decode(b: bytes, pt: int) -> list[int]:
    t = ALAW_DEC if pt == PT_PCMA else ULAW_DEC
    return [t[x] for x in b]


def transcode(pkt: bytes, to_pt: int) -> bytes:
    """Re-pack an RTP packet between PCMA and PCMU (other payloads pass unchanged)."""
    r = rtp_parse(pkt)
    if not r or r["pt"] == to_pt or r["pt"] not in (PT_PCMA, PT_PCMU) or to_pt not in (PT_PCMA, PT_PCMU):
        return pkt
    tab = A2U if r["pt"] == PT_PCMA else U2A
    return pkt[:1] + bytes([(pkt[1] & 0x80) | to_pt]) + pkt[2:len(pkt) - len(r["payload"])] + r["payload"].translate(tab)


def tone(freq: float, n: int, start: int = 0, amp: int = 8000) -> list[int]:
    return [int(amp * math.sin(2 * math.pi * freq * (start + i) / 8000)) for i in range(n)]


def tone_freq(pcm: list[int]) -> float:
    """Dominant frequency estimate from zero crossings (enough to verify a test tone)."""
    z = sum(1 for a, b in zip(pcm, pcm[1:]) if (a < 0) != (b < 0))
    return z * 8000 / (2 * max(1, len(pcm) - 1))


# ---------------------------------------------------------------------------- relay endpoints
class UdpMedia:
    """A real UDP socket for a trunk / MGW leg. ``on_rtp(endpoint, packet)``."""

    def __init__(self, ip: str, port_range=(30000, 39999), public_ip: str | None = None, port: int | None = None):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if port:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            port_range = (port, port + 1)
        for p in range(port_range[0], port_range[1], 2):
            try:
                self.sock.bind((ip, p))
                break
            except OSError:
                continue
        else:
            self.sock.bind((ip, 0))
        self.port = self.sock.getsockname()[1]
        self.ip = public_ip or ip
        self.remote: tuple | None = None
        self.pt = PT_PCMA
        self.on_rtp = None
        self.latch = True                 # symmetric RTP: follow the source address (NAT)
        self.rx = self.tx = 0
        self.running = True
        threading.Thread(target=self._loop, daemon=True, name=f"rtp-{self.port}").start()

    def _loop(self):
        while self.running:
            try:
                b, src = self.sock.recvfrom(2048)
            except OSError:
                return
            if self.latch:
                self.remote = src
            self.rx += 1
            if self.on_rtp:
                self.on_rtp(self, b)

    def send(self, pkt: bytes):
        if self.remote:
            self.tx += 1
            try:
                self.sock.sendto(transcode(pkt, self.pt), self.remote)
            except OSError:
                pass

    def close(self):
        self.running = False
        self.sock.close()


class BearerMedia:
    """Media endpoint towards a LibreCell UE: RTP inside the UE's data bearer,
    injected through the UPF (no real socket). Port allocated from the gateway."""

    def __init__(self, upf, gw_ip: str, port: int, ue_ip: str):
        self.upf, self.ip, self.port, self.ue_ip = upf, gw_ip, port, ue_ip
        self.remote: tuple | None = None
        self.pt = PT_PCMA
        self.on_rtp = None
        self.rx = self.tx = 0

    def deliver(self, pkt: bytes, src_port: int):          # from UPF hook
        self.remote = (self.ue_ip, src_port)
        self.rx += 1
        if self.on_rtp:
            self.on_rtp(self, pkt)

    def send(self, pkt: bytes):
        if self.remote:
            from ..core import ip as ipmod
            self.tx += 1
            self.upf.downlink(ipmod.udp(self.ip, self.remote[0], self.port, self.remote[1], transcode(pkt, self.pt),
                                        tos=0xB8))

    def close(self):
        pass
