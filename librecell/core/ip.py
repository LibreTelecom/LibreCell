"""Minimal IPv4 / UDP / ICMP packet building and parsing (with checksums)."""
from __future__ import annotations

import socket
import struct


def csum(b: bytes) -> int:
    if len(b) % 2:
        b += b"\x00"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int = 0, ttl: int = 64, tos: int = 0) -> bytes:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, tos, 20 + len(payload), ident & 0xFFFF, 0x4000, ttl, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    return hdr + payload


def udp(src: str, dst: str, sport: int, dport: int, data: bytes, ident: int = 0, tos: int = 0) -> bytes:
    u = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    ph = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 17, len(u))
    c = csum(ph + u) or 0xFFFF
    return ipv4(src, dst, 17, u[:6] + struct.pack("!H", c) + u[8:], ident, tos=tos)


def icmp_echo(src: str, dst: str, ident: int, seq: int, data: bytes = b"", reply: bool = False) -> bytes:
    body = struct.pack("!BBHHH", 0 if reply else 8, 0, 0, ident, seq) + data
    body = body[:2] + struct.pack("!H", csum(body)) + body[4:]
    return ipv4(src, dst, 1, body, seq)


def parse(pkt: bytes) -> dict | None:
    if len(pkt) < 20 or pkt[0] >> 4 != 4:
        return None
    ihl = (pkt[0] & 15) * 4
    total, proto = struct.unpack("!H", pkt[2:4])[0], pkt[9]
    d = {"src": socket.inet_ntoa(pkt[12:16]), "dst": socket.inet_ntoa(pkt[16:20]), "proto": proto, "tos": pkt[1],
         "len": total, "ok": csum(pkt[:ihl]) == 0}
    body = pkt[ihl:total]
    if proto == 17 and len(body) >= 8:
        d["sport"], d["dport"] = struct.unpack("!HH", body[:4])
        d["data"] = body[8:]
    elif proto == 1 and len(body) >= 8:
        d["type"], d["code"] = body[0], body[1]
        d["ident"], d["seq"] = struct.unpack("!HH", body[4:8])
        d["data"] = body[8:]
    return d


class IpPool:
    def __init__(self, cidr: str = "10.45.0.0/16"):
        net, bits = cidr.split("/")
        self.base = struct.unpack("!I", socket.inet_aton(net))[0]
        self.size = 1 << (32 - int(bits))
        self.gw = self._ip(1)
        self.used: dict[str, str] = {}           # ip -> owner
        self.by_owner: dict[str, str] = {}
        self.next = 2

    def _ip(self, i: int) -> str:
        return socket.inet_ntoa(struct.pack("!I", self.base + i))

    def alloc(self, owner: str) -> str:
        if owner in self.by_owner:
            return self.by_owner[owner]
        for _ in range(self.size - 3):
            ip = self._ip(self.next)
            self.next = self.next + 1 if self.next < self.size - 2 else 2
            if ip not in self.used:
                self.used[ip] = owner
                self.by_owner[owner] = ip
                return ip
        raise RuntimeError("IP pool exhausted")

    def release(self, owner: str):
        ip = self.by_owner.pop(owner, None)
        if ip:
            self.used.pop(ip, None)
