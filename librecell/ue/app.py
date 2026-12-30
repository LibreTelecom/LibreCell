"""UE traffic: periodic ping to the gateway (air-time RTT), optional DL stream
request (UDP 5001 -> UPF generator) and UL stream, with loss / throughput stats."""
from __future__ import annotations

import struct
import time

from ..core import ip as ipmod


class TrafficApp:
    def __init__(self, ping_every: int = 40, dl_mbps: float = 0.0, ul_kbps_per_slot: float = 0.0, phone=None):
        from .phone import Phone
        self.phone = phone if phone is not None else Phone()
        self.ping_every = ping_every
        self.dl_mbps = dl_mbps
        self.ul_bytes_per_slot = ul_kbps_per_slot
        self.gw = ""
        self.seq = 0
        self.sent: dict[int, int] = {}
        self.rtt_slots: list[int] = []
        self.lost = 0
        self.rx_bytes = 0
        self.rx_pkts = 0
        self.tx_bytes = 0
        self.dl_seq_last = 0
        self.dl_gaps = 0
        self._t0 = None
        self._rx_window: list = []

    def start(self, ue, accept: dict):
        self.gw = accept.get("gw", "10.45.0.1")
        if self.phone:
            self.phone.start(ue, self.gw)
        if self.dl_mbps:
            ue.send_ip(ipmod.udp(ue.ip, self.gw, 40000, 5001, str(self.dl_mbps).encode()))

    def set_dl(self, ue, mbps: float):
        self.dl_mbps = mbps
        if ue.ip:
            ue.send_ip(ipmod.udp(ue.ip, self.gw, 40000, 5001, str(mbps).encode()))

    def tick(self, ue, slot: int):
        if not ue.ip:
            return
        if self.phone:
            self.phone.tick(ue, slot)
        if self.ping_every and slot % self.ping_every == 0:
            self.seq = (self.seq + 1) & 0xFFFF
            self.sent[self.seq] = slot
            ue.send_ip(ipmod.icmp_echo(ue.ip, self.gw, 0x1C, self.seq, struct.pack("!I", slot)))
            for s, t in list(self.sent.items()):
                if slot - t > 400:
                    self.lost += 1
                    del self.sent[s]
        if self.ul_bytes_per_slot:
            n = int(self.ul_bytes_per_slot)
            while n > 0:
                ue.send_ip(ipmod.udp(ue.ip, self.gw, 40001, 9, bytes(min(n, 1200))))
                self.tx_bytes += min(n, 1200)
                n -= 1200

    def on_packet(self, ue, pkt: bytes):
        p = ipmod.parse(pkt)
        if not p:
            return
        self.rx_bytes += len(pkt)
        if self.phone and self.phone.on_packet(ue, p):
            return
        self.rx_pkts += 1
        self._rx_window = (self._rx_window + [(ue.slot, len(pkt))])[-400:]
        if p["proto"] == 1 and p.get("type") == 0 and p.get("seq") in self.sent:
            self.rtt_slots = (self.rtt_slots + [ue.slot - self.sent.pop(p["seq"])])[-50:]
        elif p["proto"] == 17 and p.get("sport") == 5001 and len(p["data"]) >= 4:
            seq = struct.unpack("!I", p["data"][:4])[0]
            if self.dl_seq_last and seq > self.dl_seq_last + 1:
                self.dl_gaps += seq - self.dl_seq_last - 1
            self.dl_seq_last = max(self.dl_seq_last, seq)

    def throughput_bytes_per_slot(self) -> float:
        w = self._rx_window
        if len(w) < 2:
            return 0.0
        span = max(1, w[-1][0] - w[0][0])
        return sum(n for _, n in w) / span

    def status(self) -> dict:
        r = self.rtt_slots
        return {"pings_ok": len(r), "lost": self.lost, "rtt_slots_avg": round(sum(r) / len(r), 1) if r else None,
                "rx_bytes": self.rx_bytes, "tx_bytes": self.tx_bytes, "dl_gaps": self.dl_gaps,
                "dl_mbps_req": self.dl_mbps, "bytes_per_slot": round(self.throughput_bytes_per_slot(), 1),
                "phone": self.phone.status() if self.phone else None}
