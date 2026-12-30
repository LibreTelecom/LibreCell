"""M3UA (RFC 4666) over SCTP (PPID 3), or TCP for lab setups.

``M3uaLink`` acts as an ASP towards a signalling gateway / STP ("client"), or
as the peer side ("server", IPSP-style) so two LibreCell cores, or a test
harness, can interconnect directly. It brings the association to ASP-ACTIVE,
answers heartbeats, reconnects on failure and delivers MTP3 user data:
``on_data(si, opc, dpc, sls, payload)``.
"""
from __future__ import annotations

import socket
import struct
import threading
import time

# message classes / types
MGMT, TRANSFER, SSNM, ASPSM, ASPTM = 0, 1, 2, 3, 4
ERR, NTFY = 0, 1
DATA = 1
DUNA, DAVA, DAUD, SCON, DUPU = 1, 2, 3, 4, 5
ASPUP, ASPDN, BEAT, ASPUP_ACK, ASPDN_ACK, BEAT_ACK = 1, 2, 3, 4, 5, 6
ASPAC, ASPIA, ASPAC_ACK, ASPIA_ACK = 1, 2, 3, 4
# parameter tags
T_INFO, T_RC, T_DIAG, T_HB, T_TRAFFIC, T_ERRCODE, T_STATUS, T_ASPID = 0x0004, 0x0006, 0x0007, 0x0009, 0x000B, 0x000C, 0x000D, 0x0011
T_APC, T_NA, T_PDATA = 0x0012, 0x0200, 0x0210
SI_SCCP, SI_TUP, SI_ISUP = 3, 4, 5
PPID_M3UA = 3
SCTP_SNDRCV = 1
_SNDRCV = struct.Struct("=HHHxxIIIIIi")


def param(tag: int, value: bytes) -> bytes:
    ln = 4 + len(value)
    return struct.pack("!HH", tag, ln) + value + b"\x00" * ((4 - ln % 4) % 4)


def msg(cls: int, typ: int, params: bytes = b"") -> bytes:
    return struct.pack("!BBBBI", 1, 0, cls, typ, 8 + len(params)) + params


def parse_params(b: bytes) -> dict[int, bytes]:
    out, i = {}, 0
    while i + 4 <= len(b):
        tag, ln = struct.unpack_from("!HH", b, i)
        if ln < 4:
            break
        out[tag] = b[i + 4:i + ln]
        i += ln + (4 - ln % 4) % 4
    return out


def protocol_data(opc: int, dpc: int, si: int, ni: int, mp: int, sls: int, data: bytes) -> bytes:
    return struct.pack("!IIBBBB", opc, dpc, si, ni, mp, sls) + data


def parse_protocol_data(b: bytes) -> dict:
    opc, dpc, si, ni, mp, sls = struct.unpack_from("!IIBBBB", b)
    return {"opc": opc, "dpc": dpc, "si": si, "ni": ni, "mp": mp, "sls": sls, "data": b[12:]}


def pc_str(pc: int, fmt: str = "3-8-3") -> str:
    """ITU 14-bit point code in 3-8-3 notation."""
    return f"{pc >> 11 & 7}-{pc >> 3 & 0xFF}-{pc & 7}" if fmt == "3-8-3" else str(pc)


def parse_pc(s) -> int:
    if isinstance(s, int):
        return s
    s = str(s)
    if "-" in s:
        a, b, c = (int(x) for x in s.split("-"))
        return a << 11 | b << 3 | c
    return int(s)


class M3uaLink:
    def __init__(self, name: str, host: str, port: int = 2905, mode: str = "client", transport: str = "sctp",
                 local_pc=1, remote_pc=2, ni: int = 2, routing_context: int | None = None,
                 on_data=None, on_state=None, bind: str = "0.0.0.0"):
        self.name, self.host, self.port, self.mode = name, host, int(port), mode
        self.transport = transport
        self.opc, self.dpc = parse_pc(local_pc), parse_pc(remote_pc)
        self.ni, self.rc = int(ni), routing_context
        self.on_data, self.on_state = on_data, on_state
        self.bind = bind
        self.state = "down"                  # down | connecting | up (ASP-INACTIVE) | active
        self.sock: socket.socket | None = None
        self.srv: socket.socket | None = None
        self.lock = threading.Lock()
        self.running = True
        self.stats = {"tx": 0, "rx": 0, "reconnects": 0}
        self.listen_addr = None
        if mode == "server":
            self.srv = self._new_sock()
            self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.srv.bind((bind if bind != "0.0.0.0" else host, self.port))
            self.srv.listen(4)
            self.listen_addr = self.srv.getsockname()
        threading.Thread(target=self._run, daemon=True, name=f"m3ua-{name}").start()
        threading.Thread(target=self._beat, daemon=True, name=f"m3ua-beat-{name}").start()

    # --------------------------------------------------------------- socket
    def _new_sock(self):
        if self.transport == "sctp":
            return socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_SCTP)
        return socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    def _send_raw(self, data: bytes, stream: int = 0):
        s = self.sock
        if not s:
            return False
        try:
            with self.lock:
                if self.transport == "sctp":
                    try:
                        cmsg = _SNDRCV.pack(stream, 0, 0, socket.htonl(PPID_M3UA), 0, 0, 0, 0, 0)
                        s.sendmsg([data], [(socket.IPPROTO_SCTP, SCTP_SNDRCV, cmsg)])
                    except OSError:
                        s.sendall(data)
                else:
                    s.sendall(data)
            self.stats["tx"] += 1
            return True
        except OSError:
            self._set("down")
            return False

    def _set(self, st: str):
        if st != self.state:
            self.state = st
            if self.on_state:
                try:
                    self.on_state(self, st)
                except Exception:          # noqa: BLE001
                    pass

    # --------------------------------------------------------------- main loop
    def _run(self):
        while self.running:
            try:
                if self.mode == "server":
                    self.srv.settimeout(1.0)
                    try:
                        s, _ = self.srv.accept()
                    except socket.timeout:
                        continue
                    self.sock = s
                    self._set("connecting")
                else:
                    self._set("connecting")
                    s = self._new_sock()
                    s.settimeout(5)
                    s.connect((self.host, self.port))
                    self.sock = s
                    self._send_raw(msg(ASPSM, ASPUP, param(T_INFO, b"LibreCell")))
                s.settimeout(None)
                self._read(s)
            except OSError:
                pass
            self._set("down")
            try:
                if self.sock:
                    self.sock.close()
            except OSError:
                pass
            self.sock = None
            if self.running and self.mode == "client":
                self.stats["reconnects"] += 1
                time.sleep(2)

    def _read(self, s):
        buf = b""
        while self.running:
            chunk = s.recv(65536)
            if not chunk:
                return
            buf += chunk
            while len(buf) >= 8:
                ln = struct.unpack_from("!I", buf, 4)[0]
                if ln < 8:
                    return
                if len(buf) < ln:
                    break
                m, buf = buf[:ln], buf[ln:]
                self._handle(m)

    def _handle(self, m: bytes):
        _, _, cls, typ, _ = struct.unpack_from("!BBBBI", m)
        p = parse_params(m[8:])
        self.stats["rx"] += 1
        if cls == ASPSM:
            if typ == ASPUP:
                self._send_raw(msg(ASPSM, ASPUP_ACK))
                self._set("up")
            elif typ == ASPUP_ACK:
                self._set("up")
                params = param(T_TRAFFIC, struct.pack("!I", 2))
                if self.rc is not None:
                    params = param(T_RC, struct.pack("!I", self.rc)) + params
                self._send_raw(msg(ASPTM, ASPAC, params))
            elif typ == BEAT:
                self._send_raw(msg(ASPSM, BEAT_ACK, param(T_HB, p.get(T_HB, b""))))
            elif typ == ASPDN:
                self._send_raw(msg(ASPSM, ASPDN_ACK))
                self._set("down")
        elif cls == ASPTM:
            if typ == ASPAC:
                self._send_raw(msg(ASPTM, ASPAC_ACK, param(T_TRAFFIC, p.get(T_TRAFFIC, struct.pack("!I", 2)))))
                self._set("active")
            elif typ == ASPAC_ACK:
                self._set("active")
            elif typ == ASPIA:
                self._send_raw(msg(ASPTM, ASPIA_ACK))
                self._set("up")
        elif cls == TRANSFER and typ == DATA and T_PDATA in p:
            d = parse_protocol_data(p[T_PDATA])
            if self.on_data:
                self.on_data(d["si"], d["opc"], d["dpc"], d["sls"], d["data"])
        elif cls == MGMT and typ == NTFY:
            pass                                  # AS state changes: informational
        elif cls == SSNM:
            pass                                  # DUNA/DAVA: destination (un)available

    def _beat(self):
        while self.running:
            time.sleep(30)
            if self.state in ("up", "active"):
                self._send_raw(msg(ASPSM, BEAT, param(T_HB, struct.pack("!d", time.time()))))

    # --------------------------------------------------------------- API
    def send(self, si: int, data: bytes, sls: int = 0) -> bool:
        if self.state != "active":
            return False
        params = b""
        if self.rc is not None:
            params += param(T_RC, struct.pack("!I", self.rc))
        params += param(T_PDATA, protocol_data(self.opc, self.dpc, si, self.ni, 0, sls & 0x0F, data))
        return self._send_raw(msg(TRANSFER, DATA, params), stream=1 + (sls % 2) if self.transport == "sctp" else 0)

    def wait_active(self, timeout: float = 5.0) -> bool:
        t = time.time() + timeout
        while time.time() < t:
            if self.state == "active":
                return True
            time.sleep(0.02)
        return False

    def status(self) -> dict:
        return {"name": self.name, "state": self.state, "mode": self.mode, "transport": self.transport,
                "peer": f"{self.host}:{self.port}", "opc": pc_str(self.opc), "dpc": pc_str(self.dpc), **self.stats}

    def close(self):
        self.running = False
        for s in (self.sock, self.srv):
            try:
                if s:
                    s.close()
            except OSError:
                pass
