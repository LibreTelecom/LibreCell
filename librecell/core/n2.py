"""N2 (cell <-> core) transport: newline-delimited JSON over TCP, one thread per peer.

Messages (field ``t``):
  cell -> core: ng_setup, initial_ue, ue_setup_done, ul_nas, ho_required,
                ho_request_ack, path_switch, ue_release, cell_status
  core -> cell: ng_setup_ok, ue_setup, ue_reject, dl_nas, ho_request, ho_command,
                ue_release, ho_cancel
"""
from __future__ import annotations

import json
import queue
import socket
import threading


class Peer:
    def __init__(self, sock: socket.socket, on_msg=None, name: str = "peer"):
        self.sock = sock
        self.inbox: queue.Queue = queue.Queue()
        self.on_msg = on_msg
        self.alive = True
        self.name = name
        self._wl = threading.Lock()
        threading.Thread(target=self._rx, daemon=True, name=f"n2-{name}").start()

    def send(self, msg: dict):
        data = (json.dumps(msg, separators=(",", ":")) + "\n").encode()
        with self._wl:
            try:
                self.sock.sendall(data)
            except OSError:
                self.alive = False

    def _rx(self):
        buf = b""
        while self.alive:
            try:
                chunk = self.sock.recv(65536)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if self.on_msg:
                    self.on_msg(self, msg)
                else:
                    self.inbox.put(msg)
        self.alive = False
        if self.on_msg:
            self.on_msg(self, {"t": "_closed"})

    def poll(self) -> list[dict]:
        out = []
        while True:
            try:
                out.append(self.inbox.get_nowait())
            except queue.Empty:
                return out

    def close(self):
        self.alive = False
        try:
            self.sock.close()
        except OSError:
            pass


def connect(host: str, port: int, name: str = "cell") -> Peer:
    s = socket.create_connection((host, port), timeout=10)
    s.settimeout(None)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return Peer(s, name=name)


class Server:
    def __init__(self, host: str, port: int, on_msg):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(16)
        self.addr = self.sock.getsockname()
        self.on_msg = on_msg
        self.peers: list[Peer] = []
        threading.Thread(target=self._accept, daemon=True, name="n2-accept").start()

    def _accept(self):
        while True:
            try:
                c, a = self.sock.accept()
            except OSError:
                return
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.peers.append(Peer(c, self.on_msg, name=f"{a[0]}:{a[1]}"))

    def close(self):
        self.sock.close()
        for p in self.peers:
            p.close()
