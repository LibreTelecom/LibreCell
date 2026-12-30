"""HARQ: 16 stop-and-wait processes per UE per carrier, incremental redundancy
(RV 0,2,3,1) and code-block-group retransmission: only the CB groups the receiver
NACKed go out again, so a retransmission is usually a fraction of the TB."""
from __future__ import annotations

from dataclasses import dataclass, field

N_PROC = 16
RV_SEQ = (0, 2, 3, 1)
MAX_TX = 4


@dataclass
class TxProcess:
    pid: int
    tb: object = None                 # phy.transport.TxTB
    tbs: int = 0
    ndi: int = 0
    tx_count: int = 0
    cbg_mask: int = 0xFF
    pending_ack: bool = False
    sent_slot: int = -1
    mcs: int = 0
    sdus: list = field(default_factory=list)    # for stats / re-queue on failure

    @property
    def rv(self) -> int:
        return RV_SEQ[(self.tx_count - 1) % 4] if self.tx_count else 0

    @property
    def busy(self) -> bool:
        return self.tb is not None


class HarqTx:
    def __init__(self):
        self.procs = [TxProcess(i) for i in range(N_PROC)]
        self.stats = {"new": 0, "retx": 0, "ack": 0, "nack": 0, "drop": 0, "cbg_retx_saved": 0}

    def free(self) -> TxProcess | None:
        for p in self.procs:
            if not p.busy:
                return p
        return None

    def retx_ready(self) -> list[TxProcess]:
        return [p for p in self.procs if p.busy and not p.pending_ack]

    def start(self, p: TxProcess, tb, tbs: int, mcs: int, slot: int):
        p.tb, p.tbs, p.mcs = tb, tbs, mcs
        p.ndi ^= 1
        p.tx_count = 1
        p.cbg_mask = 0xFF
        p.pending_ack, p.sent_slot = True, slot
        self.stats["new"] += 1

    def retransmit(self, p: TxProcess, slot: int):
        p.tx_count += 1
        p.pending_ack, p.sent_slot = True, slot
        self.stats["retx"] += 1

    def feedback(self, pid: int, ack: bool, nack_mask: int = 0xFF) -> str:
        """Returns 'ack' | 'retx' | 'drop' | 'stale'."""
        p = self.procs[pid]
        if not p.busy or not p.pending_ack:
            return "stale"
        p.pending_ack = False
        if ack:
            self.stats["ack"] += 1
            p.tb = None
            return "ack"
        self.stats["nack"] += 1
        if p.tx_count >= MAX_TX:
            self.stats["drop"] += 1
            p.tb = None
            return "drop"
        n_groups = bin(p.cbg_mask & 0xFF).count("1")
        p.cbg_mask = nack_mask or 0xFF
        self.stats["cbg_retx_saved"] += max(0, n_groups - bin(p.cbg_mask).count("1"))
        return "retx"

    def timeout(self, slot: int, max_age: int = 8):
        """No feedback (lost UL): treat as NACK of everything."""
        for p in self.procs:
            if p.busy and p.pending_ack and slot - p.sent_slot > max_age:
                self.feedback(p.pid, False, 0xFF)


class HarqRx:
    """Receiver side: one soft buffer per process, flushed when NDI toggles."""

    def __init__(self, soft_factory):
        self.buf = [soft_factory() for _ in range(N_PROC)]
        self.ndi = [-1] * N_PROC
        self.stats = {"ok": 0, "fail": 0, "combined_ok": 0}

    def get(self, pid: int, ndi: int, tbs: int):
        b = self.buf[pid]
        if ndi != self.ndi[pid] or b.tbs != tbs:
            self.ndi[pid] = ndi
            b.reset(tbs)
        return b
