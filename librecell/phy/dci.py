"""Downlink Control Information (DCI) and the slot control header (carries MIB/SSB).

Header (10 bytes): frame(2) slot(1) cell_id(2) punct_bitmap(2) ssb_beam(1) n_dci(1) flags(1)
DCI   (9 bytes):  rnti(2) flags(1) harq|mcs(1) sb_start|sb_len-1(1) sym_start|sym_len(1)
                  tbs(2) cbg_mask(1)
flags: bit7 dir(1=UL) bit6 ndi bit5-4 rv bit3 layer bit2-0 kind
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

KIND_DATA = 0
KIND_RAR = 1          # msgB (2-step RACH response)
KIND_SIB = 2

HDR = struct.Struct(">HBHHBBB")
DCI_S = struct.Struct(">HBBBBHB")

SI_RNTI = 0xFFFF
RA_RNTI = 0xFFFE


@dataclass
class DCI:
    rnti: int
    ul: bool = False
    harq: int = 0
    ndi: int = 0
    rv: int = 0
    mcs: int = 0
    sb_start: int = 0
    sb_len: int = 1
    sym_start: int = 3
    sym_len: int = 11
    tbs: int = 0              # transport block size in bytes
    layer: int = 0            # MU-MIMO layer (OCC index)
    kind: int = KIND_DATA
    cbg_mask: int = 0xFF      # which code-block groups are (re)transmitted
    carrier: int = 0          # local only: component carrier index

    def pack(self) -> bytes:
        fl = (self.ul << 7) | ((self.ndi & 1) << 6) | ((self.rv & 3) << 4) | ((self.layer & 1) << 3) | (self.kind & 7)
        return DCI_S.pack(self.rnti, fl, ((self.harq & 15) << 4) | (self.mcs & 15),
                          ((self.sb_start & 15) << 4) | ((self.sb_len - 1) & 15),
                          ((self.sym_start & 15) << 4) | (self.sym_len & 15),
                          self.tbs & 0xFFFF, self.cbg_mask & 0xFF)

    @classmethod
    def unpack(cls, b: bytes) -> "DCI":
        rnti, fl, hm, sb, sy, tbs, cbg = DCI_S.unpack(b)
        return cls(rnti=rnti, ul=bool(fl >> 7), ndi=(fl >> 6) & 1, rv=(fl >> 4) & 3,
                   layer=(fl >> 3) & 1, kind=fl & 7, harq=hm >> 4, mcs=hm & 15,
                   sb_start=sb >> 4, sb_len=(sb & 15) + 1, sym_start=sy >> 4,
                   sym_len=sy & 15, tbs=tbs, cbg_mask=cbg)


@dataclass
class SlotHeader:
    frame: int
    slot: int
    cell_id: int
    punct: int                 # bit i = 1 -> sub-band i punctured
    ssb_beam: int = 0
    flags: int = 0
    dcis: list = field(default_factory=list)

    def pack(self) -> bytes:
        out = HDR.pack(self.frame & 0xFFFF, self.slot & 0xFF, self.cell_id, self.punct,
                       self.ssb_beam, len(self.dcis), self.flags)
        for d in self.dcis:
            out += d.pack()
        return out

    @classmethod
    def unpack(cls, b: bytes) -> "SlotHeader":
        fr, sl, cid, pu, beam, n, fl = HDR.unpack(b[:HDR.size])
        h = cls(frame=fr, slot=sl, cell_id=cid, punct=pu, ssb_beam=beam, flags=fl)
        off = HDR.size
        for _ in range(n):
            h.dcis.append(DCI.unpack(b[off:off + DCI_S.size]))
            off += DCI_S.size
        return h

    @staticmethod
    def max_dcis(payload_bytes: int) -> int:
        return max(0, (payload_bytes - HDR.size) // DCI_S.size)
