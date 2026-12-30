"""Dynamic Channel Selection and the AFC client.

AFC: request/response follow the WInnForum "AFC System to AP Interface" JSON
(availableSpectrumInquiryRequests / ...Responses, global operating classes
131-134, 137). ``MockAFC`` is a local AFC system with configurable incumbent
fixed links, for testing Standard Power without a commercial AFC operator.

DCS: scores every candidate channel by its allowed power (AFC grant, or the
LPI/VLP fixed limit) minus a penalty for measured busy airtime, and moves the
cell when the serving channel degrades clearly below an alternative.
"""
from __future__ import annotations

import json
import math
import time
import urllib.request
from dataclasses import dataclass, field

from ..phy.numerology import channel_center_mhz, channels_for_bw, SUBBAND_MHZ
from .regulatory import limits

OP_CLASS = {20: 131, 40: 132, 80: 133, 160: 134, 320: 137}


def afc_request(serial: str, lat: float, lon: float, height_m: float, bw_mhz: int,
                cert_id: str = "LIBRECELL-0001", indoor: bool = False, req_id: str = "0") -> dict:
    return {"version": "1.4", "availableSpectrumInquiryRequests": [{
        "requestId": req_id,
        "deviceDescriptor": {"serialNumber": serial, "certificationId": [
            {"rulesetId": "US_47_CFR_PART_15_SUBPART_E", "id": cert_id}]},
        "location": {"ellipse": {"center": {"latitude": lat, "longitude": lon},
                                 "majorAxis": 50, "minorAxis": 50, "orientation": 0},
                     "elevation": {"height": height_m, "heightType": "AGL", "verticalUncertainty": 3},
                     "indoorDeployment": 1 if indoor else 2},
        "inquiredFrequencyRange": [{"lowFrequency": 5925, "highFrequency": 7125}],
        "inquiredChannels": [{"globalOperatingClass": OP_CLASS[bw_mhz]}]}]}


@dataclass
class AfcGrant:
    psd_by_20mhz: dict = field(default_factory=dict)     # low freq MHz -> max PSD dBm/MHz
    eirp_by_channel: dict = field(default_factory=dict)  # channel -> max EIRP dBm
    expires: float = 0.0

    def channel_psd(self, ch: int, bw: int) -> float | None:
        c = channel_center_mhz(ch)
        lows = [c - bw / 2 + i * SUBBAND_MHZ for i in range(bw // SUBBAND_MHZ)]
        vals = [self.psd_by_20mhz.get(int(lo)) for lo in lows]
        if any(v is None for v in vals):
            return None
        return min(vals)

    @classmethod
    def from_response(cls, resp: dict) -> "AfcGrant":
        r = resp["availableSpectrumInquiryResponses"][0]
        if r["response"]["responseCode"] != 0:
            raise ValueError(f"AFC refused: {r['response']}")
        g = cls()
        for f in r.get("availableFrequencyInfo", []):
            lo, hi = f["frequencyRange"]["lowFrequency"], f["frequencyRange"]["highFrequency"]
            for start in range(int(lo), int(hi), SUBBAND_MHZ):
                g.psd_by_20mhz[start] = min(f["maxPsd"], g.psd_by_20mhz.get(start, 99))
        for ci in r.get("availableChannelInfo", []):
            for ch, e in zip(ci["channelCfi"], ci["maxEirp"]):
                g.eirp_by_channel[ch] = e
        exp = r.get("availabilityExpireTime")
        g.expires = time.time() + 86400 if not exp else time.mktime(time.strptime(exp, "%Y-%m-%dT%H:%M:%SZ"))
        return g


class AfcClient:
    def __init__(self, url: str | None = None, local=None):
        self.url, self.local = url, local
        self.grant: AfcGrant | None = None

    def query(self, req: dict) -> AfcGrant:
        if self.local is not None:
            resp = self.local.handle(req)
        else:
            r = urllib.request.Request(self.url, data=json.dumps(req).encode(),
                                       headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(r, timeout=15) as f:
                resp = json.loads(f.read())
        self.grant = AfcGrant.from_response(resp)
        return self.grant

    def valid(self) -> bool:
        return self.grant is not None and self.grant.expires > time.time()


class MockAFC:
    """Local AFC system. Incumbents: (low MHz, high MHz, lat, lon, protection radius km)."""

    def __init__(self, incumbents=None, base_psd: float = 23.0):
        self.incumbents = incumbents or [(6525, 6585, 0.0, 0.0, 30.0)]
        self.base_psd = base_psd

    def handle(self, req: dict) -> dict:
        out = []
        for q in req["availableSpectrumInquiryRequests"]:
            c = q["location"]["ellipse"]["center"]
            freq = []
            for lo in range(5925, 7125, SUBBAND_MHZ):
                psd = self.base_psd
                for (ilo, ihi, la, lo_, rkm) in self.incumbents:
                    d = _km(c["latitude"], c["longitude"], la, lo_)
                    if lo < ihi and lo + SUBBAND_MHZ > ilo and d < rkm:
                        psd = min(psd, -99 if d < rkm / 3 else self.base_psd - 20 * (1 - d / rkm) * 3)
                if psd > -10:
                    freq.append({"frequencyRange": {"lowFrequency": lo, "highFrequency": lo + SUBBAND_MHZ},
                                 "maxPsd": round(psd, 1)})
            chans = []
            for oc_bw, oc in OP_CLASS.items():
                for ch in channels_for_bw(oc_bw):
                    cc = channel_center_mhz(ch)
                    ps = [f["maxPsd"] for f in freq if cc - oc_bw / 2 <= f["frequencyRange"]["lowFrequency"] < cc + oc_bw / 2]
                    if len(ps) == oc_bw // SUBBAND_MHZ:
                        chans.append((oc, ch, min(36.0, min(ps) + 10 * math.log10(oc_bw))))
            info = {}
            for oc, ch, e in chans:
                info.setdefault(oc, ([], []))
                info[oc][0].append(ch)
                info[oc][1].append(round(e, 1))
            out.append({"requestId": q["requestId"], "rulesetId": "US_47_CFR_PART_15_SUBPART_E",
                        "availableFrequencyInfo": freq,
                        "availableChannelInfo": [{"globalOperatingClass": oc, "channelCfi": v[0], "maxEirp": v[1]}
                                                 for oc, v in info.items()],
                        "availabilityExpireTime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 86400)),
                        "response": {"responseCode": 0, "shortDescription": "Success"}})
        return {"version": "1.4", "availableSpectrumInquiryResponses": out}


def _km(a, b, c, d):
    r = math.radians
    x = (r(d) - r(b)) * math.cos((r(a) + r(c)) / 2)
    y = r(c) - r(a)
    return 6371 * math.hypot(x, y)


class DCS:
    def __init__(self, bw_mhz: int, regulatory: str, mode: str, afc: AfcClient | None = None,
                 busy_penalty_db: float = 30.0, switch_margin_db: float = 6.0):
        self.bw, self.reg, self.mode, self.afc = bw_mhz, regulatory, mode, afc
        self.penalty, self.margin = busy_penalty_db, switch_margin_db
        self.busy: dict[int, float] = {}               # channel -> EWMA busy fraction
        self.history: list = []

    def allowed_psd(self, ch: int) -> float | None:
        if self.mode == "SP":
            if not (self.afc and self.afc.valid()):
                return None
            return self.afc.grant.channel_psd(ch, self.bw)
        return limits(self.reg, self.mode)[0]

    def observe(self, ch: int, busy_fraction: float, alpha: float = 0.2):
        self.busy[ch] = (1 - alpha) * self.busy.get(ch, busy_fraction) + alpha * busy_fraction

    def score(self, ch: int) -> float:
        psd = self.allowed_psd(ch)
        if psd is None:
            return -999.0
        return psd - self.penalty * self.busy.get(ch, 0.0)

    def candidates(self) -> list[int]:
        out = []
        for ch in channels_for_bw(self.bw):
            c = channel_center_mhz(ch)
            if self.reg == "ETSI" and c + self.bw / 2 > 6425:   # EN 303 687 lower band only
                continue
            out.append(ch)
        return out

    def best(self) -> int:
        return max(self.candidates(), key=self.score)

    def should_switch(self, current: int) -> int | None:
        b = self.best()
        if b != current and self.score(b) > self.score(current) + self.margin:
            self.history.append((time.time(), current, b, round(self.score(current), 1), round(self.score(b), 1)))
            return b
        return None
