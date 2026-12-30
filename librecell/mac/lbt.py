"""Listen Before Talk for 6 GHz (ETSI EN 303 687 / NR-U style channel access).

* Type 1 (Cat 4): defer Td = 16 us + mp*9 us, then a random backoff of N idle
  9 us sensing slots drawn from [0, CW]; CW doubles on bad HARQ feedback.
  Acquires a channel occupancy time (MCOT).
* Type 2A (Cat 2): one-shot 25 us sensing, used inside a COT (e.g. the UE's UL
  after the gNB's DL, or a new burst after a <=25 us gap).
* Per-20 MHz energy detection: Cat 4 runs on the primary sub-band, the secondary
  sub-bands get a Cat 2 check right before transmission; busy secondaries are
  punctured instead of giving up the whole wide channel.

``sense(subband, t_us, dur_us) -> dBm`` is provided by the radio (simulated
medium or real SDR energy detector).
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

SLOT_US = 9
SIFS_US = 16
ED_THRESHOLD_DBM = -72.0          # per 20 MHz

# priority class: (mp, CWmin, CWmax, MCOT ms)
PRIORITY = {1: (1, 3, 7, 2.0), 2: (1, 7, 15, 3.0), 3: (3, 15, 63, 8.0), 4: (7, 15, 1023, 8.0)}


@dataclass
class LBTStats:
    attempts: int = 0
    success: int = 0
    busy_primary: int = 0
    punctured_sb: int = 0
    backoff_slots: int = 0
    cw_history: list = field(default_factory=list)


class ChannelAccess:
    def __init__(self, n_subbands: int, primary: int = 0, priority: int = 3,
                 ed_dbm: float = ED_THRESHOLD_DBM, rng: random.Random | None = None):
        self.n_sb = n_subbands
        self.primary = primary
        self.mp, self.cw_min, self.cw_max, self.mcot_ms = PRIORITY[priority]
        self.cw = self.cw_min
        self.ed = ed_dbm
        self.rng = rng or random.Random()
        self.cot_end_us = -1.0
        self.stats = LBTStats()

    def update_cw(self, nack_ratio: float):
        """NR-U rule: double CW if >=80% of the reference-slot HARQ feedback is NACK."""
        self.cw = min(self.cw_max, 2 * self.cw + 1) if nack_ratio >= 0.8 else self.cw_min
        self.stats.cw_history = (self.stats.cw_history + [self.cw])[-64:]

    def in_cot(self, t_us: float) -> bool:
        return t_us < self.cot_end_us

    def _idle(self, sense, sb, t, dur) -> bool:
        return sense(sb, t, dur) < self.ed

    def type1(self, sense, t_us: float, budget_us: float = 400.0):
        """Cat 4 on the primary. Returns (acquired, finish time us)."""
        self.stats.attempts += 1
        t = t_us
        td = SIFS_US + self.mp * SLOT_US
        n = self.rng.randint(0, self.cw)
        self.stats.backoff_slots += n
        deadline = t_us + budget_us
        while t < deadline:
            if not self._idle(sense, self.primary, t, td):
                t += SLOT_US
                continue
            t += td
            while n > 0 and t < deadline:
                if self._idle(sense, self.primary, t, SLOT_US):
                    n -= 1
                    t += SLOT_US
                else:
                    break                      # freeze counter, defer again
            if n == 0:
                self.stats.success += 1
                self.cot_end_us = t + self.mcot_ms * 1000
                return True, t
        self.stats.busy_primary += 1
        return False, t

    def type2a(self, sense, sb: int, t_us: float) -> bool:
        return self._idle(sense, sb, t_us, 25)

    def acquire(self, sense, t_us: float) -> tuple[bool, list[bool]]:
        """Channel access for one transmission burst starting near t_us.
        Returns (may transmit, active mask per 20 MHz sub-band)."""
        if self.in_cot(t_us):
            ok, t = self.type2a(sense, self.primary, t_us - 25), t_us
        else:
            ok, t = self.type1(sense, t_us - 400.0)
        if not ok:
            return False, [False] * self.n_sb
        mask = [True if sb == self.primary else self.type2a(sense, sb, t - 25) for sb in range(self.n_sb)]
        self.stats.punctured_sb += mask.count(False)
        return True, mask
