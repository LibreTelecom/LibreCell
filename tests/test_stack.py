"""PHY / MAC / SDR / end-to-end / WebUI tests (pure stdlib, a few minutes in total)."""
import json
import random
import time
import unittest
import urllib.error
import urllib.request

from librecell.mac import pdu
from librecell.mac.lbt import ChannelAccess
from librecell.mac.regulatory import per_sc_power_dbm
from librecell.phy import crc, ldpc, transport
from librecell.phy.dci import DCI, KIND_DATA
from librecell.phy.numerology import sim_profile
from librecell.phy.ofdm import GridLayout
from librecell.phy.qam import QAM


class TestPhy(unittest.TestCase):
    def test_ldpc_roundtrip_punctured(self):
        rng = random.Random(1)
        for k in (64, 256, 1024):
            code = ldpc.IRACode.get(k)
            info = [rng.getrandbits(1) for _ in range(k)]
            cw = code.encode(info)
            for e in (int(k * 1.2), 2 * k, 3 * k):        # rate 0.83 .. 1/3
                tx = ldpc.rate_match(cw, e, 0)
                llr = [(4.0 if b == 0 else -4.0) for b in tx]
                soft = ldpc.rate_dematch(llr, code.n, 0)
                out, _, ok = code.decode(soft, 20)
                self.assertTrue(ok, (k, e))
                self.assertEqual(out[:k], info)

    def test_qam_gray_all_orders(self):
        rng = random.Random(2)
        for m in (2, 4, 6, 8, 10, 12):
            q = QAM(m)
            bits = [rng.getrandbits(1) for _ in range(m * 50)]
            llr = q.demodulate(q.modulate(bits), 0.01)
            self.assertEqual([1 if v < 0 else 0 for v in llr], bits)

    def test_transport_multi_cb_noiseless(self):
        lay = GridLayout(sim_profile(320))
        active = [True] * lay.n_sb
        for mcs in (0, 7, 14):
            d = DCI(rnti=7, kind=KIND_DATA, mcs=mcs, sb_start=0, sb_len=lay.n_sb, sym_start=4, sym_len=9)
            d.tbs = transport.tbs_bytes(lay, d, active=active)
            data = bytes(random.Random(mcs).getrandbits(8) for _ in range(d.tbs))
            grid = lay.empty()
            from librecell.phy import control
            from librecell.phy.dci import SlotHeader
            control.write_common(lay, grid, 0, 0, active, SlotHeader(0, 0, 1, 0, 0, 0, [d]), 3)
            transport.map_tb(lay, grid, transport.prepare_tb(data), d, 0, 0, active=active)
            rx, gn = lay.demodulate([v + 1e-4 for v in lay.modulate(grid)])
            soft = transport.RxSoft()
            soft.reset(d.tbs)
            r = transport.decode_alloc(lay, rx, d, 0, 0, soft, [max(g, 1e-6) for g in gn], active=active)
            self.assertTrue(r.ok, mcs)
            self.assertEqual(r.data, data)

    def test_crc(self):
        bits = crc.bytes_to_bits(b"librecell")
        self.assertTrue(crc.check(crc.attach(bits)))
        bad = crc.attach(bits)
        bad[3] ^= 1
        self.assertFalse(crc.check(bad))


class TestMac(unittest.TestCase):
    def test_rlc_independent_entities(self):
        """Regression: segment counters must not be shared between UEs."""
        a, b = pdu.RlcTx(), pdu.RlcTx()
        ra, rb = pdu.RlcRx(), pdu.RlcRx()
        sa, sb = bytes(range(200)) * 2, bytes(reversed(range(200))) * 2
        a.push(sa)
        b.push(sb)
        got_a, got_b = [], []
        while a.pending() or b.pending():
            for seg in a.pull(60):
                got_a += ra.push(seg)
            for seg in b.pull(45):
                got_b += rb.push(seg)
        self.assertEqual(got_a, [sa])
        self.assertEqual(got_b, [sb])

    def test_link_cipher_replay(self):
        k1, k2 = b"\x01" * 32, b"\x02" * 32
        tx, rx = pdu.LinkCipher(k1, k2), pdu.LinkCipher(k2, k1)
        blob = tx.seal(pdu.DTCH, b"hello")
        self.assertEqual(rx.open(pdu.DTCH, blob), b"hello")
        self.assertIsNone(rx.open(pdu.DTCH, blob))                    # replay
        self.assertIsNone(rx.open(pdu.DTCH, blob[:-1] + b"\x00"))      # tamper

    def test_lbt_defers_on_busy(self):
        ca = ChannelAccess(16, 0, priority=3, rng=random.Random(3))
        ok, _ = ca.acquire(lambda sb, t, d: -50.0, 0)                  # every subband busy
        self.assertFalse(ok)
        t, ok = 0, False
        for _ in range(200):
            t += 125
            ok, mask = ca.acquire(lambda sb, t_, d: -95.0 if sb != 3 else -50.0, t)
            if ok:
                break
        self.assertTrue(ok)
        self.assertFalse(mask[3])                                       # busy subband punctured

    def test_sp_requires_afc(self):
        with self.assertRaises(Exception):
            per_sc_power_dbm("FCC", "SP", 120e3, 192)


class TestSdr(unittest.TestCase):
    def test_loopback_sync_cfo(self):
        from librecell.radio import sdr
        lay = sdr._layout(320)
        x, payloads = sdr._stream(lay, 2, 8)
        y = sdr.channel(x, 30, 0.31, lay.N, delay=211)
        found = sdr.find_frames(y, lay)
        self.assertEqual(len(found), 2)
        for st, eps in found:
            r = sdr.decode_frame(y, st, eps, lay)
            self.assertTrue(r.get("ok"), r)
            self.assertEqual(r["data"], payloads[r["frame"]])
            self.assertAlmostEqual(r["cfo_khz"], 0.31 * 120, delta=2)

    def test_cf32_roundtrip(self):
        import os
        import tempfile
        from librecell.radio import sdr
        x = [complex(i * 0.01, -i * 0.02) for i in range(100)]
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.cf32")
            sdr.write_cf32(p, x, 1.0)
            y = sdr.read_cf32(p)
        self.assertTrue(all(abs(a - b) < 1e-6 for a, b in zip(x, y)))


class TestEndToEnd(unittest.TestCase):
    def test_attach_ping_two_ues(self):
        from librecell.sim import Simulation
        sim = Simulation(power_mode="SP")
        try:
            sim.add_cell("gnb-A", 1, 31, 320)
            time.sleep(0.3)
            u1 = sim.add_ue("ue1", 8, 3)
            u2 = sim.add_ue("ue2", 20, -15)
            for _ in range(260):
                sim.step()
                if all(len(u.app.rtt_slots) >= 1 for u in (u1, u2)):
                    break
            for u in (u1, u2):
                self.assertEqual(u.state, "connected", u.events)
                self.assertTrue(u.ip.startswith("10.45."))
                self.assertGreaterEqual(len(u.app.rtt_slots), 1)
            subs = sim.core.snapshot()["ues"]
            self.assertEqual(len(subs), 2)
            self.assertNotEqual(subs[0]["ip"], subs[1]["ip"])
        finally:
            sim.close()

    def test_unknown_device_rejected(self):
        from librecell.sim import Simulation
        sim = Simulation(power_mode="LPI")
        try:
            sim.add_cell("gnb-A", 1, 31, 320)
            time.sleep(0.3)
            u = sim.add_ue("rogue", 8, 3, credential=False)
            for _ in range(120):
                sim.step()
            self.assertNotEqual(u.state, "connected")
            self.assertEqual(sim.core.snapshot()["ues"], [])
        finally:
            sim.close()


class TestWebUI(unittest.TestCase):
    def test_auth_and_provision(self):
        from librecell.core.core import Core
        from librecell.identity.credential import Operator
        from librecell.webui.server import App, serve
        core = Core(Operator.create("T", None), ("127.0.0.1", 0), ("127.0.0.1", 0), ":memory:")
        app = App(core, None, "secret-token")
        httpd = serve(app, "127.0.0.1", 0)
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        try:
            with self.assertRaises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(base + "/api/status")
            self.assertEqual(e.exception.code, 401)
            req = urllib.request.Request(base + "/api/subscribers", method="POST",
                                         data=json.dumps({"provision": "cpe-1", "dl_mbps": 50}).encode(),
                                         headers={"X-Token": "secret-token", "Content-Type": "application/json"})
            r = json.load(urllib.request.urlopen(req))
            self.assertIn("softsim", r)
            subs = json.load(urllib.request.urlopen(urllib.request.Request(
                base + "/api/subscribers", headers={"X-Token": "secret-token"})))
            self.assertEqual(len(subs), 1)
            self.assertEqual(subs[0]["plan"]["dl_mbps"], 50)
            page = urllib.request.urlopen(base + "/").read()
            self.assertIn(b"LibreCell", page)
        finally:
            httpd.shutdown()
            core.close()


if __name__ == "__main__":
    unittest.main()
