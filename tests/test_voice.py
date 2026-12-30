"""Voice & SMS: codecs, softswitch (local), SIP trunk against a fake ITSP,
SS7 (M3UA/ISUP/MAP) between two cores, inbound SMS from an SMSC, and a call
over the simulated radio."""
import socket
import time
import unittest

from librecell.core.core import Core
from librecell.identity.credential import Operator
from librecell.voice import media, sip, sms
from librecell.voice.ss7 import isup, m3ua, sccp
from librecell.voice.ss7 import map as mapmod
from librecell.voice.switch import Switch, norm_number

from .voice_helpers import FakeItsp, FakeUE, run, wire


def has_sctp():
    try:
        socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_SCTP).close()
        return True
    except OSError:
        return False


def make_core(prefix="+99910"):
    c = Core(Operator.create("T", None), ("127.0.0.1", 0), ("127.0.0.1", 0))
    c.voice = Switch(c, sip_bind=("127.0.0.1", 0))
    c.voice.set_settings(number_prefix=prefix)
    return c


class TestCodecs(unittest.TestCase):
    def test_sms_roundtrip(self):
        for text in ("hello", "Merhaba dünya ğüşıöç", "x" * 400, "ş" * 150, "{[€]}"):
            parts = [sms.parse(p) for p in sms.submit("+905551112233", text)]
            r = sms.Reassembly()
            self.assertEqual([r.push("a", p) for p in parts][-1], text)
            self.assertEqual(parts[0]["addr"], "+905551112233")

    def test_g711(self):
        pcm = media.tone(1000, 160)
        for pt in (media.PT_PCMA, media.PT_PCMU):
            out = media.decode(media.encode(pcm, pt), pt)
            self.assertLess(max(abs(a - b) for a, b in zip(pcm, out)), 300)
        self.assertAlmostEqual(media.tone_freq(pcm), 1000, delta=40)

    def test_isup_sccp_map(self):
        d = isup.decode(isup.iam(5, "+905551112233", "+12025550100"))
        self.assertEqual((d["name"], d["called"], d["calling"], d["cic"]), ("IAM", "+905551112233", "+12025550100", 5))
        self.assertEqual(isup.decode(isup.rel(5, 17))["cause"], 17)
        u = sccp.parse(sccp.udt(sccp.address("905550000001", 8), sccp.address("491700000", 6), b"x"))
        self.assertEqual((u["called"]["gt"], u["calling"]["ssn"], u["data"]), ("905550000001", 6, b"x"))
        tc = mapmod.decode(mapmod.begin(b"\x01\x02\x03\x04", mapmod.invoke(mapmod.OP_SRI_SM, mapmod.sri_sm("+9055", "+9056")),
                                        mapmod.ACN["gw"]))
        self.assertEqual((tc["kind"], tc["acn"], tc["components"][0]["op"]), ("begin", mapmod.ACN["gw"], 45))

    def test_sip_parse_digest(self):
        m = sip.Msg.parse(b"INVITE sip:1@h SIP/2.0\r\nv: SIP/2.0/UDP x;branch=z9hG4bK1\r\ni: abc\r\nCSeq: 2 INVITE\r\n"
                          b"Content-Length: 3\r\n\r\nabcdef")
        self.assertEqual((m.call_id, m.cseq, m.body), ("abc", (2, "INVITE"), b"abc"))
        chal = {"realm": "r", "nonce": "n", "qop": "auth"}
        self.assertTrue(sip.check_digest(sip.digest(chal, "REGISTER", "sip:r", "u", "p"), "REGISTER", "u", "p", "r", "n"))
        self.assertFalse(sip.check_digest(sip.digest(chal, "REGISTER", "sip:r", "u", "x"), "REGISTER", "u", "p", "r", "n"))

    def test_numbers(self):
        self.assertEqual(norm_number("05551112233", "90"), "+905551112233")
        self.assertEqual(norm_number("0049301234", "90"), "+49301234")


class TestSwitch(unittest.TestCase):
    def setUp(self):
        self.core = make_core()

    def tearDown(self):
        self.core.close()

    def test_local_call_and_sms(self):
        a, b = FakeUE(self.core, "a@n", "10.45.0.2"), FakeUE(self.core, "b@n", "10.45.0.3")
        wire(self.core, [a, b])
        self.assertTrue(a.phone.registered and b.phone.number)
        b.phone.tone_hz = 1000
        a.phone.dial(a, b.phone.number)
        run([a, b], 30)
        self.assertEqual((a.phone.state, b.phone.state), ("talking", "talking"))
        self.assertAlmostEqual(a.phone.rx_tone_hz, 1000, delta=60)
        self.assertAlmostEqual(b.phone.rx_tone_hz, 440, delta=40)
        a.phone.hangup(a)
        self.assertEqual(b.phone.state, "idle")
        self.assertEqual(self.core.voice.status()["cdr"][0]["cause"], "q850 16")
        a.phone.send_sms(a, b.phone.number, "selam ğ")
        self.assertEqual(b.phone.inbox[-1]["text"], "selam ğ")

    def test_offline_sms_queued(self):
        a, b = FakeUE(self.core, "a@n", "10.45.0.2"), FakeUE(self.core, "b@n", "10.45.0.3")
        wire(self.core, [a, b])
        self.core.voice.registrations.pop(b.phone.number)
        a.phone.send_sms(a, b.phone.number, "later")
        self.assertEqual(b.phone.inbox, [])
        b.phone.register(b)
        self.assertEqual(b.phone.inbox[-1]["text"], "later")

    def test_unknown_number(self):
        a = FakeUE(self.core, "a@n", "10.45.0.2")
        wire(self.core, [a])
        a.phone.dial(a, "+12345678901")
        self.assertEqual(a.phone.state, "idle")
        self.assertEqual(a.phone.history[-1].get("result"), 404)

    def test_anti_spoofing_sip_identity(self):
        """A UE's identity comes from its authenticated bearer, not from SIP headers."""
        a, b = FakeUE(self.core, "a@n", "10.45.0.2"), FakeUE(self.core, "b@n", "10.45.0.3")
        wire(self.core, [a, b])
        a.phone.number = b.phone.number                        # forge the From header
        a.phone.send_sms(a, b.phone.number, "spoof?")
        self.assertNotEqual(b.phone.inbox[-1]["from"], b.phone.number)


class TestSipTrunk(unittest.TestCase):
    def test_trunk_register_calls_sms(self):
        core, itsp = make_core(), FakeItsp()
        try:
            sw = core.voice
            sw.add_interconnect("sip", {"name": "itsp", "host": "127.0.0.1", "port": itsp.port, "username": "trunkuser",
                                        "password": "s3cret", "domain": "itsp.test", "register": True})
            sw.add_route("+49", "sip:itsp")
            ue = FakeUE(core, "a@n", "10.45.0.2")
            wire(core, [ue])
            for _ in range(40):
                if itsp.registered:
                    break
                time.sleep(0.05)
            self.assertTrue(itsp.registered)
            ue.phone.dial(ue, "+4930999")
            run([ue], 40, 0.02)
            self.assertEqual(ue.phone.state, "talking")
            self.assertAlmostEqual(ue.phone.rx_tone_hz, 1000, delta=60)
            self.assertGreater(itsp.rx_rtp, 5)
            self.assertEqual(sip.uri_user(itsp.invites[-1].uri), "4930999")
            ue.phone.hangup(ue)
            time.sleep(0.2)
            self.assertTrue(itsp.calls.get("bye"))
            ue.phone.send_sms(ue, "+4917012345", "out")
            time.sleep(0.2)
            self.assertIn(("4917012345", "out"), itsp.messages)
            itsp.message(sw.sip.addr, ue.phone.number, "in")
            time.sleep(0.2)
            self.assertEqual(ue.phone.inbox[-1]["text"], "in")
            itsp.call(sw.sip.addr, ue.phone.number)
            run([ue], 30, 0.02)
            self.assertEqual((itsp.out_state, ue.phone.state), ("answered", "talking"))
        finally:
            itsp.close()
            core.close()

    def test_unknown_source_rejected(self):
        core, itsp = make_core(), FakeItsp()
        try:
            itsp.message(core.voice.sip.addr, "+999100000001", "spam")
            time.sleep(0.2)
            self.assertIn("trunk_rejected", [e["kind"] for e in core.voice.events])
        finally:
            itsp.close()
            core.close()


class TestSs7(unittest.TestCase):
    def _pair(self, transport, port):
        ca, cb = make_core("+99810"), make_core("+99820")
        cb.voice.add_interconnect("ss7", {"name": "toA", "host": "127.0.0.1", "port": port, "mode": "server",
                                          "transport": transport, "local_pc": "1-2-3", "remote_pc": "1-2-1",
                                          "our_gt": "99820000000", "local_media_base": 42000 + port % 100 * 100,
                                          "mgw_port_base": 41000 + port % 100 * 100})
        ca.voice.add_interconnect("ss7", {"name": "toB", "host": "127.0.0.1", "port": port, "mode": "client",
                                          "transport": transport, "local_pc": "1-2-1", "remote_pc": "1-2-3",
                                          "our_gt": "99810000000", "smsc_gt": "99820000000",
                                          "local_media_base": 41000 + port % 100 * 100,
                                          "mgw_port_base": 42000 + port % 100 * 100})
        ca.voice.add_route("+9982", "ss7:toB")
        cb.voice.add_route("+9981", "ss7:toA")
        self.assertTrue(ca.voice.links["toB"].m3ua.wait_active(5))
        return ca, cb

    def _call_and_sms(self, transport, port):
        ca, cb = self._pair(transport, port)
        try:
            ua, ub = FakeUE(ca, "a@n", "10.45.0.2"), FakeUE(cb, "b@n", "10.45.0.2")
            wire(ca, [ua])
            wire(cb, [ub])
            ub.phone.tone_hz = 1000
            ua.phone.dial(ua, ub.phone.number)
            run([ua, ub], 40, 0.02)
            self.assertEqual((ua.phone.state, ub.phone.state), ("talking", "talking"))
            self.assertAlmostEqual(ua.phone.rx_tone_hz, 1000, delta=60)
            self.assertIn("ss7:toB/cic", ca.voice.status()["calls"][0]["b"])
            ub.phone.hangup(ub)
            time.sleep(0.3)
            self.assertEqual(ua.phone.state, "idle")
            self.assertEqual(ca.voice.links["toB"].busy, set())
            long = "SS7 üzerinden " + "uzun " * 30
            ua.phone.send_sms(ua, ub.phone.number, long)
            time.sleep(0.4)
            self.assertEqual(ub.phone.inbox[-1]["text"], long)
        finally:
            ca.close()
            cb.close()

    @unittest.skipUnless(has_sctp(), "kernel SCTP not available")
    def test_sctp(self):
        self._call_and_sms("sctp", 29061)

    def test_tcp(self):
        self._call_and_sms("tcp", 29062)

    def test_inbound_sms_from_smsc(self):
        """An external SMSC/GMSC asks SRI-for-SM, then sends MT-ForwardSM to our GT."""
        core = make_core("+99830")
        got = []
        try:
            core.voice.add_interconnect("ss7", {"name": "stp", "host": "127.0.0.1", "port": 29063, "mode": "server",
                                                "transport": "tcp", "local_pc": 10, "remote_pc": 20, "our_gt": "99830000000"})
            ue = FakeUE(core, "a@n", "10.45.0.2")
            wire(core, [ue])
            smsc = m3ua.M3uaLink("smsc", "127.0.0.1", 29063, "client", "tcp", 20, 10,
                                 on_data=lambda si, o, d, s, data: got.append(sccp.parse(data)))
            self.assertTrue(smsc.wait_active(5))

            def send(tc):
                smsc.send(m3ua.SI_SCCP, sccp.udt(sccp.address("99830000000", 6), sccp.address("491710000", 8), tc))
                for _ in range(50):
                    if got:
                        return mapmod.decode(got.pop()["data"])
                    time.sleep(0.02)
            r = send(mapmod.begin(b"\x00\x00\x00\x01", mapmod.invoke(mapmod.OP_SRI_SM, mapmod.sri_sm(ue.phone.number, "+491710000")),
                                  mapmod.ACN["gw"]))
            res = mapmod.parse_sri_sm_result(r["components"][0]["param"])
            self.assertEqual(res["msc"].lstrip("+"), "99830000000")
            tp = sms.deliver("+4915112345", "Hallo aus Deutschland")[0]
            r = send(mapmod.begin(b"\x00\x00\x00\x02", mapmod.invoke(mapmod.OP_MT_FSM, mapmod.mt_forward_sm(res["imsi"], "+491710000", tp)),
                                  mapmod.ACN["mt"]))
            self.assertEqual(r["kind"], "end")
            self.assertEqual(r["components"][0]["type"], "result")
            self.assertEqual(ue.phone.inbox[-1], {"from": "+4915112345", "text": "Hallo aus Deutschland", "slot": 0})
            smsc.close()
        finally:
            core.close()


class TestRadioCall(unittest.TestCase):
    def test_call_and_sms_over_radio_with_bulk_download(self):
        from librecell.sim import Simulation
        from librecell.ue.app import TrafficApp
        from librecell.ue.phone import Phone
        sim = Simulation(power_mode="SP")
        try:
            sim.add_cell("gnb-A", 1, 31, 320)
            time.sleep(0.3)
            a = sim.add_ue("a", 8, 3, app=TrafficApp(dl_mbps=200, phone=Phone(auto_answer_slots=20, frame_slots=8)))
            b = sim.add_ue("b", 20, -15, app=TrafficApp(phone=Phone(auto_answer_slots=20, frame_slots=8)))
            pa, pb = a.app.phone, b.app.phone
            for _ in range(700):
                sim.step()
                if pa.registered and pb.registered and pa.state == "idle" and not pa.history:
                    pa.dial(a, pb.number)
                if pa.state == pb.state == "talking" and pa.rtp_rx > 3 and pb.rtp_rx > 3:
                    break
            self.assertEqual((pa.state, pb.state), ("talking", "talking"))
            pa.send_sms(a, pb.number, "radyo ğ")
            for _ in range(200):
                sim.step()
                if pb.inbox:
                    break
            self.assertEqual(pb.inbox[-1]["text"], "radyo ğ")
        finally:
            sim.close()


if __name__ == "__main__":
    unittest.main()
