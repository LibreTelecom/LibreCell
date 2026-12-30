import json
import time
import unittest

from librecell.identity.credential import (CredentialError, Operator, SoftSIM, verify_credential,
                                           verify_descriptor, network_id)
from librecell.identity.noise import Initiator, KeyPair, NoiseError, Responder


class TestNoise(unittest.TestCase):
    def test_ik_roundtrip_and_transport(self):
        srv, cli = KeyPair(), KeyPair()
        ini = Initiator(cli, srv.pub, b"p")
        rsp = Responder(srv, b"p")
        m1 = ini.write_message1(b"hello")
        rs, p1 = rsp.read_message1(m1)
        self.assertEqual((rs, p1), (cli.pub, b"hello"))
        m2, s_sess = rsp.write_message2(b"welcome")
        p2, c_sess = ini.read_message2(m2)
        self.assertEqual(p2, b"welcome")
        self.assertEqual(c_sess.handshake_hash, s_sess.handshake_hash)
        for i in range(3):
            self.assertEqual(s_sess.decrypt(c_sess.encrypt(b"up%d" % i)), b"up%d" % i)
            self.assertEqual(c_sess.decrypt(s_sess.encrypt(b"dn%d" % i)), b"dn%d" % i)
        self.assertEqual(c_sess.export_key(b"radio"), s_sess.export_key(b"radio"))
        self.assertNotIn(cli.pub, m1)                       # device identity is encrypted

    def test_wrong_server_key_and_prologue(self):
        srv, cli = KeyPair(), KeyPair()
        m1 = Initiator(cli, KeyPair().pub).write_message1(b"x")
        with self.assertRaises(NoiseError):
            Responder(srv).read_message1(m1)
        m1 = Initiator(cli, srv.pub, b"a").write_message1(b"x")
        with self.assertRaises(NoiseError):
            Responder(srv, b"b").read_message1(m1)

    def test_tamper(self):
        srv, cli = KeyPair(), KeyPair()
        m1 = bytearray(Initiator(cli, srv.pub).write_message1(b"payload"))
        m1[-1] ^= 1
        with self.assertRaises(NoiseError):
            Responder(srv).read_message1(bytes(m1))


class TestCredentials(unittest.TestCase):
    def setUp(self):
        self.op = Operator.create("WISP-A")
        self.sim = SoftSIM.create("phone")
        self.cred = self.op.issue(self.sim.device_pub, plan={"dl_mbps": 100})
        self.sim.add(self.cred)
        self.auth = self.op.authenticator()

    def attach(self, sim=None, auth=None, desc=None):
        sim, auth = sim or self.sim, auth or self.auth
        st, m1 = sim.begin_attach(desc or self.op.descriptor())
        info, m2, nsess = auth.accept(m1, {"result": "ok", "ip": "10.45.0.2"})
        acc, dsess = st.finish(m2)
        return info, acc, dsess, nsess

    def test_attach(self):
        info, acc, d, n = self.attach()
        self.assertEqual(info["sub"], self.cred["sub"])
        self.assertTrue(info["home"])
        self.assertEqual(acc["ip"], "10.45.0.2")
        self.assertEqual(n.decrypt(d.encrypt(b"ping")), b"ping")

    def test_self_certifying_ids(self):
        d = verify_descriptor(self.op.descriptor())
        self.assertEqual(d["net"], network_id(bytes.fromhex(d["op"])))
        forged = dict(self.op.descriptor(), name="Evil")
        with self.assertRaises(CredentialError):
            verify_descriptor(forged)

    def test_tampered_credential(self):
        bad = dict(self.cred, plan={"dl_mbps": 10000})
        with self.assertRaises(CredentialError):
            verify_credential(bad)

    def test_stolen_credential_other_device(self):
        thief = SoftSIM.create("thief")
        thief.credentials.append(self.cred)                 # copied file, but no device key
        with self.assertRaises(CredentialError):
            self.attach(sim=thief)

    def test_revocation(self):
        self.op.revoke(self.cred["sub"])
        with self.assertRaises(CredentialError):
            self.attach()

    def test_replay(self):
        _, m1 = self.sim.begin_attach(self.op.descriptor())
        self.auth.accept(m1)
        with self.assertRaises(CredentialError):
            self.auth.accept(m1)

    def test_expired(self):
        c = self.op.issue(self.sim.device_pub, days=-2)
        with self.assertRaises(CredentialError):
            verify_credential(c)
        with self.assertRaises(CredentialError):
            verify_credential(self.cred, now=time.time() + 400 * 86400)

    def test_imposter_network(self):
        evil = Operator.create("WISP-A")                     # same name, different key
        with self.assertRaises(CredentialError):
            self.sim.begin_attach(evil.descriptor())        # no credential for that network id

    def test_roaming(self):
        b = Operator.create("WISP-B")
        cred = self.op.issue(self.sim.device_pub, roam=[b.net])
        self.sim.add(cred)
        with self.assertRaises(CredentialError):            # B does not trust A yet
            self.attach(auth=b.authenticator(), desc=b.descriptor())
        b.trust(self.op.descriptor())
        info, _, _, _ = self.attach(auth=b.authenticator(), desc=b.descriptor())
        self.assertFalse(info["home"])
        self.assertEqual(info["net"], self.op.net)
        c = Operator.create("WISP-C")
        c.trust(self.op.descriptor())
        with self.assertRaises(CredentialError):            # A never allowed roaming on C
            self.sim.begin_attach(c.descriptor())

    def test_persistence(self):
        import os
        import tempfile
        d = tempfile.mkdtemp()
        op = Operator.create("P", os.path.join(d, "op.json")); op.save()
        sim = SoftSIM.create("x", os.path.join(d, "sim.json"))
        sim.add(op.issue(sim.device_pub))
        op2, sim2 = Operator.load(op.path), SoftSIM.load(sim.path)
        self.assertEqual(op2.net, op.net)
        st, m1 = sim2.begin_attach(op2.descriptor())
        st.finish(op2.authenticator().accept(m1)[1])
        self.assertEqual(oct(os.stat(sim.path).st_mode & 0o777), "0o600")
        with open(op.path) as f:
            json.load(f)


if __name__ == "__main__":
    unittest.main()
