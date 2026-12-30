"""Open subscriber identity for LibreCell: no SIM vendor, no central authority.

Anyone (a WISP, a community network, an operator) creates an **operator** with
``Operator.create(name)``. That gives it:

* an Ed25519 signing key; ``network_id = SHA-256(op_pub)[:8]`` is
  self-certifying, so no registry is needed,
* an X25519 Noise static key for the attach handshake,
* a signed **network descriptor** (broadcast by its cells, shareable as JSON or a URL).

Each device holds a **SoftSIM wallet**: one X25519 device key, generated on the
device and never sent anywhere, plus any number of **credentials**. A credential
is the operator's signature over (device public key, subscriber id, plan, validity,
allowed roaming partners), so one device can hold several operators.

Attach is Noise IK: the device proves it holds the key named in the credential,
the network proves it holds the static key from its signed descriptor, the device
identity travels encrypted, and fresh session keys come out of the handshake.
Roaming: network B accepts a credential from operator A when B trusts A's key
and A lists B in the credential's ``roam`` field.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .noise import Initiator, KeyPair, NoiseError, Responder, Session

VERSION = 1
CLOCK_SKEW = 300          # seconds accepted between device and network clocks
PROLOGUE = b"LibreCell-attach/1"


class CredentialError(Exception):
    pass


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def network_id(op_pub: bytes) -> str:
    return hashlib.sha256(op_pub).digest()[:8].hex()


def _ed_pub(k: Ed25519PrivateKey) -> bytes:
    return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _sign(k: Ed25519PrivateKey, body: dict) -> dict:
    return {**body, "sig": k.sign(canon(body)).hex()}


def _verify(op_pub_hex: str, signed: dict) -> dict:
    body = {k: v for k, v in signed.items() if k != "sig"}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(op_pub_hex)).verify(
            bytes.fromhex(signed["sig"]), canon(body))
    except (InvalidSignature, KeyError, ValueError) as e:
        raise CredentialError("bad signature") from e
    return body


def _save(path: str, obj, secret: bool):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2)
    if secret:
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def verify_descriptor(desc: dict) -> dict:
    body = _verify(desc["op"], desc)
    if body["net"] != network_id(bytes.fromhex(body["op"])):
        raise CredentialError("network id does not match operator key")
    return body


def verify_credential(cred: dict, op_pub_hex: str | None = None, now: float | None = None) -> dict:
    """Checks the signature, the self-certifying network id and the validity window.
    ``op_pub_hex`` pins the expected operator key (the network side always pins it)."""
    if op_pub_hex is not None and cred.get("op") != op_pub_hex:
        raise CredentialError("credential not issued by this operator")
    body = _verify(cred["op"], cred)
    if body.get("v") != VERSION:
        raise CredentialError("unsupported credential version")
    if body["net"] != network_id(bytes.fromhex(body["op"])):
        raise CredentialError("network id does not match operator key")
    now = time.time() if now is None else now
    if not body["nbf"] - CLOCK_SKEW <= now <= body["exp"] + CLOCK_SKEW:
        raise CredentialError("credential expired or not yet valid")
    return body


# ---------------------------------------------------------------------------- operator
class Operator:
    def __init__(self, name: str, sign_key: Ed25519PrivateKey, noise_key: KeyPair,
                 path: str | None = None):
        self.name, self.sign_key, self.noise_key, self.path = name, sign_key, noise_key, path
        self.op_pub = _ed_pub(sign_key)
        self.net = network_id(self.op_pub)
        self.issued: dict[str, dict] = {}          # sub id -> record
        self.revoked: set[str] = set()
        self.partners: dict[str, str] = {}         # trusted roaming operators: net id -> op pub hex

    @classmethod
    def create(cls, name: str, path: str | None = None) -> "Operator":
        return cls(name, Ed25519PrivateKey.generate(), KeyPair(), path)

    def descriptor(self, **extra) -> dict:
        body = {"v": VERSION, "net": self.net, "name": self.name, "op": self.op_pub.hex(),
                "noise": self.noise_key.pub.hex(), **extra}
        return _sign(self.sign_key, body)

    def issue(self, device_pub_hex: str, days: float = 365, plan: dict | None = None,
              roam: list[str] | None = None, sub: str | None = None, label: str = "") -> dict:
        bytes.fromhex(device_pub_hex)                 # validate
        if len(device_pub_hex) != 64:
            raise CredentialError("device key must be 32-byte X25519")
        sub = sub or secrets.token_hex(8)
        now = int(time.time())
        body = {"v": VERSION, "net": self.net, "name": self.name, "op": self.op_pub.hex(),
                "noise": self.noise_key.pub.hex(), "sub": sub, "key": device_pub_hex,
                "plan": plan or {}, "roam": sorted(roam or []), "nbf": now, "exp": int(now + days * 86400)}
        cred = _sign(self.sign_key, body)
        self.issued[sub] = {"key": device_pub_hex, "label": label, "plan": body["plan"], "exp": body["exp"]}
        self.save()
        return cred

    def revoke(self, sub: str):
        self.revoked.add(sub)
        self.save()

    def trust(self, partner_descriptor: dict):
        d = verify_descriptor(partner_descriptor)
        self.partners[d["net"]] = d["op"]
        self.save()

    def authenticator(self) -> "Authenticator":
        return Authenticator(self)

    # persistence
    def to_dict(self) -> dict:
        raw = serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        return {"name": self.name, "sign_key": self.sign_key.private_bytes(*raw).hex(),
                "noise_key": self.noise_key.priv.hex(), "issued": self.issued,
                "revoked": sorted(self.revoked), "partners": self.partners}

    def save(self):
        if self.path:
            _save(self.path, self.to_dict(), secret=True)

    @classmethod
    def load(cls, path: str) -> "Operator":
        with open(path) as f:
            d = json.load(f)
        op = cls(d["name"], Ed25519PrivateKey.from_private_bytes(bytes.fromhex(d["sign_key"])),
                 KeyPair(bytes.fromhex(d["noise_key"])), path)
        op.issued, op.revoked, op.partners = d.get("issued", {}), set(d.get("revoked", [])), d.get("partners", {})
        return op


# ---------------------------------------------------------------------------- device wallet
class SoftSIM:
    """Device-side credential wallet. The private key never leaves this file."""

    def __init__(self, key: KeyPair, label: str = "", path: str | None = None):
        self.key, self.label, self.path = key, label, path
        self.credentials: list[dict] = []
        self.networks: dict[str, dict] = {}        # known network descriptors (net -> descriptor)

    @classmethod
    def create(cls, label: str = "", path: str | None = None) -> "SoftSIM":
        return cls(KeyPair(), label, path)

    @property
    def device_pub(self) -> str:
        return self.key.pub.hex()

    def request(self) -> dict:
        """What the operator needs to issue a credential (contains no secret)."""
        return {"v": VERSION, "key": self.device_pub, "label": self.label}

    def add(self, cred: dict):
        body = verify_credential(cred)
        if body["key"] != self.device_pub:
            raise CredentialError("credential is for a different device key")
        self.credentials = [c for c in self.credentials if not (c["net"] == body["net"] and c["sub"] == body["sub"])]
        self.credentials.append(cred)
        self.save()

    def remove(self, net: str):
        self.credentials = [c for c in self.credentials if c["net"] != net]
        self.save()

    def learn_network(self, descriptor: dict):
        d = verify_descriptor(descriptor)
        self.networks[d["net"]] = descriptor
        self.save()

    def credential_for(self, net: str) -> dict | None:
        """Credential usable on network ``net``: home credential first, then roaming."""
        now = time.time()
        valid = [c for c in self.credentials if c["exp"] + CLOCK_SKEW >= now]
        for c in valid:
            if c["net"] == net:
                return c
        for c in valid:
            if net in c.get("roam", []):
                return c
        return None

    def begin_attach(self, descriptor: dict) -> tuple["DeviceAttach", bytes]:
        """Start attaching to the network that broadcast ``descriptor``. Returns (state, msg1)."""
        d = verify_descriptor(descriptor)
        cred = self.credential_for(d["net"])
        if cred is None:
            raise CredentialError(f"no credential for network {d['net']}")
        if cred["net"] == d["net"] and cred["noise"] != d["noise"]:
            raise CredentialError("network static key differs from the one in the credential")
        ini = Initiator(self.key, bytes.fromhex(d["noise"]), PROLOGUE + bytes.fromhex(d["net"]))
        payload = canon({"cred": cred, "ts": int(time.time()), "nonce": secrets.token_hex(8)})
        return DeviceAttach(ini, d), ini.write_message1(payload)

    # persistence
    def to_dict(self) -> dict:
        return {"label": self.label, "key": self.key.priv.hex(), "credentials": self.credentials,
                "networks": self.networks}

    def save(self):
        if self.path:
            _save(self.path, self.to_dict(), secret=True)

    @classmethod
    def load(cls, path: str) -> "SoftSIM":
        with open(path) as f:
            d = json.load(f)
        s = cls(KeyPair(bytes.fromhex(d["key"])), d.get("label", ""), path)
        s.credentials, s.networks = d.get("credentials", []), d.get("networks", {})
        return s


class DeviceAttach:
    def __init__(self, ini: Initiator, descriptor: dict):
        self.ini, self.descriptor = ini, descriptor

    def finish(self, msg2: bytes) -> tuple[dict, Session]:
        payload, sess = self.ini.read_message2(msg2)
        return json.loads(payload), sess


# ---------------------------------------------------------------------------- network side
class Authenticator:
    """Runs in the core. Accepts home subscribers and subscribers of trusted partners."""

    def __init__(self, op: Operator, replay_window: int = CLOCK_SKEW * 2):
        self.op = op
        self._seen: dict[str, float] = {}
        self.replay_window = replay_window

    def _replay(self, key: str) -> bool:
        now = time.time()
        for k, t in list(self._seen.items()):
            if now - t > self.replay_window:
                del self._seen[k]
        if key in self._seen:
            return True
        self._seen[key] = now
        return False

    def accept(self, msg1: bytes, accept_payload=None) -> tuple[dict, bytes, Session]:
        """Validate msg1. Returns (subscriber info, msg2, session); raises CredentialError."""
        resp = Responder(self.op.noise_key, PROLOGUE + bytes.fromhex(self.op.net))
        try:
            device_pub, payload = resp.read_message1(msg1)
        except NoiseError as e:
            raise CredentialError("handshake failed") from e
        try:
            req = json.loads(payload)
            cred = req["cred"]
        except (ValueError, KeyError) as e:
            raise CredentialError("malformed attach payload") from e
        home = cred.get("net") == self.op.net
        if home:
            body = verify_credential(cred, self.op.op_pub.hex())
        else:
            partner = self.op.partners.get(cred.get("net"))
            if partner is None:
                raise CredentialError("operator not trusted for roaming")
            body = verify_credential(cred, partner)
            if self.op.net not in body.get("roam", []):
                raise CredentialError("home operator does not allow roaming here")
        if body["key"] != device_pub.hex():
            raise CredentialError("device key does not match credential")   # stolen credential
        if home and body["sub"] in self.op.revoked:
            raise CredentialError("subscription revoked")
        if abs(time.time() - req.get("ts", 0)) > CLOCK_SKEW:
            raise CredentialError("attach timestamp outside window")
        if self._replay(msg1[:32].hex()):                 # ephemeral key reuse = replay
            raise CredentialError("replayed attach")
        info = {"net": body["net"], "sub": body["sub"], "plan": body.get("plan", {}),
                "home": home, "device_key": body["key"], "exp": body["exp"]}
        out = accept_payload(info) if callable(accept_payload) else (accept_payload or {"result": "ok"})
        msg2, sess = resp.write_message2(canon(out))
        return info, msg2, sess


# ---------------------------------------------------------------------------- broadcast encoding
def descriptor_to_bytes(desc: dict) -> bytes:
    """Compact form for the cell's system information broadcast (~170 bytes)."""
    name = desc["name"].encode()[:64]
    return (bytes([desc["v"]]) + bytes.fromhex(desc["net"]) + bytes.fromhex(desc["op"]) +
            bytes.fromhex(desc["noise"]) + bytes.fromhex(desc["sig"]) + bytes([len(name)]) + name)


def descriptor_from_bytes(b: bytes) -> dict:
    if len(b) < 138:
        raise CredentialError("short descriptor")
    n = b[137]
    desc = {"v": b[0], "net": b[1:9].hex(), "op": b[9:41].hex(), "noise": b[41:73].hex(),
            "sig": b[73:137].hex(), "name": b[138:138 + n].decode(errors="replace")}
    verify_descriptor(desc)
    return desc
