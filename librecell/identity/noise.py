"""Noise_IK_25519_ChaChaPoly_SHA256 (Noise Protocol Framework, rev 34).

Used for subscriber attach: the device (initiator) already knows the network's
static key from its credential, so the IK pattern gives in one round trip:

    -> e, es, s, ss   + payload (the signed credential; device identity is encrypted)
    <- e, ee, se      + payload (attach accept)

Both sides then hold two transport CipherStates (device->network, network->device)
and a handshake hash usable as a channel binding.
"""
from __future__ import annotations

import hashlib
import hmac

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

PROTOCOL = b"Noise_IK_25519_ChaChaPoly_SHA256"
DHLEN = 32
HASHLEN = 32
MAX_NONCE = 2 ** 64 - 1


class NoiseError(Exception):
    pass


def _raw_pub(k: X25519PrivateKey) -> bytes:
    return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _raw_priv(k: X25519PrivateKey) -> bytes:
    return k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                           serialization.NoEncryption())


class KeyPair:
    def __init__(self, priv: bytes | None = None):
        self.sk = X25519PrivateKey.from_private_bytes(priv) if priv else X25519PrivateKey.generate()
        self.pub = _raw_pub(self.sk)

    @property
    def priv(self) -> bytes:
        return _raw_priv(self.sk)

    def dh(self, pub: bytes) -> bytes:
        return self.sk.exchange(X25519PublicKey.from_public_bytes(pub))


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def hkdf(ck: bytes, ikm: bytes, n: int) -> list[bytes]:
    temp = _hmac(ck, ikm)
    out, prev = [], b""
    for i in range(1, n + 1):
        prev = _hmac(temp, prev + bytes([i]))
        out.append(prev)
    return out


class CipherState:
    def __init__(self, k: bytes | None = None):
        self.k = k
        self.n = 0

    def _nonce(self) -> bytes:
        return b"\x00" * 4 + self.n.to_bytes(8, "little")

    def encrypt(self, ad: bytes, plaintext: bytes) -> bytes:
        if self.k is None:
            return plaintext
        if self.n >= MAX_NONCE:
            raise NoiseError("nonce exhausted")
        c = ChaCha20Poly1305(self.k).encrypt(self._nonce(), plaintext, ad)
        self.n += 1
        return c

    def decrypt(self, ad: bytes, ciphertext: bytes) -> bytes:
        if self.k is None:
            return ciphertext
        try:
            p = ChaCha20Poly1305(self.k).decrypt(self._nonce(), ciphertext, ad)
        except Exception as e:
            raise NoiseError("decryption failed") from e
        self.n += 1
        return p


class SymmetricState:
    def __init__(self, name: bytes = PROTOCOL):
        self.h = name.ljust(HASHLEN, b"\x00") if len(name) <= HASHLEN else hashlib.sha256(name).digest()
        self.ck = self.h
        self.cs = CipherState()

    def mix_hash(self, data: bytes):
        self.h = hashlib.sha256(self.h + data).digest()

    def mix_key(self, ikm: bytes):
        self.ck, k = hkdf(self.ck, ikm, 2)
        self.cs = CipherState(k)

    def encrypt_and_hash(self, p: bytes) -> bytes:
        c = self.cs.encrypt(self.h, p)
        self.mix_hash(c)
        return c

    def decrypt_and_hash(self, c: bytes) -> bytes:
        p = self.cs.decrypt(self.h, c)
        self.mix_hash(c)
        return p

    def split(self) -> tuple[CipherState, CipherState]:
        k1, k2 = hkdf(self.ck, b"", 2)
        return CipherState(k1), CipherState(k2)


class Session:
    """Result of a completed handshake."""

    def __init__(self, send: CipherState, recv: CipherState, h: bytes, remote_static: bytes):
        self.send_cs, self.recv_cs = send, recv
        self.handshake_hash = h
        self.remote_static = remote_static

    def encrypt(self, data: bytes, ad: bytes = b"") -> bytes:
        return self.send_cs.encrypt(ad, data)

    def decrypt(self, data: bytes, ad: bytes = b"") -> bytes:
        return self.recv_cs.decrypt(ad, data)

    def export_key(self, label: bytes) -> bytes:
        """Extra keys bound to this handshake (e.g. radio-link / user-plane keys)."""
        return hkdf(self.handshake_hash, label, 1)[0]


class Initiator:
    """Device side. ``rs`` = network static public key (from the credential)."""

    def __init__(self, s: KeyPair, rs: bytes, prologue: bytes = b"", e: KeyPair | None = None):
        self.s, self.rs, self._e = s, rs, e
        self.ss = SymmetricState()
        self.ss.mix_hash(prologue)
        self.ss.mix_hash(rs)                      # pre-message: <- s

    def write_message1(self, payload: bytes) -> bytes:
        ss = self.ss
        self.e = self._e or KeyPair()
        out = self.e.pub
        ss.mix_hash(self.e.pub)                   # e
        ss.mix_key(self.e.dh(self.rs))            # es
        out += ss.encrypt_and_hash(self.s.pub)    # s
        ss.mix_key(self.s.dh(self.rs))            # ss
        return out + ss.encrypt_and_hash(payload)

    def read_message2(self, msg: bytes) -> tuple[bytes, Session]:
        ss = self.ss
        if len(msg) < DHLEN + 16:
            raise NoiseError("short message")
        re = msg[:DHLEN]
        ss.mix_hash(re)                           # e
        ss.mix_key(self.e.dh(re))                 # ee
        ss.mix_key(self.s.dh(re))                 # se
        payload = ss.decrypt_and_hash(msg[DHLEN:])
        c1, c2 = ss.split()
        return payload, Session(c1, c2, ss.h, self.rs)


class Responder:
    """Network side."""

    def __init__(self, s: KeyPair, prologue: bytes = b"", e: KeyPair | None = None):
        self.s, self._e = s, e
        self.ss = SymmetricState()
        self.ss.mix_hash(prologue)
        self.ss.mix_hash(s.pub)                   # pre-message: <- s

    def read_message1(self, msg: bytes) -> tuple[bytes, bytes]:
        """Returns (initiator static public key, payload)."""
        ss = self.ss
        if len(msg) < DHLEN + DHLEN + 16 + 16:
            raise NoiseError("short message")
        self.re = msg[:DHLEN]
        ss.mix_hash(self.re)                                 # e
        ss.mix_key(self.s.dh(self.re))                       # es
        self.rs = ss.decrypt_and_hash(msg[DHLEN:DHLEN * 2 + 16])   # s
        ss.mix_key(self.s.dh(self.rs))                       # ss
        return self.rs, ss.decrypt_and_hash(msg[DHLEN * 2 + 16:])

    def write_message2(self, payload: bytes) -> tuple[bytes, Session]:
        ss = self.ss
        self.e = self._e or KeyPair()
        out = self.e.pub
        ss.mix_hash(self.e.pub)                   # e
        ss.mix_key(self.e.dh(self.re))            # ee
        ss.mix_key(self.e.dh(self.rs))            # se
        out += ss.encrypt_and_hash(payload)
        c1, c2 = ss.split()
        return out, Session(c2, c1, ss.h, self.rs)
