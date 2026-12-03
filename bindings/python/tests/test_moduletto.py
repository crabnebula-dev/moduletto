"""Tests of the Python binding. Run from bindings/python:

    cargo build --release -p moduletto-ffi
    PYTHONPATH=src python3 -m unittest discover -s tests -v
"""

import hashlib
import json
import unittest
from pathlib import Path

import moduletto as m
from moduletto import ModulettoError

KAT = json.loads((Path(__file__).resolve().parents[2] / "kat.json").read_text())


class KemTest(unittest.TestCase):
    def test_round_trip(self):
        for k in m.KEMS:
            with self.subTest(k.name):
                ek, dk = k.keygen()
                self.assertIsInstance(ek, bytes)
                self.assertIsInstance(dk, bytearray)
                self.assertEqual((len(ek), len(dk)), (k.encapsulation_key_size, k.decapsulation_key_size))
                k.check_encapsulation_key(ek)
                k.check_decapsulation_key(dk)
                ct, ss = k.encaps(ek)
                self.assertEqual((len(ct), len(ss)), (k.ciphertext_size, k.shared_secret_size))
                self.assertEqual(k.decaps(dk, ct), ss)
                # memoryview and bytearray inputs
                self.assertEqual(k.decaps(memoryview(dk), bytearray(ct)), ss)
                bad = bytearray(ct)
                bad[0] ^= 1
                self.assertNotEqual(k.decaps(dk, bad), ss)  # implicit rejection

    def test_known_answer(self):
        for k in m.KEMS:
            with self.subTest(k.name):
                ek, dk = k.keygen_from_seed(bytes(range(k.seed_size)))
                self.assertEqual(hashlib.sha256(ek + dk).hexdigest(), KAT["sha256"][k.name])

    def test_errors(self):
        k = m.ML_KEM_768
        ek, dk = k.keygen()
        with self.assertRaises(ModulettoError) as e:
            k.encaps(ek[1:])
        self.assertEqual((e.exception.code, e.exception.name), (-2, "LENGTH"))
        with self.assertRaises(ModulettoError) as e:
            k.check_encapsulation_key(b"\xff" * k.encapsulation_key_size)
        self.assertEqual(e.exception.name, "INVALID_KEY")
        dk[-64] ^= 1  # H(ek)
        with self.assertRaises(ModulettoError) as e:
            k.decaps(dk, b"\0" * k.ciphertext_size)
        self.assertEqual(e.exception.name, "INVALID_KEY")
        with self.assertRaises(ModulettoError) as e:
            k.keygen_from_seed(b"\0" * 32)
        self.assertEqual(e.exception.name, "LENGTH")

    def test_wipe(self):
        _, dk = m.ML_KEM_512.keygen()
        m.wipe(dk)
        self.assertEqual(dk, bytearray(len(dk)))


class SignatureTest(unittest.TestCase):
    def test_round_trip(self):
        for g in m.SIGNATURES:
            with self.subTest(g.name):
                pk, sk = g.keygen()
                self.assertIsInstance(sk, bytearray)
                self.assertEqual((len(pk), len(sk)), (g.public_key_size, g.secret_key_size))
                sig = g.sign(sk, b"message", ctx=b"app")
                self.assertEqual(len(sig), g.signature_size)
                self.assertTrue(g.verify(pk, b"message", sig, ctx=b"app"))
                self.assertFalse(g.verify(pk, b"message", sig))
                self.assertFalse(g.verify(pk, b"messagf", sig, ctx=b"app"))
                sig = g.sign(sk, b"")
                self.assertTrue(g.verify(pk, b"", sig))

    def test_known_answer(self):
        for g in m.SIGNATURES:
            with self.subTest(g.name):
                pk, sk = g.keygen_from_seed(bytes(range(g.seed_size)))
                msg, ctx = KAT["message"].encode(), KAT["context"].encode()
                sig = g.sign(sk, msg, ctx, deterministic=True)
                self.assertEqual(g.sign(sk, msg, ctx, deterministic=True), sig)
                self.assertTrue(g.verify(pk, msg, sig, ctx))
                self.assertEqual(hashlib.sha256(pk + sk + sig).hexdigest(), KAT["sha256"][g.name])

    def test_errors(self):
        g = m.ML_DSA_65
        pk, sk = g.keygen()
        sig = g.sign(sk, b"m")
        for call, name in [
            (lambda: g.sign(sk, b"m", b"x" * 256), "CONTEXT"),
            (lambda: g.verify(pk, b"m", sig, b"x" * 256), "CONTEXT"),
            (lambda: g.verify(pk, b"m", sig[1:]), "LENGTH"),
            (lambda: g.verify(pk[1:], b"m", sig), "LENGTH"),
            (lambda: g.sign(sk[1:], b"m"), "LENGTH"),
        ]:
            with self.assertRaises(ModulettoError) as e:
                call()
            self.assertEqual(e.exception.name, name)


class LibraryTest(unittest.TestCase):
    def test_version(self):
        self.assertRegex(m.version(), r"^\d+\.\d+\.\d+")


if __name__ == "__main__":
    unittest.main()
