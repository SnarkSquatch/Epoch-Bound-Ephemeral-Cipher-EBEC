import unittest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

from engine import EphemeralCryptoEngine
from kex import EphemeralKeyExchange


class TestEphemeralKeyExchange(unittest.TestCase):
    def test_initiator_and_responder_derive_matching_session(self):
        alice = EphemeralKeyExchange("initiator")
        bob = EphemeralKeyExchange("responder")

        alice_res = alice.derive_session(bob.get_public_bytes())
        bob_res = bob.derive_session(alice.get_public_bytes())

        self.assertEqual(alice_res.root_secret, bob_res.root_secret)
        self.assertEqual(alice_res.session_id, bob_res.session_id)
        self.assertEqual(alice_res.sas, bob_res.sas)
        self.assertEqual(len(alice_res.root_secret), 32)
        self.assertEqual(len(alice_res.session_id), 16)
        self.assertTrue(len(alice_res.sas) > 0)

    def test_single_use_raises_on_reuse(self):
        alice = EphemeralKeyExchange("initiator")
        bob = EphemeralKeyExchange("responder")
        bob_pub = bob.get_public_bytes()

        alice.derive_session(bob_pub)
        with self.assertRaises(RuntimeError):
            alice.derive_session(bob_pub)

    def test_rejects_reflection_and_bad_keys(self):
        alice = EphemeralKeyExchange("initiator")
        alice_pub = alice.get_public_bytes()

        # Self-reflection attack
        with self.assertRaises(ValueError):
            alice.derive_session(alice_pub)

        # Wrong length
        with self.assertRaises(ValueError):
            alice.derive_session(b"\x01" * 16)

        # All-zero low-order point
        with self.assertRaises(ValueError):
            alice.derive_session(b"\x00" * 32)

        # Invalid type
        with self.assertRaises(TypeError):
            alice.derive_session("not-bytes")  # type: ignore[arg-type]

    def test_invalid_role_rejected(self):
        with self.assertRaises(ValueError):
            EphemeralKeyExchange("observer")

    def test_kex_handoff_to_crypto_engine_bidirectional(self):
        alice_kex = EphemeralKeyExchange("initiator")
        bob_kex = EphemeralKeyExchange("responder")

        alice_session = alice_kex.derive_session(bob_kex.get_public_bytes())
        bob_session = bob_kex.derive_session(alice_kex.get_public_bytes())

        alice_engine = EphemeralCryptoEngine.from_kex_result(alice_session, "initiator")
        bob_engine = EphemeralCryptoEngine.from_kex_result(bob_session, "responder")

        wire_msg = alice_engine.encrypt("ping from initiator")
        _, plain = bob_engine.decrypt(wire_msg)
        self.assertEqual(plain, b"ping from initiator")

        reply_msg = bob_engine.encrypt("pong from responder")
        _, reply_plain = alice_engine.decrypt(reply_msg)
        self.assertEqual(reply_plain, b"pong from responder")

        # Wrong direction should fail (bob trying to decrypt alice's outbound as bob->alice)
        with self.assertRaises(ValueError):
            alice_engine.decrypt(wire_msg)


if __name__ == "__main__":
    unittest.main()
