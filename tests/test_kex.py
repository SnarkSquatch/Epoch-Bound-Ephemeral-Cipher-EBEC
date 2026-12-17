import time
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

    def test_sas_differs_when_peer_public_key_is_tampered(self):
        alice_legit = EphemeralKeyExchange("initiator")
        bob_legit = EphemeralKeyExchange("responder")
        legit_session = alice_legit.derive_session(bob_legit.get_public_bytes())

        # Simulate a MITM substituting a different valid X25519 public key
        alice_tampered = EphemeralKeyExchange("initiator")
        mallory_key = x25519.X25519PrivateKey.generate().public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        tampered_session = alice_tampered.derive_session(mallory_key)

        self.assertNotEqual(legit_session.sas, tampered_session.sas)
        self.assertNotEqual(legit_session.root_secret, tampered_session.root_secret)
        self.assertNotEqual(legit_session.session_id, tampered_session.session_id)

    def test_epoch_rollover_in_crypto_engine(self):
        alice_kex = EphemeralKeyExchange("initiator")
        bob_kex = EphemeralKeyExchange("responder")

        alice_session = alice_kex.derive_session(bob_kex.get_public_bytes())
        bob_session = bob_kex.derive_session(alice_kex.get_public_bytes())

        alice_engine = EphemeralCryptoEngine.from_kex_result(alice_session, "initiator")
        bob_engine = EphemeralCryptoEngine.from_kex_result(bob_session, "responder")

        now = int(time.time())
        epoch_size = EphemeralCryptoEngine.EPOCH_SECONDS

        # Align timestamps cleanly to two adjacent epochs within MAX_PACKET_AGE
        prev_epoch_ts = ((now // epoch_size) - 1) * epoch_size + 5
        curr_epoch_ts = (now // epoch_size) * epoch_size + 5

        self.assertNotEqual(
            alice_engine._epoch_for_timestamp(prev_epoch_ts),
            alice_engine._epoch_for_timestamp(curr_epoch_ts),
        )

        pkt_prev_epoch = alice_engine.encrypt("msg in previous epoch", timestamp=prev_epoch_ts)
        pkt_curr_epoch = alice_engine.encrypt("msg in current epoch", timestamp=curr_epoch_ts)

        ts1, plain1 = bob_engine.decrypt(pkt_prev_epoch)
        ts2, plain2 = bob_engine.decrypt(pkt_curr_epoch)

        self.assertEqual(ts1, prev_epoch_ts)
        self.assertEqual(plain1, b"msg in previous epoch")
        self.assertEqual(ts2, curr_epoch_ts)
        self.assertEqual(plain2, b"msg in current epoch")

        # Expired timestamp beyond MAX_PACKET_AGE should still be rejected
        expired_ts = now - EphemeralCryptoEngine.MAX_PACKET_AGE - 10
        pkt_expired = alice_engine.encrypt("too old", timestamp=expired_ts)
        with self.assertRaises(ValueError):
            bob_engine.decrypt(pkt_expired)


if __name__ == "__main__":
    unittest.main()
