import base64
import struct
import unittest

from engine import EphemeralCryptoEngine
from kex import EphemeralKeyExchange


class FixedClockEngine(EphemeralCryptoEngine):
    """Test helper that lets us control current Unix time deterministically."""

    def __init__(self, *, now: int, **kwargs):
        super().__init__(**kwargs)
        self._now = now

    def _current_time(self) -> int:
        return self._now


class TestEbecKeyExchange(unittest.TestCase):
    def test_valid_kex_derives_matching_sas_and_session_id(self):
        kex_a = EphemeralKeyExchange(role="initiator")
        kex_b = EphemeralKeyExchange(role="responder")

        res_a = kex_a.derive_session(kex_b.get_public_bytes())
        res_b = kex_b.derive_session(kex_a.get_public_bytes())

        self.assertEqual(len(res_a.root_secret), 32)
        self.assertEqual(len(res_a.session_id), 16)
        self.assertEqual(len(res_a.sas), 12)
        self.assertEqual(res_a.root_secret, res_b.root_secret)
        self.assertEqual(res_a.session_id, res_b.session_id)
        self.assertEqual(res_a.sas, res_b.sas)

    def test_single_use_kex_rejects_second_derivation(self):
        kex_a = EphemeralKeyExchange(role="initiator")
        kex_b = EphemeralKeyExchange(role="responder")

        kex_a.derive_session(kex_b.get_public_bytes())

        with self.assertRaises(RuntimeError):
            kex_a.derive_session(kex_b.get_public_bytes())

    def test_self_reflection_is_rejected(self):
        kex_a = EphemeralKeyExchange(role="initiator")
        with self.assertRaises(ValueError):
            kex_a.derive_session(kex_a.get_public_bytes())

    def test_invalid_role_and_key_length_rejected(self):
        with self.assertRaises(ValueError):
            EphemeralKeyExchange(role="observer")

        kex_a = EphemeralKeyExchange(role="initiator")
        with self.assertRaises(ValueError):
            kex_a.derive_session(b"short-key")


class TestEbecCryptoEngine(unittest.TestCase):
    def setUp(self):
        self.now = 1_770_000_000
        kex_a = EphemeralKeyExchange(role="initiator")
        kex_b = EphemeralKeyExchange(role="responder")

        self.res_a = kex_a.derive_session(kex_b.get_public_bytes())
        self.res_b = kex_b.derive_session(kex_a.get_public_bytes())

        self.eng_a = FixedClockEngine(
            now=self.now,
            session_id=self.res_a.session_id,
            root_secret=self.res_a.root_secret,
            direction=EphemeralCryptoEngine.DIRECTION_INITIATOR_TO_RESPONDER,
        )
        self.eng_b = FixedClockEngine(
            now=self.now,
            session_id=self.res_b.session_id,
            root_secret=self.res_b.root_secret,
            direction=EphemeralCryptoEngine.DIRECTION_RESPONDER_TO_INITIATOR,
        )

    def test_bidirectional_round_trip(self):
        pkt_ab = self.eng_a.encrypt("host 10.0.2.47 isolated")
        ts_ab, plain_ab = self.eng_b.decrypt(pkt_ab)
        self.assertEqual(ts_ab, self.now)
        self.assertEqual(plain_ab, b"host 10.0.2.47 isolated")

        pkt_ba = self.eng_b.encrypt(b"memory dump started")
        ts_ba, plain_ba = self.eng_a.decrypt(pkt_ba)
        self.assertEqual(ts_ba, self.now)
        self.assertEqual(plain_ba, b"memory dump started")

    def test_wrong_direction_or_reflection_rejected(self):
        pkt_ab = self.eng_a.encrypt("one way message")

        # Sender A should not accept its own outbound direction as incoming
        with self.assertRaises(ValueError):
            self.eng_a.decrypt(pkt_ab)

    def test_replay_attack_rejected(self):
        pkt = self.eng_a.encrypt("do not replay")
        self.eng_b.decrypt(pkt)

        with self.assertRaises(ValueError):
            self.eng_b.decrypt(pkt)

    def test_header_and_ciphertext_tampering_rejected(self):
        pkt = self.eng_a.encrypt("integrity check")
        raw = bytearray(base64.urlsafe_b64decode(pkt))

        # Flip a bit in the ciphertext/tag tail
        tampered_body = bytearray(raw)
        tampered_body[-1] ^= 0x01
        with self.assertRaises(ValueError):
            self.eng_b.decrypt(base64.urlsafe_b64encode(bytes(tampered_body)).decode("ascii"))

        # Flip a bit in the 28-byte header (AAD)
        tampered_hdr = bytearray(raw)
        tampered_hdr[10] ^= 0x80
        with self.assertRaises(ValueError):
            self.eng_b.decrypt(base64.urlsafe_b64encode(bytes(tampered_hdr)).decode("ascii"))

    def test_epoch_rollover_still_decrypts_within_age_window(self):
        # Advance 75 seconds across a 60-second epoch boundary (still <= 300s max age)
        self.eng_a._now = self.now + 75
        self.eng_b._now = self.now + 75

        pkt = self.eng_a.encrypt("across epoch boundary")
        _, plain = self.eng_b.decrypt(pkt)
        self.assertEqual(plain, b"across epoch boundary")

    def test_stale_and_future_timestamps_rejected(self):
        # Stale packet (older than MAX_PACKET_AGE = 300s)
        stale_pkt = self.eng_a.encrypt("old packet", timestamp=self.now - 301)
        with self.assertRaises(ValueError):
            self.eng_b.decrypt(stale_pkt)

        # Future packet (beyond MAX_FUTURE_SKEW = 30s)
        future_pkt = self.eng_a.encrypt("future packet", timestamp=self.now + 31)
        with self.assertRaises(ValueError):
            self.eng_b.decrypt(future_pkt)

    def test_payload_size_limit_enforced(self):
        oversized = b"A" * (EphemeralCryptoEngine.MAX_PAYLOAD_SIZE + 1)
        with self.assertRaises(ValueError):
            self.eng_a.encrypt(oversized)


if __name__ == "__main__":
    unittest.main()
