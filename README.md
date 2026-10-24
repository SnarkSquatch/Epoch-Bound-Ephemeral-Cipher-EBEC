# EBEC — Epoch-Bound Ephemeral Cipher

Encrypted communication channel for IR/DFIR team coordination in compromised network environments.

When the network is hostile — active C2, hostile admin, compromised jump host — you can't trust plaintext between responders, between your team and the client's IT, or between your endpoint and your reporting channel. EBEC gives you a server-blind, time-rotated encrypted channel that requires no PKI, no pre-shared keys, and no shared infrastructure beyond NTP.

Who this is for

- IR responders coordinating in a network they don't control
- DFIR teams operating alongside (or against) a hostile insider
- Incident commanders who need a comms channel that leaves no key material on the wire or on the server
- Anyone who needs encrypted peer-to-peer messaging where the relay is untrusted

Key exchange

Both parties generate ephemeral X25519 keypairs and exchange public keys over any channel (even the compromised one). A shared secret is derived via ECDH, then expanded through a domain-separated HKDF-SHA256 chain into a 32-byte root secret, a 16-byte session ID, and a 6-byte Short Authentication String (SAS). The SAS is verified out-of-band (in person, via a separate channel) to confirm both parties derived the same session and no MITM occurred. Each keypair is single-use; reusing an instance raises an error.

How it works

From the KEX output, a new AES-256 key is derived every epoch (60 seconds) using HKDF-SHA256, where the salt is SHA256(session_id + direction_byte + epoch_uint64) and the info string is "ebec-epoch-aead-v1". Each direction (initiator→responder, responder→initiator) derives an independent key, so a captured key for one direction cannot decrypt the other.

Messages are encrypted with AES-256-GCM using the current epoch's derived key. The full 28-byte packet header is bound as AAD to the GCM tag, so any modification to the header invalidates the ciphertext.

The server (relay) sees only ciphertext, the binary header, and timing. It never sees the root secret, the derived keys, or the plaintext. It cannot decrypt past epochs even if it records all traffic.

Security properties

- Confidentiality: AES-256-GCM, fresh key per epoch
- Forward secrecy (post-compromise): Epoch rotation — a captured epoch key only decrypts that epoch's traffic
- Integrity / anti-tampering: GCM auth tag + AAD binding of the full 28-byte header (magic, version, direction, session_id, timestamp)
- Replay defense: Bounded in-memory replay cache (10,000 entries) with 5-minute age expiration and 30-second future-skew tolerance
- Server-blind: Server relays opaque bytes; no key material ever transits or resides on the server
- No PKI / no CAs: Root secret derived from ephemeral X25519 ECDH; session verified via out-of-band SAS
- Direction-separated keys: Each direction derives an independent key; a captured key for one direction cannot decrypt the other (reflection defense)
- Session binding: 16-byte authenticated session ID in the header prevents cross-session packet injection
- Single-use keypair: Each X25519 keypair can only derive one session; reuse raises an error
- Reflection and weak-secret defense: Self-reflection (peer key == local key) and low-order point (all-zero shared secret) attacks are rejected during KEX
- Transcript binding: Both public keys are length-prefixed and SHA-256 hashed into the HKDF salt, preventing MITM key-swap attacks

Constraints (read before deploying)

- NTP dependency. If clocks drift beyond MAX_FUTURE_SKEW (30s), packets are rejected. Ensure both endpoints have synchronized time.
- Root secret is derived from ECDH. If the KEX channel is MITM'd and the SAS is not verified out-of-band, the attacker can substitute their own keypair. SAS verification is mandatory.
- SAS is 48 bits (12 hex characters). Sufficient for visual/typed verification between cooperating parties. Not resistant to an active attacker who can observe one party's verification attempt and brute-force in real time.
- Replay cache is in-memory. A process restart clears the cache. Pre-restart replays are valid again. For long-running deployments, persist the cache or accept the risk.
- Max payload size is 1 MiB per packet.
- Not a replacement for TLS to your own infrastructure. Use EBEC when the network itself is untrusted. For normal operations, TLS is simpler and battle-tested.

Usage

    from ebec import EphemeralCryptoEngine, EphemeralKeyExchange

    # --- Key Exchange ---
    # Each party creates their own KEX instance
    kex_a = EphemeralKeyExchange(role="initiator")
    kex_b = EphemeralKeyExchange(role="responder")

    # Exchange public keys over any channel
    pub_a = kex_a.get_public_bytes()
    pub_b = kex_b.get_public_bytes()

    # Both parties derive the session
    result_a = kex_a.derive_session(pub_b)
    result_b = kex_b.derive_session(pub_a)

    # Verify SAS out-of-band (in person, phone, separate channel)
    assert result_a.sas == result_b.sas

    # --- Encrypt / Decrypt ---
    engine_a = EphemeralCryptoEngine(
        session_id=result_a.session_id,
        root_secret=result_a.root_secret,
        direction=EphemeralCryptoEngine.DIRECTION_INITIATOR_TO_RESPONDER,
    )

    engine_b = EphemeralCryptoEngine(
        session_id=result_b.session_id,
        root_secret=result_b.root_secret,
        direction=EphemeralCryptoEngine.DIRECTION_RESPONDER_TO_INITIATOR,
    )

    # A sends to B
    packet = engine_a.encrypt("compromised host at 10.0.2.47, pulling memory now")

    # B receives from A
    timestamp, plaintext = engine_b.decrypt(packet)

Both engines can send and receive. The relay (if any) never sees the secret or the plaintext.

Configuration

- EPOCH_SECONDS (60): Key rotation interval
- MAX_FUTURE_SKEW (30): Reject packets with timestamps more than this far in the future
- MAX_PACKET_AGE (300): Reject packets older than this (seconds)
- MAX_REPLAY_CACHE (10000): Max entries in the bounded replay cache
- MAX_PAYLOAD_SIZE (1048576): Max plaintext size per packet (1 MiB)
- SAS_LENGTH_BYTES (6): SAS output length in bytes (12 hex chars)

Wire format

    +--------+--------+-----------+--------------+-----------+--------+------------------+
    | Magic  | Version| Direction | Session ID   | Timestamp | Nonce  | Ciphertext + Tag |
    | 2B     | 1B     | 1B        | 16B          | 8B        | 12B    | variable         |
    +--------+--------+-----------+--------------+-----------+--------+------------------+

Total header: 28 bytes. The entire header is bound as AAD to the GCM tag. Any modification to the header invalidates the ciphertext.

The packet is transmitted as URL-safe Base64.

KEX transcript format

    +------------------+------------------+------------------+
    | len + "EBEC-KEX-v1" | len + initiator_pub (32B) | len + responder_pub (32B) |
    +------------------+------------------+------------------+

Each field is big-endian uint32 length-prefixed. The full transcript is SHA-256 hashed and used as the HKDF salt for master secret derivation.

Dependencies

- Python 3.9+
- cryptography (for X25519, AES-GCM, HKDF)
- No other runtime dependencies

License

GNU General Public License v3.0
```
This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.
```
