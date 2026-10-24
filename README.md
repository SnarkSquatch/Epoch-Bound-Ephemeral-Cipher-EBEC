# EBEC — Epoch-Bound Ephemeral Cipher

Encrypted communication channel for IR/DFIR team coordination in compromised network environments.

When the network is hostile — active C2, hostile admin, compromised jump host — you can't trust plaintext between responders, between your team and the client's IT, or between your endpoint and your reporting channel. EBEC gives you a server-blind, time-rotated encrypted channel that requires no PKI, no key exchange protocol, and no shared infrastructure beyond NTP.

Who this is for

- IR responders coordinating in a network they don't control
- DFIR teams operating alongside (or against) a hostile insider
- Incident commanders who need a comms channel that leaves no key material on the wire or on the server
- Anyone who needs encrypted peer-to-peer messaging where the relay is untrusted

How it works

Both parties establish a session via an out-of-band key exchange (KEX), which produces a 32-byte root secret and a 16-byte session ID. From those, a new AES-256 key is derived every epoch (60 seconds) using HKDF-SHA256, where the salt is SHA256(session_id + direction_byte + epoch_uint64) and the info string is "ebec-epoch-aead-v1". Each direction (initiator→responder, responder→initiator) derives an independent key, so a captured key for one direction cannot decrypt the other.

Messages are encrypted with AES-256-GCM using the current epoch's derived key. The full 28-byte packet header is bound as AAD to the GCM tag, so any modification to the header invalidates the ciphertext.

The server (relay) sees only ciphertext, the binary header, and timing. It never sees the root secret, the derived keys, or the plaintext. It cannot decrypt past epochs even if it records all traffic.

Security properties

- Confidentiality: AES-256-GCM, fresh key per epoch
- Forward secrecy (post-compromise): Epoch rotation — a captured epoch key only decrypts that epoch's traffic
- Integrity / anti-tampering: GCM auth tag + AAD binding of the full 28-byte header (magic, version, direction, session_id, timestamp)
- Replay defense: Bounded in-memory replay cache (10,000 entries) with 5-minute age expiration and 30-second future-skew tolerance
- Server-blind: Server relays opaque bytes; no key material ever transits or resides on the server
- No PKI / no CAs: Single shared root secret per session, established out-of-band
- Direction-separated keys: Each direction derives an independent key; a captured key for one direction cannot decrypt the other (reflection defense)
- Session binding: 16-byte authenticated session ID in the header prevents cross-session packet injection

Constraints (read before deploying)

- NTP dependency. If clocks drift beyond MAX_FUTURE_SKEW (30s), packets are rejected. Ensure both endpoints have synchronized time.
- Root secret is out-of-band. If the initial KEX is compromised, all epochs for that session are exposed. EBEC provides forward secrecy after the root secret, not for it.
- Replay cache is in-memory. A process restart clears the cache. Pre-restart replays are valid again. For long-running deployments, persist the cache or accept the risk.
- Max payload size is 1 MiB per packet.
- Not a replacement for TLS to your own infrastructure. Use EBEC when the network itself is untrusted. For normal operations, TLS is simpler and battle-tested.

Usage

    from ebec import EphemeralCryptoEngine

    # After KEX produces session_id and root_secret:
    engine_a = EphemeralCryptoEngine(
        session_id=kex_result.session_id,
        root_secret=kex_result.root_secret,
        direction=EphemeralCryptoEngine.DIRECTION_INITIATOR_TO_RESPONDER,
    )

    engine_b = EphemeralCryptoEngine(
        session_id=kex_result.session_id,
        root_secret=kex_result.root_secret,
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

Wire format

    +--------+--------+-----------+--------------+-----------+--------+------------------+
    | Magic  | Version| Direction | Session ID   | Timestamp | Nonce  | Ciphertext + Tag |
    | 2B     | 1B     | 1B        | 16B          | 8B        | 12B    | variable         |
    +--------+--------+-----------+--------------+-----------+--------+------------------+

Total header: 28 bytes. The entire header is bound as AAD to the GCM tag. Any modification to the header invalidates the ciphertext.

The packet is transmitted as URL-safe Base64.

Dependencies

- Python 3.9+
- cryptography (for AES-GCM, HKDF)
- No other runtime dependencies

License

GNU General Public License v3.0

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
