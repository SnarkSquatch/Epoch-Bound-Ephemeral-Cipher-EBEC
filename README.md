# EBEC — Epoch-Bound Ephemeral Cipher

Encrypted communication channel for IR/DFIR team coordination in compromised network environments.

When the network is hostile — active C2, hostile admin, compromised jump host — you can't trust plaintext between responders, between your team and the client's IT, or between your endpoint and your reporting channel. EBEC gives you a server-blind, time-rotated encrypted channel that requires no PKI, no key exchange protocol, and no shared infrastructure beyond NTP.

## Who this is for

- IR responders coordinating in a network they don't control
- DFIR teams operating alongside (or against) a hostile insider
- Incident commanders who need a comms channel that leaves no key material on the wire or on the server
- Anyone who needs encrypted peer-to-peer messaging where the relay is untrusted

## How it works

Both parties share a root secret established out-of-band (in person, via a separate channel, etc.). From that root secret, a new ephemeral key is derived every **epoch** (default: 30 seconds) using HKDF-SHA256 with the epoch integer as salt. Messages are encrypted with AES-256-GCM using the current epoch's derived key.

The server (relay) sees only ciphertext, the binary header, and timing. It never sees the root secret, the derived keys, or the plaintext. It cannot decrypt past epochs even if it records all traffic.

```
Client A                          Server                          Client B
    |                                |                                |
    |--- [header | ciphertext] ----->|                                |
    |                                |--- [header | ciphertext] ----->|
    |                                |                                |
    |  (server stores nothing,        |                                |
    |   derives nothing,              |                                |
    |   decrypts nothing)             |                                |
```

## Security properties

| Property | How |
|---|---|
| Confidentiality | AES-256-GCM, fresh key per epoch |
| Forward secrecy (post-compromise) | Epoch rotation — a captured epoch key only decrypts that epoch's traffic |
| Integrity / anti-tampering | GCM auth tag + AAD binding of binary header (magic, version, timestamp) |
| Replay defense | Bounded in-memory replay cache with age expiration and future-skew tolerance |
| Server-blind | Server relays opaque bytes; no key material ever transits or resides on the server |
| No PKI / no CAs | Single shared root secret, out-of-band |

## Constraints (read before deploying)

- **NTP dependency.** If clocks drift beyond `MAX_FUTURE_SKEW` (default 30s), packets are rejected. Ensure both endpoints and the relay have synchronized time.
- **Root secret is out-of-band.** If the initial secret exchange is compromised, all epochs are exposed. EBEC provides forward secrecy *after* the root secret, not *for* it.
- **Replay cache is in-memory.** A process restart clears the cache. Pre-restart replays are valid again. For long-running deployments, persist the cache or accept the risk.
- **Not a replacement for TLS to your own infrastructure.** Use EBEC when the network itself is untrusted. For normal operations, TLS is simpler and battle-tested.

## Quick start

```bash
# Terminal 1 — start the relay (untrusted server)
python ebec_relay.py --port 8443

# Terminal 2 — client A
python ebec_client.py --server 10.0.0.1:8443 --secret <shared-root-secret> --peer B

# Terminal 3 — client B
python ebec_client.py --server 10.0.0.1:8443 --secret <shared-root-secret> --peer A
```

Both clients can now send encrypted messages. The relay never sees the secret or the plaintext.

## Configuration

| Parameter | Default | Description |
|---|---|---|
| `EPOCH_SECONDS` | 30 | Key rotation interval |
| `MAX_FUTURE_SKEW` | 30 | Reject packets with timestamps more than this far in the future |
| `REPLAY_CACHE_SIZE` | 1024 | Max entries in the bounded replay cache |
| `REPLAY_CACHE_TTL` | 300 | Seconds before a replay cache entry expires |

## Wire format

```
+--------+--------+------------------+--------+------------------+
| Magic  | Version| Epoch (int64)    | Nonce  | Ciphertext + Tag |
| 4B     | 1B     | 8B               | 12B    | variable         |
+--------+--------+------------------+--------+------------------+
```

The entire header (magic + version + epoch) is bound as AAD to the GCM tag. Any modification to the header invalidates the ciphertext.

## Dependencies

- Python 3.9+
- `cryptography` (for AES-GCM, HKDF)
- No other runtime dependencies

## License

MIT
```
GNU General Public License v3.0

Copyright (C) 2025 [Your Name]

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
```
