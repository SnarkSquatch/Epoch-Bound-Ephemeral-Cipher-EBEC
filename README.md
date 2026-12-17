# EBEC — Epoch-Bound-Ephemeral-Cipher

Encrypted communication channel for IR/DFIR team coordination in compromised or untrusted network environments.

## Current Status
- **`main`**: Baseline EBEC core and configurable P2P mode (e.g., dedicated port/monitoring workflows).
- **`gophers-prototype`**: Early scaffolding for a TLS-wrapped GopherS lobby/phonebook on port `7070` (`GophersLobbyServer.cs` and `LobbyPhonebookClient.cs`) using placeholder IPs and active-presence logic.

## Design Notes
- **Active presence:** Screen names are required on connect and only appear while actively online.
- **Session defaults:** Handoff blocks default to `MaxBytes: 0` so long conversations aren't cut off by byte limits, with manual SAS verification available when needed.
- **Work in progress:** Lobby/handoff code is in early prototyping with placeholder addresses and test TLS settings.

When a network is hostile (active C2, untrusted jump host, or questionable local relay), you cannot rely on plaintext between responders, between incident teams and client IT, or over an unverified relay. EBEC provides a server blind, epoch rotated encrypted channel that requires no PKI, no preshared keys, and no shared infrastructure beyond synchronized time (NTP).

> **To Do:**
> - Replace wall clock freshness checks (`MAX_FUTURE_SKEW`/`MAX_PACKET_AGE`) with random nonces and monotonic per session sequence/replay tracking in `engine.py`
> - Add optional fixed bucket payload padding before AEAD encryption to reduce message length/traffic analysis leakage
> - Build a zero log blind relay using in memory pairing tokens for small group testing
> - Expand `test_ebec.py` to cover replay edge cases, tampered headers/nonces, and epoch transitions

> **Project Status:** Prototype/protocol library and reference client for lab and engineering demonstration. Not yet independently audited or hardened for production incident response deployments.

## Who This Is For

- IR responders coordinating across a network they do not control
- DFIR teams operating in high risk or contested environments
- Incident commanders who want a channel where the relay sees no key material or plaintext
- Engineers testing ephemeral key exchange and epoch rotated AEAD messaging

## Key Exchange

Both parties generate ephemeral X25519 keypairs and exchange public keys over any available channel. A shared secret is derived via ECDH and expanded through a domain separated HKDF-SHA256 chain into:

- A 32-byte `root_secret`
- A 16-byte `session_id`
- A 6-byte (12 hex character) Short Authentication String (`sas`)

The SAS must be verified out of band (in person, by phone, or over a separate trusted channel) to confirm both parties derived the same session and detect MITM key substitution. Each `EphemeralKeyExchange` instance is single use; reusing it raises an error.

## How It Works

From the KEX output, a new AES256 key is derived every epoch (`60` seconds by default) using HKDF-SHA256:

- **Salt:** `SHA256(session_id + direction_byte + epoch_uint64)`
- **Info string:** `"ebec-epoch-aead-v1"`

Each direction (`initiator -> responder` and `responder -> initiator`) derives an independent key, so a key for one direction cannot decrypt traffic in the opposite direction.

Messages are encrypted with **AES256GCM**, and the **28 byte packet header** is bound as Additional Authenticated Data (AAD) to the GCM authentication tag. Any modification to the header, nonce, or ciphertext causes decryption to fail.

The relay/server sees only ciphertext, the binary header, the nonce, and packet timing—never the `root_secret`, derived epoch keys, or plaintext.

## Security Properties & Design Choices

- **Confidentiality:** AES256GCM with per epoch derived keys
- **Epoch key rotation:** Keys rotate every 60 seconds from the session `root_secret`, isolating compromise to a single epoch window (note: this is epoch key rotation from a static session root rather than full ratcheted post compromise forward secrecy)
- **Integrity & anti tampering:** GCM auth tag with the 28 byte header bound as AAD
- **Replay defense:** Bounded in memory replay cache (`10,000` entries) with `300s` max age and `30s` future clock skew tolerance
- **Server blind transport:** Relay handles opaque bytes only; no keys or plaintext traverse or sit on the relay
- **No PKI/no CAs:** Ephemeral X25519 ECDH paired with out of band SAS verification
- **Direction separation:** Independent keys per direction prevent reflection of sent packets back as received traffic
- **Session binding:** Authenticated 16 byte `session_id` in the header prevents cross session packet injection
- **Single use keypairs:** Each KEX instance derives at most one session
- **KEX sanity & transcript checks:** Rejects self reflection (`peer_pub == local_pub`) and all zero shared secrets, and binds length prefixed public keys + `"EBEC-KEX-v1"` into the HKDF salt via its SHA256 digest

## Reference Client (`aim_v8.py`)

Alongside the core `kex.py` and `engine.py` modules, `aim_v8.py` provides a Tkinter desktop client over TCP using bounded newline delimited JSON messages (`conn_req`, `conn_resp`, `kex`, `kex_auth`, `im`, and `name_update`):

- **Identity & TOFU pinning:** Generates a persistent Ed25519 identity keypair on first run and prompts to pin new peer identity keys via Trust On First Use (TOFU) alongside the session SAS, rejecting future identity key mismatches.
- **Transcript authentication:** Signs `b"EBEC-KEX-v1-ID|" + canonical_transcript` with the local Ed25519 private key and verifies the peer's signature before establishing the session.
- **Local state files:** Stores persistent identity material in `ebec_identity.json` and pinned contact/session metadata in `ebec_contacts.json` next to the script or frozen `.exe` (keep both ignored in Git).

## Constraints (Read Before Deploying)

- **Clock synchronization required:** Packets outside `MAX_FUTURE_SKEW` (`30s`) or older than `MAX_PACKET_AGE` (`300s`) are rejected. Both endpoints need accurate time (e.g., NTP).
- **Mandatory out of band SAS/TOFU check:** Without verifying the SAS or pinning/verifying peer identity keys, an active MITM on the key exchange channel can substitute keys.
- **SAS strength limits:** A 48 bit (12 hex) SAS is practical for human comparison between cooperating peers, not a defense against a real time online brute force attacker observing verification attempts.
- **In memory replay state:** Restarting the process clears the replay cache, allowing previously seen packets within the time window to be replayed unless replay state is persisted externally.
- **Payload cap:** Maximum plaintext size per packet is `1 MiB` (`1,048,576` bytes).
- **Not a general TLS replacement:** Use EBEC when the transport/network is untrusted and you need ad-hoc peer sessions; use standard TLS for normal infrastructure traffic.

## Usage

The snippet below shows a key exchange and a one way message (`A -> B`). Because each engine instance tracks its own outbound `direction` and expects the opposite direction on incoming packets, `engine_b` is initialized with `role="responder"` to receive traffic sent by `role="initiator"`.

```python
from engine import EphemeralCryptoEngine
from kex import EphemeralKeyExchange

# 1. Key Exchange
kex_a = EphemeralKeyExchange(role="initiator")
kex_b = EphemeralKeyExchange(role="responder")

pub_a = kex_a.get_public_bytes()
pub_b = kex_b.get_public_bytes()

result_a = kex_a.derive_session(pub_b)
result_b = kex_b.derive_session(pub_a)

# 2. Verify SAS out-of-band before trusting the session
assert result_a.sas == result_b.sas

# 3. Encrypt (A -> B) and Decrypt (B <- A)
engine_a = EphemeralCryptoEngine.from_kex_result(result_a, role="initiator")
engine_b = EphemeralCryptoEngine.from_kex_result(result_b, role="responder")

packet = engine_a.encrypt("compromised host at 10.0.2.47, pulling memory now")
timestamp, plaintext = engine_b.decrypt(packet)

```

## Configuration Defaults

* `EPOCH_SECONDS`: `60` (key rotation interval in seconds)
* `MAX_FUTURE_SKEW`: `30` (max allowed clock skew into the future, in seconds)
* `MAX_PACKET_AGE`: `300` (max allowed packet age, in seconds)
* `MAX_REPLAY_CACHE`: `10000` (max entries in the in memory replay cache)
* `MAX_PAYLOAD_SIZE`: `1048576` (max plaintext size per packet, 1 MiB)
* `SAS_LENGTH_BYTES`: `6` (SAS length in bytes; 12 hex characters)

## Wire & Transcript Formats

### Packet Wire Format (28 Byte Header + 12 Byte Nonce + Ciphertext & Tag, URL Safe Base64)

```text
|<-------------- 28-Byte Header (AAD) -------------->|<- 12B ->|<--- variable (<=1 MiB) --->|
+---------+---------+-----------+------------+-----------+---------+----------------------------+
| Magic   | Version | Direction | Session ID | Timestamp | Nonce   | Ciphertext + GCM Tag       |
| 2B      | 1B      | 1B        | 16B        | 8B        | 12B     | variable                   |
+---------+---------+-----------+------------+-----------+---------+----------------------------+

```

The 28 byte header (`magic`, `version`, `direction`, `session_id`, `timestamp`) is passed as AAD to AES256GCM; the 12 byte `nonce` is prepended alongside the header before URL safe Base64 encoding.

### KEX Transcript Format

```text
+-----------------------+---------------------------+---------------------------+
| len + "EBEC-KEX-v1"   | len + initiator_pub (32B) | len + responder_pub (32B) |
+-----------------------+---------------------------+---------------------------+

```

Each segment is prefixed with a bigendian `uint32` length. The SHA256 digest of the transcript serves as the HKDF salt for master secret derivation.

## Requirements & Testing

* **Python:** 3.9+
* **Dependency:** `cryptography` only (no other runtime dependencies)
* **Tests:** A `unittest` suite is included in `test_ebec.py` and can be executed locally with `python -m unittest -v test_ebec.py`.

## License

GNU General Public License v3.0. See [LICENSE](https://github.com/SnarkSquatch/Epoch-Bound-Ephemeral-Cipher-EBEC/blob/main/LICENSE) for full terms.

```
