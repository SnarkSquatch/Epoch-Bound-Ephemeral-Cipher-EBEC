from __future__ import annotations

import hashlib
import hmac
import json
import socket
import struct
import sys
import threading
import tkinter as tk
import types
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, scrolledtext, simpledialog

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from engine import EphemeralCryptoEngine
from kex import EphemeralKeyExchange, KexResult

MAX_PREKEX_LINE_BYTES = 2048
MAX_KEX_LINE_BYTES = 4096
MAX_NAME_LEN = 64
MAX_CHALLENGE_LEN = 256
PREKEX_TIMEOUT_SECONDS = 5.0
KEX_TIMEOUT_SECONDS = 30.0

ID_AUTH_DOMAIN = b"EBEC-KEX-v1-ID|"


def _sanitize_text(value: object, max_len: int) -> str:
    if not isinstance(value, str):
        raise ValueError("Expected string field")
    cleaned = "".join(ch for ch in value if ch >= " " and ch != "\x7f").strip()
    if len(cleaned) > max_len:
        raise ValueError(f"Field exceeds maximum length of {max_len}")
    return cleaned


def _app_base_dir() -> Path:
    """Store state files next to the frozen .exe or next to this script."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _contacts_file_path() -> Path:
    return _app_base_dir() / "ebec_contacts.json"


def _identity_file_path() -> Path:
    return _app_base_dir() / "ebec_identity.json"


def _fingerprint_hex(pub_bytes: bytes) -> str:
    return hashlib.sha256(pub_bytes).hexdigest()[:24].upper()


def _load_or_create_identity(path: Path) -> tuple[Ed25519PrivateKey, bytes, str]:
    """Load persistent Ed25519 identity keypair or create one on first run."""
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("priv_hex"), str):
                priv_bytes = bytes.fromhex(data["priv_hex"].strip())
                priv = Ed25519PrivateKey.from_private_bytes(priv_bytes)
                pub_bytes = priv.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
                return priv, pub_bytes, _fingerprint_hex(pub_bytes)
        except Exception:
            pass

    priv = Ed25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    payload = {
        "alg": "Ed25519",
        "pub_hex": pub_bytes.hex(),
        "priv_hex": priv_bytes.hex(),
        "fingerprint": _fingerprint_hex(pub_bytes),
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return priv, pub_bytes, _fingerprint_hex(pub_bytes)


def _canonical_kex_transcript(
    initiator_pub_bytes: bytes,
    responder_pub_bytes: bytes,
) -> bytes:
    """Match EphemeralKeyExchange._build_transcript ordering and framing."""
    def _lp(val: bytes) -> bytes:
        return struct.pack("!I", len(val)) + val

    return (
        _lp(EphemeralKeyExchange.PROTOCOL_VERSION)
        + _lp(initiator_pub_bytes)
        + _lp(responder_pub_bytes)
    )


def _sign_kex_transcript(
    priv_key: Ed25519PrivateKey,
    initiator_pub_bytes: bytes,
    responder_pub_bytes: bytes,
) -> bytes:
    msg = ID_AUTH_DOMAIN + _canonical_kex_transcript(
        initiator_pub_bytes,
        responder_pub_bytes,
    )
    return priv_key.sign(msg)


def _verify_kex_transcript(
    peer_id_pub_bytes: bytes,
    sig_bytes: bytes,
    initiator_pub_bytes: bytes,
    responder_pub_bytes: bytes,
) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(peer_id_pub_bytes)
        msg = ID_AUTH_DOMAIN + _canonical_kex_transcript(
            initiator_pub_bytes,
            responder_pub_bytes,
        )
        pub.verify(sig_bytes, msg)
        return True
    except (ValueError, InvalidSignature):
        return False


@dataclass
class SavedContact:
    name: str
    host: str = "127.0.0.1"
    port: int = 5000
    epoch_seconds: int = EphemeralCryptoEngine.EPOCH_SECONDS
    max_payload_size: int = EphemeralCryptoEngine.MAX_PAYLOAD_SIZE
    pinned_id_pub_hex: str = ""
    pinned_id_fp: str = ""


@dataclass
class BuddySession:
    name: str
    role: str = "initiator"
    host: str = "127.0.0.1"
    port: int = 5000
    epoch_seconds: int = EphemeralCryptoEngine.EPOCH_SECONDS
    max_payload_size: int = EphemeralCryptoEngine.MAX_PAYLOAD_SIZE
    pinned_id_pub_hex: str = ""
    pinned_id_fp: str = ""
    peer_verified: bool = False
    kex: EphemeralKeyExchange | None = None
    kex_result: KexResult | None = None
    engine: EphemeralCryptoEngine | None = None
    sock: socket.socket | None = None
    listener: socket.socket | None = None
    reader_thread: threading.Thread | None = None
    connected: bool = False
    history: list[str] = field(default_factory=list)


def _apply_session_limits(
    engine: EphemeralCryptoEngine,
    *,
    epoch_seconds: int,
    max_payload_size: int,
) -> None:
    """Bind per-session epoch rotation and plaintext size limits cleanly."""
    engine.EPOCH_SECONDS = epoch_seconds
    engine.MAX_PAYLOAD_SIZE = max_payload_size
    engine._epoch_for_timestamp = types.MethodType(
        lambda self, ts: ts // epoch_seconds,
        engine,
    )


def _send_json_line(
    sock: socket.socket,
    obj: dict,
    timeout: float | None = None,
    max_bytes: int | None = None,
) -> None:
    prev_timeout = sock.gettimeout()
    if timeout is not None:
        sock.settimeout(timeout)
    try:
        raw = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
        if max_bytes is not None and len(raw) > max_bytes:
            raise ValueError("Outbound frame exceeds size limit")
        sock.sendall(raw)
    finally:
        if timeout is not None:
            sock.settimeout(prev_timeout)


def _recv_json_line(
    sock: socket.socket,
    timeout: float = PREKEX_TIMEOUT_SECONDS,
    max_bytes: int = MAX_PREKEX_LINE_BYTES,
    initial_buf: bytes = b"",
) -> tuple[dict, bytes]:
    """Read a single bounded newline-delimited JSON object and return (obj, leftover_bytes)."""
    prev_timeout = sock.gettimeout()
    sock.settimeout(timeout)
    try:
        buf = initial_buf
        while b"\n" not in buf:
            chunk = sock.recv(min(4096, max_bytes - len(buf) + 1))
            if not chunk:
                raise ConnectionError("Peer closed connection before completing handshake")
            buf += chunk
            if len(buf) > max_bytes:
                raise ValueError("Incoming line exceeds maximum allowed byte size")
        line, rest = buf.split(b"\n", 1)
        if len(rest) > max_bytes:
            raise ValueError("Trailing buffered data exceeds maximum allowed byte size")
        obj = json.loads(line.decode("utf-8"))
        if not isinstance(obj, dict):
            raise ValueError("Expected JSON object")
        return obj, rest
    finally:
        sock.settimeout(prev_timeout)


def _parse_and_validate_conn_req(req: dict) -> tuple[str, str]:
    if req.get("type") != "conn_req":
        raise ValueError("Unexpected pre-KEX message type")
    if "name" not in req or "challenge" not in req:
        raise ValueError("Missing required conn_req fields")
    peer_name = _sanitize_text(req["name"], MAX_NAME_LEN)
    challenge = _sanitize_text(req["challenge"], MAX_CHALLENGE_LEN)
    return peer_name, challenge


class AimEbecApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("EBEC Instant Messenger")
        self.root.geometry("920x580")

        self.id_priv, self.id_pub_bytes, self.id_fp = _load_or_create_identity(
            _identity_file_path()
        )
        self.id_pub_hex = self.id_pub_bytes.hex()

        self.contacts_path = _contacts_file_path()
        self.contacts: dict[str, SavedContact] = self._load_contacts()
        self.buddies: dict[str, BuddySession] = {}
        self._last_sent_name: str = ""

        for c in self.contacts.values():
            self.buddies[c.name] = BuddySession(
                name=c.name,
                host=c.host,
                port=c.port,
                epoch_seconds=c.epoch_seconds,
                max_payload_size=c.max_payload_size,
                pinned_id_pub_hex=c.pinned_id_pub_hex,
                pinned_id_fp=c.pinned_id_fp,
            )

        if not self.buddies:
            default_buddy = BuddySession(name="Peer 1", host="127.0.0.1", port=5000)
            self.buddies[default_buddy.name] = default_buddy

        self.active_buddy: str = next(iter(self.buddies))

        self._build_ui()
        self._last_sent_name = self._my_name()
        self._refresh_buddy_list()
        self._load_buddy_into_ui(self.active_buddy)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _load_contacts(self) -> dict[str, SavedContact]:
        if not self.contacts_path.exists():
            return {}
        try:
            raw = json.loads(self.contacts_path.read_text(encoding="utf-8"))
            if not isinstance(raw, list):
                return {}
            loaded: dict[str, SavedContact] = {}
            for item in raw:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name", "")).strip()
                if not name or name.lower() == "me":
                    continue
                pub_hex = str(item.get("pinned_id_pub_hex", "")).strip().lower()
                fp = str(item.get("pinned_id_fp", "")).strip().upper()
                if pub_hex and not fp:
                    try:
                        fp = _fingerprint_hex(bytes.fromhex(pub_hex))
                    except ValueError:
                        pub_hex = ""
                loaded[name] = SavedContact(
                    name=name,
                    host=str(item.get("host", "127.0.0.1")).strip() or "127.0.0.1",
                    port=int(item.get("port", 5000)),
                    epoch_seconds=int(item.get("epoch_seconds", EphemeralCryptoEngine.EPOCH_SECONDS)),
                    max_payload_size=int(item.get("max_payload_size", EphemeralCryptoEngine.MAX_PAYLOAD_SIZE)),
                    pinned_id_pub_hex=pub_hex,
                    pinned_id_fp=fp,
                )
            return loaded
        except Exception:
            return {}

    def _save_contacts(self) -> None:
        try:
            payload = [asdict(c) for name, c in self.contacts.items() if name.lower() != "me"]
            self.contacts_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        except Exception as exc:
            self._append_history(
                self._current_buddy(),
                f"! Warning: could not save contacts ({exc})",
            )

    def _upsert_contact_from_session(self, b: BuddySession) -> None:
        if not b.name or b.name.lower() == "me":
            return
        prev = self.contacts.get(b.name)
        pub_hex = b.pinned_id_pub_hex or (prev.pinned_id_pub_hex if prev else "")
        fp = b.pinned_id_fp or (prev.pinned_id_fp if prev else "")
        self.contacts[b.name] = SavedContact(
            name=b.name,
            host=b.host,
            port=b.port,
            epoch_seconds=b.epoch_seconds,
            max_payload_size=b.max_payload_size,
            pinned_id_pub_hex=pub_hex,
            pinned_id_fp=fp,
        )
        self._save_contacts()

    def _rename_buddy_session(self, old_name: str, new_name: str) -> None:
        new_name = new_name.strip()
        if not new_name or new_name == old_name or new_name.lower() == "me":
            return
        b = self.buddies.pop(old_name, None)
        if b is None:
            return

        existing = self.buddies.get(new_name)
        if existing is not None and existing is not b:
            existing.host = b.host
            existing.port = b.port
            existing.epoch_seconds = b.epoch_seconds
            existing.max_payload_size = b.max_payload_size
            if b.pinned_id_pub_hex and not existing.pinned_id_pub_hex:
                existing.pinned_id_pub_hex = b.pinned_id_pub_hex
                existing.pinned_id_fp = b.pinned_id_fp
            existing.peer_verified = existing.peer_verified or b.peer_verified
            existing.history.extend(b.history)
            if not existing.connected and b.connected:
                existing.role = b.role
                existing.kex = b.kex
                existing.kex_result = b.kex_result
                existing.engine = b.engine
                existing.sock = b.sock
                existing.listener = b.listener
                existing.reader_thread = b.reader_thread
                existing.connected = b.connected
            target = existing
        else:
            b.name = new_name
            self.buddies[new_name] = b
            target = b

        self.contacts.pop(old_name, None)
        self._upsert_contact_from_session(target)

        if self.active_buddy == old_name:
            self.active_buddy = new_name

    def _build_ui(self) -> None:
        left = tk.Frame(self.root, width=230, padx=6, pady=6)
        left.pack(side=tk.LEFT, fill=tk.Y)

        header_row = tk.Frame(left)
        header_row.pack(fill=tk.X)
        tk.Label(header_row, text="Contacts", font=("TkDefaultFont", 11, "bold")).pack(side=tk.LEFT)
        tk.Button(header_row, text="Chat", command=self._open_selected_chat).pack(side=tk.RIGHT)

        self.buddy_listbox = tk.Listbox(left, height=16, exportselection=False)
        self.buddy_listbox.pack(fill=tk.BOTH, expand=True, pady=(4, 6))
        self.buddy_listbox.bind("<<ListboxSelect>>", self._on_buddy_select)
        self.buddy_listbox.bind("<Double-Button-1>", lambda _e: self._open_selected_chat())

        add_frame = tk.Frame(left)
        add_frame.pack(fill=tk.X)
        self.new_buddy_entry = tk.Entry(add_frame)
        self.new_buddy_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))
        self.new_buddy_entry.bind("<Return>", lambda _e: self._add_buddy())
        tk.Button(add_frame, text="+ Save", command=self._add_buddy).pack(side=tk.RIGHT)

        right = tk.Frame(self.root, padx=6, pady=6)
        right.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        net_box = tk.LabelFrame(right, text="TCP Link & EBEC v1 Session", padx=6, pady=6)
        net_box.pack(fill=tk.X)

        tk.Label(net_box, text="Host:").grid(row=0, column=0, sticky="w", pady=2)
        self.host_entry = tk.Entry(net_box, width=18)
        self.host_entry.grid(row=0, column=1, sticky="w", padx=(2, 10), pady=2)

        tk.Label(net_box, text="Port:").grid(row=0, column=2, sticky="e", pady=2)
        self.port_entry = tk.Entry(net_box, width=7)
        self.port_entry.grid(row=0, column=3, sticky="w", padx=(2, 10), pady=2)

        tk.Label(net_box, text="Epoch (s):").grid(row=0, column=4, sticky="e", pady=2)
        self.epoch_entry = tk.Entry(net_box, width=7)
        self.epoch_entry.grid(row=0, column=5, sticky="w", padx=(2, 10), pady=2)

        tk.Label(net_box, text="Max Bytes:").grid(row=0, column=6, sticky="e", pady=2)
        self.max_bytes_entry = tk.Entry(net_box, width=9)
        self.max_bytes_entry.grid(row=0, column=7, sticky="w", padx=2, pady=2)

        btn_frame = tk.Frame(net_box)
        btn_frame.grid(row=1, column=4, columnspan=4, sticky="e", pady=4)
        tk.Button(btn_frame, text="Listen", command=self._start_listen).pack(side=tk.LEFT, padx=2)
        tk.Button(btn_frame, text="Connect", command=self._connect_peer).pack(side=tk.LEFT, padx=2)
        tk.Button(btn_frame, text="Disconnect", command=self._disconnect_active).pack(side=tk.LEFT, padx=2)

        tk.Label(net_box, text="My Name:").grid(row=1, column=0, sticky="w", pady=4)
        self.my_name_entry = tk.Entry(net_box, width=14)
        self.my_name_entry.insert(0, "LocalUser")
        self.my_name_entry.grid(row=1, column=1, sticky="w", padx=2, pady=4)
        self.my_name_entry.bind("<FocusOut>", lambda _e: self._broadcast_name_update())
        self.my_name_entry.bind("<Return>", lambda _e: self._broadcast_name_update())

        self.sas_var = tk.StringVar(value="SAS: (not connected)")
        tk.Label(net_box, textvariable=self.sas_var, font=("TkFixedFont", 9, "bold")).grid(
            row=2, column=0, columnspan=8, sticky="w", pady=(2, 0)
        )

        self.id_var = tk.StringVar(value=f"My ID: {self.id_fp} | Peer ID: (none)")
        tk.Label(net_box, textvariable=self.id_var, font=("TkFixedFont", 8)).grid(
            row=3, column=0, columnspan=8, sticky="w", pady=(2, 0)
        )

        chat_box = tk.LabelFrame(right, text="Instant Message Log", padx=6, pady=6)
        chat_box.pack(fill=tk.BOTH, expand=True, pady=6)

        self.chat_log = scrolledtext.ScrolledText(chat_box, height=12, state="disabled", wrap=tk.WORD)
        self.chat_log.pack(fill=tk.BOTH, expand=True)

        send_box = tk.Frame(right)
        send_box.pack(fill=tk.X)

        tk.Label(send_box, text="IM:").pack(side=tk.LEFT)
        self.msg_entry = tk.Entry(send_box)
        self.msg_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)
        self.msg_entry.bind("<Return>", lambda _e: self._send_im())
        tk.Button(send_box, text="Send", command=self._send_im).pack(side=tk.RIGHT)

    def _my_name(self) -> str:
        raw = self.my_name_entry.get()
        cleaned = "".join(ch for ch in raw if ch >= " " and ch != "\x7f").strip()[:MAX_NAME_LEN]
        return cleaned if cleaned else "LocalUser"

    def _broadcast_name_update(self) -> None:
        new_name = self._my_name()
        if new_name == self._last_sent_name:
            return
        self._last_sent_name = new_name

        for b in self.buddies.values():
            if b.connected and b.sock is not None:
                try:
                    _send_json_line(b.sock, {"type": "name_update", "name": new_name})
                except OSError:
                    pass

    def _current_buddy(self) -> BuddySession:
        return self.buddies[self.active_buddy]

    def _refresh_buddy_list(self) -> None:
        self.buddy_listbox.delete(0, tk.END)
        for idx, (name, b) in enumerate(self.buddies.items()):
            if b.connected and b.engine is not None:
                tag = "PINNED" if b.peer_verified else "ENCRYPTED"
            elif b.listener is not None:
                tag = "LISTENING"
            else:
                tag = "OFFLINE"
            self.buddy_listbox.insert(tk.END, f"{name} [{tag}]")
            if name == self.active_buddy:
                self.buddy_listbox.selection_clear(0, tk.END)
                self.buddy_listbox.selection_set(idx)
                self.buddy_listbox.activate(idx)

    def _update_id_label(self, b: BuddySession) -> None:
        if b.pinned_id_fp:
            status = "VERIFIED" if b.peer_verified else "PINNED"
            peer_str = f"{b.pinned_id_fp} ({status})"
        else:
            peer_str = "(unpinned)"
        self.id_var.set(f"My ID: {self.id_fp} | Peer ID: {peer_str}")

    def _add_buddy(self) -> None:
        name = self.new_buddy_entry.get().strip()
        if not name or name.lower() == "me":
            return
        cur = self._current_buddy()
        try:
            host, port, epoch_s, max_b = self._read_net_and_session_params(cur)
        except ValueError:
            host, port, epoch_s, max_b = cur.host, cur.port, cur.epoch_seconds, cur.max_payload_size

        if name not in self.buddies:
            self.buddies[name] = BuddySession(
                name=name,
                host=host,
                port=port,
                epoch_seconds=epoch_s,
                max_payload_size=max_b,
            )
        else:
            b = self.buddies[name]
            b.host = host
            b.port = port
            b.epoch_seconds = epoch_s
            b.max_payload_size = max_b

        self._upsert_contact_from_session(self.buddies[name])

        self.new_buddy_entry.delete(0, tk.END)
        self.active_buddy = name
        self._refresh_buddy_list()
        self._load_buddy_into_ui(name)

    def _selected_buddy_name(self) -> str | None:
        sel = self.buddy_listbox.curselection()
        if not sel:
            return None
        name = self.buddy_listbox.get(sel[0]).split(" [", 1)[0]
        return name if name in self.buddies else None

    def _open_selected_chat(self) -> None:
        name = self._selected_buddy_name() or self.active_buddy
        if name not in self.buddies:
            return
        self.active_buddy = name
        self._load_buddy_into_ui(name)
        self._refresh_buddy_list()
        self._connect_peer()
        self.msg_entry.focus_set()

    def _on_buddy_select(self, _event: tk.Event) -> None:
        name = self._selected_buddy_name()
        if name:
            self.active_buddy = name
            self._load_buddy_into_ui(name)

    def _load_buddy_into_ui(self, name: str) -> None:
        b = self.buddies[name]
        self.host_entry.delete(0, tk.END)
        self.host_entry.insert(0, b.host)
        self.port_entry.delete(0, tk.END)
        self.port_entry.insert(0, str(b.port))
        self.epoch_entry.delete(0, tk.END)
        self.epoch_entry.insert(0, str(b.epoch_seconds))
        self.max_bytes_entry.delete(0, tk.END)
        self.max_bytes_entry.insert(0, str(b.max_payload_size))

        self.sas_var.set(f"SAS: {b.kex_result.sas}" if b.kex_result else "SAS: (not connected)")
        self._update_id_label(b)

        self.chat_log.configure(state="normal")
        self.chat_log.delete("1.0", tk.END)
        for line in b.history:
            self.chat_log.insert(tk.END, line + "\n")
        self.chat_log.see(tk.END)
        self.chat_log.configure(state="disabled")

    def _append_history(self, buddy: BuddySession, line: str) -> None:
        buddy.history.append(line)
        if buddy.name == self.active_buddy:
            self.chat_log.configure(state="normal")
            self.chat_log.insert(tk.END, line + "\n")
            self.chat_log.see(tk.END)
            self.chat_log.configure(state="disabled")

    def _ui_log(self, buddy: BuddySession, line: str) -> None:
        self.root.after(0, lambda: self._append_history(buddy, line))

    def _ui_set_session_state(self, buddy: BuddySession, sas_text: str) -> None:
        def _apply() -> None:
            if buddy.name == self.active_buddy:
                self.sas_var.set(sas_text)
                self._update_id_label(buddy)
            self._refresh_buddy_list()

        self.root.after(0, _apply)

    def _prompt_connection_approval(
        self,
        peer_name: str,
        addr: tuple[str, int],
        challenge: str,
    ) -> bool:
        """Show Accept/Refuse prompt on the UI thread and block worker until answered."""
        decision_event = threading.Event()
        result_holder = {"accepted": False}

        def _ask() -> None:
            challenge_display = challenge if challenge else "(none provided)"
            msg = (
                f"Incoming connection request:\n\n"
                f"Peer: {peer_name}\n"
                f"From: {addr[0]}:{addr[1]}\n"
                f"Challenge phrase: {challenge_display}\n\n"
                f"Accept and start encrypted key exchange?"
            )
            result_holder["accepted"] = messagebox.askyesno("Connection Request", msg)
            decision_event.set()

        self.root.after(0, _ask)
        decision_event.wait()
        return result_holder["accepted"]

    def _prompt_tofu_pin(
        self,
        peer_label: str,
        fp: str,
        sas: str,
    ) -> bool:
        """Trust-On-First-Use prompt to pin a newly seen Ed25519 identity key."""
        decision_event = threading.Event()
        result_holder = {"trusted": False}

        def _ask() -> None:
            msg = (
                f"First connection with new identity key (TOFU):\n\n"
                f"Peer: {peer_label}\n"
                f"Identity Fingerprint: {fp}\n"
                f"Session SAS: {sas}\n\n"
                f"Pin this identity key for future automatic verification?"
            )
            result_holder["trusted"] = messagebox.askyesno("Pin Peer Identity Key", msg)
            decision_event.set()

        self.root.after(0, _ask)
        decision_event.wait()
        return result_holder["trusted"]

    def _read_net_and_session_params(self, b: BuddySession) -> tuple[str, int, int, int]:
        host = self.host_entry.get().strip() or "127.0.0.1"
        port = int(self.port_entry.get().strip())
        epoch_s = int(self.epoch_entry.get().strip())
        max_b = int(self.max_bytes_entry.get().strip())

        if not (1 <= port <= 65535):
            raise ValueError("Port must be between 1 and 65535")
        if epoch_s <= 0:
            raise ValueError("Epoch duration must be > 0 seconds")
        if max_b <= 0:
            raise ValueError("Max plaintext bytes must be > 0")

        b.host = host
        b.port = port
        b.epoch_seconds = epoch_s
        b.max_payload_size = max_b
        return host, port, epoch_s, max_b

    def _close_socket_quietly(self, sock_obj: socket.socket | None) -> None:
        if sock_obj is not None:
            try:
                sock_obj.close()
            except OSError:
                pass

    def _close_buddy_sockets(self, b: BuddySession) -> None:
        b.connected = False
        b.peer_verified = False
        self._close_socket_quietly(b.sock)
        self._close_socket_quietly(b.listener)
        b.sock = None
        b.listener = None
        b.engine = None
        b.kex = None
        b.kex_result = None

    def _disconnect_active(self) -> None:
        b = self._current_buddy()
        self._close_buddy_sockets(b)
        self.sas_var.set("SAS: (not connected)")
        self._update_id_label(b)
        self._refresh_buddy_list()
        self._append_history(b, f"* Disconnected session with {b.name}.")

    def _start_listen(self) -> None:
        b = self._current_buddy()
        try:
            host, port, epoch_s, max_b = self._read_net_and_session_params(b)
            self._close_buddy_sockets(b)
            self._upsert_contact_from_session(b)

            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((host, port))
            srv.listen(1)
            b.listener = srv
        except Exception as exc:
            messagebox.showerror("Listen Error", str(exc))
            return

        self._refresh_buddy_list()
        self._append_history(b, f"* Listening on {host}:{port} (auto-role: responder on accept)...")

        def _accept_worker() -> None:
            conn: socket.socket | None = None
            try:
                conn, addr = srv.accept()
                self._close_socket_quietly(srv)
                if b.listener is srv:
                    b.listener = None
                self.root.after(0, self._refresh_buddy_list)

                if b.connected:
                    self._close_socket_quietly(conn)
                    return

                req, _ = _recv_json_line(
                    conn,
                    timeout=PREKEX_TIMEOUT_SECONDS,
                    max_bytes=MAX_PREKEX_LINE_BYTES,
                )
                try:
                    raw_peer_name, challenge = _parse_and_validate_conn_req(req)
                except ValueError as exc:
                    try:
                        _send_json_line(
                            conn,
                            {"type": "conn_resp", "decision": "refuse", "reason": "invalid request"},
                            timeout=PREKEX_TIMEOUT_SECONDS,
                            max_bytes=MAX_PREKEX_LINE_BYTES,
                        )
                    except OSError:
                        pass
                    self._close_socket_quietly(conn)
                    self._ui_log(b, f"! Rejected invalid connection request from {addr[0]}:{addr[1]} ({exc}).")
                    return

                peer_name = raw_peer_name if raw_peer_name.lower() != "me" else b.name

                accepted = self._prompt_connection_approval(peer_name, addr, challenge)
                if not accepted:
                    try:
                        _send_json_line(
                            conn,
                            {"type": "conn_resp", "decision": "refuse", "reason": "denied"},
                            timeout=PREKEX_TIMEOUT_SECONDS,
                            max_bytes=MAX_PREKEX_LINE_BYTES,
                        )
                    except OSError:
                        pass
                    self._close_socket_quietly(conn)
                    self._ui_log(
                        b,
                        f"* Refused connection request from {peer_name} ({addr[0]}:{addr[1]}) [challenge: {challenge or '(none)'}].",
                    )
                    return

                _send_json_line(
                    conn,
                    {"type": "conn_resp", "decision": "accept"},
                    timeout=PREKEX_TIMEOUT_SECONDS,
                    max_bytes=MAX_PREKEX_LINE_BYTES,
                )
                b.role = "responder"
                self._ui_log(
                    b,
                    f"* Accepted {peer_name} ({addr[0]}:{addr[1]}) [challenge: {challenge or '(none)'}] as responder. Running auto-KEX...",
                )
                self._handshake_and_loop(b, conn, epoch_s, max_b, fallback_peer_name=peer_name)
            except OSError as exc:
                self._close_socket_quietly(conn)
                self._ui_log(b, f"! Socket error during accept/KEX: {exc}")
                self._close_buddy_sockets(b)
                self._ui_set_session_state(b, "SAS: (not connected)")
            except Exception as exc:
                self._close_socket_quietly(conn)
                self._ui_log(b, f"! Handshake failed: {exc}")
                self._close_buddy_sockets(b)
                self._ui_set_session_state(b, "SAS: (not connected)")

        b.reader_thread = threading.Thread(target=_accept_worker, daemon=True)
        b.reader_thread.start()

    def _connect_peer(self) -> None:
        b = self._current_buddy()
        sock: socket.socket | None = None
        try:
            host, port, epoch_s, max_b = self._read_net_and_session_params(b)
            self._close_buddy_sockets(b)
            self._upsert_contact_from_session(b)

            raw_challenge = simpledialog.askstring(
                "Challenge Phrase",
                f"Optional challenge phrase for {b.name} ({host}:{port}) [max {MAX_CHALLENGE_LEN} chars]:",
                parent=self.root,
            )
            if raw_challenge is None:
                return
            challenge = _sanitize_text(raw_challenge, MAX_CHALLENGE_LEN)

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(PREKEX_TIMEOUT_SECONDS)
            sock.connect((host, port))
            _send_json_line(
                sock,
                {"type": "conn_req", "name": self._my_name(), "challenge": challenge},
                timeout=PREKEX_TIMEOUT_SECONDS,
                max_bytes=MAX_PREKEX_LINE_BYTES,
            )
            resp, _ = _recv_json_line(
                sock,
                timeout=KEX_TIMEOUT_SECONDS,
                max_bytes=MAX_PREKEX_LINE_BYTES,
            )
            if resp.get("type") != "conn_resp" or resp.get("decision") != "accept":
                self._close_socket_quietly(sock)
                self._append_history(b, f"* Connection request refused by {host}:{port}.")
                messagebox.showinfo("Refused", "The peer refused the connection request.")
                return

            sock.settimeout(None)
            b.role = "initiator"
        except Exception as exc:
            self._close_socket_quietly(sock)
            messagebox.showerror("Connect Error", str(exc))
            return

        self._refresh_buddy_list()
        self._append_history(b, f"* Connected to {host}:{port} as initiator. Running auto-KEX...")

        def _client_worker() -> None:
            try:
                self._handshake_and_loop(b, sock, epoch_s, max_b)
            except Exception as exc:
                self._ui_log(b, f"! Handshake/connection error: {exc}")
                self._close_buddy_sockets(b)
                self._ui_set_session_state(b, "SAS: (not connected)")

        b.reader_thread = threading.Thread(target=_client_worker, daemon=True)
        b.reader_thread.start()

    def _handshake_and_loop(
        self,
        b: BuddySession,
        sock: socket.socket,
        epoch_s: int,
        max_b: int,
        fallback_peer_name: str | None = None,
    ) -> None:
        my_name = self._my_name()
        self._last_sent_name = my_name
        kex = EphemeralKeyExchange(role=b.role)
        b.kex = kex
        my_pub_bytes = kex.get_public_bytes()
        my_pub_hex = my_pub_bytes.hex()

        # 1. Send our ephemeral pubkey and identity pubkey first to avoid deadlock
        _send_json_line(
            sock,
            {
                "type": "kex",
                "pubkey": my_pub_hex,
                "name": my_name,
                "id_pub": self.id_pub_hex,
            },
            timeout=KEX_TIMEOUT_SECONDS,
            max_bytes=MAX_KEX_LINE_BYTES,
        )

        # 2. Receive peer's ephemeral pubkey and identity pubkey
        msg, rest = _recv_json_line(
            sock,
            timeout=KEX_TIMEOUT_SECONDS,
            max_bytes=MAX_KEX_LINE_BYTES,
        )
        if msg.get("type") != "kex" or not isinstance(msg.get("pubkey"), str):
            raise ValueError("Invalid peer key-exchange payload")

        peer_pub_bytes = bytes.fromhex(msg["pubkey"].strip())
        if len(peer_pub_bytes) != EphemeralKeyExchange.KEY_LENGTH:
            raise ValueError("Invalid peer X25519 public key length")

        raw_id_pub = msg.get("id_pub")
        if not isinstance(raw_id_pub, str):
            raise ValueError("Peer KEX missing Ed25519 identity key")

        peer_id_pub_hex = raw_id_pub.strip().lower()
        peer_id_pub_bytes = bytes.fromhex(peer_id_pub_hex)
        peer_id_fp = _fingerprint_hex(peer_id_pub_bytes)

        # 3. Sign and verify the full transcript once both ephemeral keys are known
        if b.role == "initiator":
            init_pub, resp_pub = my_pub_bytes, peer_pub_bytes
        else:
            init_pub, resp_pub = peer_pub_bytes, my_pub_bytes

        my_sig_hex = _sign_kex_transcript(self.id_priv, init_pub, resp_pub).hex()
        _send_json_line(
            sock,
            {"type": "kex_auth", "id_sig": my_sig_hex},
            timeout=KEX_TIMEOUT_SECONDS,
            max_bytes=MAX_KEX_LINE_BYTES,
        )

        auth_msg, rest = _recv_json_line(
            sock,
            timeout=KEX_TIMEOUT_SECONDS,
            max_bytes=MAX_KEX_LINE_BYTES,
            initial_buf=rest,
        )
        raw_id_sig = auth_msg.get("id_sig")
        if auth_msg.get("type") != "kex_auth" or not isinstance(raw_id_sig, str):
            raise ValueError("Peer KEX missing Ed25519 signature")

        peer_id_sig_bytes = bytes.fromhex(raw_id_sig.strip())
        if not _verify_kex_transcript(peer_id_pub_bytes, peer_id_sig_bytes, init_pub, resp_pub):
            raise ValueError("Peer Ed25519 identity signature verification failed")

        # 4. Derive session keys and engine
        result = kex.derive_session(peer_pub_bytes)
        engine = EphemeralCryptoEngine.from_kex_result_with_role(result, role=b.role)
        _apply_session_limits(engine, epoch_seconds=epoch_s, max_payload_size=max_b)

        raw_peer_name = msg.get("name")
        clean_peer_name = ""
        if isinstance(raw_peer_name, str) and raw_peer_name.strip() and raw_peer_name.strip().lower() != "me":
            clean_peer_name = _sanitize_text(raw_peer_name, MAX_NAME_LEN)
        display_peer_name = clean_peer_name or fallback_peer_name or b.name

        # 5. Check or pin peer identity via TOFU
        saved_for_peer = self.contacts.get(display_peer_name) or self.contacts.get(b.name)
        known_pub_hex = (
            (saved_for_peer.pinned_id_pub_hex if saved_for_peer else "")
            or b.pinned_id_pub_hex
        ).lower()

        if known_pub_hex:
            if not hmac.compare_digest(known_pub_hex, peer_id_pub_hex):
                raise ValueError(
                    f"IDENTITY KEY MISMATCH for {display_peer_name}! Expected {known_pub_hex[:16]}..., got {peer_id_pub_hex[:16]}..."
                )
            b.pinned_id_pub_hex = known_pub_hex
            b.pinned_id_fp = _fingerprint_hex(bytes.fromhex(known_pub_hex))
            b.peer_verified = True
        else:
            trusted = self._prompt_tofu_pin(display_peer_name, peer_id_fp, result.sas)
            if not trusted:
                raise ValueError("TOFU identity key was not pinned by user")
            b.pinned_id_pub_hex = peer_id_pub_hex
            b.pinned_id_fp = peer_id_fp
            b.peer_verified = True

        if clean_peer_name:
            def _apply_peer_name() -> None:
                old = b.name
                self._rename_buddy_session(old, clean_peer_name)
                target = self.buddies.get(clean_peer_name) or b
                target.pinned_id_pub_hex = b.pinned_id_pub_hex
                target.pinned_id_fp = b.pinned_id_fp
                target.peer_verified = True
                self._upsert_contact_from_session(target)
                self._refresh_buddy_list()

            self.root.after(0, _apply_peer_name)
        else:
            self.root.after(0, lambda: self._upsert_contact_from_session(b))

        b.kex_result = result
        b.engine = engine
        b.sock = sock
        b.connected = True

        self._ui_set_session_state(b, f"SAS: {result.sas}")
        self._ui_log(
            b,
            f"* Encrypted session ready ({b.role}) | ID={peer_id_fp} [VERIFIED] | SAS={result.sas} | epoch={epoch_s}s | max={max_b}B.",
        )

        # 6. Encrypted IM and live name_update loop
        while b.connected:
            while b"\n" not in rest:
                chunk = sock.recv(4096)
                if not chunk:
                    raise ConnectionError("Peer disconnected")
                rest += chunk

            line_bytes, rest = rest.split(b"\n", 1)
            line_text = line_bytes.decode("utf-8", errors="strict").strip()
            if not line_text:
                continue

            sender_name = b.name
            try:
                frame = json.loads(line_text)
                if not isinstance(frame, dict):
                    continue
                if frame.get("type") == "name_update":
                    updated_name = _sanitize_text(frame.get("name", ""), MAX_NAME_LEN)
                    if updated_name and updated_name.lower() != "me":
                        prev_name = b.name

                        def _apply_live_name() -> None:
                            self._rename_buddy_session(prev_name, updated_name)
                            self._refresh_buddy_list()

                        self.root.after(0, _apply_live_name)
                        self._ui_log(b, f"* Peer updated their name to {updated_name}.")
                    continue
                if frame.get("type") != "im":
                    continue
                encoded_pkt = frame.get("packet")
                if not isinstance(encoded_pkt, str):
                    raise ValueError("missing packet field")
                raw_sender = frame.get("sender")
                if isinstance(raw_sender, str) and raw_sender.strip():
                    sender_name = _sanitize_text(raw_sender, MAX_NAME_LEN) or b.name
            except json.JSONDecodeError:
                encoded_pkt = line_text

            try:
                ts, pt_bytes = engine.decrypt(encoded_pkt)
                text = pt_bytes.decode("utf-8", errors="replace")
                stamp = datetime.fromtimestamp(ts).strftime("%H:%M:%S")
                self._ui_log(b, f"{sender_name} [{stamp}]: {text}")
            except Exception as exc:
                self._ui_log(b, f"! Dropped packet from {sender_name}: {exc}")

    def _send_im(self) -> None:
        self._broadcast_name_update()
        b = self._current_buddy()
        if not b.connected or b.sock is None or b.engine is None:
            messagebox.showwarning("Not Connected", f"Connect or listen with {b.name} first.")
            return

        text = self.msg_entry.get()
        if not text:
            return

        my_name = self._my_name()

        try:
            packet = b.engine.encrypt(text)
            _send_json_line(
                b.sock,
                {"type": "im", "sender": my_name, "packet": packet},
            )
        except Exception as exc:
            messagebox.showerror("Send Failed", str(exc))
            return

        stamp = datetime.now().strftime("%H:%M:%S")
        self.msg_entry.delete(0, tk.END)
        self._append_history(b, f"{my_name} [{stamp}]: {text}")

    def _on_close(self) -> None:
        self._save_contacts()
        for b in self.buddies.values():
            self._close_buddy_sockets(b)
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    AimEbecApp(root)
    root.mainloop()
