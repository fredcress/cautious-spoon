"""On-disk storage. Everything written below the data directory is either
ciphertext or key-wrapping metadata (salts, KDF parameters, wrapped keys).

Layout::

    <data>/users.json                    usernames, salts, wrapped vault keys
    <data>/vaults/<uid>/index.enc        document metadata (encrypted JSON)
    <data>/vaults/<uid>/log.enc          issuance log (encrypted JSON)
    <data>/vaults/<uid>/settings.enc     templates and defaults (encrypted JSON)
    <data>/vaults/<uid>/blobs/<id>.enc   original files (encrypted)
    <data>/vaults/<uid>/inbox/<n>.enc    log entries from logged-out quick watermarks,
                                         sealed to the user's public key; moved into
                                         log.enc at the next unlock
"""

from __future__ import annotations

import copy
import json
import os
import re
import secrets
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import crypto
from .config import Config

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,31}$")
ID_RE = re.compile(r"^[0-9a-f]{16}$")

DOC_TYPES: list[tuple[str, str]] = [
    ("passport", "Passport"),
    ("id_card", "National ID card"),
    ("driving_licence", "Driving licence"),
    ("payslip", "Payslip"),
    ("bank_statement", "Bank statement"),
    ("proof_of_address", "Proof of address"),
    ("other", "Other"),
]
DOC_TYPE_KEYS = {k for k, _ in DOC_TYPES}

DEFAULT_SETTINGS: dict[str, Any] = {
    "watermark": {"opacity": 0.30, "font_size": 14, "color": "#b00020", "density": 1.0, "angle": 30},
    "output": {"dpi": 150, "greyscale": False, "max_mb": 0},
    "templates": [
        {"name": "Standard (EN)", "lang": "en", "text": "For {recipient} – {purpose} – {date}{until} – #{id}"},
        {"name": "Standard (FR)", "lang": "fr", "text": "Pour {recipient} – {purpose} – {date}{until} – #{id}"},
    ],
    "default_template": 0,
    "purposes": [
        "Rental application",
        "Right to work check",
        "Bank account opening",
        "Mortgage application",
        "Identity verification",
    ],
}


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


_locks: dict[str, threading.RLock] = {}
_locks_guard = threading.Lock()


def _lock_for(name: str) -> threading.RLock:
    with _locks_guard:
        return _locks.setdefault(name, threading.RLock())


class UserError(Exception):
    """A problem the user can fix; the message is shown in the UI."""


class UserStore:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.path = cfg.data_dir / "users.json"
        self._lock = _lock_for(str(self.path))
        # Used to make unknown-username logins cost the same as real ones.
        self._dummy_salt = crypto.new_salt()

    # -- persistence ---------------------------------------------------------------
    def _load(self) -> dict:
        try:
            return json.loads(self.path.read_text("utf-8"))
        except FileNotFoundError:
            return {"version": 1, "users": {}}

    def _save(self, data: dict) -> None:
        atomic_write(self.path, json.dumps(data, indent=2).encode("utf-8"))
        os.chmod(self.path, 0o600)

    def list_users(self) -> list[str]:
        return sorted(self._load()["users"])

    # -- inbox keys ----------------------------------------------------------------
    @staticmethod
    def _new_inbox(uid: str, dek: bytearray) -> dict:
        pk, sk = crypto.new_box_keypair()
        try:
            return {"public": crypto.b64e(pk),
                    "secret": crypto.b64e(crypto.encrypt(dek, bytes(sk), b"inbox-sk:" + uid.encode()))}
        finally:
            crypto.wipe(sk)

    def inbox_recipients(self) -> dict[str, tuple[str, bytes]]:
        """username -> (user id, inbox public key), for users that have one."""
        return {name: (u["id"], crypto.b64d(u["inbox"]["public"]))
                for name, u in sorted(self._load()["users"].items()) if "inbox" in u}

    def inbox_secret(self, username: str, dek: bytearray) -> bytearray:
        """The user's inbox secret key, creating the key pair for users made before it existed."""
        with self._lock:
            data = self._load()
            user = data["users"][username]
            if "inbox" not in user:
                user["inbox"] = self._new_inbox(user["id"], dek)
                self._save(data)
            blob = crypto.b64d(user["inbox"]["secret"])
            return bytearray(crypto.decrypt(dek, blob, b"inbox-sk:" + user["id"].encode()))

    # -- lifecycle -----------------------------------------------------------------
    def _wrap(self, secret: str, dek: bytearray, context: bytes) -> dict:
        salt = crypto.new_salt()
        kek = crypto.derive_key(secret, salt, self.cfg.argon2_ops, self.cfg.argon2_mem)
        try:
            wrapped = crypto.encrypt(kek, bytes(dek), context)
        finally:
            crypto.wipe(kek)
        return {
            "kdf": "argon2id",
            "ops": self.cfg.argon2_ops,
            "mem": self.cfg.argon2_mem,
            "salt": crypto.b64e(salt),
            "wrapped_key": crypto.b64e(wrapped),
        }

    @staticmethod
    def _unwrap(secret: str, entry: dict, context: bytes) -> bytearray | None:
        kek = crypto.derive_key(secret, crypto.b64d(entry["salt"]), entry["ops"], entry["mem"])
        try:
            return bytearray(crypto.decrypt(kek, crypto.b64d(entry["wrapped_key"]), context))
        except crypto.DecryptionError:
            return None
        finally:
            crypto.wipe(kek)

    def create_user(self, username: str, passphrase: str) -> str:
        """Create a user and an empty vault. Returns the one-time recovery code."""
        username = username.strip().lower()
        if not USERNAME_RE.match(username):
            raise UserError("Username: lowercase letters, digits, '.', '_' or '-', max 32 characters.")
        check_passphrase_strength(passphrase)
        with self._lock:
            data = self._load()
            if username in data["users"]:
                raise UserError(f"User {username!r} already exists.")
            uid = secrets.token_hex(8)
            dek = crypto.new_key()
            recovery = crypto.new_recovery_code()
            try:
                data["users"][username] = {
                    "id": uid,
                    "created": now_iso(),
                    "passphrase": self._wrap(passphrase, dek, b"wrap:" + uid.encode()),
                    "recovery": self._wrap(crypto.normalise_recovery_code(recovery), dek, b"recovery:" + uid.encode()),
                    "inbox": self._new_inbox(uid, dek),
                }
                Vault(self.cfg, uid, dek).initialise()
                self._save(data)
            finally:
                crypto.wipe(dek)
        return recovery

    def unlock(self, username: str, passphrase: str) -> tuple[str, bytearray] | None:
        """Return (user id, vault key) or None. Always pays the Argon2 cost."""
        user = self._load()["users"].get(username.strip().lower())
        if user is None:
            crypto.wipe(crypto.derive_key(passphrase, self._dummy_salt, self.cfg.argon2_ops, self.cfg.argon2_mem))
            return None
        dek = self._unwrap(passphrase, user["passphrase"], b"wrap:" + user["id"].encode())
        return (user["id"], dek) if dek is not None else None

    def change_passphrase(self, username: str, dek: bytearray, new_passphrase: str) -> None:
        check_passphrase_strength(new_passphrase)
        with self._lock:
            data = self._load()
            user = data["users"][username]
            user["passphrase"] = self._wrap(new_passphrase, dek, b"wrap:" + user["id"].encode())
            user["passphrase_changed"] = now_iso()
            self._save(data)

    def reset_with_recovery(self, username: str, recovery_code: str, new_passphrase: str) -> None:
        check_passphrase_strength(new_passphrase)
        with self._lock:
            data = self._load()
            user = data["users"].get(username)
            if user is None:
                raise UserError("No such user.")
            dek = self._unwrap(
                crypto.normalise_recovery_code(recovery_code), user["recovery"], b"recovery:" + user["id"].encode()
            )
            if dek is None:
                raise UserError("Recovery code is not valid for this user.")
            try:
                user["passphrase"] = self._wrap(new_passphrase, dek, b"wrap:" + user["id"].encode())
                user["passphrase_changed"] = now_iso()
                self._save(data)
            finally:
                crypto.wipe(dek)


def check_passphrase_strength(passphrase: str) -> None:
    if len(passphrase) < 12:
        raise UserError("Passphrase must be at least 12 characters (a few random words works well).")


class Vault:
    """One user's encrypted store. The key is borrowed from the session, never copied to disk."""

    def __init__(self, cfg: Config, uid: str, key: bytearray):
        if not ID_RE.match(uid):
            raise ValueError("bad user id")
        self.root = cfg.data_dir / "vaults" / uid
        self.key = key
        self._lock = _lock_for(str(self.root))

    # -- encrypted JSON documents ---------------------------------------------------
    def _read_json(self, name: str, default: Any) -> Any:
        try:
            blob = (self.root / f"{name}.enc").read_bytes()
        except FileNotFoundError:
            return copy.deepcopy(default)
        return json.loads(crypto.decrypt(self.key, blob, name.encode()))

    def _write_json(self, name: str, obj: Any) -> None:
        payload = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        atomic_write(self.root / f"{name}.enc", crypto.encrypt(self.key, payload, name.encode()))

    def initialise(self) -> None:
        with self._lock:
            (self.root / "blobs").mkdir(parents=True, exist_ok=True, mode=0o700)
            if not (self.root / "index.enc").exists():
                self._write_json("index", {"version": 1, "documents": []})
            if not (self.root / "log.enc").exists():
                self._write_json("log", {"version": 1, "entries": []})
            if not (self.root / "settings.enc").exists():
                self._write_json("settings", DEFAULT_SETTINGS)

    # -- documents -----------------------------------------------------------------
    def documents(self) -> list[dict]:
        return self._read_json("index", {"documents": []})["documents"]

    def get_document(self, doc_id: str) -> dict:
        for doc in self.documents():
            if doc["id"] == doc_id:
                return doc
        raise KeyError(doc_id)

    def _blob_path(self, doc_id: str) -> Path:
        if not ID_RE.match(doc_id):
            raise KeyError(doc_id)
        return self.root / "blobs" / f"{doc_id}.enc"

    def add_document(self, content: bytes, meta: dict) -> dict:
        doc_id = secrets.token_hex(8)
        doc = {**meta, "id": doc_id, "created": now_iso(), "masks": meta.get("masks", {})}
        with self._lock:
            atomic_write(self._blob_path(doc_id), crypto.encrypt(self.key, content, b"blob:" + doc_id.encode()))
            index = self._read_json("index", {"version": 1, "documents": []})
            index["documents"].append(doc)
            self._write_json("index", index)
        return doc

    def update_document(self, doc_id: str, changes: dict) -> dict:
        with self._lock:
            index = self._read_json("index", {"version": 1, "documents": []})
            for doc in index["documents"]:
                if doc["id"] == doc_id:
                    doc.update(changes)
                    doc["updated"] = now_iso()
                    self._write_json("index", index)
                    return doc
        raise KeyError(doc_id)

    def delete_document(self, doc_id: str) -> None:
        with self._lock:
            index = self._read_json("index", {"version": 1, "documents": []})
            index["documents"] = [d for d in index["documents"] if d["id"] != doc_id]
            self._write_json("index", index)
            try:
                self._blob_path(doc_id).unlink()
            except FileNotFoundError:
                pass

    def read_blob(self, doc_id: str) -> bytes:
        return crypto.decrypt(self.key, self._blob_path(doc_id).read_bytes(), b"blob:" + doc_id.encode())

    # -- issuance log --------------------------------------------------------------
    def log_entries(self) -> list[dict]:
        return self._read_json("log", {"entries": []})["entries"]

    def append_log(self, entry: dict) -> None:
        with self._lock:
            log = self._read_json("log", {"version": 1, "entries": []})
            log["entries"].append(entry)
            self._write_json("log", log)

    # -- inbox (logged-out quick watermarks) -----------------------------------------
    @staticmethod
    def deliver(cfg: Config, uid: str, public_key: bytes, entry: dict) -> None:
        """Add a log entry without the vault key: sealed to the user's public key."""
        if not ID_RE.match(uid):
            raise ValueError("bad user id")
        payload = json.dumps({"to": uid, "entry": entry}, ensure_ascii=False).encode("utf-8")
        path = cfg.data_dir / "vaults" / uid / "inbox" / f"{secrets.token_hex(8)}.enc"
        atomic_write(path, crypto.seal(public_key, payload))

    def drain_inbox(self, uid: str, secret_key: bytearray) -> int:
        """Move sealed entries into the encrypted log. Returns how many were moved."""
        inbox = self.root / "inbox"
        with self._lock:
            files = sorted(p for p in inbox.glob("*.enc")) if inbox.is_dir() else []
            if not files:
                return 0
            log = self._read_json("log", {"version": 1, "entries": []})
            moved = []
            for path in files:
                try:
                    msg = json.loads(crypto.unseal(secret_key, path.read_bytes()))
                except (crypto.DecryptionError, ValueError):
                    continue  # not ours / corrupt: leave it for inspection
                if msg.get("to") == uid and isinstance(msg.get("entry"), dict):
                    log["entries"].append(msg["entry"])
                moved.append(path)
            if moved:
                log["entries"].sort(key=lambda e: e.get("ts", ""))
                self._write_json("log", log)  # log written before the inbox files go
                for path in moved:
                    path.unlink(missing_ok=True)
            return len(moved)

    # -- settings ------------------------------------------------------------------
    def settings(self) -> dict:
        stored = self._read_json("settings", DEFAULT_SETTINGS)
        merged = copy.deepcopy(DEFAULT_SETTINGS)
        for key, value in stored.items():
            if isinstance(value, dict) and isinstance(merged.get(key), dict):
                merged[key].update(value)
            else:
                merged[key] = value
        if not merged["templates"]:
            merged["templates"] = copy.deepcopy(DEFAULT_SETTINGS["templates"])
        merged["default_template"] = min(max(int(merged.get("default_template", 0)), 0), len(merged["templates"]) - 1)
        return merged

    def save_settings(self, settings: dict) -> None:
        with self._lock:
            self._write_json("settings", settings)
