"""Runtime configuration, read from FILIGRANE_* environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    return int(raw) if raw not in (None, "") else default


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw in (None, ""):
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Config:
    data_dir: Path
    # Session: the derived vault key lives in memory only while a session is active.
    idle_timeout: int = 600  # seconds of inactivity before the key is wiped
    max_session_age: int = 12 * 3600  # hard cap regardless of activity
    cookie_secure: bool = True  # Caddy terminates TLS; set false only for local http testing
    # Argon2id cost (libsodium "moderate": 3 passes, 256 MiB).
    argon2_ops: int = 3
    argon2_mem: int = 256 * 1024 * 1024
    max_concurrent_unlocks: int = 2  # bounds Argon2 memory use under a login flood
    # Limits on untrusted input.
    max_upload_mb: int = 50
    max_pages: int = 40  # per generation (all documents together) and per stored PDF
    font_path: str | None = None
    # Logged-out "quick watermark" page (one-off only; nothing stored, entry sealed into a user's log).
    quick: bool = True
    # HTTP server.
    host: str = "0.0.0.0"  # inside the container; the host port is bound to the Tailscale IP
    port: int = 8430
    forwarded_allow_ips: str = "127.0.0.1"
    access_log: bool = True

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    @classmethod
    def from_env(cls) -> "Config":
        return cls(
            data_dir=Path(os.environ.get("FILIGRANE_DATA_DIR", "/data")),
            idle_timeout=_int("FILIGRANE_IDLE_TIMEOUT", 600),
            max_session_age=_int("FILIGRANE_MAX_SESSION_AGE", 12 * 3600),
            cookie_secure=_bool("FILIGRANE_COOKIE_SECURE", True),
            argon2_ops=_int("FILIGRANE_ARGON2_OPS", 3),
            argon2_mem=_int("FILIGRANE_ARGON2_MEM_MB", 256) * 1024 * 1024,
            max_concurrent_unlocks=_int("FILIGRANE_MAX_CONCURRENT_UNLOCKS", 2),
            max_upload_mb=_int("FILIGRANE_MAX_UPLOAD_MB", 50),
            max_pages=_int("FILIGRANE_MAX_PAGES", 40),
            font_path=os.environ.get("FILIGRANE_FONT") or None,
            quick=_bool("FILIGRANE_QUICK", True),
            host=os.environ.get("FILIGRANE_HOST", "0.0.0.0"),
            port=_int("FILIGRANE_PORT", 8430),
            forwarded_allow_ips=os.environ.get("FILIGRANE_FORWARDED_ALLOW_IPS", "127.0.0.1"),
            access_log=_bool("FILIGRANE_ACCESS_LOG", True),
        )
