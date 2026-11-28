"""In-memory sessions holding the unwrapped vault key, plus login rate limiting.

Nothing here is ever persisted: a restart locks every vault.
"""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from . import crypto


@dataclass
class Session:
    token: str
    username: str
    uid: str
    key: bytearray
    csrf: str
    created: float
    last_seen: float
    flashes: list[tuple[str, str]] = field(default_factory=list)

    def flash(self, message: str, kind: str = "ok") -> None:
        self.flashes.append((kind, message))

    def pop_flashes(self) -> list[tuple[str, str]]:
        out, self.flashes = self.flashes, []
        return out


class SessionStore:
    def __init__(self, idle_timeout: int, max_age: int, clock: Callable[[], float] = time.monotonic):
        self.idle_timeout = idle_timeout
        self.max_age = max_age
        self._clock = clock
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()

    def create(self, username: str, uid: str, key: bytearray) -> Session:
        now = self._clock()
        s = Session(
            token=secrets.token_urlsafe(32),
            username=username,
            uid=uid,
            key=key,
            csrf=secrets.token_urlsafe(24),
            created=now,
            last_seen=now,
        )
        with self._lock:
            self._sessions[s.token] = s
        return s

    def _expired(self, s: Session, now: float) -> bool:
        return now - s.last_seen > self.idle_timeout or now - s.created > self.max_age

    def get(self, token: str | None) -> Session | None:
        if not token:
            return None
        now = self._clock()
        with self._lock:
            s = self._sessions.get(token)
            if s is None:
                return None
            if self._expired(s, now):
                self._drop(token)
                return None
            s.last_seen = now
            return s

    def _drop(self, token: str) -> None:
        s = self._sessions.pop(token, None)
        if s is not None:
            crypto.wipe(s.key)

    def destroy(self, token: str) -> None:
        with self._lock:
            self._drop(token)

    def destroy_all(self) -> None:
        with self._lock:
            for token in list(self._sessions):
                self._drop(token)

    def sweep(self) -> int:
        now = self._clock()
        with self._lock:
            dead = [t for t, s in self._sessions.items() if self._expired(s, now)]
            for token in dead:
                self._drop(token)
        return len(dead)

    def __len__(self) -> int:
        return len(self._sessions)


class LoginLimiter:
    """Exponential lockout keyed on username, client IP and a global bucket.

    After `free` failures inside `window` seconds, each further attempt must wait
    base * 2**(failures - free) seconds (capped) since the last failure.
    """

    LIMITS = {"user": 5, "ip": 10, "global": 30}

    def __init__(self, window: int = 900, base: int = 30, cap: int = 900, clock: Callable[[], float] = time.monotonic):
        self.window, self.base, self.cap = window, base, cap
        self._clock = clock
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _keys(username: str, ip: str) -> list[tuple[str, str]]:
        return [("user", "user:" + username.lower()), ("ip", "ip:" + ip), ("global", "global")]

    def retry_after(self, username: str, ip: str) -> int:
        now = self._clock()
        wait = 0.0
        with self._lock:
            for kind, key in self._keys(username, ip):
                fails = [t for t in self._fails.get(key, []) if now - t < self.window]
                self._fails[key] = fails
                free = self.LIMITS[kind]
                if len(fails) >= free:
                    lockout = min(self.cap, self.base * 2 ** (len(fails) - free))
                    wait = max(wait, fails[-1] + lockout - now)
        return int(wait) + (1 if wait % 1 else 0) if wait > 0 else 0

    def record_failure(self, username: str, ip: str) -> None:
        now = self._clock()
        with self._lock:
            for _, key in self._keys(username, ip):
                self._fails.setdefault(key, []).append(now)

    def record_success(self, username: str, ip: str) -> None:
        with self._lock:
            self._fails.pop("user:" + username.lower(), None)
            self._fails.pop("ip:" + ip, None)
