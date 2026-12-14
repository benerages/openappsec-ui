"""Login for the UI: users from an htpasswd file (bcrypt), signed session tokens, a limit on
failed logins per client address."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import logging
import os
import secrets
import threading
import time
from collections.abc import Callable

import bcrypt

log = logging.getLogger(__name__)

SESSION_COOKIE = "session"
SESSION_SECONDS = 12 * 3600
_BCRYPT_PREFIXES = ("$2y$", "$2b$", "$2a$")
# htpasswd and crypt() use only the first 72 bytes of a password; bcrypt 5 refuses longer ones
_BCRYPT_MAX_BYTES = 72


class AuthError(Exception):
    """The htpasswd file is missing, unreadable or has no usable entry."""


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _read_htpasswd(path: str) -> dict[str, str]:
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError as exc:
        raise AuthError(f"cannot read {path}: {exc.strerror or exc}") from exc
    except UnicodeDecodeError as exc:
        raise AuthError(f"{path} is not valid UTF-8") from exc
    users: dict[str, str] = {}
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        user, sep, hashed = line.partition(":")
        if sep and user and hashed.startswith(_BCRYPT_PREFIXES):
            users[user] = hashed
    if not users:
        raise AuthError(f"{path} has no bcrypt entry (create it with htpasswd -B)")
    return users


def _fingerprint(hashed: str) -> str:
    return hashlib.sha256(hashed.encode()).hexdigest()[:16]


def _load_key(path: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            key = fh.read()
        if len(key) >= 32:
            return key
    except FileNotFoundError:
        pass
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key)
    os.chmod(path, 0o600)
    return key


class LoginLimiter:
    """Lock a client address after `max_failures` failed logins within `window` seconds."""

    def __init__(self, now: Callable[[], float] = time.monotonic, max_failures: int = 5,
                 window: float = 300, lockout: float = 300) -> None:
        self._now = now
        self.max_failures, self.window, self.lockout = max_failures, window, lockout
        self._failures: dict[str, list[float]] = {}
        self._locked_until: dict[str, float] = {}
        self._lock = threading.Lock()

    def locked(self, ip: str) -> bool:
        with self._lock:
            until = self._locked_until.get(ip)
            if until is None:
                return False
            if self._now() >= until:
                del self._locked_until[ip]
                return False
            return True

    def fail(self, ip: str) -> None:
        with self._lock:
            now = self._now()
            recent = [t for t in self._failures.get(ip, []) if now - t < self.window]
            recent.append(now)
            if len(recent) >= self.max_failures:
                self._locked_until[ip] = now + self.lockout
                recent = []
            if recent:
                self._failures[ip] = recent
            else:
                self._failures.pop(ip, None)

    def success(self, ip: str) -> None:
        with self._lock:
            self._failures.pop(ip, None)


class Authenticator:
    def __init__(self, htpasswd_path: str, key_path: str, now: Callable[[], float] = time.time) -> None:
        self.path = htpasswd_path
        self._now = now
        self._lock = threading.Lock()
        self._mtime = self._stat()  # taken before reading: a file replaced meanwhile is read again
        self._users = _read_htpasswd(htpasswd_path)  # raises AuthError: refuse to start
        self._key = _load_key(key_path)
        self.limiter = LoginLimiter()

    def _stat(self) -> tuple[int, int, int] | None:
        """Identity of the file's current version; a file replaced by rename gets a new inode."""
        try:
            st = os.stat(self.path)
        except OSError:
            return None
        return st.st_ino, st.st_size, st.st_mtime_ns

    def _current_users(self) -> dict[str, str]:
        """Users from the file, re-read when it changed. A broken file locks everyone out."""
        with self._lock:
            mtime = self._stat()
            if mtime != self._mtime:
                self._mtime = mtime
                try:
                    self._users = _read_htpasswd(self.path)
                except AuthError as exc:
                    log.error("login disabled: %s", exc)
                    self._users = {}
            return self._users

    def check_password(self, user: str, password: str) -> str | None:
        """Fingerprint of the hash the password matched, to pass to issue(); None if it did not."""
        users = self._current_users()
        hashed = users.get(user)
        # an unknown user is checked against a real entry, so the time taken does not reveal names
        reference = hashed or next(iter(users.values()), None)
        if reference is None:
            return None
        candidate = reference.encode()
        if candidate.startswith(b"$2y$"):
            candidate = b"$2b$" + candidate[4:]
        try:
            ok = bcrypt.checkpw(password.encode()[:_BCRYPT_MAX_BYTES], candidate)
        except ValueError:
            return None
        return _fingerprint(hashed) if ok and hashed is not None else None

    def _mac(self, payload: str) -> str:
        return _b64(hmac.new(self._key, payload.encode(), hashlib.sha256).digest())

    def issue(self, user: str, fingerprint: str) -> str:
        """A session token bound to the hash check_password() checked, so a password changed in
        between makes the token invalid instead of carrying the old check over to the new hash."""
        expiry = int(self._now()) + SESSION_SECONDS
        payload = f"{_b64(user.encode())}.{expiry}.{fingerprint}"
        return f"{payload}.{self._mac(payload)}"

    def verify(self, token: str) -> str | None:
        parts = token.split(".")
        if len(parts) != 4:
            return None
        user_b64, expiry, fp, mac = parts
        try:
            if not hmac.compare_digest(mac.encode(), self._mac(f"{user_b64}.{expiry}.{fp}").encode()):
                return None
        except UnicodeEncodeError:
            return None
        try:
            user = _unb64(user_b64).decode()
            expires = int(expiry)
        except (ValueError, binascii.Error, UnicodeDecodeError):
            return None
        if self._now() >= expires:
            return None
        hashed = self._current_users().get(user)
        if hashed is None or not hmac.compare_digest(fp.encode(), _fingerprint(hashed).encode()):
            return None
        return user
