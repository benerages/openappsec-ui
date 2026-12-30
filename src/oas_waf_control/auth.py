"""Login for the UI: users from an htpasswd file (bcrypt), signed session tokens that a sign-out
ends, a limit on failed logins per client address and per user name."""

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
from dataclasses import dataclass

import bcrypt

from .db import Store

log = logging.getLogger(__name__)

# __Host-: the browser takes the cookie only from this host, over HTTPS, for the whole site; a
# neighbour subdomain cannot set or overwrite it
SESSION_COOKIE = "__Host-session"
SESSION_SECONDS = 12 * 3600
BCRYPT_PREFIXES = ("$2y$", "$2b$", "$2a$")
# htpasswd and crypt() use only the first 72 bytes of a password; bcrypt 5 refuses longer ones
BCRYPT_MAX_BYTES = 72
_GENERATION_KEY = "session_generation:"
SSO_PREFIX = "oidc:"  # before the name in the sessions of the provider's users: htpasswd names have no colon


@dataclass(frozen=True)
class Session:
    user: str
    sso: bool  # signed in at the OpenID Connect provider, not with a password of this UI

    @property
    def account(self) -> str:
        """Tells a user of the provider and a local one of the same name apart."""
        return (SSO_PREFIX if self.sso else "") + self.user


class AuthError(Exception):
    """The htpasswd file is missing, unreadable or has no usable entry."""


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def parse_htpasswd(text: str) -> dict[str, str]:
    """Every name of an htpasswd file with its hash, also entries the login cannot use. A name
    listed twice resolves as the login does: its last bcrypt entry wins over any other."""
    users: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        user, sep, hashed = line.partition(":")
        if not (sep and user and hashed):
            continue
        known = users.get(user, "")
        if known.startswith(BCRYPT_PREFIXES) and not hashed.startswith(BCRYPT_PREFIXES):
            continue
        users[user] = hashed
    return users


def usable(users: dict[str, str]) -> dict[str, str]:
    """The entries a login can check: bcrypt."""
    return {user: hashed for user, hashed in users.items() if hashed.startswith(BCRYPT_PREFIXES)}


def _read_htpasswd(path: str) -> dict[str, str]:
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise AuthError(f"cannot read {path}: {exc.strerror or exc}") from exc
    except UnicodeDecodeError as exc:
        raise AuthError(f"{path} is not valid UTF-8") from exc
    users = usable(parse_htpasswd(text))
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
    """Refuse sign-in attempts for a while after `max_failures` failed ones within `window`
    seconds, counted per client address and per user name (also names that do not exist).

    An attempt is reserved with begin() before the password is checked and counts against the
    limit until fail() or success() settles it, so requests sent at the same time cannot get
    past the limit together. A success clears the failures of the account only: signing in to
    one's own account must not reset the count of an address that guesses another one.
    The counts live in memory; a restart clears them.
    """

    MAX_KEYS = 10_000  # beyond this, keys without recent failures are dropped

    def __init__(
        self,
        now: Callable[[], float] = time.monotonic,
        max_failures: int = 5,
        window: float = 300,
        lockout: float = 300,
    ) -> None:
        self._now = now
        self.max_failures, self.window, self.lockout = max_failures, window, lockout
        self._failures: dict[tuple[str, str], list[float]] = {}
        self._pending: dict[tuple[str, str], int] = {}
        self._locked_until: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _keys(ip: str, user: str) -> tuple[tuple[str, str], tuple[str, str]]:
        return ("ip", ip), ("user", user)

    def _recent(self, key: tuple[str, str], now: float) -> list[float]:
        recent = [t for t in self._failures.get(key, []) if now - t < self.window]
        if recent:
            self._failures[key] = recent
        else:
            self._failures.pop(key, None)
        return recent

    def _is_locked(self, key: tuple[str, str], now: float) -> bool:
        until = self._locked_until.get(key)
        if until is None:
            return False
        if now >= until:
            del self._locked_until[key]
            return False
        return True

    def _prune(self, now: float) -> None:
        if len(self._failures) + len(self._locked_until) <= self.MAX_KEYS:
            return
        for key in list(self._failures):
            self._recent(key, now)
        for key in list(self._locked_until):
            self._is_locked(key, now)

    def begin(self, ip: str, user: str) -> bool:
        """Reserve an attempt; False if the address or the name may not try now."""
        with self._lock:
            now = self._now()
            self._prune(now)
            keys = self._keys(ip, user)
            for key in keys:
                if (
                    self._is_locked(key, now)
                    or len(self._recent(key, now)) + self._pending.get(key, 0) >= self.max_failures
                ):
                    return False
            for key in keys:
                self._pending[key] = self._pending.get(key, 0) + 1
            return True

    def _settle(self, key: tuple[str, str]) -> None:
        left = self._pending.get(key, 0) - 1
        if left > 0:
            self._pending[key] = left
        else:
            self._pending.pop(key, None)

    def fail(self, ip: str, user: str) -> None:
        """The reserved attempt failed."""
        with self._lock:
            now = self._now()
            for key in self._keys(ip, user):
                self._settle(key)
                recent = self._recent(key, now)
                recent.append(now)
                if len(recent) >= self.max_failures:
                    self._locked_until[key] = now + self.lockout
                    self._failures.pop(key, None)
                else:
                    self._failures[key] = recent

    def success(self, ip: str, user: str) -> None:
        """The reserved attempt succeeded: the account's failures are forgotten."""
        with self._lock:
            ip_key, user_key = self._keys(ip, user)
            self._settle(ip_key)
            self._settle(user_key)
            self._failures.pop(user_key, None)
            self._locked_until.pop(user_key, None)


class SessionGenerations:
    """How often each user signed out, kept in the database. A session token carries the count
    it was issued at; signing out raises the count and so ends every session of that user."""

    def __init__(self) -> None:
        self._store: Store | None = None
        self._cache: dict[str, int] = {}
        self._lock = threading.Lock()

    def attach(self, store: Store) -> None:
        with self._lock:
            self._store = store
            self._cache.clear()

    def _load(self, user: str) -> int:
        if user not in self._cache:
            value = self._store.get_state(_GENERATION_KEY + user) if self._store is not None else None
            try:
                self._cache[user] = int(value or 0)
            except ValueError:
                self._cache[user] = 0
        return self._cache[user]

    def current(self, user: str) -> int:
        with self._lock:
            return self._load(user)

    def bump(self, user: str) -> None:
        with self._lock:
            value = self._load(user) + 1
            if self._store is not None:
                self._store.set_state(_GENERATION_KEY + user, str(value))
            self._cache[user] = value


class Authenticator:
    """`sso` is the fingerprint of who the OpenID Connect provider may let in, "" without one;
    `passwords` says whether the users of the file can sign in."""

    def __init__(
        self,
        htpasswd_path: str,
        key_path: str,
        now: Callable[[], float] = time.time,
        *,
        sso: str = "",
        passwords: bool = True,
    ) -> None:
        self._sso, self.passwords = sso, passwords
        self.path = htpasswd_path
        self._now = now
        self._lock = threading.Lock()
        self._mtime = self._stat()  # taken before reading: a file replaced meanwhile is read again
        self._users = _read_htpasswd(htpasswd_path)  # raises AuthError: refuse to start
        self._key = _load_key(key_path)
        self.limiter = LoginLimiter()
        self.sessions = SessionGenerations()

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

    def names(self) -> set[str]:
        """Who can sign in with a password. Empty if the file cannot be read now."""
        return set(self._current_users())

    def check_password(self, user: str, password: str) -> str | None:
        """Fingerprint of the hash the password matched, to pass to issue(); None if it did not."""
        if not self.passwords:
            return None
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
            ok = bcrypt.checkpw(password.encode()[:BCRYPT_MAX_BYTES], candidate)
        except ValueError:
            return None
        return _fingerprint(hashed) if ok and hashed is not None else None

    def _mac(self, payload: str) -> str:
        return _b64(hmac.new(self._key, payload.encode(), hashlib.sha256).digest())

    def issue(self, user: str, fingerprint: str) -> str:
        """A session token bound to the hash check_password() checked, so a password changed in
        between makes the token invalid instead of carrying the old check over to the new hash."""
        expiry = int(self._now()) + SESSION_SECONDS
        payload = f"{_b64(user.encode())}.{expiry}.{fingerprint}.{self.sessions.current(user)}"
        return f"{payload}.{self._mac(payload)}"

    def issue_sso(self, user: str) -> str:
        """A session token for somebody the provider vouched for and oidc.py let in."""
        return self.issue(SSO_PREFIX + user, self._sso)

    def seal(self, purpose: str, text: str, seconds: int) -> str:
        """A text the browser keeps for us and cannot change, valid for a while."""
        payload = f"{_b64(text.encode())}.{int(self._now()) + seconds}"
        return f"{payload}.{self._mac(f'{purpose}|{payload}')}"

    def unseal(self, purpose: str, sealed: str) -> str | None:
        payload, _dot, mac = sealed.rpartition(".")
        if not sealed.isascii() or not hmac.compare_digest(mac, self._mac(f"{purpose}|{payload}")):
            return None
        text, _dot, expiry = payload.partition(".")
        return _unb64(text).decode() if self._now() < int(expiry) else None

    def sign_out(self, session: Session) -> None:
        """End every session of this account, also copies of the cookie elsewhere."""
        self.sessions.bump(session.account)

    def verify(self, token: str) -> str | None:
        """The user of a valid session."""
        session = self.session(token)
        return session.user if session else None

    def session(self, token: str) -> Session | None:
        parts = token.split(".")
        if len(parts) != 5:
            return None
        user_b64, expiry, fp, generation, mac = parts
        try:
            if not hmac.compare_digest(mac.encode(), self._mac(f"{user_b64}.{expiry}.{fp}.{generation}").encode()):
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
        sso = user.startswith(SSO_PREFIX)
        if sso:
            expected = self._sso
        else:
            hashed = self._current_users().get(user) if self.passwords else None
            expected = _fingerprint(hashed) if hashed is not None else ""
        if not expected or not hmac.compare_digest(fp.encode(), expected.encode()):
            return None
        if generation != str(self.sessions.current(user)):  # signed out since
            return None
        return Session(user.removeprefix(SSO_PREFIX) if sso else user, sso)
