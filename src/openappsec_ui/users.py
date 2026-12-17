"""Users of the built-in login: an htpasswd file (bcrypt) in the data directory that the UI
creates on first start and changes from the account page."""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import re
import secrets
import string
import tempfile
import threading
from collections.abc import Callable

import bcrypt

from .auth import BCRYPT_PREFIXES, AuthError

BCRYPT_ROUNDS = 12
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_BYTES = 72  # bcrypt uses only the first 72 bytes
log = logging.getLogger(__name__)
SPECIALS = "!#%+-=?@_~"  # no quotes, $, : or spaces: safe to copy from a log into a shell
_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,32}")
_NAME_CHARS = string.ascii_lowercase + string.digits


class UserError(Exception):
    """A change to the users that was refused; the message is shown to the user."""


class UsersChanged(UserError):
    """The users changed since the page was loaded."""


def generate_username() -> str:
    return "admin-" + "".join(secrets.choice(_NAME_CHARS) for _ in range(6))


def generate_password(length: int = 16) -> str:
    classes = (string.ascii_uppercase, string.ascii_lowercase, string.digits, SPECIALS)
    alphabet = "".join(classes)
    chars = [secrets.choice(c) for c in classes]
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def username_problem(name: str) -> str | None:
    if not _NAME_RE.fullmatch(name):
        return "A user name has 1 to 32 characters: letters, digits, dot, underscore or hyphen."
    return None


def password_problem(password: str) -> str | None:
    if len(password) < MIN_PASSWORD_LENGTH or all(c.isalnum() for c in password):
        return (f"A password needs at least {MIN_PASSWORD_LENGTH} characters, "
                "at least one of them neither a letter nor a digit.")
    if len(password.encode()) > MAX_PASSWORD_BYTES:
        return f"A password can have at most {MAX_PASSWORD_BYTES} bytes."
    return None


def hash_password(password: str) -> str:
    """bcrypt hash of the password's first 72 bytes: the bytes a login checks. New passwords
    are refused above that length; a migrated longer one keeps working."""
    return bcrypt.hashpw(password.encode()[:MAX_PASSWORD_BYTES], bcrypt.gensalt(rounds=BCRYPT_ROUNDS)).decode()


def _write_new(path: str, text: str) -> str:
    """Write `text` to a new temporary file next to `path` (0600, synced); return its name."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".htpasswd-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    return tmp


def _sync_dir(path: str) -> None:
    """Make a rename or link in the file's directory survive a crash of the host."""
    fd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def ensure_user_file(path: str, announce: Callable[[str, str], None] | None = None) -> tuple[str, str] | None:
    """Create the file with one random user if it is missing; return (user, password) then.
    The file appears complete or not at all, and only after `announce` has shown the
    credentials, so a start that fails in between simply creates and shows new ones."""
    if os.path.lexists(path):
        return None
    user, password = generate_username(), generate_password()
    try:
        tmp = _write_new(path, f"{user}:{hash_password(password)}\n")
        try:
            if announce is not None:
                announce(user, password)
            os.link(tmp, path)  # fails if the file appeared meanwhile: never overwrite users
        except FileExistsError:
            return None
        finally:
            os.unlink(tmp)
        _sync_dir(path)
    except OSError as exc:
        raise AuthError(f"cannot create {path}: {exc.strerror or exc}") from exc
    return user, password


class UserFile:
    """Read-change-write of the htpasswd file; one change at a time."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()

    def _read(self) -> dict[str, str]:
        with open(self.path, "rb") as fh:
            return self._parse(fh.read())

    @staticmethod
    def _parse(data: bytes) -> dict[str, str]:
        """Every name once, also ones the login cannot use (they are kept on rewrite). A name
        listed twice resolves as the login does: its last bcrypt entry wins over any other."""
        users: dict[str, str] = {}
        for line in data.decode("utf-8").splitlines():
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

    def _write(self, users: dict[str, str]) -> bool:
        """Replace the file; True if the change is also safe from a host crash."""
        try:
            tmp = _write_new(self.path, "".join(f"{user}:{hashed}\n" for user, hashed in users.items()))
            try:
                os.replace(tmp, self.path)
            except BaseException:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(tmp)
                raise
        except OSError as exc:
            raise UserError(f"The user file could not be saved: {exc.strerror or exc}") from exc
        # the new file is in place and in effect; only its survival of a host crash is open
        try:
            _sync_dir(self.path)
        except OSError as exc:
            log.warning("user file saved, but its directory could not be synced: %s", exc)
            return False
        return True

    def names(self) -> list[str]:
        """Users who can sign in (bcrypt entries), in file order."""
        with self._lock:
            return [user for user, hashed in self._read().items() if hashed.startswith(BCRYPT_PREFIXES)]

    @staticmethod
    def _check_password(password: str) -> None:
        problem = password_problem(password)
        if problem:
            raise UserError(problem)

    @staticmethod
    def _known(users: dict[str, str], user: str) -> None:
        if user not in users:
            raise UserError(f"There is no user {user}.")

    def set_password(self, user: str, password: str) -> bool:
        self._check_password(password)
        with self._lock:
            users = self._read()
            self._known(users, user)
            users[user] = hash_password(password)
            return self._write(users)

    def rename(self, old: str, new: str, password: str) -> bool:
        """Rename `old`, hashing its (already checked) password again: a fresh salt ends the
        sessions of the old name for good, also after renaming back."""
        problem = username_problem(new)
        if problem:
            raise UserError(problem)
        with self._lock:
            users = self._read()
            self._known(users, old)
            if new == old:
                return True
            if new in users:
                raise UserError(f"The user {new} already exists.")
            hashed = hash_password(password)
            return self._write({new if user == old else user: hashed if user == old else h for user, h in users.items()})

    def add(self, user: str, password: str) -> bool:
        problem = username_problem(user)
        if problem:
            raise UserError(problem)
        self._check_password(password)
        with self._lock:
            users = self._read()
            if user in users:
                raise UserError(f"The user {user} already exists.")
            users[user] = hash_password(password)
            return self._write(users)

    def _version(self) -> str:
        with open(self.path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()[:16]

    def snapshot(self) -> tuple[list[str], str]:
        """names() and version() of one and the same read of the file."""
        with self._lock:
            with open(self.path, "rb") as fh:
                data = fh.read()
        names = [user for user, hashed in self._parse(data).items() if hashed.startswith(BCRYPT_PREFIXES)]
        return names, hashlib.sha256(data).hexdigest()[:16]

    def version(self) -> str:
        """Identifies the users as they are now, for changes made from a page loaded earlier."""
        with self._lock:
            return self._version()

    def remove(self, user: str, version: str | None = None) -> bool:
        """Remove `user`; with `version`, only if nothing changed since it was taken, so a
        name freed and given to another account meanwhile does not remove that account."""
        with self._lock:
            if version is not None and version != self._version():
                raise UsersChanged("The users were changed in the meantime; check the list and try again.")
            users = self._read()
            self._known(users, user)
            if len(users) == 1:
                raise UserError("The last user cannot be removed.")
            del users[user]
            return self._write(users)
