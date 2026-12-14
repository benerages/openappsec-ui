"""Users of the built-in login: an htpasswd file (bcrypt) in the data directory that the UI
creates on first start and changes from the account page."""

from __future__ import annotations

import os
import re
import secrets
import string
import tempfile
import threading

import bcrypt

from .auth import AuthError

BCRYPT_ROUNDS = 12
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_BYTES = 72  # bcrypt uses only the first 72 bytes
SPECIALS = "!#%+-=?@_~"  # no quotes, $, : or spaces: safe to copy from a log into a shell
_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,32}")
_NAME_CHARS = string.ascii_lowercase + string.digits


class UserError(Exception):
    """A change to the users that was refused; the message is shown to the user."""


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
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=BCRYPT_ROUNDS)).decode()


def ensure_user_file(path: str) -> tuple[str, str] | None:
    """Create the file with one random user if it is missing; return (user, password) then."""
    user, password = generate_username(), generate_password()
    line = f"{user}:{hash_password(password)}\n"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return None
    except OSError as exc:
        raise AuthError(f"cannot create {path}: {exc.strerror or exc}") from exc
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())
    return user, password


class UserFile:
    """Read-change-write of the htpasswd file; one change at a time."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()

    def _read(self) -> dict[str, str]:
        users: dict[str, str] = {}
        with open(self.path, encoding="utf-8") as fh:
            for line in fh.read().splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                user, sep, hashed = line.partition(":")
                if sep and user and hashed:
                    users[user] = hashed
        return users

    def _write(self, users: dict[str, str]) -> None:
        folder = os.path.dirname(self.path) or "."
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=".htpasswd-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write("".join(f"{user}:{hashed}\n" for user, hashed in users.items()))
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            raise

    def names(self) -> list[str]:
        with self._lock:
            return list(self._read())

    @staticmethod
    def _check_password(password: str) -> None:
        problem = password_problem(password)
        if problem:
            raise UserError(problem)

    @staticmethod
    def _known(users: dict[str, str], user: str) -> None:
        if user not in users:
            raise UserError(f"There is no user {user}.")

    def set_password(self, user: str, password: str) -> None:
        self._check_password(password)
        with self._lock:
            users = self._read()
            self._known(users, user)
            users[user] = hash_password(password)
            self._write(users)

    def rename(self, old: str, new: str) -> None:
        problem = username_problem(new)
        if problem:
            raise UserError(problem)
        with self._lock:
            users = self._read()
            self._known(users, old)
            if new == old:
                return
            if new in users:
                raise UserError(f"The user {new} already exists.")
            self._write({(new if user == old else user): hashed for user, hashed in users.items()})

    def add(self, user: str, password: str) -> None:
        problem = username_problem(user)
        if problem:
            raise UserError(problem)
        self._check_password(password)
        with self._lock:
            users = self._read()
            if user in users:
                raise UserError(f"The user {user} already exists.")
            users[user] = hash_password(password)
            self._write(users)

    def remove(self, user: str) -> None:
        with self._lock:
            users = self._read()
            self._known(users, user)
            if len(users) == 1:
                raise UserError("The last user cannot be removed.")
            del users[user]
            self._write(users)
