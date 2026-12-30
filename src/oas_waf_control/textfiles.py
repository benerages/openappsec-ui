"""Reading the text files that nginx and the UI share. The readers differ in what a missing file, a
link or a file that cannot be read gives back, because their callers need different answers."""

from __future__ import annotations

import os
import stat

ENCODING, ERRORS = "utf-8", "surrogateescape"
"""With these and newline="", bytes that are not UTF-8 and the line endings survive a read and a
write unchanged."""


def read_file(path: str, max_size: int | None = None) -> str | None:
    """The text of a regular file, not of one a link points to, in strict UTF-8. None if there is
    none to read: missing, a link, larger than `max_size` bytes, unreadable or not UTF-8."""
    try:
        # what is opened counts, also if it is replaced meanwhile; a pipe would wait for somebody who writes
        with open(path, "rb", opener=lambda p, how: os.open(p, how | os.O_NOFOLLOW | os.O_NONBLOCK)) as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                return None
            content = fh.read(-1 if max_size is None else max_size + 1)
            return None if max_size is not None and len(content) > max_size else content.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def read_regular(path: str, *, strict: bool = False) -> str | None:
    """The exact text of a regular file, not of one a link points to; None if there is none.
    Without `strict` a file this process may not read gives None too. With it only a missing file
    does and other errors propagate, so that undoing a change is tried again instead of dropped."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        if strict:
            raise
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    try:
        with open(path, encoding=ENCODING, errors=ERRORS, newline="") as fh:
            return fh.read()
    except FileNotFoundError:
        return None
    except (IsADirectoryError, PermissionError):
        if strict:
            raise
        return None


def read_exact(path: str) -> str | None:
    """The exact text of a file, also through a link; None if it is missing."""
    try:
        with open(path, encoding=ENCODING, errors=ERRORS, newline="") as fh:
            return fh.read()
    except FileNotFoundError:
        return None


def read_lenient(path: str) -> str:
    """The text of a file with undecodable bytes replaced; "" if it is missing or a directory."""
    try:
        with open(path, encoding="utf-8", errors="replace", newline="") as fh:
            return fh.read()
    except (FileNotFoundError, IsADirectoryError):
        return ""
