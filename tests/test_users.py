import os
import re
import stat

import bcrypt
import pytest

from oas_waf_control import users
from oas_waf_control.auth import AuthError
from oas_waf_control.users import (
    UserError,
    UserFile,
    ensure_user_file,
    generate_password,
    generate_username,
    hash_password,
    password_problem,
    username_problem,
)

SPECIALS = set("!#%+-=?@_~")


def entries(path):
    return dict(line.split(":", 1) for line in path.read_text().splitlines() if line)


def check(hashed, password):
    return bcrypt.checkpw(password.encode(), hashed.replace("$2y$", "$2b$", 1).encode())


@pytest.fixture
def user_file(tmp_path):
    path = tmp_path / "htpasswd"
    path.write_text(f"alice:{hash_password('alice-pass-1!')}\n")
    os.chmod(path, 0o600)
    return path


def test_generated_username_shape():
    names = {generate_username() for _ in range(5)}
    assert all(re.fullmatch(r"admin-[a-z0-9]{6}", n) for n in names)
    assert len(names) > 1


def test_generated_password_shape():
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") | SPECIALS
    for _ in range(100):
        p = generate_password()
        assert len(p) == 16
        assert set(p) <= allowed
        assert any(c.isupper() for c in p) and any(c.islower() for c in p)
        assert any(c.isdigit() for c in p) and any(c in SPECIALS for c in p)
        assert password_problem(p) is None


def test_password_rules():
    assert password_problem("short!a1") is not None
    assert password_problem("a" * 12) is not None
    assert password_problem("abcdefghijk!") is None
    assert password_problem("ä" * 36 + "!") is not None  # 73 bytes: bcrypt would cut it


def test_username_rules():
    assert username_problem("alice") is None
    assert username_problem("a.b_c-1") is None
    for bad in ("", "a:b", "a b", "a\nb", "x" * 33):
        assert username_problem(bad) is not None, bad


def test_ensure_creates_file_once(tmp_path):
    path = tmp_path / "htpasswd"
    created = ensure_user_file(str(path))
    assert created is not None
    user, password = created
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    found = entries(path)
    assert list(found) == [user]
    assert check(found[user], password)
    before = path.read_bytes()
    assert ensure_user_file(str(path)) is None
    assert path.read_bytes() == before


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write anywhere")
def test_ensure_unwritable_dir_raises(tmp_path):
    folder = tmp_path / "ro"
    folder.mkdir()
    os.chmod(folder, 0o500)
    try:
        with pytest.raises(AuthError):
            ensure_user_file(str(folder / "htpasswd"))
    finally:
        os.chmod(folder, 0o700)


def test_set_password_changes_only_that_user(user_file):
    users_ = UserFile(str(user_file))
    users_.set_password("alice", "new-password-2?")
    assert check(entries(user_file)["alice"], "new-password-2?")
    assert stat.S_IMODE(os.stat(user_file).st_mode) == 0o600
    with pytest.raises(UserError):
        users_.set_password("alice", "weak")
    with pytest.raises(UserError):
        users_.set_password("nobody", "new-password-2?")


def test_rewrite_keeps_other_entries(user_file):
    bob = "$2y$04$" + "a" * 53
    user_file.write_text(user_file.read_text() + f"bob:{bob}\n")
    UserFile(str(user_file)).set_password("alice", "new-password-2?")
    assert entries(user_file)["bob"] == bob
    assert list(entries(user_file)) == ["alice", "bob"]


def test_rename(user_file):
    users_ = UserFile(str(user_file))
    old_hash = entries(user_file)["alice"]
    users_.add("bob", "bob-password-1!")
    users_.rename("alice", "carol", "alice-pass-1!")
    new_hash = entries(user_file)["carol"]
    assert new_hash != old_hash  # a fresh salt: sessions of the old name never come back
    assert check(new_hash, "alice-pass-1!")
    assert users_.snapshot()[0] == ["carol", "bob"]
    with pytest.raises(UserError):
        users_.rename("carol", "bob", "alice-pass-1!")
    with pytest.raises(UserError):
        users_.rename("nobody", "dave", "alice-pass-1!")
    with pytest.raises(UserError):
        users_.rename("carol", "bad name", "alice-pass-1!")


def test_add_and_remove(user_file):
    users_ = UserFile(str(user_file))
    users_.add("bob", "bob-password-1!")
    assert check(entries(user_file)["bob"], "bob-password-1!")
    with pytest.raises(UserError):
        users_.add("bob", "bob-password-1!")
    with pytest.raises(UserError):
        users_.add("carol", "weak")
    with pytest.raises(UserError):
        users_.add("a:b", "bob-password-1!")
    users_.remove("bob")
    assert users_.snapshot()[0] == ["alice"]
    with pytest.raises(UserError):
        users_.remove("alice")  # the last one
    with pytest.raises(UserError):
        users_.remove("nobody")


def test_ensure_leaves_no_file_when_write_fails(tmp_path, monkeypatch):
    path = tmp_path / "htpasswd"

    def broken(_fd):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "fsync", broken)
    with pytest.raises(AuthError):
        ensure_user_file(str(path))
    assert not path.exists()
    assert list(tmp_path.iterdir()) == []


def test_ensure_does_not_hash_when_file_exists(user_file, monkeypatch):
    def no_hash(_password):
        raise AssertionError("hashed although the file exists")

    monkeypatch.setattr(users, "hash_password", no_hash)
    assert ensure_user_file(str(user_file)) is None


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write anywhere")
def test_write_failure_is_user_error(user_file):
    os.chmod(user_file.parent, 0o500)
    try:
        with pytest.raises(UserError, match="could not be saved"):
            UserFile(str(user_file)).set_password("alice", "new-password-2?")
    finally:
        os.chmod(user_file.parent, 0o700)


def test_names_lists_only_bcrypt_entries_and_keeps_others(user_file):
    user_file.write_text(user_file.read_text() + "ops:$apr1$abc$def\n")
    users_ = UserFile(str(user_file))
    assert users_.snapshot()[0] == ["alice"]
    users_.set_password("alice", "new-password-2?")
    assert entries(user_file)["ops"] == "$apr1$abc$def"


def test_ensure_announces_before_the_file_appears(tmp_path):
    path = tmp_path / "htpasswd"
    seen = []

    def announce(user, password):
        seen.append((user, password, path.exists()))

    created = ensure_user_file(str(path), announce)
    assert seen == [(*created, False)]
    assert path.exists()


def test_rename_keeps_working_for_overlong_migrated_password(user_file):
    long = "a" * 71 + "!"
    user_file.write_text(f"alice:{hash_password(long)}\n")
    users_ = UserFile(str(user_file))
    users_.rename("alice", "carol", long + "x")  # bcrypt checked only the first 72 bytes
    assert check(entries(user_file)["carol"], long)


def test_duplicate_name_keeps_the_entry_the_login_uses(user_file):
    alice = entries(user_file)["alice"]
    user_file.write_text(f"alice:{alice}\nbob:{hash_password('bob-password-1!')}\nalice:$apr1$old$entry\n")
    users_ = UserFile(str(user_file))
    users_.remove("bob")
    assert entries(user_file) == {"alice": alice}
    assert users_.snapshot()[0] == ["alice"]


def test_snapshot_names_and_version_from_one_read(user_file, monkeypatch):
    import hashlib

    original = user_file.read_bytes()
    real_parse = UserFile._parse

    def parse_then_replace(data):
        result = real_parse(data)
        user_file.write_text(f"bob:{hash_password('bob-password-1!')}\n")  # replaced meanwhile
        return result

    monkeypatch.setattr(UserFile, "_parse", staticmethod(parse_then_replace))
    names, version = UserFile(str(user_file)).snapshot()
    assert names == ["alice"]
    assert version == hashlib.sha256(original).hexdigest()[:16]


def test_writes_sync_the_directory(user_file, monkeypatch):
    import stat as _stat

    synced = []
    real_fsync = os.fsync

    def record(fd):
        synced.append(_stat.S_ISDIR(os.fstat(fd).st_mode))
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", record)
    UserFile(str(user_file)).set_password("alice", "new-password-2?")
    assert True in synced
    synced.clear()
    ensure_user_file(str(user_file.parent / "fresh"))
    assert True in synced


def test_failed_directory_sync_after_replace_counts_as_saved(user_file, monkeypatch, caplog):
    def broken(_path):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(users, "_sync_dir", broken)
    UserFile(str(user_file)).set_password("alice", "new-password-2?")  # in effect: no error
    assert check(entries(user_file)["alice"], "new-password-2?")
    assert "could not be synced" in caplog.text


def test_last_user_who_can_sign_in_cannot_be_removed_next_to_other_entries(tmp_path):
    path = tmp_path / "htpasswd"
    path.write_text(f"alice:{hash_password('first-pass-1!')}\nold:{{SHA}}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n")
    with pytest.raises(UserError, match="last user"):
        UserFile(str(path)).remove("alice")
    UserFile(str(path)).remove("old")  # an entry that signs nobody in may go
    assert list(entries(path)) == ["alice"]
