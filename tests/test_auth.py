import os
import stat

import bcrypt
import pytest

from openappsec_ui.auth import SESSION_SECONDS, Authenticator, AuthError, LoginLimiter


def hash_pw(password: str, prefix: str = "$2b$") -> str:
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=4)).decode()
    return prefix + hashed[4:]


def write(path, text, mtime=None):
    path.write_text(text)
    if mtime is not None:
        os.utime(path, ns=(mtime, mtime))


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture
def htpasswd(tmp_path):
    path = tmp_path / "htpasswd"
    write(path, f"# admins\n\nadmin:{hash_pw('secret-pw')}\n", mtime=1_000_000_000)
    return path


@pytest.fixture
def key(tmp_path):
    return tmp_path / "data" / "session.key"


def make(htpasswd, key, now=None):
    key.parent.mkdir(exist_ok=True)
    return Authenticator(str(htpasswd), str(key), now=now or Clock())


def test_check_password_ok_and_wrong(htpasswd, key):
    auth = make(htpasswd, key)
    assert auth.check_password("admin", "secret-pw")
    assert not auth.check_password("admin", "wrong")


def test_accepts_2y_prefix(tmp_path, key):
    path = tmp_path / "pw"
    write(path, f"admin:{hash_pw('pw2', '$2y$')}\n")
    assert make(path, key).check_password("admin", "pw2")


def test_unknown_user_is_false(htpasswd, key):
    assert not make(htpasswd, key).check_password("nobody", "secret-pw")


@pytest.mark.parametrize("content", [None, "", "admin:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n"])
def test_missing_or_empty_file_raises(tmp_path, key, content):
    path = tmp_path / "pw"
    if content is not None:
        write(path, content)
    with pytest.raises(AuthError):
        make(path, key)


def test_key_file_created_0600(htpasswd, key):
    first = make(htpasswd, key)
    assert stat.S_IMODE(os.stat(key).st_mode) == 0o600
    token = first.issue("admin", first.check_password("admin", "secret-pw"))
    assert make(htpasswd, key).verify(token) == "admin"


def test_token_roundtrip(htpasswd, key):
    auth = make(htpasswd, key)
    assert auth.verify(auth.issue("admin", auth.check_password("admin", "secret-pw"))) == "admin"


def test_token_expires(htpasswd, key):
    clock = Clock()
    auth = make(htpasswd, key, now=clock)
    token = auth.issue("admin", auth.check_password("admin", "secret-pw"))
    clock.t += SESSION_SECONDS - 1
    assert auth.verify(token) == "admin"
    clock.t += 2
    assert auth.verify(token) is None


def test_token_tampered(htpasswd, key):
    auth = make(htpasswd, key)
    user, expiry, fp, mac = auth.issue("admin", auth.check_password("admin", "secret-pw")).split(".")
    assert auth.verify(".".join(["Ym9i", expiry, fp, mac])) is None
    assert auth.verify(".".join([user, str(int(expiry) + 999), fp, mac])) is None
    assert auth.verify("garbage") is None
    assert auth.verify("") is None


def test_token_for_unknown_user_is_none(htpasswd, key):
    auth = make(htpasswd, key)
    assert auth.verify(auth.issue("nobody", "0" * 16)) is None


def test_password_change_invalidates_token(htpasswd, key):
    auth = make(htpasswd, key)
    token = auth.issue("admin", auth.check_password("admin", "secret-pw"))
    write(htpasswd, f"admin:{hash_pw('new-pw')}\n", mtime=1_000_000_500)
    assert auth.verify(token) is None
    assert auth.check_password("admin", "new-pw")


def test_reload_broken_file_fails_closed(htpasswd, key):
    auth = make(htpasswd, key)
    token = auth.issue("admin", auth.check_password("admin", "secret-pw"))
    write(htpasswd, "", mtime=1_000_000_500)
    assert not auth.check_password("admin", "secret-pw")
    assert auth.verify(token) is None


def test_reload_missing_file_fails_closed(htpasswd, key):
    auth = make(htpasswd, key)
    token = auth.issue("admin", auth.check_password("admin", "secret-pw"))
    htpasswd.unlink()
    assert not auth.check_password("admin", "secret-pw")
    assert auth.verify(token) is None


def test_limiter_locks_after_five_failures():
    clock = Clock()
    limiter = LoginLimiter(now=clock)
    for _ in range(4):
        limiter.fail("192.0.2.1")
    assert not limiter.locked("192.0.2.1")
    limiter.fail("192.0.2.1")
    assert limiter.locked("192.0.2.1")
    assert not limiter.locked("192.0.2.2")
    clock.t += 301
    assert not limiter.locked("192.0.2.1")


def test_limiter_window():
    clock = Clock()
    limiter = LoginLimiter(now=clock)
    for _ in range(5):
        limiter.fail("192.0.2.1")
        clock.t += 80
    assert not limiter.locked("192.0.2.1")


def test_limiter_success_clears():
    limiter = LoginLimiter(now=Clock())
    for _ in range(4):
        limiter.fail("192.0.2.1")
    limiter.success("192.0.2.1")
    limiter.fail("192.0.2.1")
    assert not limiter.locked("192.0.2.1")


def test_unknown_user_checked_against_a_real_hash(htpasswd, key, monkeypatch):
    auth = make(htpasswd, key)
    seen = []
    real = bcrypt.checkpw
    monkeypatch.setattr(bcrypt, "checkpw", lambda pw, hashed: seen.append(hashed) or real(pw, hashed))
    assert not auth.check_password("nobody", "secret-pw")
    stored = htpasswd.read_text().split("admin:")[1].strip().encode()
    assert seen == [stored]  # same cost as a known user, so the time does not reveal names


def test_long_password_uses_first_72_bytes_like_htpasswd(tmp_path, key):
    password = "x" * 100
    path = tmp_path / "pw"
    write(path, f"admin:{hash_pw(password[:72])}\n")
    auth = make(path, key)
    assert auth.check_password("admin", password)
    assert not auth.check_password("admin", "y" * 100)


def test_non_ascii_token_is_none(htpasswd, key):
    assert make(htpasswd, key).verify("a.b.c.é") is None


def test_file_replaced_with_same_mtime_is_reloaded(htpasswd, key, tmp_path):
    auth = make(htpasswd, key)
    token = auth.issue("admin", auth.check_password("admin", "secret-pw"))
    mtime = os.stat(htpasswd).st_mtime_ns
    new = tmp_path / "htpasswd.new"
    write(new, f"admin:{hash_pw('other-pw')}\n", mtime=mtime)
    os.replace(new, htpasswd)
    assert auth.verify(token) is None
    assert auth.check_password("admin", "other-pw")


def test_reload_invalid_utf8_fails_closed(htpasswd, key):
    auth = make(htpasswd, key)
    token = auth.issue("admin", auth.check_password("admin", "secret-pw"))
    htpasswd.write_bytes(b"admin:\xff\xfe broken\n")
    os.utime(htpasswd, ns=(1_000_000_500, 1_000_000_500))
    assert auth.check_password("admin", "secret-pw") is None
    assert auth.verify(token) is None


def test_invalid_utf8_at_start_raises(tmp_path, key):
    path = tmp_path / "pw"
    path.write_bytes(b"\xff\xfe")
    with pytest.raises(AuthError, match="UTF-8"):
        make(path, key)


def test_file_replaced_while_first_read_is_read_again(htpasswd, key, tmp_path, monkeypatch):
    from openappsec_ui import auth as auth_module

    real = auth_module._read_htpasswd

    def read_then_replace(path):
        users = real(path)
        new = tmp_path / "htpasswd.new"
        write(new, f"admin:{hash_pw('other-pw')}\n", mtime=1_000_000_700)
        os.replace(new, htpasswd)
        monkeypatch.setattr(auth_module, "_read_htpasswd", real)
        return users

    monkeypatch.setattr(auth_module, "_read_htpasswd", read_then_replace)
    auth = make(htpasswd, key)
    assert auth.check_password("admin", "secret-pw") is None
    assert auth.check_password("admin", "other-pw")


def test_token_bound_to_the_checked_hash(htpasswd, key):
    auth = make(htpasswd, key)
    fingerprint = auth.check_password("admin", "secret-pw")
    write(htpasswd, f"admin:{hash_pw('new-pw')}\n", mtime=1_000_000_500)  # rotated before the token is issued
    assert auth.verify(auth.issue("admin", fingerprint)) is None
