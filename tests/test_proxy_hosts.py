import asyncio
import json
import os
import re
import shutil
import stat
import subprocess
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest

from oas_waf_control.config import Settings
from oas_waf_control.proxy_hosts import (
    MAP_FILE,
    MAP_TEXT,
    MARKER,
    ClientCA,
    ProxyHost,
    ProxyHostChanged,
    ProxyHostFiles,
    Reloader,
    access_choices,
    apply_change,
    certificates,
    client_cas,
    covers,
    file_version,
    parse_host_file,
    render,
    server_names,
    settle,
    sign_ins,
    validate,
)
from support import ChecksPass, FakeReloader, pending_from_0_10

CERTS = Path(__file__).parent / "fixtures" / "certs"
WATCHER = Path(__file__).parent.parent / "contrib" / "nginx-reload-watcher.sh"


@pytest.fixture
def settings(tmp_path):
    conf = tmp_path / "conf"
    conf.mkdir()
    return Settings(
        base_url="https://ui.example.com",
        proxy_conf_dir=str(conf),
        proxy_cert_dir=str(CERTS),
        proxy_cert_path="/etc/nginx/certs/live",
        data_dir=str(tmp_path),
    )


def host(**kw):
    base = dict(
        host="app.example.com",
        upstream="http://127.0.0.1:3000",
        cert="wild",
        access="private",
        redirect_http=True,
        websockets=True,
        max_body="",
    )
    base.update(kw)
    return ProxyHost(**base)


# --- validation ----------------------------------------------------------------------------------
def test_valid_host_passes(settings):
    assert validate(host(), settings) == []


@pytest.mark.parametrize(
    "name",
    [
        "",
        "app",
        "-a.example.com",
        "a..example.com",
        "a.example.com;",
        "A b.example.com",
        "a.example.com\nlisten 1",
        "*.example.com",
        "a_b.example.com",
    ],
)
def test_bad_host_names(settings, name):
    assert validate(host(host=name), settings)


def test_host_names_are_lowercased():
    assert ProxyHost.from_form("App.Example.COM", "http://127.0.0.1:1", "wild", "private").host == "app.example.com"


@pytest.mark.parametrize(
    "upstream",
    ["http://127.0.0.1:3000", "https://backend:8443", "http://[::1]:80", "http://backend.example.com:8080/sub/path"],
)
def test_good_upstreams(settings, upstream):
    assert validate(host(upstream=upstream), settings) == []


@pytest.mark.parametrize(
    "upstream",
    [
        "",
        "127.0.0.1:3000",
        "ftp://x",
        "http://x:3000; deny all",
        "http://x:3000/a b",
        "http://x:99999",
        "http://x:3000/{a}",
        'http://x"',
    ],
)
def test_bad_upstreams(settings, upstream):
    assert validate(host(upstream=upstream), settings)


@pytest.mark.parametrize(
    "value,ok",
    [
        ("", True),
        ("20m", True),
        ("512k", True),
        ("100", True),
        ("1g", True),
        ("20 m", False),
        ("20m;", False),
        ("-1", False),
        ("20mb", False),
    ],
)
def test_max_body(settings, value, ok):
    assert (validate(host(max_body=value), settings) == []) is ok


def test_unknown_certificate_and_access(settings):
    assert validate(host(cert="nope"), settings)
    assert validate(host(cert="../wild"), settings)
    assert validate(host(access="everyone"), settings)


# --- certificates and access ---------------------------------------------------------------------
def test_certificates_with_their_names(settings):
    certs = {c.name: c.names for c in certificates(settings)}
    assert certs == {"other": ["example.org", "*.example.org"], "wild": ["example.com", "*.example.com"]}


def test_covers():
    names = ["example.com", "*.example.com"]
    assert covers(names, "example.com") and covers(names, "app.example.com")
    assert not covers(names, "a.b.example.com") and not covers(names, "example.org")


def test_default_access_choices(settings):
    choices = access_choices(settings)
    assert [c.key for c in choices] == ["private", "public"]
    assert "allow 192.168.0.0/16;" in choices[0].lines and choices[0].lines.endswith("deny all;")
    assert choices[1].lines == ""


def test_configured_access_choices(settings):
    s = replace(
        settings, proxy_access="LAN only=/etc/nginx/snippets/lan-only.conf; Admins=/etc/nginx/snippets/admin.conf"
    )
    choices = access_choices(s)
    assert [(c.key, c.label) for c in choices] == [("lan-only", "LAN only"), ("admins", "Admins"), ("public", "Public")]
    assert choices[0].lines == "include /etc/nginx/snippets/lan-only.conf;"


# --- rendering -----------------------------------------------------------------------------------
def test_builtin_template(settings):
    text = render(host(max_body="20m"), settings)
    assert text.startswith(MARKER)
    assert "server_name app.example.com;" in text
    assert "ssl_certificate     /etc/nginx/certs/live/wild/fullchain.pem;" in text
    assert "ssl_certificate_key /etc/nginx/certs/live/wild/privkey.pem;" in text
    assert "access_log /var/log/nginx/app.example.com.access.log combined;" in text
    assert "allow 10.0.0.0/8;" in text and "deny all;" in text
    assert "proxy_set_header Connection        $oas_control_connection;" in text
    assert "client_max_body_size 20m;" in text
    assert "return 301 https://$host$request_uri;" in text
    assert "proxy_pass http://127.0.0.1:3000;" in text


def test_builtin_template_options_off(settings):
    text = render(host(redirect_http=False, websockets=False, access="public"), settings)
    assert "listen 80" not in text and "Upgrade" not in text and "deny all" not in text
    assert "client_max_body_size" not in text


def test_custom_template(settings, tmp_path):
    tpl = tmp_path / "proxy.conf.j2"
    tpl.write_text(
        "server {\n    include /etc/nginx/snippets/listen.conf;\n    server_name {{ host }};\n"
        "    location / { {{ access }} proxy_pass {{ upstream }}; }\n}\n"
    )
    text = render(host(), replace(settings, proxy_template=str(tpl)))
    assert text.startswith(MARKER) and "include /etc/nginx/snippets/listen.conf;" in text
    assert "proxy_pass http://127.0.0.1:3000;" in text


def test_custom_template_is_sandboxed(settings, tmp_path):
    tpl = tmp_path / "evil.j2"
    tpl.write_text("{{ host.__class__.__mro__[1].__subclasses__() }}")
    with pytest.raises(ValueError):
        render(host(), replace(settings, proxy_template=str(tpl)))


def test_round_trip(settings):
    h = host(max_body="5m", websockets=False)
    assert parse_host_file(render(h, settings)) == h
    assert parse_host_file("server { }") is None


# --- files ---------------------------------------------------------------------------------------
def test_files_lists_only_managed_hosts(settings):
    files = ProxyHostFiles(settings)
    Path(settings.proxy_conf_dir, "app.example.com.conf").write_text(render(host(), settings))
    Path(settings.proxy_conf_dir, "hand.example.com.conf").write_text("server { }\n")
    Path(settings.proxy_conf_dir, MAP_FILE).write_text("map {}\n")
    assert [h.host for h, _version in files.entries()] == ["app.example.com"]
    assert files.get("app.example.com") == host() and files.get("hand.example.com") is None


def test_files_refuse_to_replace_a_file_they_did_not_write(settings):
    Path(settings.proxy_conf_dir, "hand.example.com.conf").write_text("server { }\n")
    with pytest.raises(ValueError):
        ProxyHostFiles(settings).check_free("hand.example.com")


# --- apply ---------------------------------------------------------------------------------------
def test_apply_writes_file_and_map(settings):
    files = ProxyHostFiles(settings)
    ok, output = asyncio.run(apply_change(files, FakeReloader(), "app.example.com", render(host(), settings), new=True))
    assert ok
    assert files.get("app.example.com") == host()
    assert "map $http_upgrade $oas_control_connection" in Path(settings.proxy_conf_dir, MAP_FILE).read_text()


def test_failed_test_restores_the_old_file(settings):
    files = ProxyHostFiles(settings)
    old = render(host(), settings)
    Path(settings.proxy_conf_dir, "app.example.com.conf").write_text(old)
    ok, output = asyncio.run(
        apply_change(
            files,
            FakeReloader(False, "nginx: [emerg] bad"),
            "app.example.com",
            render(host(upstream="http://192.0.2.1:9"), settings),
        )
    )
    assert not ok and "[emerg] bad" in output
    assert Path(settings.proxy_conf_dir, "app.example.com.conf").read_text() == old


def test_failed_new_host_is_removed_with_the_map(settings):
    files = ProxyHostFiles(settings)
    ok, _out = asyncio.run(
        apply_change(files, FakeReloader(False, "x"), "app.example.com", render(host(), settings), new=True)
    )
    assert not ok and os.listdir(settings.proxy_conf_dir) == []


def test_delete(settings):
    files = ProxyHostFiles(settings)
    Path(settings.proxy_conf_dir, "app.example.com.conf").write_text(render(host(), settings))
    ok, _out = asyncio.run(apply_change(files, FakeReloader(), "app.example.com", None))
    assert ok and [h for h, _version in files.entries()] == []


# --- reloader and watcher ------------------------------------------------------------------------
def test_reloader_times_out_without_watcher(settings):
    ok, output = asyncio.run(Reloader(settings.proxy_conf_dir, timeout=0.3, interval=0.05).reload())
    assert not ok and "watcher" in output
    assert not Path(settings.proxy_conf_dir, ".reload-request").exists()


def fake_process(proc_dir, pid, parent, title):
    (proc_dir / str(pid)).mkdir(parents=True, exist_ok=True)
    (proc_dir / str(pid) / "status").write_text(f"Name:\tnginx\nState:\tS (sleeping)\nPPid:\t{parent}\n")
    (proc_dir / str(pid) / "cmdline").write_bytes(title.encode() + b"\0\0\0")


def fake_nginx_processes(tmp_path):
    """A stand-in for /proc with a running nginx, and the shell code that makes it reload."""
    proc_dir = tmp_path / "proc"
    shutil.rmtree(proc_dir, ignore_errors=True)
    fake_process(proc_dir, 7, 1, "nginx: master process nginx -g daemon off;")
    fake_process(proc_dir, 8, 7, "nginx: worker process")
    fake_process(tmp_path / "next", 9, 7, "nginx: worker process")
    start = f"cp -r {tmp_path}/next/9 {proc_dir}/9"
    stop = f"printf 'nginx: worker process is shutting down\\0' > {proc_dir}/8/cmdline"
    return proc_dir, start, stop


def replace_workers(start, stop):
    """As nginx does it: the new worker starts first, then the old one is told to finish."""
    return f"({start}; sleep 0.3; {stop}) >/dev/null 2>&1 & true"


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
@pytest.mark.parametrize("test_ok", [True, False])
def test_watcher_script_tests_and_reloads(settings, tmp_path, test_ok):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = bindir / "nginx"
    log = tmp_path / "calls"
    proc_dir, start, stop = fake_nginx_processes(tmp_path)
    fake.write_text(
        f'#!/bin/sh\n[ "$1" != -v ] || exit 0\necho "$@" >> {log}\n'
        + (
            'if [ "$1" = "-t" ]; then echo "nginx: test ok"; exit 0; fi\n'
            if test_ok
            else 'if [ "$1" = "-t" ]; then echo "nginx: [emerg] broken" >&2; exit 1; fi\n'
        )
        + f"{replace_workers(start, stop)}\nexit 0\n"
    )
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    env = {
        **os.environ,
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "WATCH_INTERVAL": "0.1",
        "WATCH_PROC": str(proc_dir),
        "WATCH_RELOAD_TIMEOUT": "1",
    }
    proc = subprocess.Popen(["sh", str(WATCHER), settings.proxy_conf_dir], env=env)
    try:
        ok, output = asyncio.run(Reloader(settings.proxy_conf_dir, timeout=10, interval=0.05).reload())
    finally:
        proc.terminate()
        proc.wait(5)
    assert ok is test_ok
    calls = log.read_text().split("\n")
    if test_ok:
        assert calls[:2] == ["-t", "-s reload"] and "test ok" in output
    else:
        assert calls[:1] == ["-t"] and "-s reload" not in calls and "[emerg] broken" in output


# --- review fixes --------------------------------------------------------------------------------
class RaisingReloader(ChecksPass):
    def __init__(self, error=None):
        self.error, self.requests = error or OSError("disk full"), 0

    async def reload(self, names=()):
        raise self.error

    async def request(self, names=()):
        self.requests += 1


def test_new_file_is_rolled_back_when_asking_for_the_reload_fails(settings):
    files = ProxyHostFiles(settings)
    with pytest.raises(OSError):
        asyncio.run(apply_change(files, RaisingReloader(), "app.example.com", render(host(), settings), new=True))
    assert os.listdir(settings.proxy_conf_dir) == []


class SequenceReloader(ChecksPass):
    def __init__(self, *answers):
        self.answers, self.calls = list(answers), 0

    async def reload(self, names=()):
        self.calls += 1
        return self.answers.pop(0)


def test_after_no_answer_the_restored_config_is_reloaded_again(settings):
    files = ProxyHostFiles(settings)
    reloader = SequenceReloader((None, "no answer"), (True, "ok"))
    ok, output = asyncio.run(apply_change(files, reloader, "app.example.com", render(host(), settings), new=True))
    assert ok is False and reloader.calls == 2 and "no answer" in output
    assert not Path(settings.proxy_conf_dir, "app.example.com.conf").exists()


def test_without_any_answer_the_state_is_reported_as_unknown(settings):
    files = ProxyHostFiles(settings)
    reloader = SequenceReloader((None, "no answer"), (None, "no answer"))
    ok, output = asyncio.run(apply_change(files, reloader, "app.example.com", render(host(), settings), new=True))
    assert ok is False and "may still run" in output


def test_conflicting_server_name_is_explained(settings):
    files = ProxyHostFiles(settings)
    warn = 'nginx: [warn] conflicting server name "app.example.com" on 0.0.0.0:443, ignored\nnginx: test is successful'
    reloader = SequenceReloader((False, warn), (True, "ok"))
    ok, output = asyncio.run(apply_change(files, reloader, "app.example.com", render(host(), settings), new=True))
    assert ok is False and "another server block uses the same host name" in output
    assert not Path(settings.proxy_conf_dir, "app.example.com.conf").exists()


def test_name_clash_of_other_hosts_does_not_matter(settings):
    files = ProxyHostFiles(settings)
    warn = 'nginx: [warn] conflicting server name "other.example.com" on 0.0.0.0:443, ignored'
    ok, _out = asyncio.run(
        apply_change(files, FakeReloader(True, warn), "app.example.com", render(host(), settings), new=True)
    )
    assert ok and files.get("app.example.com") == host()


def test_new_host_checked_again_under_the_lock(settings):
    files = ProxyHostFiles(settings)
    Path(settings.proxy_conf_dir, "app.example.com.conf").write_text(render(host(), settings))
    with pytest.raises(ValueError):
        asyncio.run(
            apply_change(
                files,
                FakeReloader(),
                "app.example.com",
                render(host(upstream="http://192.0.2.1:9"), settings),
                new=True,
            )
        )
    assert "127.0.0.1:3000" in Path(settings.proxy_conf_dir, "app.example.com.conf").read_text()


def test_template_errors_become_value_errors(settings, tmp_path):
    for source in ("{{ 1/0 }}", "{{ host + 1 }}", "{% include 'x' %}"):
        tpl = tmp_path / "t.j2"
        tpl.write_text(source)
        with pytest.raises(ValueError):
            render(host(), replace(settings, proxy_template=str(tpl)))


def test_marker_must_name_its_own_file(settings):
    Path(settings.proxy_conf_dir, "a.example.com.conf").write_text(render(host(host="b.example.com"), settings))
    files = ProxyHostFiles(settings)
    assert (
        [h for h, _version in files.entries()] == []
        and files.get("a.example.com") is None
        and files.get("b.example.com") is None
    )
    bad = render(host(), settings).replace('"websockets": true', '"websockets": "yes"')
    Path(settings.proxy_conf_dir, "app.example.com.conf").write_text(bad)
    assert files.get("app.example.com") is None


def test_access_keys_are_unique_and_public_is_reserved(settings):
    s = replace(settings, proxy_access="LAN only=/a.conf; lan-only=/b.conf; Public=/c.conf; Bad=relative.conf")
    keys = [c.key for c in access_choices(s)]
    assert keys == ["lan-only", "public"] and access_choices(s)[-1].lines == ""


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
def test_watcher_does_not_follow_a_planted_symlink(settings, tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = bindir / "nginx"
    proc_dir, start, stop = fake_nginx_processes(tmp_path)
    fake.write_text(
        f'#!/bin/sh\n[ "$1" != -v ] || exit 0\necho ok\n[ "$1" = "-t" ] || {{ {replace_workers(start, stop)}; }}\nexit 0\n'
    )
    fake.chmod(0o755)
    victim = tmp_path / "victim"
    victim.write_text("secret")
    victim.chmod(0o600)
    os.symlink(victim, Path(settings.proxy_conf_dir, ".reload-result.tmp"))
    env = {
        **os.environ,
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "WATCH_INTERVAL": "0.1",
        "WATCH_PROC": str(proc_dir),
        "WATCH_RELOAD_TIMEOUT": "1",
    }
    proc = subprocess.Popen(["sh", str(WATCHER), settings.proxy_conf_dir], env=env)
    try:
        ok, _out = asyncio.run(Reloader(settings.proxy_conf_dir, timeout=10, interval=0.05).reload())
    finally:
        proc.terminate()
        proc.wait(5)
    assert ok
    assert victim.read_text() == "secret" and stat.S_IMODE(victim.stat().st_mode) == 0o600


def run_watcher(settings, tmp_path, nginx, names=(), timeout=10, reload=None):
    """One reload request answered by the real script with a fake nginx; (answer, nginx calls).
    `reload` is what the fake does on a reload instead of replacing its worker."""
    proc_dir, start, stop = fake_nginx_processes(tmp_path)
    reload = replace_workers(start, stop) if reload is None else reload
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "calls"
    log.write_text("")
    fake = bindir / "nginx"
    fake.write_text(
        f'#!/bin/sh\n[ "$1" != -v ] || exit 0\necho "$@" >> {log}\n{nginx}\n'
        f'[ "$1" = "-t" ] || {{ {reload}; }}\nexit 0\n'
    )
    fake.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "WATCH_INTERVAL": "0.1",
        "WATCH_PROC": str(proc_dir),
        "WATCH_RELOAD_TIMEOUT": "1",
    }
    proc = subprocess.Popen(["sh", str(WATCHER), settings.proxy_conf_dir], env=env, stderr=subprocess.DEVNULL)
    try:
        answer = asyncio.run(Reloader(settings.proxy_conf_dir, timeout=timeout, interval=0.05).reload(names))
    finally:
        proc.terminate()
        proc.wait(5)
    return answer, log.read_text().splitlines()


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
@pytest.mark.parametrize(
    "names, clash, loaded",
    [
        (["app.example.com"], "app.example.com", False),
        (["app.example.com", "www.example.com"], "www.example.com", False),
        (["app.example.com", "*.example.com"], "*.example.com", False),
        (["other.example.com", "*"], "app.example.com", True),
        ([], "app.example.com", True),
    ],
)
def test_watcher_refuses_a_name_clash_before_loading(settings, tmp_path, names, clash, loaded):
    nginx = f"""[ "$1" = "-t" ] && echo 'nginx: [warn] conflicting server name "{clash}" on 0.0.0.0:443, ignored'"""
    (ok, output), calls = run_watcher(settings, tmp_path, nginx, names)
    assert ok is loaded and "conflicting server name" in output
    assert ("-s reload" in calls) is loaded


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
def test_watcher_does_not_write_through_a_linked_result(settings, tmp_path):
    """The link appears while nginx tests, after any earlier cleanup of the result."""
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    result = Path(settings.proxy_conf_dir, ".reload-result")
    (ok, _out), _calls = run_watcher(settings, tmp_path, f"[ -L {result} ] || ln -s {elsewhere} {result}")
    assert ok and list(elsewhere.iterdir()) == []
    assert result.is_file() and not result.is_symlink()


def test_edit_and_delete_check_the_version_under_the_lock(settings):
    files = ProxyHostFiles(settings)
    path = Path(settings.proxy_conf_dir, "app.example.com.conf")
    opened = render(host(), settings)
    now = render(host(access="public"), settings)
    path.write_text(now)
    for text in (render(host(upstream="http://192.0.2.1:9"), settings), None):
        with pytest.raises(ProxyHostChanged):
            asyncio.run(apply_change(files, FakeReloader(), "app.example.com", text, expected=file_version(opened)))
    assert path.read_text() == now


@pytest.mark.parametrize("content", [None, "server { }\n"])
def test_edit_and_delete_need_a_file_of_the_ui(settings, content):
    """Removed, or replaced by a file written by hand, while the change waited for the lock."""
    files = ProxyHostFiles(settings)
    path = Path(settings.proxy_conf_dir, "app.example.com.conf")
    if content is not None:
        path.write_text(content)
    for text in (render(host(), settings), None):
        with pytest.raises(ProxyHostChanged):
            asyncio.run(apply_change(files, FakeReloader(), "app.example.com", text))
    assert (path.read_text() if path.exists() else None) == content


def apply(files, reloader, text, **kw):
    return asyncio.run(apply_change(files, reloader, "app.example.com", text, **kw))


def settled(files, reloader):
    return asyncio.run(settle(files, reloader))


@pytest.mark.parametrize("error", [OSError("disk full"), asyncio.CancelledError()])
def test_interrupted_change_is_undone_until_nginx_confirms(settings, error):
    files, reloader = ProxyHostFiles(settings), RaisingReloader(error)
    with pytest.raises(type(error)):
        apply(files, reloader, render(host(), settings), new=True)
    assert os.listdir(settings.proxy_conf_dir) == [] and reloader.requests == 1
    assert files.unsettled() == "app.example.com"  # asked, but not confirmed
    assert settled(files, FakeReloader(None, "no answer"))[0] is None and files.unsettled()
    assert settled(files, FakeReloader())[0] is True and files.unsettled() is None


def cut_off(files, settings, text, old=None, **kw):
    """The state a killed process leaves behind while it waits for the watcher."""
    path = Path(settings.proxy_conf_dir, "app.example.com.conf")
    if old is not None:
        path.write_text(old)

    class Killed(ChecksPass):
        async def reload(self, names=()):
            self.record = Path(files.pending).read_text()
            return True, ""

    killed = Killed()
    assert apply(files, killed, text, **kw)[0] and files.unsettled() is None  # finished: nothing to undo
    Path(files.pending).write_text(killed.record)
    return path


def test_crash_is_undone_for_new_changed_and_removed_hosts(settings):
    files = ProxyHostFiles(settings)
    old, new = render(host(), settings), render(host(upstream="http://192.0.2.1:9"), settings)
    path = cut_off(files, settings, new, new=True)
    assert settled(files, FakeReloader())[0] and os.listdir(settings.proxy_conf_dir) == []
    for text in (new, None):
        path = cut_off(files, settings, text, old=old)
        assert settled(files, FakeReloader())[0] and path.read_text() == old


def test_undoing_leaves_files_alone_that_changed_since(settings):
    files = ProxyHostFiles(settings)
    old, new = render(host(), settings), render(host(upstream="http://192.0.2.1:9"), settings)
    for text, kw in ((new, {"new": True}), (new, {"old": old}), (None, {"old": old})):
        path = cut_off(files, settings, text, **kw)
        Path(settings.proxy_conf_dir, MAP_FILE).write_text("# by hand\n")
        path.write_text("server { }\n")  # written by hand while the UI was down
        assert settled(files, FakeReloader())[0]
        assert path.read_text() == "server { }\n"
        assert Path(settings.proxy_conf_dir, MAP_FILE).read_text() == "# by hand\n"
        path.unlink()
        Path(settings.proxy_conf_dir, MAP_FILE).unlink()


@pytest.mark.parametrize("answer", [(None, "no answer"), (False, "[emerg] elsewhere")])
def test_no_new_change_before_the_undone_one_is_confirmed(settings, answer):
    """Otherwise its reload request would be replaced, or load the next candidate unchecked."""
    files = ProxyHostFiles(settings)
    cut_off(files, settings, render(host(), settings), new=True)
    ok, output = apply(files, SequenceReloader(answer), render(host(access="public"), settings), new=True)
    assert ok is False and "earlier change" in output and answer[1] in output
    assert os.listdir(settings.proxy_conf_dir) == [] and files.unsettled()
    ok, _out = apply(files, SequenceReloader((True, ""), (True, "")), render(host(), settings), new=True)
    assert ok and files.get("app.example.com") == host() and files.unsettled() is None


def test_refused_change_is_settled_too(settings):
    """Something else (certbot, an admin) may have reloaded nginx while the change was on disk."""
    files = ProxyHostFiles(settings)
    reloader = SequenceReloader((False, "[emerg] bad"), (True, "ok"))
    assert apply(files, reloader, render(host(), settings), new=True) == (False, "[emerg] bad")
    assert reloader.calls == 2 and files.unsettled() is None


def test_server_names_of_a_rendered_file():
    text = """server { listen 80; server_name app.example.com *.Example.com; }
    # server_name commented.example.com;
server {
    server_name www.example.com
                ~^x(.*)$;
}"""
    assert server_names(text) == ["app.example.com", "*.example.com", "www.example.com"]


@pytest.mark.parametrize(
    "text, names",
    [
        ("server { server_name \"app.example.com\" 'www.example.com'; }", ["app.example.com", "www.example.com"]),
        ("server { # it's; a comment\n server_name # more; text\n app.example.com; }", ["app.example.com"]),
        ("""add_header X "a; server_name no.example.com;"; server_name app.example.com;""", ["app.example.com"]),
        (r'add_header X "say \"hi\" {"; server_name app.example.com;', ["app.example.com"]),
        ("set $x ${host}; server_name app.example.com;", ["app.example.com"]),
        ("server_name_in_redirect off; server_name app.example.com;", ["app.example.com"]),
    ],
)
def test_server_names_follow_nginx_quoting_and_comments(text, names):
    assert server_names(text) == names


def test_clash_of_another_name_in_a_template_is_explained(settings, tmp_path):
    tpl = tmp_path / "t.j2"
    tpl.write_text("server { server_name {{ host }} www.{{ host }}; {{ access }} }")
    files = ProxyHostFiles(settings)
    warn = 'nginx: [warn] conflicting server name "www.app.example.com" on 0.0.0.0:80, ignored'
    ok, output = apply(
        files,
        SequenceReloader((False, warn), (True, "")),
        render(host(), replace(settings, proxy_template=str(tpl))),
        new=True,
    )
    assert ok is False and "www.app.example.com" in output and "another server block uses" in output


def test_revision_is_part_of_the_file_but_not_of_the_settings(settings):
    a, b = render(host(rev="a1"), settings), render(host(rev="b2"), settings)
    assert file_version(a) != file_version(b) and parse_host_file(a) == parse_host_file(b) == host()


def test_undoing_compares_bytes_not_lines(settings):
    """Rewritten with CRLF while the UI was down: the same lines, but not the file the UI wrote."""
    files = ProxyHostFiles(settings)
    new = render(host(), settings)
    path = cut_off(files, settings, new, new=True)
    map_file = Path(settings.proxy_conf_dir, MAP_FILE)
    for p in (path, map_file):
        p.write_bytes(p.read_bytes().replace(b"\n", b"\r\n"))
    before = path.read_bytes(), map_file.read_bytes()
    assert settled(files, FakeReloader())[0]
    assert (path.read_bytes(), map_file.read_bytes()) == before


def test_undoing_puts_back_the_exact_bytes(settings):
    files = ProxyHostFiles(settings)
    path = Path(settings.proxy_conf_dir, "app.example.com.conf")
    old = render(host(), settings).encode().replace(b"\n", b"\r\n") + b"# caf\xe9\r\n"  # not UTF-8
    path.write_bytes(old)
    ok, _out = apply(files, SequenceReloader((False, "bad"), (True, "")), render(host(access="public"), settings))
    assert ok is False and path.read_bytes() == old


def test_files_by_hand_need_not_be_utf8(settings):
    files = ProxyHostFiles(settings)
    Path(settings.proxy_conf_dir, "hand.example.com.conf").write_bytes(b"# caf\xe9\nserver { }\n")
    assert [h for h, _version in files.entries()] == [] and files.get("hand.example.com") is None


def test_undoing_keeps_the_map_while_another_file_needs_it(settings):
    files = ProxyHostFiles(settings)
    new = render(host(), settings)
    path = cut_off(files, settings, new, new=True)
    path.write_text(new + "# edited by hand\n")  # kept, and it uses the map the change created
    assert settled(files, FakeReloader())[0]
    assert path.exists() and Path(settings.proxy_conf_dir, MAP_FILE).exists()


@pytest.mark.parametrize("step", ["write", "remove"])
def test_cancelled_change_waits_for_the_write_in_progress(settings, step):
    """The worker thread cannot be stopped: its write must land before the change is undone."""
    files = ProxyHostFiles(settings)
    path = Path(settings.proxy_conf_dir, "app.example.com.conf")
    old = render(host(), settings)
    path.write_text(old)
    Path(settings.proxy_conf_dir, MAP_FILE).write_text(MAP_TEXT)  # so that the host's file is the first one written
    started, go_on = threading.Event(), threading.Event()
    real = files.put

    def slow(*args):
        files.put = real
        started.set()
        go_on.wait(5)
        real(*args)

    files.put = slow

    async def main():
        text = render(host(access="public"), settings) if step == "write" else None
        task = asyncio.create_task(apply_change(files, RaisingReloader(), "app.example.com", text))
        await asyncio.to_thread(started.wait, 5)
        for _ in range(2):
            task.cancel()
            await asyncio.sleep(0.05)
        assert files.lock.locked() and not task.done()
        go_on.set()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(main())
    assert path.read_text() == old and files.unsettled()


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
def test_watcher_checks_long_name_lists_and_refuses_too_long_ones(settings, tmp_path):
    nginx = """[ "$1" = "-t" ] && echo 'nginx: [warn] conflicting server name "z.example.com" on 0.0.0.0:80, ignored'"""
    many = [f"a{i:04}.example.com" for i in range(1000)]
    (ok, output), calls = run_watcher(settings, tmp_path, nginx, [*many, "z.example.com"])
    assert ok is False and "conflicting" in output and calls == ["-t"]
    shutil.rmtree(tmp_path / "bin")
    (ok, output), calls = run_watcher(settings, tmp_path, nginx, many * 5)
    assert ok is False and "too long" in output and calls == []


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
@pytest.mark.parametrize(
    "case, ok, message",
    [
        ("slow", True, ""),
        ("nothing", False, "did not replace its worker processes"),
        ("only_started", False, "did not replace its worker processes"),
        ("no_master", False, "no nginx master process"),
    ],
)
def test_watcher_confirms_only_when_nginx_replaced_its_workers(settings, tmp_path, case, ok, message):
    """nginx takes the reload signal also when it then cannot apply the configuration."""
    proc_dir, start, stop = fake_nginx_processes(tmp_path)
    reload = {
        "slow": replace_workers(f"sleep 0.4; {start}", stop),
        "nothing": "true",
        "only_started": start,
        "no_master": "true",
    }[case]
    nginx = f"rm -rf {proc_dir}/7" if case == "no_master" else ""
    (got, output), calls = run_watcher(settings, tmp_path, nginx, reload=reload)
    assert got is ok and message in output and calls == ["-t", "-s reload"]


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
def test_watcher_does_not_take_a_respawned_worker_for_a_reload(settings, tmp_path):
    """The old worker died and nginx started another one, with the configuration it still runs."""
    proc_dir, start, _stop = fake_nginx_processes(tmp_path)
    reload = f"[ -d {proc_dir}/9 ] || {{ rm -r {proc_dir}/8; {start}; }}"
    (ok, output), calls = run_watcher(settings, tmp_path, "", reload=reload)
    assert ok is False and "did not replace its worker processes" in output
    assert calls == ["-t", "-s reload", "-s reload"]


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
def test_watcher_counts_a_worker_without_its_title_as_an_old_one(settings, tmp_path):
    """Worker 10 has no title of its own yet. It dies, 9 replaces it, and then the old worker 8
    stops, all with the previous configuration."""
    proc_dir, start, stop = fake_nginx_processes(tmp_path)
    nginx = f"cp -r {proc_dir}/7 {proc_dir}/10; sed -i 's/^PPid:.*/PPid: 7/' {proc_dir}/10/status"
    reload = f"[ -d {proc_dir}/9 ] || {{ rm -r {proc_dir}/10; {replace_workers(start, stop)}; }}"
    (ok, output), calls = run_watcher(settings, tmp_path, f'[ "$1" = "-t" ] && {{ {nginx}; }}', reload=reload)
    assert ok is False and "did not replace its worker processes" in output
    assert calls == ["-t", "-s reload", "-s reload"]


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
def test_watcher_reloads_again_when_it_missed_the_replacement(settings, tmp_path):
    """On a busy machine the moment with old and new workers can pass unseen."""
    proc_dir, start, _stop = fake_nginx_processes(tmp_path)
    fake_process(tmp_path / "next", 10, 7, "nginx: worker process")
    second = replace_workers(f"cp -r {tmp_path}/next/10 {proc_dir}/10", f"rm -r {proc_dir}/9")
    reload = f"if [ -d {proc_dir}/9 ]; then {second}; else rm -r {proc_dir}/8; {start}; fi"
    (ok, output), calls = run_watcher(settings, tmp_path, "", reload=reload)
    assert ok is True and calls == ["-t", "-s reload", "-s reload"]


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
def test_watcher_does_not_read_a_request_that_became_a_link(settings, tmp_path):
    """The request is swapped for a link right after the check that it is not one."""
    victim = tmp_path / "victim"
    victim.write_text("secrettoken\n")
    directory = Path(settings.proxy_conf_dir)
    script = WATCHER.read_text()
    check = '[ -f "$request" ] && [ ! -L "$request" ]; then\n'
    assert script.count(check) == 1
    swapped = tmp_path / "watcher.sh"
    swapped.write_text(script.replace(check, check + f'ln -sf {victim} "$request"; touch {tmp_path}/swapped\n'))
    (directory / ".reload-request").write_text("token\n\n")
    proc = subprocess.Popen(["sh", str(swapped), str(directory)], env={**os.environ, "WATCH_INTERVAL": "0.1"})
    try:
        deadline = time.monotonic() + 5
        while not (tmp_path / "swapped").exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        time.sleep(0.5)
    finally:
        proc.terminate()
        proc.wait(5)
    assert (tmp_path / "swapped").exists() and not (directory / ".reload-result").exists()


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
def test_watcher_answers_a_request_that_arrives_while_it_reads_another(settings, tmp_path):
    directory = Path(settings.proxy_conf_dir)
    script = WATCHER.read_text()
    after_read = "        token=$("
    assert script.count(after_read) == 1
    late = (
        f"        [ -e {tmp_path}/once ] || {{ touch {tmp_path}/once; "
        'printf "second\\n\\n" > "$dir/.new"; mv "$dir/.new" "$request"; }\n'
    )
    changed = tmp_path / "watcher.sh"
    changed.write_text(script.replace(after_read, late + after_read))
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "nginx").write_text("#!/bin/sh\nexit 1\n")
    (bindir / "nginx").chmod(0o755)
    (directory / ".reload-request").write_text("first\n\n")
    env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "WATCH_INTERVAL": "0.1"}
    proc = subprocess.Popen(["sh", str(changed), str(directory)], env=env)
    result, answer = directory / ".reload-result", ""
    try:
        deadline = time.monotonic() + 5
        while not answer.startswith("second") and time.monotonic() < deadline:
            time.sleep(0.05)
            answer = result.read_text() if result.exists() else ""
    finally:
        proc.terminate()
        proc.wait(5)
    assert answer.startswith("second failed")


def test_the_ui_waits_longer_than_the_watcher(settings):
    default = re.search(r"WATCH_RELOAD_TIMEOUT:-(\d+)", WATCHER.read_text())
    assert Reloader(settings.proxy_conf_dir).timeout >= 2 * int(default.group(1))


# --- existing / manual nginx configs -------------------------------------------------------------
SAMPLE_MANUAL = """\
# git.example.com -> 127.0.0.1:3003
server {
    include /etc/nginx/snippets/listen.conf;
    server_name git.example.com;

    ssl_certificate     /etc/nginx/certs/live/wild/fullchain.pem;
    ssl_certificate_key /etc/nginx/certs/live/wild/privkey.pem;

    location / {
        include /etc/nginx/snippets/lan-only.conf;
        proxy_pass http://127.0.0.1:3003;
        client_max_body_size 512m;
        proxy_request_buffering off;
    }
}
"""


def test_parse_manual_config(settings):
    from oas_waf_control.proxy_hosts import covers_host_config, has_default_server, parse_manual_config

    s = replace(
        settings, proxy_access="LAN only=/etc/nginx/snippets/lan-only.conf; Admins=/etc/nginx/snippets/admin.conf"
    )
    m = parse_manual_config(SAMPLE_MANUAL, "git.example.com.conf", True, s)
    assert m.server_names == ["git.example.com"]
    assert m.upstreams == ["http://127.0.0.1:3003"]
    assert m.cert == "wild"
    assert m.access == "LAN only"
    assert m.max_body == "512m"
    assert m.editable_encoding is True
    assert not m.is_default_server

    default_conf = "server {\n    listen 80 default_server;\n    server_name _;\n    return 444;\n}\n"
    m0 = parse_manual_config(default_conf, "00-default.conf", True, s)
    assert m0.server_names == ["_"] and m0.upstreams == [] and m0.access == ""
    assert m0.is_default_server is True
    short = default_conf.replace("default_server", "default")  # another name for the same
    assert parse_manual_config(short, "00-default.conf", True, s).is_default_server and has_default_server(short)

    rx_conf = "server {\n    server_name ~^appsec\\.example\\.com$;\n}\n"
    assert covers_host_config(rx_conf, "appsec.example.com")
    assert not covers_host_config(rx_conf, "other.example.com")

    # nginx wildcard semantics: leading dot, multi-label leading *, trailing *
    assert covers_host_config("server {\n    server_name .example.com;\n}\n", "ui.example.com")
    assert covers_host_config("server {\n    server_name .example.com;\n}\n", "example.com")
    assert covers_host_config("server {\n    server_name *.example.com;\n}\n", "ui.a.example.com")
    assert not covers_host_config("server {\n    server_name *.example.com;\n}\n", "example.com")
    assert covers_host_config("server {\n    server_name ui.example.*;\n}\n", "ui.example.org")
    assert not covers_host_config("server {\n    server_name _;\n}\n", "ui.example.com")


def test_validate_and_normalize_manual_config():
    from oas_waf_control.proxy_hosts import normalize_manual_config, validate_manual_config

    assert validate_manual_config(SAMPLE_MANUAL) == []
    # Comments with braces, quoted braces, mid-word quotes/hashes, escaped quotes, and ${var} are valid nginx
    tricky = (
        "server {\n"
        "    # comment with {\n"
        "    location /a#b {\n"
        "        proxy_pass http://${backend}:8080;\n"
        '        add_header X-Test "{ok} # not a comment \\"quoted\\"";\n'
        "        return 200 it's;\n"
        "    }\n"
        "}\n"
    )
    assert validate_manual_config(tricky) == []
    assert validate_manual_config("   \n")
    assert validate_manual_config("server {\n    listen 80;\n\x00}\n")
    assert validate_manual_config(MARKER + '{"host":"a.example.com"}\nserver {}\n')
    assert any("Unclosed '{'" in e for e in validate_manual_config("server {\n    location / {\n}\n"))
    assert any("Unmatched '}'" in e for e in validate_manual_config("server {\n}\n}\n"))
    assert any('Unclosed " quote' in e for e in validate_manual_config('server {\n    return 200 "oops;\n}\n'))
    assert normalize_manual_config("server {\r\n    listen 80;\r\n}") == "server {\n    listen 80;\n}\n"


def test_manual_opt_in_and_apply_with_rollback(settings, tmp_path):
    from oas_waf_control.proxy_hosts import apply_manual_change, reload_nginx

    # Without OAS_CONTROL_PROXY_EXTRA_CONF_DIR, hand-written files in OAS_CONTROL_PROXY_CONF_DIR are NOT exposed (opt-in)
    Path(settings.proxy_conf_dir, "hand.example.com.conf").write_text(
        "server {\n    server_name hand.example.com;\n}\n"
    )
    assert ProxyHostFiles(settings).manual_entries() == []
    assert ProxyHostFiles(settings).manual_entry("hand.example.com.conf") is None

    # Non-existent OAS_CONTROL_PROXY_EXTRA_CONF_DIR returns empty cleanly
    assert ProxyHostFiles(replace(settings, proxy_extra_conf_dir=str(tmp_path / "missing"))).manual_entries() == []

    extra = tmp_path / "conf.d"
    extra.mkdir()
    s = replace(settings, proxy_extra_conf_dir=str(extra))
    files = ProxyHostFiles(s)

    git_file = extra / "git.example.com.conf"
    git_file.write_text(SAMPLE_MANUAL, newline="\n")
    default_file = extra / "00-default.conf"
    default_text = "server {\n    listen 80 default_server;\n    server_name _;\n    return 444;\n}\n"
    default_file.write_text(default_text, newline="\n")

    found = files.manual_entries()
    assert [m.filename for m in found] == ["00-default.conf", "git.example.com.conf"]
    assert files.manual_entry("../escape.conf") is None
    assert files.manual_entry(".hidden.conf") is None

    # Failed nginx -t rolls back to exact previous bytes
    old_ver = file_version(SAMPLE_MANUAL)
    updated = SAMPLE_MANUAL.replace("3003", "3004")
    ok, output = asyncio.run(
        apply_manual_change(
            files,
            FakeReloader(False, "nginx: [emerg] invalid directive"),
            "git.example.com.conf",
            updated,
            expected=old_ver,
        )
    )
    assert not ok and "invalid directive" in output
    assert git_file.read_text() == SAMPLE_MANUAL

    # Only newly added server names are passed for clash checks (editing existing file passes [])
    seen_names = []

    class RecordingReloader(FakeReloader):
        async def reload(self, names=()):
            seen_names.append(list(names))
            return await super().reload(names)

    reloader = RecordingReloader()
    ok, _out = asyncio.run(apply_manual_change(files, reloader, "git.example.com.conf", updated, expected=old_ver))
    assert ok and reloader.calls == 2  # settle previous unconfirmed undo + apply new edit

    assert seen_names[-1] == []
    assert "3004" in git_file.read_text()

    # Adding a brand-new server_name passes only that new name
    with_alias = updated.replace("server_name git.example.com;", "server_name git.example.com code.example.com;")
    ok, _out = asyncio.run(
        apply_manual_change(files, reloader, "git.example.com.conf", with_alias, expected=file_version(updated))
    )
    assert ok and seen_names[-1] == ["code.example.com"]

    # Stale version raises ProxyHostChanged
    with pytest.raises(ProxyHostChanged):
        asyncio.run(apply_manual_change(files, FakeReloader(), "git.example.com.conf", SAMPLE_MANUAL, expected=old_ver))

    # Manual reload helper
    ok, _out = asyncio.run(reload_nginx(files, reloader))
    assert ok


def test_manual_extra_dir_same_as_conf_dir_skips_managed_hosts(settings):
    s = replace(settings, proxy_extra_conf_dir=settings.proxy_conf_dir)
    Path(s.proxy_conf_dir, "app.example.com.conf").write_text(render(host(), s))
    Path(s.proxy_conf_dir, MAP_FILE).write_text("map {}\n")
    Path(s.proxy_conf_dir, "hand.example.com.conf").write_text("server {\n    server_name hand.example.com;\n}\n")
    files = ProxyHostFiles(s)
    assert [m.filename for m in files.manual_entries()] == ["hand.example.com.conf"]
    assert files.manual_entry("app.example.com.conf") is None
    assert files.manual_entry("hand.example.com.conf") is not None


def test_manual_crash_recovery_and_disallowed_pending_dir(settings, tmp_path):
    extra = tmp_path / "conf.d"
    extra.mkdir()
    s = replace(settings, proxy_extra_conf_dir=str(extra))
    files = ProxyHostFiles(s)

    target = extra / "site.example.com.conf"
    target.write_text("broken\n", newline="\n")
    pending_from_0_10(
        files,
        "site.example.com.conf",
        SAMPLE_MANUAL,
        "broken\n",
        False,
        target_dir=str(extra),
        filename="site.example.com.conf",
        mode=0o644,
    )
    ok, _out = asyncio.run(settle(files, FakeReloader()))
    assert ok and target.read_text() == SAMPLE_MANUAL and not files.unsettled()

    # If OAS_CONTROL_PROXY_EXTRA_CONF_DIR is later unset while a pending record points to it,
    # restore() quarantines each record under a unique name instead of wedging or overwriting.
    pending_from_0_10(
        files,
        "site.example.com.conf",
        SAMPLE_MANUAL,
        "broken\n",
        False,
        target_dir=str(extra),
        filename="site.example.com.conf",
        mode=0o644,
    )
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(files.pending).st_mode) == 0o600
    without_extra = ProxyHostFiles(settings)
    ok2, _out = asyncio.run(settle(without_extra, FakeReloader()))
    assert ok2 and not without_extra.unsettled() and without_extra.has_invalid_pending()

    # A second quarantined record does not overwrite the first one
    pending_from_0_10(
        files,
        "site2.example.com.conf",
        SAMPLE_MANUAL,
        "broken2\n",
        False,
        target_dir=str(extra),
        filename="site2.example.com.conf",
        mode=0o644,
    )
    ok3, _out = asyncio.run(settle(without_extra, FakeReloader()))
    assert ok3
    quarantined = [f for f in os.listdir(tmp_path) if f.startswith("proxy-pending.invalid")]
    assert len(quarantined) == 2

    # Quarantine rename failure propagates rather than falsely reporting settlement success
    pending_from_0_10(
        files,
        "site3.example.com.conf",
        SAMPLE_MANUAL,
        "broken3\n",
        False,
        target_dir=str(extra),
        filename="site3.example.com.conf",
        mode=0o644,
    )
    orig_replace = os.replace
    try:
        os.replace = lambda _a, _b: (_ for _ in ()).throw(OSError("quarantine failed"))
        with pytest.raises(OSError, match="quarantine failed"):
            without_extra.restore()
    finally:
        os.replace = orig_replace
    assert without_extra.unsettled() == "site3.example.com.conf"


def test_restore_propagates_permission_error_instead_of_dropping_record(settings, tmp_path, monkeypatch):
    extra = tmp_path / "conf.d"
    extra.mkdir()
    files = ProxyHostFiles(replace(settings, proxy_extra_conf_dir=str(extra)))
    target = extra / "site.example.com.conf"
    target.write_text("broken\n", newline="\n")
    pending_from_0_10(
        files,
        "site.example.com.conf",
        SAMPLE_MANUAL,
        "broken\n",
        False,
        target_dir=str(extra),
        filename="site.example.com.conf",
        mode=0o644,
    )

    def denied(_path, strict=False):
        raise PermissionError("unreadable")

    monkeypatch.setattr("oas_waf_control.proxy_hosts.files.read_regular", denied)
    with pytest.raises(PermissionError):
        files.restore()
    assert files.unsettled() == "site.example.com.conf"


def test_apply_manual_change_enforces_safeguards_under_lock(settings, tmp_path):
    from oas_waf_control.proxy_hosts import apply_manual_change

    extra = tmp_path / "conf.d"
    extra.mkdir()
    files = ProxyHostFiles(replace(settings, proxy_extra_conf_dir=str(extra)))
    ui_conf = extra / "ui.conf"
    ui_text = "server {\n    server_name .example.com;\n}\n"
    ui_conf.write_text(ui_text, newline="\n")
    def_conf = extra / "00-default.conf"
    def_text = "server {\n    listen 80 default_server;\n    server_name _;\n}\n"
    def_conf.write_text(def_text, newline="\n")

    with pytest.raises(ValueError, match="serves this UI"):
        asyncio.run(
            apply_manual_change(
                files, FakeReloader(), "ui.conf", None, expected=file_version(ui_text), ui_host="ui.example.com"
            )
        )
    with pytest.raises(ValueError, match="no longer matches"):
        asyncio.run(
            apply_manual_change(
                files,
                FakeReloader(),
                "ui.conf",
                "server {\n    server_name other.example.com;\n}\n",
                expected=file_version(ui_text),
                ui_host="ui.example.com",
            )
        )
    with pytest.raises(ValueError, match="default_server"):
        asyncio.run(
            apply_manual_change(
                files,
                FakeReloader(),
                "00-default.conf",
                None,
                expected=file_version(def_text),
                ui_host="ui.example.com",
            )
        )


def test_manual_symlink_listed_as_read_only_and_write_refused(settings, tmp_path):
    extra = tmp_path / "conf.d"
    extra.mkdir()
    real = tmp_path / "real.conf"
    real.write_text("server {\n    server_name link.example.com;\n}\n", newline="\n")
    link = extra / "link.example.com.conf"
    try:
        os.symlink(real, link)
    except OSError:
        pytest.skip("symlinks require privileges on this platform")
    files = ProxyHostFiles(replace(settings, proxy_extra_conf_dir=str(extra)))
    entries = files.manual_entries()
    assert len(entries) == 1 and entries[0].is_symlink and not entries[0].writable
    assert files.manual_entry("link.example.com.conf") is None
    with pytest.raises(OSError, match="symlink"):
        files.write(str(link), "server {}\n")


def test_custom_config_normalize_validate_render_roundtrip(settings, tmp_path):
    from oas_waf_control.proxy_hosts import MAX_CUSTOM_LEN, template_custom_support
    from oas_waf_control.site_text import normalize_custom_config

    assert (
        normalize_custom_config("\r\n  \r\nproxy_buffering off;\r\n    # note\r\n\r\n")
        == "proxy_buffering off;\n    # note"
    )
    assert normalize_custom_config("   \n\t\n") == ""

    # Empty custom fields are omitted from marker JSON (backwards compatible)
    plain = host()
    plain_text = render(plain, settings)
    assert "custom_location" not in plain_text.splitlines()[0]
    assert "custom_server" not in plain_text.splitlines()[0]
    parsed_plain = parse_host_file(plain_text, plain.host)
    assert parsed_plain == plain and parsed_plain.custom_location == "" and parsed_plain.custom_server == ""

    # Populated custom_location and custom_server render indented and round-trip via marker
    loc_cfg = "proxy_read_timeout 300s;\nproxy_buffering off;"
    srv_cfg = "location /api/ {\n    proxy_pass http://127.0.0.1:4000;\n}"
    h = ProxyHost.from_form(
        "app.example.com",
        "http://127.0.0.1:3000",
        "wild",
        "private",
        custom_location="\r\n" + loc_cfg + "\r\n\r\n",
        custom_server="\n" + srv_cfg + "\n",
    )
    assert validate(h, settings) == []
    rendered = render(h, settings)
    assert (
        "        proxy_read_timeout 300s;\n        proxy_buffering off;\n        proxy_pass http://127.0.0.1:3000;"
        in rendered
    )
    assert "\n    location /api/ {\n        proxy_pass http://127.0.0.1:4000;\n    }\n}" in rendered
    parsed = parse_host_file(rendered, "app.example.com")
    assert parsed == h and parsed.custom_location == loc_cfg and parsed.custom_server == srv_cfg

    # Structural validation prevents breaking out of location/server blocks or unclosed quotes/NUL/oversized
    bad_brace = host(custom_location="proxy_buffering off;\n}\nlocation /evil {")
    assert any("Unmatched '}'" in e for e in validate(bad_brace, settings))
    bad_unclosed = host(custom_server="location /x {\n    return 200 ok;")
    assert any("Unclosed '{'" in e for e in validate(bad_unclosed, settings))
    bad_quote = host(custom_location='add_header X-Test "oops;')
    assert any('Unclosed "' in e for e in validate(bad_quote, settings))
    bad_nul = host(custom_server="return 200;\x00")
    assert any("NUL byte" in e for e in validate(bad_nul, settings))
    too_big = host(custom_server="a" * (MAX_CUSTOM_LEN + 1))
    assert any(str(MAX_CUSTOM_LEN) in e for e in validate(too_big, settings))

    # Custom OAS_CONTROL_PROXY_TEMPLATE detection
    tpl_without = tmp_path / "plain.j2"
    tpl_without.write_text(
        "server {\n    server_name {{ host }};\n    location / { {{ access }} proxy_pass {{ upstream }}; }\n}\n"
    )
    s_without = replace(settings, proxy_template=str(tpl_without))
    assert template_custom_support(s_without) == (False, False)
    errs = validate(h, s_without)
    assert any("custom_location" in e for e in errs) and any("custom_server" in e for e in errs)

    tpl_with = tmp_path / "custom.j2"
    tpl_with.write_text(
        "server {\n    server_name {{ host }};\n    {{ server_options }}\n    location / {\n        {{ access }}\n"
        "{% if custom_location %}\n        {{ custom_location | indent(8) }}\n{% endif %}\n"
        "        proxy_pass {{ upstream }};\n    }\n"
        "{% if custom_server %}\n    {{ custom_server | indent(4) }}\n{% endif %}\n}\n"
    )
    s_with = replace(settings, proxy_template=str(tpl_with))
    assert template_custom_support(s_with) == (True, True)
    assert validate(h, s_with) == []
    custom_rendered = render(h, s_with)
    assert "proxy_read_timeout 300s;" in custom_rendered and "location /api/ {" in custom_rendered

    # Large custom config splits marker across bounded comment lines (< nginx's 4096-byte buffer) and round-trips
    big_cfg = ("# note\n" * 800) + "proxy_buffering off;"
    h_big = host(custom_location=big_cfg)
    assert validate(h_big, settings) == []
    big_rendered = render(h_big, settings)
    assert all(len(line.encode("utf-8")) < 4096 for line in big_rendered.splitlines())
    assert parse_host_file(big_rendered, h_big.host) == h_big

    # Leading/trailing blank line trimming handles many blank lines in linear time
    assert normalize_custom_config("\n" * 10000 + "proxy_buffering off;" + "\n" * 10000) == "proxy_buffering off;"


def test_a_request_with_two_different_host_names_is_refused(settings):
    """nginx goes by the name in the request line, the agent by the Host header."""
    text = render(host(), settings)
    assert 'set $oas_control_names "$host $http_host";' in text
    pattern = re.search(r'if \(\$oas_control_names !~\* "(.+)"\) \{\n        return 400;', text).group(1)
    for header in ("app.example.com", "APP.example.com", "app.example.com:443", "app.example.com.", "app.example.com:"):
        assert re.search(pattern, f"app.example.com {header}", re.I), header
    for header in ("other.example.com", "app.example.com.evil.example", "", "app.example.com app.example.com"):
        assert not re.search(pattern, f"app.example.com {header}", re.I), header


# --- switches for headers, buffering and the upstream's host name --------------------------------
def words(text):
    return [" ".join(line.split()) for line in text.splitlines()]


def location(text):
    """The lines of the HTTPS server's `location /`."""
    https = text[text.rindex("server {") :]
    return words(https[https.index("    location / {") : https.index("\n    }", https.index("    location / {"))])


def test_no_switch_changes_nothing(settings):
    """A host saved by an older version is written the same way again."""
    text = render(host(), settings)
    assert "add_header" not in text and "buffering" not in text and "proxy_hide_header" not in text
    assert not {"hsts", "noindex", "frame", "upstream_host"} & set(json.loads(text.split("\n")[0][len(MARKER) :]))


def test_header_switches(settings):
    h = host(hsts="on", noindex=True, frame="SAMEORIGIN")
    text = render(h, settings)
    lines = words(text)
    for name, value in (
        ("Strict-Transport-Security", "max-age=63072000"),
        ("X-Robots-Tag", "noindex, nofollow"),
        ("X-Frame-Options", "SAMEORIGIN"),
    ):
        assert f'add_header {name} "{value}" always;' in lines
        assert f"proxy_hide_header {name};" in lines  # not twice when the application sends it too
    assert "add_header" not in " ".join(location(text))
    assert "add_header" not in text[: text.rindex("server {")]  # nothing for plain HTTP
    assert parse_host_file(text) == h
    preload = words(render(host(hsts="preload"), settings))
    assert 'add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;' in preload


def test_headers_survive_own_headers_in_the_location(settings):
    """nginx drops the server's add_header lines for a location that has one itself."""
    text = render(host(noindex=True, custom_location='add_header X-Own "1";'), settings)
    assert 'add_header X-Robots-Tag "noindex, nofollow" always;' in location(text)
    text = render(host(noindex=True, custom_location="proxy_hide_header X-Powered-By;"), settings)
    assert "proxy_hide_header X-Robots-Tag;" in location(text) and "add_header" not in " ".join(location(text))
    text = render(host(noindex=True, custom_location="# add_header X-Own 1;"), settings)
    assert "add_header X-Robots-Tag" not in " ".join(location(text))


def test_buffering_and_upstream_host(settings):
    lines = location(
        render(
            host(
                request_buffering=False,
                response_buffering=False,
                upstream_host=True,
                upstream="https://backend.example.net",
            ),
            settings,
        )
    )
    assert {
        "proxy_request_buffering off;",
        "proxy_buffering off;",
        "proxy_set_header Host $proxy_host;",
        "proxy_set_header X-Forwarded-Host $host;",
        "proxy_ssl_server_name on;",
    } <= set(lines)
    assert "proxy_set_header Host $host;" not in lines
    assert "proxy_ssl_server_name on;" not in location(render(host(upstream_host=True), settings))


def test_switch_values_are_checked(settings):
    assert validate(host(hsts="yes; x"), settings) and validate(host(frame='DENY"; x'), settings)
    assert validate(host(hsts="preload", redirect_http=False), settings)  # the preload list asks for the redirect
    assert validate(host(hsts="on", redirect_http=False), settings) == []
    assert validate(host(hsts="preload", frame="DENY", noindex=True), settings) == []


def test_whether_nginx_asks_the_agent(settings):
    def server(h):
        return words(render(h, settings))

    assert {"waf on;", "waf_agent_down pass;"} <= set(server(host()))
    assert {"waf on;", "waf_agent_down block;"} <= set(server(host(agent_down="block")))
    off = host(waf="off")
    assert "waf off;" in server(off) and not [line for line in server(off) if line.startswith("waf_agent_down")]
    assert parse_host_file(render(off, settings)) == off
    for wrong in ("", "cpp", "on; deny all"):
        assert validate(host(waf=wrong), settings) and validate(host(agent_down=wrong), settings)
    # twice in one block, nginx would refuse it
    assert "is set under “Checks by OAS WAF”" in " ".join(validate(host(custom_server="waf off;"), settings))
    assert validate(host(custom_server="location /a { waf off; proxy_pass http://a; }"), settings) == []


def test_a_template_without_the_switches_is_not_ignored(settings, tmp_path):
    template = tmp_path / "t.j2"
    template.write_text("server { server_name {{ host }}; location / { {{ access }} proxy_pass {{ upstream }}; } }")
    old = replace(settings, proxy_template=str(template))
    # every site says whether nginx asks the agent
    assert "server_options" in " ".join(validate(host(), old))
    assert "server_options" in " ".join(validate(host(noindex=True), old))
    assert "location_options" in " ".join(validate(host(response_buffering=False), old))
    assert "host_header" in " ".join(validate(host(upstream_host=True), old))
    template.write_text(
        "server { {{ server_options }} location / { {{ access }} {{ location_options }} "
        "proxy_set_header Host {{ host_header }}; proxy_pass {{ upstream }}; } }"
    )
    assert validate(host(noindex=True, response_buffering=False, upstream_host=True), old) == []


def test_marker_with_a_wrong_type_is_not_a_host_of_the_ui(settings):
    text = render(host(noindex=True), settings)
    for wrong in ('"noindex": "x"', '"noindex": true, "hsts": []', '"noindex": true, "frame": "ALLOWALL"'):
        assert parse_host_file(text.replace('"noindex": true', wrong)) is None


# --- sign-in and client certificates ----------------------------------------------------------------
@pytest.fixture
def guarded(settings):
    return replace(
        settings,
        proxy_sign_in="Authelia=authelia http://authelia:9091; SSO=authentik http://authentik:9000;"
        "Google=oauth2-proxy http://o2p:4180/; Tiny=tinyauth https://tiny:3000",
        proxy_client_ca="Staff=/etc/nginx/ca/staff.pem",
    )


def block(text, head):
    """The lines of one block inside the server block."""
    https = text[text.rindex("server {") :]
    start = https.index(f"    {head} {{")
    return words(https[start : https.index("\n    }", start)])


@pytest.mark.parametrize(
    "key,check,header",
    [
        ("authelia", "http://authelia:9091/api/authz/auth-request", "Remote-User"),
        ("sso", "http://authentik:9000/outpost.goauthentik.io/auth/nginx", "X-authentik-username"),
        ("google", "http://o2p:4180/oauth2/auth", "X-Forwarded-User"),
        ("tiny", "https://tiny:3000/api/auth/nginx", "Remote-User"),
    ],
)
def test_sign_in_asks_the_service(guarded, key, check, header):
    h = host(sign_in=key)
    assert validate(h, guarded) == []
    text = render(h, guarded)
    assert parse_host_file(text) == h
    before = words(text[text.rindex("server {") :].split("location", 1)[0])
    assert "auth_request /.oas-waf-control/auth;" in before and "error_page 401 = @oas_control_sign_in;" in before
    asked = block(text, "location = /.oas-waf-control/auth")
    assert f"proxy_pass {check};" in asked
    assert {
        "internal;",
        "auth_request off;",
        "proxy_pass_request_body off;",
        'proxy_set_header Content-Length "";',
        "proxy_cache off;",
        "client_max_body_size 0;",
    } <= set(asked)
    # the name of the user comes from the service, whatever the client sends
    assert any(line.startswith(f"proxy_set_header {header} $oas_control_user") for line in location(text))


@pytest.mark.parametrize("key", ["authelia", "sso", "google", "tiny"])
def test_the_service_is_told_the_site_not_what_the_client_says(guarded, key):
    asked = block(render(host(sign_in=key), guarded), "location = /.oas-waf-control/auth")
    assert "proxy_set_header X-Original-URL https://app.example.com$request_uri;" in asked
    assert "proxy_set_header X-Forwarded-Host app.example.com;" in asked
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in asked
    assert not any("$host" in line or "$http_" in line or "$proxy_add" in line for line in asked)


def test_pages_of_the_service_keep_the_access_rule(guarded):
    text = render(host(sign_in="google"), guarded)
    pages = block(text, "location ^~ /oauth2/")
    assert "deny all;" in pages and "auth_request off;" in pages and "proxy_pass http://o2p:4180;" in pages
    assert "deny all;" not in block(render(host(sign_in="google", access="public"), guarded), "location ^~ /oauth2/")
    assert "location ^~" not in render(host(sign_in="authelia"), guarded)


def test_a_renewed_session_reaches_the_browser(guarded):
    cookie = "add_header Set-Cookie $oas_control_cookie;"
    text = render(host(sign_in="sso"), guarded)
    assert cookie in words(text) and cookie not in location(text)
    assert cookie in location(render(host(sign_in="sso", custom_location="add_header X-Own 1;"), guarded))


def test_a_sign_in_that_is_not_offered_any_more_is_not_dropped(settings, guarded):
    h = host(sign_in="authelia")
    assert validate(h, settings)
    with pytest.raises(ValueError, match="OAS_CONTROL_PROXY_SIGN_IN"):
        render(h, settings)
    with pytest.raises(ValueError, match="OAS_CONTROL_PROXY_CLIENT_CA"):
        render(host(client_ca="staff"), settings)
    assert "itself" in " ".join(validate(host(sign_in="authelia", upstream="http://authelia:9091/"), guarded))


def test_sign_in_setting_is_checked(settings):
    def keys(text):
        return [s.key for s in sign_ins(replace(settings, proxy_sign_in=text))]

    assert keys("") == []
    assert keys("A=authelia http://a:1; B b=TinyAuth http://b") == ["a", "b-b"]
    for wrong in (
        "A=authelia",
        "A=keycloak http://a",
        "A=authelia a:1",
        "A=authelia http://a/path",
        "A=authelia http://a:1 {",
        "=authelia http://a",
        "http://a",
    ):
        assert keys(wrong) == [], wrong
    assert len(keys("A=authelia http://a; a=authelia http://b")) == 1


def test_client_certificate(guarded):
    text = render(host(client_ca="staff"), guarded)
    assert {"ssl_client_certificate /etc/nginx/ca/staff.pem;", "ssl_verify_client on;"} <= set(words(text))
    assert "proxy_set_header X-SSL-Client-Verify $ssl_client_verify;" in location(text)
    h = host(client_ca="staff", client_cert_optional=True)
    assert "ssl_verify_client optional;" in words(render(h, guarded)) and validate(h, guarded) == []
    assert parse_host_file(render(h, guarded)) == h
    assert "ssl_verify_client" not in render(host(client_cert_optional=True), guarded)
    assert validate(host(client_ca="other"), guarded)
    assert client_cas(replace(guarded, proxy_client_ca="A=ca.pem; B=/ca.pem;x; =/c.pem")) == [
        ClientCA("b", "B", "/ca.pem")
    ]


@pytest.mark.parametrize("key", ["authelia", "google"])
def test_own_directives_do_not_turn_the_sign_in_off(guarded, key):
    """nginx takes none of a kind from the server block once a location has one of its own."""
    page = "error_page 401 = @oas_control_sign_in;"
    plain = location(render(host(sign_in=key), guarded))
    assert page not in plain and not any(line.startswith("auth_request_set") for line in plain)
    lines = location(render(host(sign_in=key, custom_location="error_page 502 /502.html;"), guarded))
    assert page in lines and lines.index(page) < lines.index("error_page 502 /502.html;")
    assert page not in location(render(host(sign_in=key, custom_location="error_page 401 403 /no.html;"), guarded))
    text = render(host(sign_in=key, custom_location="auth_request_set $t $upstream_http_x_t;"), guarded)
    repeated = {line for line in location(text) if line.startswith("auth_request_set $oas_control")}
    assert repeated and repeated == {line for line in words(text) if line.startswith("auth_request_set $oas_control")}


def test_the_sign_in_is_reachable_if_the_access_list_or_it_is_enough(guarded):
    text = render(host(sign_in="google", access="private", custom_location="satisfy any;"), guarded)
    assert "deny all;" not in block(text, "location ^~ /oauth2/") and "deny all;" in location(text)
    text = render(host(sign_in="google", access="private", custom_location="satisfy all;"), guarded)
    assert "deny all;" in block(text, "location ^~ /oauth2/")


def test_only_the_locations_own_directives_count(guarded):
    """A line in a block inside does not replace what the location inherits."""
    page = "error_page 401 = @oas_control_sign_in;"
    inner = "error_page 502 /502.html;\nlocation /api/ {\n    error_page 401 /401.json;\n}"
    assert page in location(render(host(sign_in="google", custom_location=inner), guarded))
    inner = 'if ($arg_x = "}") {\n    add_header X-Own 1;\n}'
    assert "add_header Set-Cookie $oas_control_cookie;" not in location(
        render(host(sign_in="google", custom_location=inner), guarded)
    )

    def open_to_all(**custom):
        text = render(host(sign_in="google", access="private", **custom), guarded)
        return "deny all;" not in block(text, "location ^~ /oauth2/")

    hook = "location /hook/ {\n    satisfy any;\n    auth_request off;\n    proxy_pass http://a;\n}"
    assert not open_to_all(custom_server=hook) and not open_to_all(custom_location=hook)
    assert open_to_all(custom_server="satisfy any;")
    assert not open_to_all(custom_server="satisfy any;", custom_location="satisfy all;")


def test_the_services_own_names_of_the_headers_do_not_come_from_the_client(guarded):
    lines = location(render(host(sign_in="google"), guarded))
    assert 'proxy_set_header X-Auth-Request-User "";' in lines and 'proxy_set_header X-Auth-Request-Groups "";' in lines
    assert not any(
        line.endswith('"";') and "Remote-" in line for line in location(render(host(sign_in="authelia"), guarded))
    )


def test_redirect_and_websockets_of_an_adopted_host_are_not_the_forms(settings):
    h = host(redirect_http=True, websockets=True, noindex=True)
    h.adopt_from(host(adopted=True), settings)
    assert h.adopted and h.noindex and not (h.redirect_http or h.websockets)


def test_further_locations_get_the_headers_about_the_user_too(guarded):
    text = render(
        host(sign_in="authelia", client_ca="staff", custom_server="location /api/ { proxy_pass http://a; }"), guarded
    )
    in_server = [" ".join(line.split()) for line in text.splitlines() if re.match(r" {4}\S", line)]
    for line in (
        "proxy_set_header Remote-User $oas_control_user0;",
        "proxy_set_header X-SSL-Client-Verify $ssl_client_verify;",
    ):
        assert line in in_server and line in location(text)


def test_http3(settings):
    h = host(http3="on")
    assert "OAS_CONTROL_PROXY_HTTP3" in " ".join(validate(h, settings))
    ready = replace(settings, proxy_http3=True)
    assert validate(h, ready) == [] and validate(host(http3="off"), ready) and validate(host(http3="x"), ready)
    text = render(h, ready)
    assert "listen 443 quic;" in text and "listen [::]:443 quic;" in text and "Alt-Svc" in text and "$http3" in text
    assert parse_host_file(text).http3 == "on"
    off = render(host(), ready)
    assert "quic" not in off and "Alt-Svc" not in off and "http3" not in off
    # browsers hear of it on the pages of a site with headers of its own as well
    assert any(
        "Alt-Svc" in line for line in location(render(host(http3="on", custom_location="add_header X-Own 1;"), ready))
    )


def test_http3_with_a_template_that_would_refuse_it(settings, tmp_path):
    path = tmp_path / "site.j2"
    ready = replace(settings, proxy_http3=True, proxy_template=str(path))
    check = 'set $n "$host $http_host"; if ($n !~* x) { return 400; }'
    path.write_text("server { listen 443 ssl; {{ server_options }} {{ access }} " + check + " }")
    assert "quic" not in render(host(), ready)
    with pytest.raises(ValueError, match="http_host"):
        render(host(http3="on"), ready)
    path.write_text(
        "server { listen 443 ssl; {{ server_options }} {{ access }} {% if not http3 %}" + check + "{% endif %} }"
    )
    assert "listen 443 quic;" in render(host(http3="on"), ready)
    path.write_text("server { listen 80; " + check + " } server { listen 443 ssl; {{ server_options }} {{ access }} }")
    assert "listen 443 quic;" in render(host(http3="on"), ready)
    path.write_text("server { listen 443 ssl; {{ access }} }")
    assert "server_options" in " ".join(validate(host(http3="on"), ready))


@pytest.mark.parametrize(
    "http3, names, served",
    [
        ("", "app.example.com app.example.com", True),
        ("", "app.example.com APP.example.com.:443", True),
        ("", "app.example.com other.example.net", False),
        ("", "other.example.net other.example.net", False),
        ("", "app.example.com ", False),
        ("", "appxexample.com appxexample.com", False),
        ("on", "h3 app.example.com ", True),
        ("on", "h3 app.example.com app.example.com:443", True),
        ("on", " app.example.com app.example.com", True),
        ("on", " app.example.com ", False),
        ("on", "h3 other.example.net ", False),
        ("on", " app.example.com other.example.net", False),
        ("on", "h3 app.example.com other.example.net", False),
    ],
)
def test_the_site_answers_to_its_own_name_only(settings, http3, names, served):
    """Also if nginx sends it requests for unknown names, because no server block is the default."""
    text = render(host(http3=http3), replace(settings, proxy_http3=True))
    pattern = re.search(r'!~\* "([^"]+)"', text)[1]
    assert bool(re.search(pattern, names, re.IGNORECASE)) == served


def test_an_access_choice_that_is_gone_is_never_rendered_as_public(settings, tmp_path):
    """An access list removed between the check of the form and the rendering of the file: the
    file must not come out without access rules."""
    lists = tmp_path / "access"
    lists.mkdir()
    (lists / "lan-only.conf").write_text("allow 192.0.2.0/24;\ndeny all;\n")
    s = replace(settings, proxy_access_dir=str(lists), proxy_access_path="/etc/nginx/access")
    h = host(access="file:lan-only")
    assert validate(h, s) == [] and "include /etc/nginx/access/lan-only.conf;" in render(h, s)
    (lists / "lan-only.conf").unlink()
    with pytest.raises(ValueError, match="not offered"):
        render(h, s)
    assert "allow" not in render(host(access="public"), s)


def test_a_server_name_python_cannot_check_counts_as_serving_the_ui(settings, tmp_path, monkeypatch):
    """nginx reads regular expressions with PCRE. One that Python cannot compile, or that takes too
    long, must not let a change through that could lock the UI out."""
    from oas_waf_control.proxy_hosts import apply_manual_change, covers_host_config, text

    bad = "server {\n    server_name ~^(?<x>ui\\.example\\.com$;\n}\n"  # does not compile
    assert covers_host_config(bad, "ui.example.com")
    slow = "server {\n    server_name ~^(a+)+$;\n}\n"

    def too_long(*_args, **_kwargs):
        raise TimeoutError("regex timed out")

    monkeypatch.setattr(text.regex, "search", too_long)
    assert covers_host_config(slow, "ui.example.com")
    monkeypatch.undo()

    extra = tmp_path / "conf.d"
    extra.mkdir()
    (extra / "rx.conf").write_text(bad)
    files = ProxyHostFiles(replace(settings, proxy_extra_conf_dir=str(extra)))
    with pytest.raises(ValueError, match="serves this UI"):
        asyncio.run(apply_manual_change(files, FakeReloader(), "rx.conf", None, ui_host="ui.example.com"))
    assert (extra / "rx.conf").exists()


def test_x_forwarded_for_holds_only_the_address_nginx_sees(settings):
    """This nginx is the first one on the way from the internet: a value the client sends in
    X-Forwarded-For must not reach the application."""
    text = render(host(), settings)
    assert "proxy_set_header X-Forwarded-For   $remote_addr;" in text
    assert "$proxy_add_x_forwarded_for" not in text


def test_python_still_has_the_function_that_reads_certificate_names():
    """certificates() uses a private function of Python's ssl module. If a new Python drops it, the
    pages keep working without names; this test makes CI say so before a release."""
    import ssl

    assert callable(getattr(ssl._ssl, "_test_decode_cert", None)), (
        "ssl._ssl._test_decode_cert is gone: certificates() no longer finds the names of certificates"
    )


def test_without_that_function_certificates_have_no_names(settings, monkeypatch):
    import ssl

    monkeypatch.delattr(ssl._ssl, "_test_decode_cert")
    assert {c.name: c.names for c in certificates(settings)} == {"other": [], "wild": []}


@pytest.mark.parametrize(
    "location, server, expected",
    [
        ("include /etc/nginx/snippets/lan-only.conf;", "", "LAN only"),
        ("", "include /etc/nginx/snippets/lan-only.conf;", "LAN only"),  # for the whole server block
        ("", "", "Public"),
        ("deny all;", "", "Own rules"),
        ("", "location /admin { deny all; }", "Own rules"),  # / stays public: not "Restricted"
        ("", "location /admin { include /etc/nginx/snippets/lan-only.conf; }", "Own rules"),
        ('auth_basic "x";', "", "Own rules"),
        ("auth_basic off;", "", "Public"),
        ("allow 192.0.2.1;", "", "Own rules"),  # without deny all
        ("include /etc/nginx/snippets/lan-only.conf;\nsatisfy any;", "", "Own rules"),
        ("include /etc/nginx/snippets/lan-only.conf;", "include /etc/nginx/snippets/admin.conf;", "Own rules"),
        ("include /etc/nginx/other/unknown.conf;", "", "Own rules"),  # the UI cannot read it
        # another location takes some requests, and the list in location / does not count for them
        (
            "include /etc/nginx/snippets/lan-only.conf;",
            "location /api/ { proxy_pass http://127.0.0.1:3003; }",
            "Own rules",
        ),
        (
            "",
            "include /etc/nginx/snippets/lan-only.conf;\n    location /api/ { proxy_pass http://127.0.0.1:1; }",
            "LAN only",
        ),  # for the whole server block, so for every location
    ],
)
def test_manual_access_is_only_what_the_structure_says_for_sure(settings, location, server, expected):
    from oas_waf_control.proxy_hosts import parse_manual_config

    s = replace(
        settings, proxy_access="LAN only=/etc/nginx/snippets/lan-only.conf; Admins=/etc/nginx/snippets/admin.conf"
    )
    text = (
        f"server {{\n    server_name a.example.com;\n    {server}\n    location / {{\n        {location}\n"
        "        proxy_pass http://127.0.0.1:3003;\n    }\n}\n"
    )
    assert parse_manual_config(text, "a.conf", True, s).access == expected


def test_a_list_in_one_of_two_server_blocks_that_pass_requests_on_is_not_the_access(settings):
    from oas_waf_control.proxy_hosts import parse_manual_config

    s = replace(settings, proxy_access="LAN only=/etc/nginx/snippets/lan-only.conf")
    block = (
        "server {{\n    server_name {};\n    location / {{\n        {}\n"
        "        proxy_pass http://127.0.0.1:3003;\n    }}\n}}\n"
    )
    two = block.format("a.example.com", "include /etc/nginx/snippets/lan-only.conf;") + block.format(
        "b.example.com", ""
    )
    assert parse_manual_config(two, "a.conf", True, s).access == "Own rules"
    redirect = (
        "server {\n    listen 80;\n    server_name a.example.com;\n    return 301 https://$host$request_uri;\n}\n"
    )
    one = block.format("a.example.com", "include /etc/nginx/snippets/lan-only.conf;") + redirect
    assert parse_manual_config(one, "a.conf", True, s).access == "LAN only"


def test_manual_access_reads_files_of_the_access_directory(settings, tmp_path):
    from oas_waf_control.proxy_hosts import parse_manual_config

    snippets = tmp_path / "snippets"
    snippets.mkdir()
    (snippets / "listen.conf").write_text("listen 443 ssl;\n")
    (snippets / "lan.conf").write_text("allow 192.0.2.0/24;\ndeny all;\n")  # an access list
    (snippets / "login.conf").write_text('auth_basic "Sign in";\nauth_basic_user_file /etc/nginx/htpasswd;\n')
    s = replace(settings, proxy_access_dir=str(snippets), proxy_access_path="/etc/nginx/snippets")
    site = "server {{\n    include /etc/nginx/snippets/{};\n    location / {{ proxy_pass http://127.0.0.1:1; }}\n}}\n"
    assert parse_manual_config(site.format("listen.conf"), "a.conf", True, s).access == "Public"
    assert parse_manual_config(site.format("lan.conf"), "a.conf", True, s).access == "lan"
    assert parse_manual_config(site.format("login.conf"), "a.conf", True, s).access == "Own rules"


def test_all_waits_of_a_change_end_within_the_time_a_page_has(settings):
    """A silent watcher must not keep a page waiting 45 seconds per step: within time_limit, every wait
    ends at the deadline, and the answer says that the background finishes the job."""
    import time as clock

    from oas_waf_control.proxy_hosts import CHANGE_SECONDS, Reloader, time_limit

    assert CHANGE_SECONDS < 60  # nginx's default proxy_read_timeout in front of the UI
    reloader = Reloader(settings.proxy_conf_dir, timeout=45.0, interval=0.05)
    started = clock.monotonic()

    async def two_steps():
        with time_limit(0.3):
            return await reloader.reload(), await reloader.reload()

    (first_ok, _first), (second_ok, second) = asyncio.run(two_steps())
    assert first_ok is None and second_ok is None and clock.monotonic() - started < 5
    assert "within the 50 seconds a page waits" in second and "undone in the background" in second


def test_a_reload_request_stays_when_the_page_runs_out_of_time(settings):
    """The watcher then still loads the files as they are; only a watcher that does not answer within
    its own time gets its request taken back."""
    from oas_waf_control.proxy_hosts import REQUEST_FILE, Reloader, time_limit

    request = Path(settings.proxy_conf_dir, REQUEST_FILE)
    reloader = Reloader(settings.proxy_conf_dir, timeout=0.2, interval=0.05)

    async def out_of_page_time():
        with time_limit(0.1):
            return await reloader.reload()

    assert asyncio.run(out_of_page_time())[0] is None and request.exists()
    request.unlink()
    assert asyncio.run(reloader.reload())[0] is None and not request.exists()


def test_nothing_is_written_with_too_little_time_left_to_confirm(settings):
    from oas_waf_control.proxy_hosts import MIN_SECONDS_TO_APPLY, time_limit

    files = ProxyHostFiles(settings)
    reloader = FakeReloader()

    async def late():
        with time_limit(MIN_SECONDS_TO_APPLY - 1):
            return await apply_change(files, reloader, "app.example.com", render(host(), settings), new=True)

    ok, output = asyncio.run(late())
    assert not ok and "nothing was written" in output and reloader.calls == 0
    assert not Path(settings.proxy_conf_dir, "app.example.com.conf").exists()


def test_a_record_moved_aside_by_another_caller_meanwhile_counts_as_gone(settings, monkeypatch):
    """A page and the settle loop may both find the same unreadable record; only one can move it."""
    files = ProxyHostFiles(settings)
    Path(files.pending).write_text('{"host": ')
    real = os.replace

    def first_moved_by_someone_else(src, dst):
        real(src, dst + ".other")
        raise FileNotFoundError(src)

    monkeypatch.setattr(os, "replace", first_moved_by_someone_else)
    assert files.unsettled() is None


def test_multiple_access_lists_round_trip_and_single_compat(settings, tmp_path):
    snippets = tmp_path / "snippets"
    snippets.mkdir()
    (snippets / "a.conf").write_text("allow 192.0.2.1;\ndeny all;\n", newline="\n")
    (snippets / "b.conf").write_text("allow 198.51.100.1;\ndeny all;\n", newline="\n")
    s = replace(settings, proxy_access_dir=str(snippets))

    # single choice stays backwards-compatible (no extra_access in marker, single include)
    single = ProxyHost.from_form("app.example.com", "http://127.0.0.1:3000", "wild", ["file:a"])
    single_text = render(single, s)
    assert "extra_access" not in single_text.splitlines()[0]
    assert "include /etc/nginx/snippets/a.conf;" in single_text
    assert parse_host_file(single_text) == single

    # multiple choices round-trip cleanly and emit combined directives with one deny all;
    multi = ProxyHost.from_form("app.example.com", "http://127.0.0.1:3000", "wild", ["file:a", "file:b", "file:a"])
    assert multi.access == "file:a" and multi.extra_access == ["file:b"] and multi.accesses == ["file:a", "file:b"]
    multi_text = render(multi, s)
    assert "allow 192.0.2.1;" in multi_text and "allow 198.51.100.1;" in multi_text
    assert multi_text.count("deny all;") == 1
    assert parse_host_file(multi_text) == multi

    # malformed extra_access in marker is rejected
    bad_marker = multi_text.replace('["file:b"]', '["file:b", 123]')
    assert parse_host_file(bad_marker) is None

    # sign-in with own pages on a multi-list site receives the combined allow/deny lines
    s_sign = replace(s, proxy_sign_in="OAuth=oauth2-proxy http://oauth2-proxy:4180")
    with_sign = replace(multi, sign_in="oauth")
    sign_text = render(with_sign, s_sign)
    assert sign_text.count("allow 192.0.2.1;") == 2 and sign_text.count("allow 198.51.100.1;") == 2
    assert sign_text.count("deny all;") == 2

    # custom OAS_CONTROL_PROXY_TEMPLATE without {{ access }} refuses combining multiple access lists
    tpl = tmp_path / "no-access.j2"
    tpl.write_text(
        "server { server_name {{ host }}; waf {{ waf }}; location / { proxy_pass {{ upstream }}; } }\n", newline="\n"
    )
    s_tpl = replace(s, proxy_template=str(tpl))
    assert any("{{ access }}" in e for e in validate(multi, s_tpl))
    assert any("would have no effect" in e for e in validate(single, s_tpl))
    assert validate(replace(single, access="public"), s_tpl) == []

    # OAS_CONTROL_PROXY_ACCESS path with extra slashes or /./ does not create a duplicate file:<name> choice
    s_norm = replace(s, proxy_access="A=//etc/nginx/snippets/./a.conf")
    choices_norm = access_choices(s_norm)
    assert [c.key for c in choices_norm if c.list_name == "a"] == ["a"]


def test_custom_directives_reach_nginx_as_typed():
    from oas_waf_control.proxy_hosts.site import indent

    text = (
        'location = /robots.txt {\n    return 200 "User-agent: *\nDisallow: /\n";\n}\n\n# see\u2028ticket 5\x0cx\x85y\n'
    )
    assert indent(text) == (
        'location = /robots.txt {\n        return 200 "User-agent: *\nDisallow: /\n";\n    }\n\n'
        "    # see\u2028ticket 5\x0cx\x85y\n"
    )
    assert indent("a 'x\r\ny';\r\nb;", 2) == "a 'x\ny';\n  b;"
    assert indent("# it's one line\nb;\n# and it's\nc;", 2) == "# it's one line\n  b;\n  # and it's\n  c;"
    assert indent("a;\n\nb;", 2, first=True, blank=True) == "  a;\n  \n  b;"  # the options of Jinja's own
    assert indent("a;\nb;", "\t") == "a;\n\tb;"


def test_both_templates_use_that_indent(settings):
    text = 'return 200 "one\ntwo";'
    for kw in ({}, {"adopted": True}):
        assert '"one\ntwo";' in render(host(custom_server=text, **kw), settings)
