import asyncio
import os
import shutil
import stat
import subprocess
import time
from dataclasses import replace
from pathlib import Path

import pytest

from openappsec_ui.config import Settings
from openappsec_ui.proxy_hosts import (
    MAP_FILE,
    MARKER,
    ProxyHost,
    ProxyHostFiles,
    Reloader,
    access_choices,
    apply_change,
    certificates,
    covers,
    parse_host_file,
    render,
    validate,
)

CERTS = Path(__file__).parent / "fixtures" / "certs"
WATCHER = Path(__file__).parent.parent / "contrib" / "nginx-reload-watcher.sh"


@pytest.fixture
def settings(tmp_path):
    conf = tmp_path / "conf"
    conf.mkdir()
    return Settings(base_url="https://ui.example.com", proxy_conf_dir=str(conf), proxy_cert_dir=str(CERTS),
                    proxy_cert_path="/etc/nginx/certs/live")


def host(**kw):
    base = dict(host="app.example.com", upstream="http://127.0.0.1:3000", cert="wild", access="private",
                redirect_http=True, websockets=True, max_body="")
    base.update(kw)
    return ProxyHost(**base)


# --- validation ----------------------------------------------------------------------------------
def test_valid_host_passes(settings):
    assert validate(host(), settings) == []


@pytest.mark.parametrize("name", ["", "app", "-a.example.com", "a..example.com", "a.example.com;", "A b.example.com",
                                  "a.example.com\nlisten 1", "*.example.com", "a_b.example.com"])
def test_bad_host_names(settings, name):
    assert validate(host(host=name), settings)


def test_host_names_are_lowercased():
    assert ProxyHost.from_form("App.Example.COM", "http://127.0.0.1:1", "wild", "private").host == "app.example.com"


@pytest.mark.parametrize("upstream", ["http://127.0.0.1:3000", "https://backend:8443", "http://[::1]:80",
                                      "http://app.internal:8080/sub/path"])
def test_good_upstreams(settings, upstream):
    assert validate(host(upstream=upstream), settings) == []


@pytest.mark.parametrize("upstream", ["", "127.0.0.1:3000", "ftp://x", "http://x:3000; deny all",
                                      "http://x:3000/a b", "http://x:99999", "http://x:3000/{a}", 'http://x"'])
def test_bad_upstreams(settings, upstream):
    assert validate(host(upstream=upstream), settings)


@pytest.mark.parametrize("value,ok", [("", True), ("20m", True), ("512k", True), ("100", True), ("1g", True),
                                      ("20 m", False), ("20m;", False), ("-1", False), ("20mb", False)])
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
    s = replace(settings, proxy_access="LAN only=/etc/nginx/snippets/lan-only.conf; Admins=/etc/nginx/snippets/admin.conf")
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
    assert "proxy_set_header Connection        $openappsec_ui_connection;" in text
    assert "client_max_body_size 20m;" in text
    assert "return 301 https://$host$request_uri;" in text
    assert "proxy_pass http://127.0.0.1:3000;" in text


def test_builtin_template_options_off(settings):
    text = render(host(redirect_http=False, websockets=False, access="public"), settings)
    assert "listen 80" not in text and "Upgrade" not in text and "deny all" not in text
    assert "client_max_body_size" not in text


def test_custom_template(settings, tmp_path):
    tpl = tmp_path / "proxy.conf.j2"
    tpl.write_text("server {\n    include /etc/nginx/snippets/listen.conf;\n    server_name {{ host }};\n"
                   "    location / { {{ access }} proxy_pass {{ upstream }}; }\n}\n")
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
    assert [h.host for h in files.list()] == ["app.example.com"]
    assert files.get("app.example.com") == host() and files.get("hand.example.com") is None


def test_files_refuse_to_replace_a_file_they_did_not_write(settings):
    Path(settings.proxy_conf_dir, "hand.example.com.conf").write_text("server { }\n")
    with pytest.raises(ValueError):
        ProxyHostFiles(settings).check_free("hand.example.com")


# --- apply ---------------------------------------------------------------------------------------
class FakeReloader:
    def __init__(self, ok=True, output="nginx: configuration file test is successful"):
        self.ok, self.output, self.calls = ok, output, 0

    async def reload(self):
        self.calls += 1
        return self.ok, self.output


def test_apply_writes_file_and_map(settings):
    files = ProxyHostFiles(settings)
    ok, output = asyncio.run(apply_change(files, FakeReloader(), "app.example.com", render(host(), settings)))
    assert ok
    assert files.get("app.example.com") == host()
    assert "map $http_upgrade $openappsec_ui_connection" in Path(settings.proxy_conf_dir, MAP_FILE).read_text()


def test_failed_test_restores_the_old_file(settings):
    files = ProxyHostFiles(settings)
    old = render(host(), settings)
    Path(settings.proxy_conf_dir, "app.example.com.conf").write_text(old)
    ok, output = asyncio.run(apply_change(files, FakeReloader(False, "nginx: [emerg] bad"), "app.example.com",
                                          render(host(upstream="http://127.0.0.1:9"), settings)))
    assert not ok and "[emerg] bad" in output
    assert Path(settings.proxy_conf_dir, "app.example.com.conf").read_text() == old


def test_failed_new_host_is_removed_with_the_map(settings):
    files = ProxyHostFiles(settings)
    ok, _out = asyncio.run(apply_change(files, FakeReloader(False, "x"), "app.example.com", render(host(), settings)))
    assert not ok and os.listdir(settings.proxy_conf_dir) == []


def test_delete(settings):
    files = ProxyHostFiles(settings)
    Path(settings.proxy_conf_dir, "app.example.com.conf").write_text(render(host(), settings))
    ok, _out = asyncio.run(apply_change(files, FakeReloader(), "app.example.com", None))
    assert ok and files.list() == []


# --- reloader and watcher ------------------------------------------------------------------------
def test_reloader_times_out_without_watcher(settings):
    ok, output = asyncio.run(Reloader(settings.proxy_conf_dir, timeout=0.3, interval=0.05).reload())
    assert not ok and "watcher" in output
    assert not Path(settings.proxy_conf_dir, ".reload-request").exists()


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
@pytest.mark.parametrize("test_ok", [True, False])
def test_watcher_script_tests_and_reloads(settings, tmp_path, test_ok):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = bindir / "nginx"
    log = tmp_path / "calls"
    fake.write_text(f'#!/bin/sh\necho "$@" >> {log}\n'
                    + ('if [ "$1" = "-t" ]; then echo "nginx: test ok"; exit 0; fi\n' if test_ok else
                       'if [ "$1" = "-t" ]; then echo "nginx: [emerg] broken" >&2; exit 1; fi\n')
                    + "exit 0\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "WATCH_INTERVAL": "0.1"}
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
class RaisingReloader:
    async def reload(self):
        raise OSError("disk full")


def test_new_file_is_rolled_back_when_asking_for_the_reload_fails(settings):
    files = ProxyHostFiles(settings)
    with pytest.raises(OSError):
        asyncio.run(apply_change(files, RaisingReloader(), "app.example.com", render(host(), settings)))
    assert os.listdir(settings.proxy_conf_dir) == []


class SequenceReloader:
    def __init__(self, *answers):
        self.answers, self.calls = list(answers), 0

    async def reload(self):
        self.calls += 1
        return self.answers.pop(0)


def test_after_no_answer_the_restored_config_is_reloaded_again(settings):
    files = ProxyHostFiles(settings)
    reloader = SequenceReloader((None, "no answer"), (True, "ok"))
    ok, output = asyncio.run(apply_change(files, reloader, "app.example.com", render(host(), settings)))
    assert ok is False and reloader.calls == 2 and "no answer" in output
    assert not Path(settings.proxy_conf_dir, "app.example.com.conf").exists()


def test_without_any_answer_the_state_is_reported_as_unknown(settings):
    files = ProxyHostFiles(settings)
    reloader = SequenceReloader((None, "no answer"), (None, "no answer"))
    ok, output = asyncio.run(apply_change(files, reloader, "app.example.com", render(host(), settings)))
    assert ok is False and "may still run" in output


def test_conflicting_server_name_counts_as_a_failure(settings):
    files = ProxyHostFiles(settings)
    warn = 'nginx: [warn] conflicting server name "app.example.com" on 0.0.0.0:443, ignored\nnginx: test is successful'
    reloader = SequenceReloader((True, warn), (True, "ok"))
    ok, output = asyncio.run(apply_change(files, reloader, "app.example.com", render(host(), settings)))
    assert ok is False and "conflicting server name" in output and reloader.calls == 2
    assert not Path(settings.proxy_conf_dir, "app.example.com.conf").exists()


def test_new_host_checked_again_under_the_lock(settings):
    files = ProxyHostFiles(settings)
    Path(settings.proxy_conf_dir, "app.example.com.conf").write_text(render(host(), settings))
    with pytest.raises(ValueError):
        asyncio.run(apply_change(files, FakeReloader(), "app.example.com",
                                 render(host(upstream="http://127.0.0.1:9"), settings), new=True))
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
    assert files.list() == [] and files.get("a.example.com") is None and files.get("b.example.com") is None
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
    fake.write_text("#!/bin/sh\necho ok\nexit 0\n")
    fake.chmod(0o755)
    victim = tmp_path / "victim"
    victim.write_text("secret")
    victim.chmod(0o600)
    os.symlink(victim, Path(settings.proxy_conf_dir, ".reload-result.tmp"))
    env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "WATCH_INTERVAL": "0.1"}
    proc = subprocess.Popen(["sh", str(WATCHER), settings.proxy_conf_dir], env=env)
    try:
        ok, _out = asyncio.run(Reloader(settings.proxy_conf_dir, timeout=10, interval=0.05).reload())
    finally:
        proc.terminate()
        proc.wait(5)
    assert ok
    assert victim.read_text() == "secret" and stat.S_IMODE(victim.stat().st_mode) == 0o600
