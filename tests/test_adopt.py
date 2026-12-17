import asyncio
import os
import threading
from pathlib import Path

import pytest

from conftest import ChecksPass
from openappsec_ui.adopt import NotAdoptable, adopt, apply_adoption, same_directives
from openappsec_ui.config import Settings
from openappsec_ui.nginx_syntax import ParseError, parse
from openappsec_ui.proxy_hosts import ProxyHostChanged, ProxyHostFiles, file_version, parse_host_file, render

CERTS = Path(__file__).parent / "fixtures" / "certs"
LIVE = "/etc/nginx/certs/live/wild"
SITE = f"""# git.example.com (internal)
server {{
    include /etc/nginx/snippets/listen.conf;
    server_name git.example.com;

    # certbot
    ssl_certificate     {LIVE}/fullchain.pem;
    ssl_certificate_key {LIVE}/privkey.pem;

    access_log /var/log/nginx/git.example.com.access.log combined;
    add_header X-Quoted "a; b {{ c }} # d" always;

    location / {{
        include /etc/nginx/snippets/lan.conf;
        include /etc/nginx/snippets/proxy.conf;
        proxy_pass http://127.0.0.1:3003;
        client_max_body_size 512m; # large pushes
        proxy_request_buffering off;
    }}

    location ~ ^/api/(v1|v2)$ {{
        proxy_pass http://127.0.0.1:3004;
    }}
}}
"""


class FakeReloader(ChecksPass):
    def __init__(self, ok=True):
        self.ok = ok

    async def reload(self, names=()):
        return self.ok, "nginx says"

    async def request(self, names=()):
        return "token"


@pytest.fixture
def files(tmp_path):
    for name in ("own", "conf.d", "snippets"):
        (tmp_path / name).mkdir()
    (tmp_path / "snippets" / "lan.conf").write_text("allow 192.0.2.0/24;\ndeny all;\n")
    (tmp_path / "snippets" / "mixed.conf").write_text("add_header X 1;\ndeny all;\n")
    (tmp_path / "snippets" / "outer").write_text("gzip off;\ninclude snippets/mixed.conf;\n")
    (tmp_path / "snippets" / "proxy.conf").write_text("proxy_http_version 1.1;\n")
    (tmp_path / "conf.d" / "git.conf").write_text(SITE)
    return ProxyHostFiles(
        Settings(
            base_url="https://ui.example.com",
            data_dir=str(tmp_path),
            proxy_conf_dir=str(tmp_path / "own"),
            proxy_extra_conf_dir=str(tmp_path / "conf.d"),
            proxy_access_dir=str(tmp_path / "snippets"),
            proxy_cert_dir=str(CERTS),
            proxy_cert_path="/etc/nginx/certs/live",
        )
    )


@pytest.mark.parametrize("text", [SITE, SITE.replace("\n", "\r\n"), SITE.replace("    ", "\t")])
def test_a_site_moves_into_the_form_without_a_difference(files, text):
    h = adopt(text, files.settings)
    assert (h.host, h.upstream, h.cert, h.access, h.max_body, h.adopted) == (
        "git.example.com",
        "http://127.0.0.1:3003",
        "wild",
        "file:lan",
        "512m",
        True,
    )
    new = render(h, files.settings)
    assert same_directives(text, new)
    assert parse_host_file(new, "git.example.com") == h
    assert "# git.example.com (internal)" in new and "# large pushes" in new
    assert h.custom_location.splitlines()[0] == "include /etc/nginx/snippets/proxy.conf;"


def test_a_changed_field_changes_only_its_directive(files):
    h = adopt(SITE, files.settings)
    h.upstream, h.access = "http://127.0.0.1:9", "public"
    expected = SITE.replace("http://127.0.0.1:3003", "http://127.0.0.1:9").replace(
        "        include /etc/nginx/snippets/lan.conf;\n", ""
    )
    assert same_directives(expected, render(h, files.settings))


@pytest.mark.parametrize(
    "old, new, reason",
    [
        ("server_name git.example.com;", "server_name git.example.com www.example.com;", "server_name"),
        ("server_name git.example.com;", "server_name *.example.com;", "full host name"),
        ("server_name git.example.com;", "listen 80 default_server; server_name git.example.com;", "default server"),
        ("server_name git.example.com;", "listen 80 default; server_name git.example.com;", "default server"),
        (f"{LIVE}/fullchain.pem", "/elsewhere/fullchain.pem", "certificate"),
        (f"{LIVE}/privkey.pem", "/elsewhere/privkey.pem", "certificate"),
        ("location / {", "location /x {", "location /"),
        ("proxy_pass http://127.0.0.1:3003;", "proxy_pass http://$backend;", "upstream"),
        ("proxy_pass http://127.0.0.1:3003;", "return 404;", "proxy_pass"),
        ("include /etc/nginx/snippets/lan.conf;", "allow 192.0.2.1; deny all;", "access"),
        ("include /etc/nginx/snippets/lan.conf;", "include snippets/lan.conf;", "access"),
        ("include /etc/nginx/snippets/lan.conf;", "include /etc/nginx/snippets/mixed.conf;", "access"),
        ("include /etc/nginx/snippets/lan.conf;", "include snippets/mixed.conf;", "access"),
        ("include /etc/nginx/snippets/lan.conf;", "include /etc/nginx/./snippets/mixed.conf;", "access"),
        ("include /etc/nginx/snippets/lan.conf;", "include /etc/nginx/snippets/outer;", "access"),
        ("include /etc/nginx/snippets/lan.conf;", "include /x.conf; include /etc/nginx/snippets/lan.conf;", "order"),
        ("include /etc/nginx/snippets/listen.conf;", "include /etc/nginx/snippets/lan.conf;", "outside of location /"),
        ("include /etc/nginx/snippets/listen.conf;", "deny 192.0.2.1;", "outside of location /"),
        ("# git.example.com (internal)", "map $a $b { default 1; }", "one server block"),
        ("    proxy_request_buffering off;", "    add_header X 'a\n  b';", "same directives"),
        ("    proxy_request_buffering off;", "    }", "braces"),
    ],
)
def test_what_the_form_cannot_hold_is_refused(files, old, new, reason):
    assert SITE.count(old) >= 1
    with pytest.raises(NotAdoptable, match=reason):
        adopt(SITE.replace(old, new, 1), files.settings)


def test_unclosed_text_is_refused():
    for text in ("server {", "server { listen 80 }", "server { listen 80; } x", "; a;", "}"):
        with pytest.raises(ParseError):
            parse(text)


def test_same_directives_sees_every_difference():
    assert same_directives("a 1; b { c; d; }", "b { d; c; }\na  1;")
    for other in ("a 1; b { c; }", "a 1; b { c; d; d; }", "a 1; c; b { d; }", "a '1'; b { c; d; }", "a 1; b; c; d;"):
        assert not same_directives("a 1; b { c; d; }", other)


def move(files, reloader=None, **kw):
    return asyncio.run(apply_adoption(files, reloader or FakeReloader(), "git.conf", file_version(SITE), **kw))


def test_the_move_is_one_change(files):
    old, new = Path(files.extra_dir, "git.conf"), Path(files.dir, "git.example.com.conf")
    reloader = FakeReloader()
    assert move(files, reloader, test_only=True)[0] and old.read_text() == SITE and not new.exists()
    assert [(c.filename, c.new is None) for c in reloader.checked] == [
        ("git.example.com.conf", False),
        ("git.conf", True),
    ]
    assert move(files, FakeReloader(False))[0] is False  # put back if nginx does not load it
    assert old.read_text() == SITE and not new.exists()
    files.finish()
    assert move(files)[0] and not old.exists()
    assert same_directives(SITE, new.read_text()) and files.get("git.example.com").adopted


def test_a_file_removed_right_before_its_turn_does_not_come_back(files):
    old, new = Path(files.extra_dir, "git.conf"), Path(files.dir, "git.example.com.conf")
    real = files.put

    def put(change):
        real(change)
        old.unlink(missing_ok=True)  # by someone else, after the new file was written

    files.put = put
    with pytest.raises(ProxyHostChanged):
        move(files)
    assert not old.exists() and not new.exists()


def test_the_same_when_the_move_is_cancelled(files):
    old, new = Path(files.extra_dir, "git.conf"), Path(files.dir, "git.example.com.conf")
    real, reached, go_on = files.put, threading.Event(), threading.Event()

    def put(change):
        if change.new is None:
            old.unlink()
            reached.set()
            go_on.wait(5)
        real(change)

    files.put = put

    async def main():
        task = asyncio.create_task(apply_adoption(files, FakeReloader(), "git.conf", file_version(SITE)))
        await asyncio.to_thread(reached.wait, 5)
        task.cancel()
        await asyncio.sleep(0.05)
        go_on.set()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(main())
    assert not old.exists() and not new.exists()


def test_permissions_changed_during_the_test_stop_the_move(files):
    old, new = Path(files.extra_dir, "git.conf"), Path(files.dir, "git.example.com.conf")

    class Restricts(FakeReloader):
        async def check(self, files, changes, names=()):
            os.chmod(old, 0o600)
            return await super().check(files, changes, names)

    with pytest.raises(ProxyHostChanged, match="permissions"):
        move(files, Restricts())
    assert old.read_text() == SITE and not new.exists() and files.unsettled() is None


def test_a_move_takes_over_only_what_was_shown(files):
    path = Path(files.extra_dir, "git.conf")
    path.write_text(SITE + "# changed\n")
    with pytest.raises(ProxyHostChanged):
        move(files)
    path.write_text(SITE)
    Path(files.dir, "git.example.com.conf").write_text("server {}\n")
    with pytest.raises(ValueError, match="exists"):
        move(files)
    Path(files.dir, "git.example.com.conf").unlink()
    os.chmod(path, 0o600)
    with pytest.raises(ValueError, match="secrets"):
        move(files)
    assert path.read_text() == SITE
