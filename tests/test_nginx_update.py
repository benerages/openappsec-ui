"""All nginx files of an earlier version brought up to date together."""

import json
import os
from pathlib import Path

import pytest

from conftest import csrf_post
from oas_waf_control import before_1_0, nginx_update
from oas_waf_control.proxy_hosts import MAP_FILE, ProxyHostFiles, parse_host_file
from oas_waf_control.proxy_hosts.older import outdated
from support import FakeReloader

CERTS = Path(__file__).parent / "fixtures" / "certs"
OLD_MAP = f"map $http_upgrade {before_1_0.MAP_VARIABLE} {{\n    default upgrade;\n    ''      close;\n}}\n"
HAND = f"""server {{
    listen 443 ssl;
    server_name hand.example.com;
    waf_engine rust;
    location / {{
        proxy_set_header Connection {before_1_0.MAP_VARIABLE};
        proxy_pass http://192.0.2.1:81;
    }}
}}
"""


def old_host(host, **kw):
    """A file as version 0.28 wrote it."""
    settings = {
        "host": host,
        "upstream": "http://192.0.2.1:3000",
        "cert": "wild",
        "access": "private",
        "redirect_http": True,
        "websockets": True,
        "max_body": "20m",
        "rev": "1",
        **kw,
    }
    return (
        f"{before_1_0.MARKER}{json.dumps(settings, sort_keys=True)}\n"
        "# Written by the UI. Changes made here are overwritten: edit the host on the nginx page.\n"
        f"server {{\n    server_name {host};\n"
        f"    location / {{ proxy_set_header Connection {before_1_0.MAP_VARIABLE}; proxy_pass http://192.0.2.1:3000; }}\n}}\n"
    )


@pytest.fixture
def dirs(tmp_path):
    conf, extra = tmp_path / "proxy", tmp_path / "conf.d"
    conf.mkdir()
    extra.mkdir()
    (conf / before_1_0.MAP_FILE).write_text(OLD_MAP)
    (conf / "app.example.com.conf").write_text(old_host("app.example.com"))
    (conf / "off.example.com.conf").write_text(
        old_host("off.example.com", custom_server="cp-nano-nginx-attachment off;\nkeepalive_timeout 10s;")
    )
    (extra / "hand.conf").write_text(HAND)
    (extra / "quiet.conf").write_text("server {\n    listen 80;\n    return 404;\n}\n")
    return conf, extra


@pytest.fixture
def web(make_client, dirs):
    conf, extra = dirs
    c = make_client(
        proxy_conf_dir=str(conf),
        proxy_extra_conf_dir=str(extra),
        proxy_cert_dir=str(CERTS),
        proxy_cert_path="/etc/nginx/certs/live",
    )
    c.app.state.reloader = FakeReloader()
    return c


def check_new(conf, extra):
    texts = {p.name: p.read_text() for d in (conf, extra) for p in d.glob("*.conf")}
    assert before_1_0.MAP_FILE not in texts and "map $http_upgrade $oas_control_connection" in texts[MAP_FILE]
    assert not [
        name
        for name, text in texts.items()
        if before_1_0.MAP_VARIABLE in text or before_1_0.MARKER in text or outdated(text)
    ]
    app = parse_host_file(texts["app.example.com.conf"], "app.example.com")
    assert (app.waf, app.agent_down, app.max_body, app.access) == ("on", "pass", "20m", "private")
    assert (
        "    waf on;\n" in texts["app.example.com.conf"]
        and "    waf_agent_down pass;\n" in texts["app.example.com.conf"]
    )
    off = parse_host_file(texts["off.example.com.conf"], "off.example.com")
    assert off.waf == "off" and off.custom_server == "keepalive_timeout 10s;"
    assert texts["off.example.com.conf"].count("waf off;") == 1 and "waf on;" not in texts["off.example.com.conf"]
    assert "waf on;" in texts["hand.conf"] and "$oas_control_connection" in texts["hand.conf"]
    assert texts["quiet.conf"] == "server {\n    listen 80;\n    return 404;\n}\n"


def test_the_page_says_so_and_changes_them_together(web, dirs, settings):
    page = web.get("/sites").text
    assert "3 nginx files are from an earlier version" in page and "waf_engine" in page
    r = csrf_post(web, "/nginx/update", {"what": "old"})
    assert r.status_code == 303, r.text
    assert len(web.app.state.reloader.checked) == 5  # three sites and both maps, in one test
    check_new(*dirs)
    page = web.get(r.headers["location"]).text
    assert "from an earlier version" not in page and "The files were brought up to date" in page
    copies = list((Path(settings.data_dir) / "nginx-files").rglob("*.conf"))
    assert {p.name for p in copies} >= {"app.example.com.conf", "hand.conf"}
    assert "Not examined: switched off in nginx" in page


def test_nothing_changes_if_nginx_refuses(web, dirs):
    before = {p.name: p.read_text() for d in dirs for p in d.iterdir()}
    web.app.state.reloader = FakeReloader(checks=False)
    r = csrf_post(web, "/nginx/update", {"what": "old"})
    assert r.status_code == 502 and "[emerg] no" in r.text and "python -m oas_waf_control.nginx_update" in r.text
    assert {p.name: p.read_text() for d in dirs for p in d.iterdir()} == before


def command(monkeypatch, settings, dirs, *arguments):
    env = {
        "OAS_CONTROL_BASE_URL": "https://appsec.example.com",
        "OAS_CONTROL_DATA_DIR": settings.data_dir,
        "OAS_CONTROL_PROXY_CONF_DIR": str(dirs[0]),
        "OAS_CONTROL_PROXY_EXTRA_CONF_DIR": str(dirs[1]),
        "OAS_CONTROL_PROXY_CERT_DIR": str(CERTS),
    }
    os.makedirs(settings.data_dir, exist_ok=True)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return nginx_update.main(list(arguments))


def test_the_command_needs_no_nginx(monkeypatch, settings, dirs, capsys):
    before = (dirs[1] / "hand.conf").read_text()
    assert command(monkeypatch, settings, dirs, "--check") == 0
    assert "hand.conf: would change" in capsys.readouterr().out and (dirs[1] / "hand.conf").read_text() == before
    assert command(monkeypatch, settings, dirs) == 0
    assert "app.example.com.conf: changed" in capsys.readouterr().out
    check_new(*dirs)
    assert command(monkeypatch, settings, dirs) == 0
    assert "All files are up to date" in capsys.readouterr().out


def test_a_file_that_cannot_be_changed_is_named(monkeypatch, settings, dirs, capsys):
    (dirs[0] / "app.example.com.conf").write_text(old_host("app.example.com", access="gone"))
    assert command(monkeypatch, settings, dirs) == 1
    said = capsys.readouterr()
    assert "app.example.com.conf: cannot be changed here" in said.err and "hand.conf: changed" in said.out
    assert (dirs[0] / before_1_0.MAP_FILE).exists()  # that file still needs it


def test_sites_that_do_not_say_whether_they_are_examined(web, dirs):
    csrf_post(web, "/nginx/update", {"what": "old"})
    assert "do not say" not in web.get("/sites").text and "does not say" not in web.get("/sites").text
    text = (dirs[1] / "hand.conf").read_text().replace("    waf on;\n", "")
    (dirs[1] / "hand.conf").write_text(text)
    page = web.get("/sites").text
    assert "does not say whether" in page and "hand.conf" in page
    assert csrf_post(web, "/nginx/update", {"what": "silent"}).status_code == 303
    assert "    waf on;\n" in (dirs[1] / "hand.conf").read_text()


def test_a_change_that_breaks_off_leaves_the_old_files(monkeypatch, settings, dirs, capsys):
    before = {p.name: p.read_text() for d in dirs for p in d.iterdir()}
    put, done = ProxyHostFiles.put, []

    def second_fails(self, change):
        if done:
            raise OSError("disk full")
        done.append(put(self, change))

    monkeypatch.setattr(ProxyHostFiles, "put", second_fails)
    with pytest.raises(OSError):
        command(monkeypatch, settings, dirs)
    assert {p.name: p.read_text() for d in dirs for p in d.iterdir()} == before
