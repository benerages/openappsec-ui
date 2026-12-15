import asyncio
import re
from pathlib import Path

import pytest

from conftest import ChecksPass, csrf_post
from openappsec_ui.access_lists import parse
from openappsec_ui.proxy_hosts import file_version, parse_host_file
from openappsec_ui.web.routes_access import sync_followers

CERTS = Path(__file__).parent / "fixtures" / "certs"
LAN = "# Internal\nallow 192.0.2.0/24; # office\ndeny all;\n"
UI_SITE = """server {
    listen 443 ssl;
    server_name appsec.example.com;
    ssl_certificate /live/wild/fullchain.pem;
    ssl_certificate_key /live/wild/privkey.pem;
    location / {
        include /etc/nginx/snippets/lan.conf;
        proxy_pass http://127.0.0.1:8090;
    }
}
"""


class FakeReloader(ChecksPass):
    def __init__(self, ok=True, checks=True):
        self.ok, self.checks, self.calls = ok, checks, 0

    async def check(self, files, changes, names=()):
        await super().check(files, changes, names)
        return self.checks, "nginx: [emerg] no" if not self.checks else ""

    async def reload(self, names=()):
        self.calls += 1
        return self.ok, "nginx says"


@pytest.fixture
def dirs(tmp_path):
    for name in ("proxy", "conf.d", "snippets"):
        (tmp_path / name).mkdir()
    (tmp_path / "snippets" / "lan.conf").write_text(LAN)
    (tmp_path / "snippets" / "spare.conf").write_text("allow 198.51.100.1;\ndeny all;\n")
    (tmp_path / "conf.d" / "ui.conf").write_text(UI_SITE)
    return tmp_path


@pytest.fixture
def c(make_client, dirs):
    client = make_client(proxy_conf_dir=str(dirs / "proxy"), proxy_extra_conf_dir=str(dirs / "conf.d"),
                         proxy_access_dir=str(dirs / "snippets"), proxy_cert_dir=str(CERTS), proxy_cert_path="/live")
    client.app.state.reloader = FakeReloader()
    return client


def data(dirs, name, rows, default="deny", **kw):
    path = dirs / "snippets" / f"{name}.conf"
    return {"name": name, "action": [r[0] for r in rows], "address": [r[1] for r in rows],
            "note": [r[2] for r in rows], "default": default, "description": "Internal",
            "version": file_version(path.read_text()) if path.exists() else "", **kw}


OFFICE = [("allow", "192.0.2.0/24", "office"), ("allow", "", "")]


def test_setup_note_without_a_directory(client):
    assert "PROXY_ACCESS_DIR" in client.get("/nginx/access").text
    assert client.get("/nginx/access/edit?name=lan").status_code == 404


def test_the_lists_and_where_they_are_used(c):
    html = c.get("/nginx/access").text
    assert "192.0.2.0/24" in html and "office" in html and "Internal" in html
    lan = re.search(r'data-list="lan">(.*?)</tr>', html, re.S).group(1)
    spare = re.search(r'data-list="spare">(.*?)</tr>', html, re.S).group(1)
    assert "<code>ui</code>" in lan and "/nginx/access/delete" not in lan
    assert "not used" in spare and "/nginx/access/delete" in spare


def test_edit_a_list(c, dirs):
    html = c.get("/nginx/access/edit?name=lan").text
    assert 'value="192.0.2.0/24"' in html and "The site of this UI uses this list" in html
    rows = [*OFFICE, ("allow", "198.51.100.7", "vpn")]
    r = csrf_post(c, "/nginx/access/edit", data(dirs, "lan", rows, test="1"))
    assert r.status_code == 200 and "nginx accepts" in r.text and 'value="198.51.100.7"' in r.text
    assert (dirs / "snippets" / "lan.conf").read_text() == LAN and c.app.state.reloader.calls == 0
    r = csrf_post(c, "/nginx/access/edit", data(dirs, "lan", rows))
    assert r.status_code == 303
    assert (dirs / "snippets" / "lan.conf").read_text() == \
        "# Internal\nallow 192.0.2.0/24; # office\nallow 198.51.100.7; # vpn\ndeny all;\n"


def test_wrong_rows_come_back_with_the_input(c, dirs):
    r = csrf_post(c, "/nginx/access/edit", data(dirs, "lan", [*OFFICE, ("allow", "192.0.2.999", "typo")]))
    assert r.status_code == 400 and "192.0.2.999" in r.text and 'value="typo"' in r.text
    assert (dirs / "snippets" / "lan.conf").read_text() == LAN


def test_a_change_that_locks_the_client_out_is_refused(c, dirs):
    r = csrf_post(c, "/nginx/access/edit", data(dirs, "lan", [("allow", "198.51.100.7", "")]))
    assert r.status_code == 400 and "lock you out" in r.text
    (dirs / "conf.d" / "ui.conf").unlink()
    r = csrf_post(c, "/nginx/access/edit", data(dirs, "lan", [("allow", "198.51.100.7", "")]))
    assert r.status_code == 400 and 'name="confirmed"' in r.text
    assert (dirs / "snippets" / "lan.conf").read_text() == LAN
    r = csrf_post(c, "/nginx/access/edit", data(dirs, "lan", [("allow", "198.51.100.7", "")], confirmed="1"))
    assert r.status_code == 303


def test_what_nginx_refuses_is_not_written(c, dirs):
    c.app.state.reloader = FakeReloader(checks=False)
    r = csrf_post(c, "/nginx/access/edit", data(dirs, "lan", [*OFFICE, ("deny", "192.0.2.4", "")]))
    assert r.status_code == 502 and "[emerg] no" in r.text and "nginx runs the previous" in r.text
    assert (dirs / "snippets" / "lan.conf").read_text() == LAN and c.app.state.reloader.calls == 0


def test_stale_edit_is_refused(c, dirs):
    r = csrf_post(c, "/nginx/access/edit", data(dirs, "lan", OFFICE, version="0" * 64))
    assert r.status_code == 409


def test_add_and_remove_a_list(c, dirs):
    assert csrf_post(c, "/nginx/access", data(dirs, "../evil", OFFICE)).status_code == 400
    assert csrf_post(c, "/nginx/access", data(dirs, "spare", OFFICE)).status_code == 400
    assert csrf_post(c, "/nginx/access", data(dirs, "office", OFFICE)).status_code == 303
    assert 'value="file:office"' in c.get("/nginx/new").text
    form = {"name": "lan", "version": file_version(LAN)}
    r = csrf_post(c, "/nginx/access/delete", form)
    assert r.status_code == 400 and "still used by ui" in r.text
    text = (dirs / "snippets" / "office.conf").read_text()
    assert csrf_post(c, "/nginx/access/delete", {"name": "office", "version": file_version(text)}).status_code == 303
    assert not (dirs / "snippets" / "office.conf").exists()


def test_a_list_follows_the_admin_list(c, dirs):
    path = dirs / "snippets" / "lan.conf"
    assert csrf_post(c, "/nginx/access/edit", data(dirs, "lan", [], follow="1")).status_code == 303
    assert parse("lan", path.read_text()).follows_admins and "allow 192.0.2.0/24;" in path.read_text()
    assert "lan" in c.get("/settings").text
    assert csrf_post(c, "/settings/admin", {"network": "198.51.100.7", "label": "vpn"}).status_code == 303
    assert "allow 198.51.100.7; # vpn\n" in path.read_text()
    c.app.state.reloader = FakeReloader(checks=False)
    assert csrf_post(c, "/settings/admin", {"network": "198.51.100.8", "label": ""}).status_code == 303
    assert "198.51.100.8" not in path.read_text()
    assert "could not be updated" in c.get("/nginx/access").text
    c.app.state.reloader = FakeReloader()
    asyncio.run(sync_followers(c.app))  # as the loop does
    assert "198.51.100.8" in path.read_text() and "could not be updated" not in c.get("/nginx/access").text


def test_two_changes_of_the_admin_list_at_once(c, dirs):
    path = dirs / "snippets" / "lan.conf"
    assert csrf_post(c, "/nginx/access/edit", data(dirs, "lan", [], follow="1")).status_code == 303

    async def both():
        store = c.app.state.store
        store.replace_admin_list([("192.0.2.0/24", ""), ("198.51.100.1", "")])
        first = asyncio.create_task(sync_followers(c.app))
        await asyncio.sleep(0)
        store.replace_admin_list([("192.0.2.0/24", ""), ("198.51.100.1", ""), ("198.51.100.2", "")])
        await asyncio.gather(first, sync_followers(c.app))

    asyncio.run(both())
    assert "198.51.100.2" in path.read_text() and c.app.state.follow_failed == {}


def test_move_a_site_to_the_form(c, dirs):
    assert "/nginx/files/move?name=ui.conf" in c.get("/nginx").text
    html = c.get("/nginx/files/move?name=ui.conf").text
    assert "Afterwards" in html and "file:" not in html
    form = {"name": "ui.conf", "version": file_version(UI_SITE)}
    assert "nginx accepts" in csrf_post(c, "/nginx/files/move", {**form, "test": "1"}).text
    assert (dirs / "conf.d" / "ui.conf").exists()
    assert csrf_post(c, "/nginx/files/move", form).status_code == 303
    path = dirs / "proxy" / "appsec.example.com.conf"
    assert parse_host_file(path.read_text()).adopted and not (dirs / "conf.d" / "ui.conf").exists()

    # the form now protects the site of the UI
    html = c.get("/nginx").text
    assert "this UI" in html and 'action="/nginx/delete"' not in html
    version = file_version(path.read_text())
    r = csrf_post(c, "/nginx/delete", {"host": "appsec.example.com", "version": version})
    assert r.status_code == 400 and "serves this UI" in r.text
    h = {"host": "appsec.example.com", "upstream": "http://127.0.0.1:8091", "cert": "wild", "access": "file:spare",
         "custom_server": "listen 443 ssl;", "version": version}
    r = csrf_post(c, "/nginx/edit", h)
    assert r.status_code == 400 and "lock you out" in r.text
    assert csrf_post(c, "/nginx/edit", {**h, "access": "file:lan"}).status_code == 303
    saved = parse_host_file(path.read_text())
    assert saved.adopted and saved.upstream.endswith("8091") and "proxy_set_header" not in path.read_text()


def test_a_file_the_form_cannot_hold_says_why(c, dirs):
    (dirs / "conf.d" / "x.conf").write_text("server { server_name a.example.com b.example.com; }\n")
    assert "/nginx/files/move?name=x.conf" not in c.get("/nginx").text
    assert "cannot be moved" in c.get("/nginx/files/move?name=x.conf").text


def test_old_links(client):
    r = client.get("/proxy-hosts/edit?host=a.example.com", follow_redirects=False)
    assert r.status_code == 308 and r.headers["location"] == "/nginx/edit?host=a.example.com"
    assert client.get("/proxy-hosts/manual/edit?name=a", follow_redirects=False).headers["location"] == \
        "/nginx/files/edit?name=a"
    assert client.get("/proxy-hosts/nothing").status_code == 404
