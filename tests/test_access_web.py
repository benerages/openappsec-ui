import asyncio
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from conftest import csrf_post
from oas_waf_control.access_changes import follow_admins
from oas_waf_control.access_lists import parse
from oas_waf_control.admin_followers import sync_followers
from oas_waf_control.proxy_hosts import FileChange, file_version, parse_host_file
from support import FakeReloader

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
    client = make_client(
        proxy_conf_dir=str(dirs / "proxy"),
        proxy_extra_conf_dir=str(dirs / "conf.d"),
        proxy_access_dir=str(dirs / "snippets"),
        proxy_cert_dir=str(CERTS),
        proxy_cert_path="/live",
    )
    client.app.state.reloader = FakeReloader()
    return client


def data(dirs, name, rows, default="deny", **kw):
    path = dirs / "snippets" / f"{name}.conf"
    return {
        "name": name,
        "action": [r[0] for r in rows],
        "address": [r[1] for r in rows],
        "note": [r[2] for r in rows],
        "default": default,
        "description": "Internal",
        "version": file_version(path.read_text()) if path.exists() else "",
        **kw,
    }


OFFICE = [("allow", "192.0.2.0/24", "office"), ("allow", "", "")]


def test_setup_note_without_a_directory(client):
    assert "Not set up" in client.get("/nginx/access").text
    assert client.get("/nginx/access/edit?name=lan").status_code == 404


def test_the_lists_and_where_they_are_used(c, dirs):
    html = c.get("/nginx/access").text
    assert "192.0.2.0/24" in html and "office" in html and "Internal" in html
    lan = re.search(r'data-list="lan">(.*?)</tr>', html, re.S).group(1)
    spare = re.search(r'data-list="spare">(.*?)</tr>', html, re.S).group(1)
    assert "<code>ui</code>" in lan and "/nginx/access/delete" in lan and "data-confirm" not in lan
    assert "not used" in spare and "/nginx/access/delete" in spare and "data-confirm" in spare
    # attempting to delete an actively used list aborts with the sites using it
    r = csrf_post(
        c,
        "/nginx/access/delete",
        {"name": "lan", "version": file_version((dirs / "snippets" / "lan.conf").read_bytes().decode("utf-8"))},
    )
    assert r.status_code == 400 and "still used by ui" in r.text and "remove it there first" in r.text
    assert (dirs / "snippets" / "lan.conf").exists()


def test_edit_a_list(c, dirs):
    html = c.get("/nginx/access/edit?name=lan").text
    assert 'value="192.0.2.0/24"' in html and "The site of this UI uses this list" in html
    rows = [*OFFICE, ("allow", "198.51.100.7", "vpn")]
    r = csrf_post(c, "/nginx/access/edit", data(dirs, "lan", rows, test="1"))
    assert r.status_code == 200 and "nginx accepts" in r.text and 'value="198.51.100.7"' in r.text
    assert (dirs / "snippets" / "lan.conf").read_text() == LAN and c.app.state.reloader.calls == 0
    r = csrf_post(c, "/nginx/access/edit", data(dirs, "lan", rows))
    assert r.status_code == 303
    assert (
        dirs / "snippets" / "lan.conf"
    ).read_text() == "# Internal\nallow 192.0.2.0/24; # office\nallow 198.51.100.7; # vpn\ndeny all;\n"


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
    assert "lan" in c.get("/settings/devices").text
    assert csrf_post(c, "/settings/admin", {"network": "198.51.100.7", "label": "vpn"}).status_code == 303
    assert "allow 198.51.100.7; # vpn\n" in path.read_text()
    c.app.state.reloader = FakeReloader(checks=False)
    assert csrf_post(c, "/settings/admin", {"network": "198.51.100.8", "label": ""}).status_code == 303
    assert "198.51.100.8" not in path.read_text()
    assert "could not be updated" in c.get("/nginx/access").text
    c.app.state.reloader = FakeReloader()
    asyncio.run(sync_followers(c.app))  # as the loop does
    assert "198.51.100.8" in path.read_text() and "could not be updated" not in c.get("/nginx/access").text


def test_a_form_save_does_not_let_in_an_address_removed_during_the_test(c, dirs):
    store, path = c.app.state.store, dirs / "snippets" / "lan.conf"
    store.replace_admin_list([("192.0.2.0/24", ""), ("198.51.100.1", "")])

    class Removes(FakeReloader):
        async def check(self, files, changes, names=()):
            store.replace_admin_list([("192.0.2.0/24", "")])
            return await super().check(files, changes, names)

    c.app.state.reloader = Removes()
    r = csrf_post(c, "/nginx/access/edit", data(dirs, "lan", [], follow="1"))
    assert r.status_code == 409 and "admin list was changed" in r.text and path.read_text() == LAN
    assert csrf_post(c, "/nginx/access/edit", data(dirs, "lan", [], follow="1")).status_code == 303
    assert "198.51.100.1" not in path.read_text()


def test_undoing_a_move_leaves_a_link_alone(c, dirs):
    files, site = c.app.state.proxy_files, dirs / "conf.d" / "ui.conf"
    files.begin("ui", [FileChange(files.extra_dir, "ui.conf", UI_SITE, None)])
    site.unlink()
    site.symlink_to("/nowhere")  # what someone else put there since
    assert files.restore() == "ui" and site.is_symlink()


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


def test_an_empty_admin_list_is_reported_and_not_taken_over(c, dirs):
    path = dirs / "snippets" / "lan.conf"
    assert csrf_post(c, "/nginx/access/edit", data(dirs, "lan", [], follow="1")).status_code == 303
    before = path.read_text()
    assert (
        "Not up to date" not in c.get("/settings/devices").text and "not up to date" not in c.get("/nginx/access").text
    )
    c.app.state.store.replace_admin_list([("192.0.2.0/24", ""), ("198.51.100.9", "")])  # not followed yet
    assert "Not up to date" in c.get("/settings/devices").text and "not up to date" in c.get("/nginx/access").text
    assert asyncio.run(follow_admins(c.app.state.proxy_files, c.app.state.reloader, lambda: [])).keys() == {"lan"}
    assert path.read_text() == before


def test_the_ui_host_needs_a_confirmation_for_rules_the_ui_cannot_read(make_client, dirs):
    c = make_client(
        proxy_conf_dir=str(dirs / "proxy"),
        proxy_cert_dir=str(CERTS),
        proxy_cert_path="/live",
        proxy_access="Hidden=/etc/nginx/hidden.conf; Other=/etc/nginx/other.conf",
    )
    c.app.state.reloader = FakeReloader()
    path = dirs / "proxy" / "appsec.example.com.conf"
    h = {"host": "appsec.example.com", "upstream": "http://127.0.0.1:8091", "cert": "wild", "access": "hidden"}
    r = csrf_post(c, "/nginx", h)
    assert r.status_code == 400 and 'name="confirmed"' in r.text and "cannot read the rules" in r.text
    assert not path.exists()
    assert csrf_post(c, "/nginx", {**h, "host": "other.example.com"}).status_code == 303  # not the UI's own
    assert csrf_post(c, "/nginx", {**h, "confirmed": "1"}).status_code == 303

    def edit(**kw):
        return csrf_post(c, "/nginx/edit", {**h, "version": file_version(path.read_text()), **kw})

    assert edit(max_body="5m").status_code == 303  # the same access as before
    r = edit(access="other")
    assert r.status_code == 400 and 'name="confirmed"' in r.text


def test_the_access_of_the_ui_host_is_checked_when_nothing_can_change_any_more(c, dirs):
    """A list that is changed while the save waits for its turn counts as it is then."""
    files, lan = c.app.state.proxy_files, dirs / "snippets" / "lan.conf"
    (dirs / "conf.d" / "ui.conf").unlink()

    class Meanwhile(FakeReloader):
        async def reload(self, names=()):
            lan.write_text("allow 198.51.100.1;\ndeny all;\n")
            return True, ""

    c.app.state.reloader = Meanwhile()
    (dirs / "proxy" / "x.conf").write_text("new")
    files.begin("x", [FileChange(files.dir, "x.conf", "old", "new")])  # settled first, under the lock
    r = csrf_post(
        c,
        "/nginx",
        {"host": "appsec.example.com", "upstream": "http://127.0.0.1:1", "cert": "wild", "access": "file:lan"},
    )
    assert r.status_code == 400 and "lock you out" in r.text
    assert not (dirs / "proxy" / "appsec.example.com.conf").exists()


def test_a_test_leaves_an_unfinished_change_alone(c, dirs):
    files, reloader = c.app.state.proxy_files, c.app.state.reloader
    (dirs / "proxy" / "x.conf").write_text("new")
    files.begin("x", [FileChange(files.dir, "x.conf", "old", "new")])
    h = {"host": "a.example.com", "upstream": "http://127.0.0.1:1", "cert": "wild", "access": "public", "test": "1"}
    site = {"name": "ui.conf", "version": file_version(UI_SITE), "test": "1"}
    for url, form in (
        ("/nginx", h),
        ("/nginx/access/edit", data(dirs, "lan", OFFICE, test="1")),
        ("/nginx/files/move", site),
        ("/nginx/files/edit", {**site, "content": UI_SITE + "# x\n"}),
    ):
        r = csrf_post(c, url, form)
        assert r.status_code == 502 and "nothing can be tested now" in r.text and "Nothing was changed" in r.text
    assert (dirs / "proxy" / "x.conf").read_text() == "new" and files.unsettled() == "x" and reloader.calls == 0


def test_a_lost_record_is_not_hidden_by_a_failed_change(c, dirs):
    Path(c.app.state.settings.data_dir, "proxy-pending.invalid-1.json").write_text("{}")
    c.app.state.reloader = FakeReloader(checks=False)
    r = csrf_post(c, "/nginx/access/edit", data(dirs, "lan", [*OFFICE, ("deny", "192.0.2.4", "")]))
    assert r.status_code == 502 and "not known whether" in r.text and "runs the previous" not in r.text


def test_a_directory_that_cannot_be_listed_may_hold_a_lost_record(c, monkeypatch):
    def refused(_path):
        raise PermissionError

    monkeypatch.setattr("oas_waf_control.proxy_hosts.files.os.listdir", refused)
    assert c.app.state.proxy_files.has_invalid_pending()


def test_the_move_page_warns_when_the_order_of_the_files_matters(c, dirs):
    def warns():
        return "default_server" in c.get("/nginx/files/move?name=ui.conf").text

    default, ui = dirs / "conf.d" / "default.conf", dirs / "conf.d" / "ui.conf"
    assert warns()
    for listen, warned in (
        ("80", True),
        ("[::]:443", True),
        ("127.0.0.1:443", True),
        ("443 quic", True),
        ("443", False),
        ("*:443", False),
        ("0.0.0.0:443", False),
    ):
        default.write_text(f"server {{ listen {listen} default_server; }}\n")
        assert warns() is warned, listen
    default.write_text("server { listen 443 default; }\n")  # another name for the same
    assert not warns()
    ui.write_text(UI_SITE.replace("listen 443 ssl;", "listen 443 ssl; listen [::]:443 ssl;"))
    assert warns()
    ui.write_text(UI_SITE.replace("listen 443 ssl;", "include /etc/nginx/snippets/listen.conf;"))
    assert warns()  # nobody knows what is in there
    (dirs / "snippets" / "listen.conf").write_text("listen 443 ssl;\n")
    assert not warns()
    (dirs / "snippets" / "listen2.conf").symlink_to("/nowhere")  # skipped, and may hold another listener
    ui.write_text(UI_SITE.replace("listen 443 ssl;", "include /etc/nginx/snippets/listen*.conf;"))
    assert warns()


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
    assert "this interface" in html and 'action="/nginx/delete"' not in html
    version = file_version(path.read_text())
    r = csrf_post(c, "/nginx/delete", {"host": "appsec.example.com", "version": version})
    assert r.status_code == 400 and "serves this UI" in r.text
    h = {
        "host": "appsec.example.com",
        "upstream": "http://127.0.0.1:8091",
        "cert": "wild",
        "access": "file:spare",
        "custom_server": "listen 443 ssl;",
        "version": version,
    }
    r = csrf_post(c, "/nginx/edit", h)
    assert r.status_code == 400 and "lock you out" in r.text
    assert csrf_post(c, "/nginx/edit", {**h, "access": "file:lan"}).status_code == 303
    saved = parse_host_file(path.read_text())
    assert saved.adopted and saved.upstream.endswith("8091") and "proxy_set_header" not in path.read_text()


def test_options_for_a_moved_site(make_client, dirs):
    c = make_client(
        proxy_conf_dir=str(dirs / "proxy"),
        proxy_extra_conf_dir=str(dirs / "conf.d"),
        proxy_cert_dir=str(CERTS),
        proxy_cert_path="/live",
        proxy_access_dir=str(dirs / "snippets"),
        proxy_sign_in="Login=authelia http://authelia:9091",
    )
    c.app.state.reloader = FakeReloader()
    (dirs / "snippets" / "security.conf").write_text(
        'add_header Strict-Transport-Security "max-age=9" always;\nadd_header X-A 1;\n'
    )
    (dirs / "conf.d" / "ui.conf").unlink()
    site = UI_SITE.replace("appsec.example.com", "git.example.com").replace(
        "listen 443 ssl;", "listen 443 ssl;\n    include /etc/nginx/snippets/security.conf;"
    )
    (dirs / "conf.d" / "git.conf").write_text(site)
    assert csrf_post(c, "/nginx/files/move", {"name": "git.conf", "version": file_version(site)}).status_code == 303
    path = dirs / "proxy" / "git.example.com.conf"
    html = c.get("/nginx/edit?host=git.example.com").text
    assert "As written: max-age=9 (in /etc/nginx/snippets/security.conf)" in html and '<option value="off">Off' in html
    assert (
        'name="sign_in"' in html
        and "in the README: client certificates" in html
        and "OAS_CONTROL_PROXY_SIGN_IN" not in html
    )
    assert 'name="redirect_http"' not in html and 'name="websockets"' not in html
    h = parse_host_file(path.read_text())
    form = {
        "host": h.host,
        "upstream": h.upstream,
        "cert": h.cert,
        "access": h.access,
        "custom_server": h.custom_server,
        "custom_location": h.custom_location,
        "version": file_version(path.read_text()),
    }
    preview = csrf_post(c, "/nginx/preview", {**form, "hsts": "on"}, headers={"HX-Request": "true"}).text
    assert "max-age=63072000" in preview and "max-age=9" not in preview
    # an error keeps the choice as it was made
    r = csrf_post(c, "/nginx/edit", {**form, "hsts": "off", "max_body": "x"})
    assert r.status_code == 400 and '<option value="off" selected>' in r.text
    assert csrf_post(c, "/nginx/edit", {**form, "hsts": "off", "noindex": "1", "sign_in": "login"}).status_code == 303
    text = path.read_text()
    assert "max-age" not in text and "add_header X-A 1;" in text and "auth_request /" in text and "X-Robots-Tag" in text
    assert "sign-in with Login" in c.get("/sites").text
    html = c.get("/nginx/edit?host=git.example.com").text
    assert "As written" not in html and 'name="noindex" value="1" checked' in html


def test_a_file_the_form_cannot_hold_says_why(c, dirs):
    (dirs / "conf.d" / "x.conf").write_text("server { server_name a.example.com b.example.com; }\n")
    assert "/nginx/files/move?name=x.conf" not in c.get("/nginx").text
    assert "cannot be moved" in c.get("/nginx/files/move?name=x.conf").text


def test_old_links(client):
    r = client.get("/proxy-hosts/edit?host=a.example.com", follow_redirects=False)
    assert r.status_code == 308 and r.headers["location"] == "/nginx/edit?host=a.example.com"
    assert (
        client.get("/proxy-hosts/manual/edit?name=a", follow_redirects=False).headers["location"]
        == "/nginx/files/edit?name=a"
    )
    assert client.get("/proxy-hosts/nothing").status_code == 404


def test_a_sign_in_for_the_site_of_this_ui_is_asked_about(make_client, dirs):
    c = make_client(
        proxy_conf_dir=str(dirs / "proxy"),
        proxy_cert_dir=str(CERTS),
        proxy_sign_in="Login=authelia http://authelia:9091",
        proxy_client_ca="Staff=/ca.pem",
    )
    c.app.state.reloader = FakeReloader()
    site = {"host": "appsec.example.com", "upstream": "http://127.0.0.1:8090", "cert": "wild", "access": "public"}
    for extra in ({"sign_in": "login"}, {"client_ca": "staff"}):
        r = csrf_post(c, "/nginx", {**site, **extra})
        assert r.status_code == 400 and "lock you out" in r.text and 'name="confirmed"' in r.text
    assert csrf_post(c, "/nginx", {**site, "client_ca": "staff", "client_cert_optional": "1"}).status_code == 303
    path = dirs / "proxy" / "appsec.example.com.conf"
    edit = {**site, "sign_in": "login", "version": file_version(path.read_text())}
    assert csrf_post(c, "/nginx/edit", edit).status_code == 400
    assert csrf_post(c, "/nginx/edit", {**edit, "confirmed": "1"}).status_code == 303
    again = {**edit, "version": file_version(path.read_text()), "max_body": "5m"}
    assert csrf_post(c, "/nginx/edit", again).status_code == 303  # it was accepted before


def test_less_protection_for_the_site_of_this_ui_is_not_asked_about(make_client, dirs):
    c = make_client(
        proxy_conf_dir=str(dirs / "proxy"),
        proxy_cert_dir=str(CERTS),
        proxy_sign_in="Login=authelia http://authelia:9091",
        proxy_client_ca="Staff=/ca.pem",
    )
    c.app.state.reloader = FakeReloader()
    path = dirs / "proxy" / "appsec.example.com.conf"
    both = {
        "host": "appsec.example.com",
        "upstream": "http://127.0.0.1:8090",
        "cert": "wild",
        "access": "public",
        "sign_in": "login",
        "client_ca": "staff",
    }
    assert csrf_post(c, "/nginx", {**both, "confirmed": "1"}).status_code == 303

    def edit(**kw):
        return csrf_post(c, "/nginx/edit", {**both, "version": file_version(path.read_text()), **kw}).status_code

    assert edit(client_cert_optional="1") == 303
    assert edit() == 400  # required again
    assert edit(client_ca="") == 303
    assert edit(client_ca="", client_cert_optional="1") == 303
    assert edit(sign_in="") == 400  # the certificate is new now
    assert edit(sign_in="", confirmed="1") == 303
    assert edit(sign_in="", client_ca="") == 303


def test_a_protection_for_the_moved_site_of_this_ui_is_asked_about(make_client, dirs):
    c = make_client(
        proxy_conf_dir=str(dirs / "proxy"),
        proxy_extra_conf_dir=str(dirs / "conf.d"),
        proxy_access_dir=str(dirs / "snippets"),
        proxy_cert_dir=str(CERTS),
        proxy_cert_path="/live",
        proxy_sign_in="Login=authelia http://authelia:9091",
        proxy_client_ca="Staff=/ca.pem",
    )
    c.app.state.reloader = FakeReloader()
    assert csrf_post(c, "/nginx/files/move", {"name": "ui.conf", "version": file_version(UI_SITE)}).status_code == 303
    path = dirs / "proxy" / "appsec.example.com.conf"
    form = {
        "host": "appsec.example.com",
        "upstream": "http://127.0.0.1:8091",
        "cert": "wild",
        "access": "file:lan",
        "custom_server": "listen 443 ssl;",
        "version": file_version(path.read_text()),
        "sign_in": "login",
        "client_ca": "staff",
        "hsts": "on",
        "no_request_buffering": "1",
    }
    r = csrf_post(c, "/nginx/edit", form)
    assert r.status_code == 400 and "lock you out" in r.text and "auth_request" not in path.read_text()
    assert csrf_post(c, "/nginx/edit", {**form, "confirmed": "1"}).status_code == 303
    text = path.read_text()
    for line in (
        "auth_request /.oas-waf-control/auth;",
        "ssl_verify_client on;",
        "max-age=63072000",
        "proxy_request_buffering off;",
    ):
        assert line in text
    html = c.get("/sites").text
    assert "sign-in with Login" in html and "client certificate" in html


def test_a_moved_site_shows_buffering_and_odd_values(make_client, dirs):
    c = make_client(
        proxy_conf_dir=str(dirs / "proxy"),
        proxy_extra_conf_dir=str(dirs / "conf.d"),
        proxy_cert_dir=str(CERTS),
        proxy_cert_path="/live",
        proxy_access_dir=str(dirs / "snippets"),
    )
    c.app.state.reloader = FakeReloader()
    site = (
        UI_SITE.replace("appsec.example.com", "git.example.com")
        .replace("listen 443 ssl;", 'listen 443 ssl;\n    add_header X-Frame-Options "always" always;')
        .replace("proxy_pass ", "proxy_request_buffering off;\n        proxy_pass ")
    )
    (dirs / "conf.d" / "git.conf").write_text(site)
    html = c.get("/nginx/files/move?name=git.conf").text
    assert "no request buffering" in html and "no response buffering" not in html
    assert csrf_post(c, "/nginx/files/move", {"name": "git.conf", "version": file_version(site)}).status_code == 303
    assert "As written: always" in c.get("/nginx/edit?host=git.example.com").text
    # a null byte is refused with a message
    text = (dirs / "proxy" / "git.example.com.conf").read_text()
    h = parse_host_file(text)
    form = {
        "host": h.host,
        "upstream": h.upstream,
        "cert": h.cert,
        "access": h.access,
        "hsts": "on",
        "version": file_version(text),
        "custom_location": h.custom_location,
        "custom_server": h.custom_server + '\ninclude "/etc/nginx/snippets/a\x00b";',
    }
    assert csrf_post(c, "/nginx/edit", form).status_code == 400
    assert csrf_post(c, "/nginx/preview", form).status_code == 200


def test_http3_in_the_form(make_client, dirs):
    common = dict(
        proxy_conf_dir=str(dirs / "proxy"),
        proxy_extra_conf_dir=str(dirs / "conf.d"),
        proxy_cert_dir=str(CERTS),
        proxy_cert_path="/live",
        proxy_access_dir=str(dirs / "snippets"),
    )
    c = make_client(**common)
    assert (
        'name="http3"' not in c.get("/nginx/new").text
        and "in the README: a sign-in through" in c.get("/nginx/new").text
    )
    c = make_client(**common, proxy_http3=True)
    c.app.state.reloader = FakeReloader()
    assert 'name="http3"' in c.get("/nginx/new").text
    site = UI_SITE.replace("appsec.example.com", "git.example.com").replace(
        "listen 443 ssl;", "listen 443 ssl;\n    listen 443 quic;"
    )
    (dirs / "conf.d" / "git.conf").write_text(site)
    assert csrf_post(c, "/nginx/files/move", {"name": "git.conf", "version": file_version(site)}).status_code == 303
    html = c.get("/nginx/edit?host=git.example.com").text
    assert "As written: On</option>" in html
    path = dirs / "proxy" / "git.example.com.conf"

    def save(**options):
        h = parse_host_file(path.read_text())
        return csrf_post(
            c,
            "/nginx/edit",
            {
                "host": h.host,
                "upstream": h.upstream,
                "cert": h.cert,
                "access": h.access,
                "custom_server": h.custom_server,
                "custom_location": h.custom_location,
                "version": file_version(path.read_text()),
                **options,
            },
        )

    assert save(http3="off").status_code == 303 and "quic" not in path.read_text()
    assert save(http3="on").status_code == 303 and "listen 443 quic;" in path.read_text()
    assert "HTTP/3" in c.get("/sites").text
    assert save(http3="x").status_code == 400


def test_admin_allow_override_never_reaches_the_lists_that_follow_the_admin_list(c, dirs):
    from dataclasses import replace

    path = dirs / "snippets" / "lan.conf"
    assert csrf_post(c, "/nginx/access/edit", data(dirs, "lan", [], follow="1")).status_code == 303
    before = path.read_text()
    c.app.state.settings = replace(c.app.state.settings, admin_allow_override=("0.0.0.0/0",))
    asyncio.run(sync_followers(c.app))  # as the loop does
    assert path.read_text() == before and "0.0.0.0/0" not in before
    assert "go on with the stored list" in c.get("/nginx/access").text
    assert "keep following the" in c.get("/settings/devices").text


def test_multi_access_lists_on_site_and_delete_guard(c, dirs):
    form = {
        "host": "app.example.com",
        "upstream": "http://127.0.0.1:3000",
        "cert": "wild",
        "access": ["file:lan", "file:spare"],
    }
    r = csrf_post(c, "/nginx", form)
    assert r.status_code == 303
    site_path = dirs / "proxy" / "app.example.com.conf"
    text = site_path.read_text(encoding="utf-8")
    assert "allow 192.0.2.0/24;" in text and "allow 198.51.100.1;" in text and text.count("deny all;") == 1
    saved = parse_host_file(text)
    assert saved is not None and saved.access == "file:lan" and saved.extra_access == ["file:spare"]

    # Sites table shows both labels; edit form checks both boxes
    assert "lan, spare" in c.get("/sites").text
    edit_html = c.get("/nginx/edit?host=app.example.com").text
    assert 'value="file:lan" checked' in edit_html and 'value="file:spare" checked' in edit_html

    # Access lists page lists app.example.com as using both lists
    access_html = c.get("/nginx/access").text
    spare_row = re.search(r'data-list="spare">(.*?)</tr>', access_html, re.S).group(1)
    assert "<code>app.example.com</code>" in spare_row

    # Deleting spare aborts with a clear message naming app.example.com
    spare_text = (dirs / "snippets" / "spare.conf").read_bytes().decode("utf-8")
    r_del = csrf_post(c, "/nginx/access/delete", {"name": "spare", "version": file_version(spare_text)})
    assert r_del.status_code == 400 and "still used by app.example.com" in r_del.text
    assert "remove it there first" in r_del.text and (dirs / "snippets" / "spare.conf").exists()

    # Editing spare updates app.example.com.conf automatically
    r_edit = csrf_post(
        c,
        "/nginx/access/edit",
        {
            **data(dirs, "spare", [("allow", "198.51.100.1", ""), ("allow", "198.51.100.77", "monitor")]),
            "version": file_version(spare_text),
        },
    )
    assert r_edit.status_code == 303
    assert "allow 198.51.100.77; # monitor" in site_path.read_text(encoding="utf-8")

    # Removing spare from app.example.com restores single include and allows deleting spare
    r_site = csrf_post(
        c,
        "/nginx/edit",
        {**form, "access": ["file:lan"], "version": file_version(site_path.read_bytes().decode("utf-8"))},
    )
    assert r_site.status_code == 303
    assert "include /etc/nginx/snippets/lan.conf;" in site_path.read_text(encoding="utf-8")
    spare_text = (dirs / "snippets" / "spare.conf").read_bytes().decode("utf-8")
    assert (
        csrf_post(c, "/nginx/access/delete", {"name": "spare", "version": file_version(spare_text)}).status_code == 303
    )
    assert not (dirs / "snippets" / "spare.conf").exists()


def test_multi_access_lists_validation_and_proxy_access_alias(make_client, dirs):
    (dirs / "conf.d" / "ui.conf").unlink()
    c = make_client(
        proxy_conf_dir=str(dirs / "proxy"),
        proxy_extra_conf_dir=str(dirs / "conf.d"),
        proxy_access_dir=str(dirs / "snippets"),
        proxy_access="LAN only=/etc/nginx/snippets/lan.conf; External=/etc/nginx/other.conf",
        proxy_cert_dir=str(CERTS),
        proxy_cert_path="/live",
    )
    c.app.state.reloader = FakeReloader()
    base = {"host": "app.example.com", "upstream": "http://127.0.0.1:3000", "cert": "wild"}

    # empty access or mixing with Public / non-combinable external snippet is refused
    assert csrf_post(c, "/nginx", base).status_code == 400
    r_pub = csrf_post(c, "/nginx", {**base, "access": ["lan-only", "public"]})
    assert r_pub.status_code == 400 and "Public cannot be combined" in r_pub.text
    r_ext = csrf_post(c, "/nginx", {**base, "access": ["external", "file:spare"]})
    assert r_ext.status_code == 400 and "cannot be combined" in r_ext.text

    # OAS_CONTROL_PROXY_ACCESS pointing into OAS_CONTROL_PROXY_ACCESS_DIR (lan-only) IS combinable, blocks delete, and syncs on edit
    assert csrf_post(c, "/nginx", {**base, "access": ["lan-only", "file:spare"]}).status_code == 303
    assert "LAN only, spare" in c.get("/sites").text
    lan_text = (dirs / "snippets" / "lan.conf").read_bytes().decode("utf-8")
    r_del_alias = csrf_post(c, "/nginx/access/delete", {"name": "lan", "version": file_version(lan_text)})
    assert r_del_alias.status_code == 400 and "still used by app.example.com" in r_del_alias.text
    assert (
        csrf_post(
            c,
            "/nginx/access/edit",
            {
                **data(dirs, "lan", [*OFFICE, ("allow", "203.0.113.5", "extra")]),
                "version": file_version(lan_text),
            },
        ).status_code
        == 303
    )
    assert "allow 203.0.113.5; # extra" in (dirs / "proxy" / "app.example.com.conf").read_text(encoding="utf-8")

    # UI host with multiple lists refuses removing the list that allows client IP
    c_sign = make_client(
        proxy_conf_dir=str(dirs / "proxy"),
        proxy_extra_conf_dir=str(dirs / "conf.d"),
        proxy_access_dir=str(dirs / "snippets"),
        proxy_access="LAN only=/etc/nginx/snippets/lan.conf; External=/etc/nginx/other.conf",
        proxy_cert_dir=str(CERTS),
        proxy_cert_path="/live",
        proxy_sign_in="Login=authelia http://authelia:9091",
    )
    c_sign.app.state.reloader = FakeReloader()
    ui_form = {
        "host": "appsec.example.com",
        "upstream": "http://127.0.0.1:8090",
        "cert": "wild",
        "access": ["lan-only", "file:spare"],
    }
    assert csrf_post(c_sign, "/nginx", ui_form).status_code == 303
    ui_path = dirs / "proxy" / "appsec.example.com.conf"
    r_lock = csrf_post(
        c_sign,
        "/nginx/edit",
        {**ui_form, "access": ["file:spare"], "version": file_version(ui_path.read_bytes().decode("utf-8"))},
    )
    assert r_lock.status_code == 400 and "lock you out" in r_lock.text

    # LockoutRisk confirmation resubmits a multi-list selection intact
    risk_form = {**ui_form, "sign_in": "login", "version": file_version(ui_path.read_bytes().decode("utf-8"))}
    r_risk = csrf_post(c_sign, "/nginx/edit", risk_form)
    assert r_risk.status_code == 400 and 'name="confirmed"' in r_risk.text
    assert 'value="lan-only" checked' in r_risk.text and 'value="file:spare" checked' in r_risk.text
    assert csrf_post(c_sign, "/nginx/edit", {**risk_form, "confirmed": "1"}).status_code == 303
    saved_ui = parse_host_file(ui_path.read_text(encoding="utf-8"))
    assert saved_ui is not None and saved_ui.accesses == ["lan-only", "file:spare"] and saved_ui.sign_in == "login"


def test_editing_a_blocklist_keeps_the_rules_after_it(c, dirs):
    path = dirs / "snippets" / "block.conf"
    path.write_text("deny 203.0.113.9; # scanner\n")
    assert '<option value="allow" selected>' in c.get("/nginx/access/edit?name=block").text.split('name="default"')[1]
    rows = [("deny", "203.0.113.9", "scanner, May")]
    assert csrf_post(c, "/nginx/access/edit", data(dirs, "block", rows, "allow", description="")).status_code == 303
    assert path.read_text() == "deny 203.0.113.9; # scanner, May\n"


def test_satisfy_any_with_a_list_that_lets_everyone_in_is_refused(make_client, dirs):
    c = make_client(
        proxy_conf_dir=str(dirs / "proxy"),
        proxy_access_dir=str(dirs / "snippets"),
        proxy_cert_dir=str(CERTS),
        proxy_cert_path="/live",
        proxy_sign_in="Login=authelia http://authelia:9091",
    )
    c.app.state.reloader = FakeReloader()
    block = dirs / "snippets" / "block.conf"
    block.write_text("deny 203.0.113.9;\nallow all;\n")  # as versions before 0.19.1 wrote it
    form = {
        "host": "app.example.com",
        "upstream": "http://127.0.0.1:3000",
        "cert": "wild",
        "access": ["file:block"],
        "sign_in": "login",
        "custom_location": "satisfy any;",
    }
    r = csrf_post(c, "/nginx", form)
    assert r.status_code == 400 and "nobody would have to sign in" in r.text and "save it" in r.text
    assert csrf_post(c, "/nginx", {**form, "custom_location": ""}).status_code == 303
    block.write_text("deny 203.0.113.9;\n")
    assert csrf_post(c, "/nginx", {**form, "host": "two.example.com"}).status_code == 303
    combined = {**form, "host": "three.example.com", "access": ["file:block", "file:block2"]}
    (dirs / "snippets" / "block2.conf").write_text("deny 203.0.113.10;\n")
    assert csrf_post(c, "/nginx", combined).status_code == 303
    assert "allow all;" not in (dirs / "proxy" / "three.example.com.conf").read_text()
    (dirs / "snippets" / "empty.conf").write_text("allow all;\n")  # saving it again would not help
    r = csrf_post(c, "/nginx", {**form, "host": "four.example.com", "access": ["file:empty"]})
    assert r.status_code == 400 and "nobody would have to sign in" in r.text and "save it" not in r.text


class SlowCheck(FakeReloader):
    """Holds the first change until `go`, so that a second one has to wait for it."""

    def __init__(self):
        super().__init__()
        self.inside, self.go = threading.Event(), threading.Event()

    async def check(self, files, changes, names=()):
        if not self.inside.is_set():
            self.inside.set()
            await asyncio.to_thread(self.go.wait, 5)
        return await super().check(files, changes, names)


def test_a_site_saved_while_its_list_changes_gets_the_new_rules(c, dirs):
    """The site waits for the change of the list, and is written with the rules as they are then."""

    reloader = c.app.state.reloader = SlowCheck()
    (dirs / "snippets" / "vpn.conf").write_text("allow 198.51.100.0/24;\nallow 203.0.113.66;\ndeny all;\n")
    site = {
        "host": "app.example.com",
        "upstream": "http://127.0.0.1:3000",
        "cert": "wild",
        "access": ["file:lan", "file:vpn"],
    }
    edit = data(dirs, "vpn", [("allow", "198.51.100.0/24", "")])
    with ThreadPoolExecutor() as pool:
        first = pool.submit(csrf_post, c, "/nginx/access/edit", edit)
        assert reloader.inside.wait(5)
        second = pool.submit(csrf_post, c, "/nginx", site)
        time.sleep(0.5)  # until it waits for the lock
        reloader.go.set()
        assert first.result(10).status_code == 303 and second.result(10).status_code == 303
    text = (dirs / "proxy" / "app.example.com.conf").read_text()
    assert "allow 198.51.100.0/24;" in text and "203.0.113.66" not in text


def test_the_form_shows_a_renamed_choice(make_client, dirs):
    kw = dict(
        proxy_conf_dir=str(dirs / "proxy"),
        proxy_access_dir=str(dirs / "snippets"),
        proxy_cert_dir=str(CERTS),
        proxy_cert_path="/live",
    )
    c = make_client(**kw, proxy_access="LAN=/etc/nginx/snippets/lan.conf")
    c.app.state.reloader = FakeReloader()
    site = {
        "host": "app.example.com",
        "upstream": "http://127.0.0.1:3000",
        "cert": "wild",
        "access": ["lan", "file:spare"],
    }
    assert csrf_post(c, "/nginx", site).status_code == 303
    c = make_client(**kw, proxy_access="Office=/etc/nginx/snippets/lan.conf")
    html = c.get("/nginx/edit?host=app.example.com").text
    assert 'value="office" checked' in html and 'value="file:spare" checked' in html and 'value="lan"' not in html
    assert "Office, spare" in c.get("/sites").text


def test_a_site_saved_while_its_list_opens_is_checked_again(make_client, dirs):
    c = make_client(
        proxy_conf_dir=str(dirs / "proxy"),
        proxy_access_dir=str(dirs / "snippets"),
        proxy_cert_dir=str(CERTS),
        proxy_cert_path="/live",
        proxy_sign_in="Login=authelia http://authelia:9091",
    )
    reloader = c.app.state.reloader = SlowCheck()
    block = dirs / "snippets" / "block.conf"
    block.write_text("deny 203.0.113.9;\n")
    site = {
        "host": "app.example.com",
        "upstream": "http://127.0.0.1:3000",
        "cert": "wild",
        "access": ["file:block"],
        "sign_in": "login",
        "custom_location": "satisfy any;",
    }
    with ThreadPoolExecutor() as pool:
        first = pool.submit(csrf_post, c, "/nginx/access/edit", data(dirs, "block", [], "allow"))
        assert reloader.inside.wait(5)
        second = pool.submit(csrf_post, c, "/nginx", site)
        time.sleep(0.5)  # until it waits for the lock
        reloader.go.set()
        assert first.result(10).status_code == 303 and block.read_text().endswith("allow all;\n")
        r = second.result(10)
    assert r.status_code == 400 and "nobody would have to sign in" in r.text
    assert not (dirs / "proxy" / "app.example.com.conf").exists()
