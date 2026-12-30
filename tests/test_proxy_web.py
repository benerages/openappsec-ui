import re
from html import unescape as html_unescape
from pathlib import Path

import pytest

from conftest import csrf_post
from oas_waf_control.proxy_hosts import file_version, parse_host_file
from support import ChecksPass, FakeReloader, pending_from_0_10

CERTS = Path(__file__).parent / "fixtures" / "certs"


@pytest.fixture
def conf(tmp_path):
    d = tmp_path / "proxy"
    d.mkdir()
    return d


@pytest.fixture
def pclient(make_client, conf):
    c = make_client(proxy_conf_dir=str(conf), proxy_cert_dir=str(CERTS), proxy_cert_path="/etc/nginx/certs/live")
    c.app.state.reloader = FakeReloader()
    return c


def form(**kw):
    data = {
        "host": "app.example.com",
        "upstream": "http://192.0.2.1:3000",
        "cert": "wild",
        "access": "private",
        "redirect_http": "1",
        "websockets": "1",
        "max_body": "",
    }
    data.update(kw)
    return data


def version(conf, host="app.example.com"):
    return file_version((conf / f"{host}.conf").read_text())


def test_tab_and_setup_note_when_off(client):
    html = client.get("/nginx").text
    assert 'href="/sites"' in html and "OAS_CONTROL_PROXY_CONF_DIR" in html


def test_create_writes_and_reloads(pclient, conf):
    r = csrf_post(pclient, "/nginx", form())
    assert r.status_code == 303 and r.headers["location"].startswith("/sites?done=")
    assert pclient.app.state.reloader.calls == 1
    h = parse_host_file((conf / "app.example.com.conf").read_text())
    assert h.upstream == "http://192.0.2.1:3000" and h.access == "private"
    html = pclient.get(r.headers["location"]).text
    assert "app.example.com" in html and "http://192.0.2.1:3000" in html and "Private networks" in html


def test_create_invalid_shows_errors_and_writes_nothing(pclient, conf):
    r = csrf_post(pclient, "/nginx", form(upstream="http://x:1; deny all"))
    assert r.status_code == 400 and "Address of the app:" in r.text
    assert list(conf.iterdir()) == [] and pclient.app.state.reloader.calls == 0
    assert 'value="app.example.com"' in r.text  # input kept


def test_create_refuses_existing_host(pclient, conf):
    csrf_post(pclient, "/nginx", form())
    r = csrf_post(pclient, "/nginx", form(upstream="http://192.0.2.1:9"))
    assert r.status_code == 400 and "already" in r.text
    (conf / "hand.example.com.conf").write_text("server {}\n")
    r = csrf_post(pclient, "/nginx", form(host="hand.example.com"))
    assert r.status_code == 400 and "not written by oas-waf-control" in r.text


def test_failed_nginx_test_is_shown_and_rolled_back(pclient, conf):
    pclient.app.state.reloader = FakeReloader(False, 'nginx: [emerg] host not found in upstream "x"')
    r = csrf_post(pclient, "/nginx", form())
    assert r.status_code == 502
    assert "host not found in upstream" in html_unescape(r.text)
    # the fake refuses the reload of the previous files too
    assert "has not confirmed" in r.text and "nginx runs the previous" not in r.text
    assert not (conf / "app.example.com.conf").exists()


class RefusesOnce(FakeReloader):
    """Refuses the change and confirms the reload of the previous files."""

    async def reload(self, names=()):
        await super().reload(names)
        return self.calls > 1, "nginx: [emerg] broken"


@pytest.mark.parametrize("path", ["/nginx/edit", "/nginx/delete"])
@pytest.mark.parametrize("confirmed", [True, False])
def test_a_refused_change_says_whether_nginx_confirmed_the_previous_files(pclient, conf, path, confirmed):
    csrf_post(pclient, "/nginx", form())
    pclient.app.state.reloader = RefusesOnce() if confirmed else FakeReloader(False, "nginx: [emerg] broken")
    r = csrf_post(pclient, path, form(access="public", version=version(conf), confirmed="1"))
    error = re.search(r'role="alert">(.*?)</div>', r.text, re.S).group(1)
    assert r.status_code == 502 and "was not applied" in error
    assert ("nginx runs the previous" in error) is confirmed
    assert ("has not confirmed" in error) is not confirmed


def test_form_says_that_upstream_certificates_are_not_verified(pclient):
    assert "does not check the certificate" in pclient.get("/nginx/new").text


def test_edit_and_delete(pclient, conf):
    csrf_post(pclient, "/nginx", form())
    html = pclient.get("/nginx/edit?host=app.example.com").text
    assert 'value="http://192.0.2.1:3000"' in html and "readonly" in html
    r = csrf_post(pclient, "/nginx/edit", form(upstream="http://192.0.2.1:4000", websockets="", version=version(conf)))
    assert r.status_code == 303
    h = parse_host_file((conf / "app.example.com.conf").read_text())
    assert h.upstream == "http://192.0.2.1:4000" and h.websockets is False
    r = csrf_post(pclient, "/nginx/delete", {"host": "app.example.com", "version": version(conf), "confirmed": "1"})
    assert r.status_code == 303 and not (conf / "app.example.com.conf").exists()


def test_edit_unknown_host(pclient):
    assert pclient.get("/nginx/edit?host=nope.example.com").status_code == 404
    r = csrf_post(pclient, "/nginx/edit", form(host="nope.example.com"))
    assert r.status_code == 404


def test_preview(pclient):
    r = csrf_post(pclient, "/nginx/preview", form(max_body="20m"))
    text = html_unescape(r.text)
    assert "server_name app.example.com;" in text and "client_max_body_size 20m;" in text
    r = csrf_post(pclient, "/nginx/preview", form(host="bad host"))
    assert "Host name:" in r.text and "server_name" not in r.text


def test_form_lists_certificates_with_names_and_access(pclient):
    html = pclient.get("/nginx/new").text
    assert re.search(r'<option value="wild"[^>]*data-names="example.com \*.example.com"', html)
    assert ">Private networks</option>" in html or "Private networks" in html
    assert 'name="redirect_http" value="1" checked' in html


def test_watcher_not_running_message(pclient, conf):
    from oas_waf_control.proxy_hosts import Reloader

    pclient.app.state.reloader = Reloader(str(conf), timeout=0.2, interval=0.05)
    r = csrf_post(pclient, "/nginx", form())
    assert r.status_code == 502 and "reload watcher" in r.text
    assert not (conf / "app.example.com.conf").exists()


def test_warnings_after_a_successful_apply_are_shown(pclient):
    pclient.app.state.reloader = FakeReloader(True, 'nginx: [warn] "ssl_stapling" ignored, no OCSP responder URL\nok')
    r = csrf_post(pclient, "/nginx", form())
    assert (
        r.status_code == 200
        and "ssl_stapling" in html_unescape(r.text)
        and "Added; nginx tested and loaded the configuration" in r.text
    )


def test_stale_edit_and_delete_are_refused(pclient, conf):
    csrf_post(pclient, "/nginx", form())
    opened = version(conf)
    assert f'name="version" value="{opened}"' in pclient.get("/nginx/edit?host=app.example.com").text
    assert f'name="version" value="{opened}"' in pclient.get("/nginx").text
    csrf_post(pclient, "/nginx/edit", form(access="public", version=opened))  # another operator
    now = (conf / "app.example.com.conf").read_text()
    for stale in (opened, ""):
        r = csrf_post(pclient, "/nginx/edit", form(upstream="http://192.0.2.1:9", version=stale))
        assert r.status_code == 409 and "changed since" in r.text
        assert "http://192.0.2.1:9" in r.text  # the input is kept
        r = csrf_post(pclient, "/nginx/delete", {"host": "app.example.com", "version": stale, "confirmed": "1"})
        assert r.status_code == 409 and "changed since" in r.text
    assert (conf / "app.example.com.conf").read_text() == now


def test_picked_certificate_stays_picked_after_an_error(pclient):
    r = csrf_post(pclient, "/nginx", form(upstream="nope", cert="other", cert_picked="1"))
    assert r.status_code == 400 and 'data-picked="1"' in r.text and 'name="cert_picked" value="1"' in r.text
    r = csrf_post(pclient, "/nginx", form(upstream="nope", cert="wild", cert_picked=""))
    assert 'data-picked="1"' not in r.text and 'name="cert_picked" value=""' in r.text


def test_recreated_host_is_another_version(pclient, conf):
    """Deleted and created again with the same values: an old page must not apply to the new one."""
    csrf_post(pclient, "/nginx", form())
    opened = version(conf)
    csrf_post(pclient, "/nginx/delete", {"host": "app.example.com", "version": opened, "confirmed": "1"})
    assert csrf_post(pclient, "/nginx", form()).status_code == 303
    assert version(conf) != opened
    assert (
        csrf_post(
            pclient, "/nginx/delete", {"host": "app.example.com", "version": opened, "confirmed": "1"}
        ).status_code
        == 409
    )


def leave_unfinished(conf, files):
    (conf / "app.example.com.conf").write_text("half done")
    pending_from_0_10(files, "app.example.com", None, "half done", False)


def test_unconfirmed_undo_is_shown(pclient, conf):
    assert "has not confirmed" not in pclient.get("/nginx").text
    leave_unfinished(conf, pclient.app.state.proxy_files)
    assert "has not confirmed" in pclient.get("/nginx").text


def test_unfinished_change_is_settled_in_the_background(pclient, conf, monkeypatch):
    import asyncio

    from oas_waf_control.web import app as app_module

    files = pclient.app.state.proxy_files
    leave_unfinished(conf, files)
    answers = [(None, "no answer"), OSError("disk full"), (True, "ok")]

    class Reloader(ChecksPass):
        async def reload(self, names=()):
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer

    pclient.app.state.reloader = Reloader()

    async def main():
        task = asyncio.create_task(app_module._settle_loop(pclient.app))
        while answers or files.unsettled():
            await asyncio.sleep(0.01)
        task.cancel()

    monkeypatch.setattr(app_module, "SETTLE_INTERVAL_SECONDS", 0.01)
    asyncio.run(asyncio.wait_for(main(), 5))
    assert not (conf / "app.example.com.conf").exists()


def test_unconfirmed_undo_stays_visible_while_it_is_tried_again(pclient, conf):
    """During a retry the lock is held; a change waiting for its first answer is not reported."""
    import asyncio

    from oas_waf_control.proxy_hosts import apply_change, render, settle

    files, seen = pclient.app.state.proxy_files, []

    class Looks(ChecksPass):
        async def reload(self, names=()):
            seen.append("has not confirmed" in (await asyncio.to_thread(pclient.get, "/nginx")).text)
            return len(seen) > 1, ""

    async def retry():
        async with files.lock:
            await settle(files, Looks())

    leave_unfinished(conf, files)
    asyncio.run(retry())
    assert seen == [True]
    files.finish()
    (conf / "app.example.com.conf").unlink(missing_ok=True)
    seen.clear()
    from oas_waf_control.proxy_hosts import ProxyHost

    h = ProxyHost("app.example.com", "http://192.0.2.1:3000", "wild", "private")
    asyncio.run(apply_change(files, Looks(), h.host, render(h, pclient.app.state.settings), new=True))
    assert seen == [False, True]  # waiting for the first answer; refused and being undone


# --- existing / manual nginx configs & reload button ---------------------------------------------
MANUAL_VHOST = """\
server {
    listen 443 ssl;
    server_name git.example.com;
    ssl_certificate /etc/nginx/certs/live/wild/fullchain.pem;
    location / {
        include /etc/nginx/snippets/lan-only.conf;
        proxy_pass http://127.0.0.1:3003;
        client_max_body_size 512m;
    }
}
"""

UI_VHOST = """\
server {
    listen 443 ssl;
    server_name appsec.example.com;
    location / {
        proxy_pass http://127.0.0.1:8090;
    }
}
"""


@pytest.fixture
def extra_conf(tmp_path):
    d = tmp_path / "conf.d"
    d.mkdir()
    return d


@pytest.fixture
def mclient(make_client, conf, extra_conf):
    c = make_client(
        proxy_conf_dir=str(conf),
        proxy_extra_conf_dir=str(extra_conf),
        proxy_cert_dir=str(CERTS),
        proxy_cert_path="/etc/nginx/certs/live",
        proxy_access="LAN only=/etc/nginx/snippets/lan-only.conf",
    )
    c.app.state.reloader = FakeReloader()
    return c


def test_list_shows_existing_manual_configs_and_marks_ui_host(mclient, extra_conf):
    (extra_conf / "git.example.com.conf").write_text(MANUAL_VHOST, newline="\n")
    (extra_conf / "ui.conf").write_text(UI_VHOST, newline="\n")
    (extra_conf / "00-default.conf").write_text(
        "server {\n    listen 80 default_server;\n    server_name _;\n    return 444;\n}\n", newline="\n"
    )
    html = mclient.get("/nginx").text
    assert 'data-manual="git.example.com.conf"' in html
    assert "git.example.com.conf" in html and "http://127.0.0.1:3003" in html
    assert "LAN only" in html and "max. body 512m" in html
    assert "ui.conf" in html and "this interface" in html
    assert "00-default.conf" in html.split('id="other-files"')[1] and "Keep it" in html
    assert 'action="/nginx/reload"' in html


def test_manual_edit_validates_saves_and_rolls_back(mclient, extra_conf):
    target = extra_conf / "git.example.com.conf"
    target.write_text(MANUAL_VHOST, newline="\n")
    ver = file_version(MANUAL_VHOST)

    form_html = mclient.get("/nginx/files/edit?name=git.example.com.conf").text
    assert "proxy_pass http://127.0.0.1:3003;" in html_unescape(form_html)
    assert f'name="version" value="{ver}"' in form_html
    # Leading newline emitted right after <textarea ...> so HTML parsing preserves leading blank lines
    assert re.search(r'<textarea[^>]*name="content"[^>]*>\nserver \{', form_html)

    # Syntax check rejects unclosed brace before touching disk or reloading
    bad = csrf_post(
        mclient,
        "/nginx/files/edit",
        {
            "name": "git.example.com.conf",
            "version": ver,
            "content": "server {\n    server_name git.example.com;\n",
        },
    )
    assert bad.status_code == 400 and "Unclosed" in bad.text
    assert mclient.app.state.reloader.calls == 0
    assert target.read_text() == MANUAL_VHOST

    # Failed nginx -t shows nginx output, rolls back file, and keeps edited text
    mclient.app.state.reloader = RefusesOnce()
    edited = MANUAL_VHOST.replace("3003", "3099")
    fail = csrf_post(
        mclient,
        "/nginx/files/edit",
        {
            "name": "git.example.com.conf",
            "version": ver,
            "content": edited,
        },
    )
    assert fail.status_code == 502 and "broken" in fail.text
    assert "3099" in fail.text
    assert target.read_text() == MANUAL_VHOST

    # Successful edit saves LF-normalized content and redirects
    mclient.app.state.reloader = FakeReloader()
    ok = csrf_post(
        mclient,
        "/nginx/files/edit",
        {
            "name": "git.example.com.conf",
            "version": ver,
            "content": edited.replace("\n", "\r\n"),
        },
    )
    assert ok.status_code == 303 and ok.headers["location"] == "/sites?done=saved&host=git.example.com.conf"
    assert target.read_bytes() == edited.encode("utf-8")

    # Stale version returns 409 without overwriting
    stale = csrf_post(
        mclient,
        "/nginx/files/edit",
        {
            "name": "git.example.com.conf",
            "version": ver,
            "content": MANUAL_VHOST,
        },
    )
    assert stale.status_code == 409 and "changed since" in stale.text
    assert "3099" in target.read_text()


def test_manual_protects_ui_host_regex_and_default_server(mclient, extra_conf):
    git_file = extra_conf / "git.example.com.conf"
    ui_file = extra_conf / "ui.conf"
    rx_ui_file = extra_conf / "ui-regex.conf"
    default_file = extra_conf / "00-default.conf"
    rx_ui_text = "server {\n    listen 443 ssl;\n    server_name ~^appsec\\.example\\.com$;\n}\n"
    default_text = "server {\n    listen 80 default_server;\n    server_name _;\n    return 444;\n}\n"
    git_file.write_text(MANUAL_VHOST, newline="\n")
    ui_file.write_text(UI_VHOST, newline="\n")
    rx_ui_file.write_text(rx_ui_text, newline="\n")
    default_file.write_text(default_text, newline="\n")

    # Removing the file serving this UI (exact or regex) or default_server is refused
    r_ui = csrf_post(
        mclient,
        "/nginx/files/delete",
        {
            "name": "ui.conf",
            "version": file_version(UI_VHOST),
        },
    )
    assert r_ui.status_code == 400 and "serves this UI" in r_ui.text and ui_file.exists()

    r_rx = csrf_post(
        mclient,
        "/nginx/files/delete",
        {
            "name": "ui-regex.conf",
            "version": file_version(rx_ui_text),
        },
    )
    assert r_rx.status_code == 400 and "serves this UI" in r_rx.text and rx_ui_file.exists()

    r_def = csrf_post(
        mclient,
        "/nginx/files/delete",
        {
            "name": "00-default.conf",
            "version": file_version(default_text),
        },
    )
    assert r_def.status_code == 400 and "default_server" in r_def.text and default_file.exists()

    # Editing the UI's config to drop the UI host is refused (prevents self-lockout)
    r_drop = csrf_post(
        mclient,
        "/nginx/files/edit",
        {
            "name": "ui.conf",
            "version": file_version(UI_VHOST),
            "content": UI_VHOST.replace("appsec.example.com", "other.example.com"),
        },
    )
    assert r_drop.status_code == 400 and "no longer matches appsec.example.com" in r_drop.text
    assert ui_file.read_text() == UI_VHOST

    # Removing another manual config works and reloads nginx
    r_git = csrf_post(
        mclient,
        "/nginx/files/delete",
        {
            "name": "git.example.com.conf",
            "version": file_version(MANUAL_VHOST),
            "confirmed": "1",
        },
    )
    assert r_git.status_code == 303 and not git_file.exists()


def test_manual_non_utf8_file_is_view_only_and_never_500s(mclient, extra_conf):
    raw = (
        b"# latin1 \xff\n"
        b"server {\n"
        b"    server_name raw.example.com;\n"
        b"    ssl_certificate /etc/nginx/certs/\xff/fullchain.pem;\n"
        b"    location / {\n"
        b"        proxy_pass http://127.0.0.1/\xff;\n"
        b"    }\n"
        b"}\n"
    )
    (extra_conf / "raw.example.com.conf").write_bytes(raw)
    listing = mclient.get("/nginx")
    assert listing.status_code == 200 and "raw.example.com.conf" in listing.text
    r = mclient.get("/nginx/files/edit?name=raw.example.com.conf")
    assert r.status_code == 200 and "not valid UTF-8" in r.text and "<textarea" not in r.text
    post = csrf_post(
        mclient,
        "/nginx/files/edit",
        {
            "name": "raw.example.com.conf",
            "version": "x",
            "content": "server {}\n",
        },
    )
    assert post.status_code == 400 and (extra_conf / "raw.example.com.conf").read_bytes() == raw


def test_manual_reload_button(mclient):
    r = csrf_post(mclient, "/nginx/reload", {})
    assert r.status_code == 303 and r.headers["location"] == "/sites?done=reloaded"
    assert mclient.app.state.reloader.calls == 1
    assert "nginx tested and reloaded" in mclient.get(r.headers["location"]).text

    mclient.app.state.reloader = FakeReloader(False, "nginx: [emerg] bad config")
    r_fail = csrf_post(mclient, "/nginx/reload", {})
    assert r_fail.status_code == 502 and "bad config" in r_fail.text


def test_manual_rejects_path_traversal_and_invalid_pending_banner(mclient, extra_conf):
    assert mclient.get("/nginx/files/edit?name=../etc/passwd").status_code == 404
    assert mclient.get("/nginx/files/edit?name=nope.conf").status_code == 404

    # Invalid pending record banner shows on /nginx
    files = mclient.app.state.proxy_files
    (Path(files.pending).parent / "proxy-pending.invalid-abc123.json").write_text("{}")
    assert "proxy-pending.invalid*.json" in mclient.get("/nginx").text


def test_create_preview_and_edit_with_advanced_custom_config(pclient, conf):
    loc_cfg = "proxy_read_timeout 300s;\nproxy_buffering off;"
    srv_cfg = "location /ws/ {\n    proxy_pass http://192.0.2.1:3001;\n}"

    # New form has the own lines folded in
    new_html = pclient.get("/nginx/new").text
    assert '<details class="set-row" data-group="own">' in new_html
    assert 'name="custom_location"' in new_html and 'name="custom_server"' in new_html

    # Preview includes custom directives and catches unbalanced braces
    prev = csrf_post(pclient, "/nginx/preview", form(custom_location=loc_cfg, custom_server=srv_cfg))
    assert prev.status_code == 200
    assert "proxy_read_timeout 300s;" in prev.text and "location /ws/ {" in prev.text
    bad_prev = csrf_post(pclient, "/nginx/preview", form(custom_location="}\n"))
    assert bad_prev.status_code == 200 and "Unmatched" in html_unescape(bad_prev.text)

    # Create host with custom directives
    r = csrf_post(pclient, "/nginx", form(custom_location=loc_cfg, custom_server=srv_cfg))
    assert r.status_code == 303
    written = (conf / "app.example.com.conf").read_text()
    assert "proxy_read_timeout 300s;" in written and "location /ws/ {" in written
    list_html = pclient.get("/nginx").text
    assert "custom location" in list_html and "custom server (own access rules)" in list_html

    # Edit form says how many own lines there are and preserves directives + access scope note
    edit_html = pclient.get("/nginx/edit?host=app.example.com").text
    assert "5 lines of your own" in edit_html
    assert "does not inherit" in edit_html
    assert "proxy_read_timeout 300s;" in edit_html and "location /ws/ {" in edit_html

    # Edit clears custom directives cleanly
    r2 = csrf_post(pclient, "/nginx/edit", form(version=version(conf), custom_location="", custom_server=""))
    assert r2.status_code == 303
    cleared = (conf / "app.example.com.conf").read_text()
    assert "proxy_read_timeout" not in cleared and "location /ws/" not in cleared
    cleared_list = pclient.get("/nginx").text
    assert "custom location" not in cleared_list and "custom server" not in cleared_list


def test_custom_template_without_advanced_vars_warns_and_refuses(make_client, conf, tmp_path):
    tpl = tmp_path / "plain.j2"
    tpl.write_text("server {\n    server_name {{ host }};\n    location / { proxy_pass {{ upstream }}; }\n}\n")
    c = make_client(proxy_conf_dir=str(conf), proxy_cert_dir=str(CERTS), proxy_template=str(tpl))
    c.app.state.reloader = FakeReloader()

    html = c.get("/nginx/new").text
    assert "OAS_CONTROL_PROXY_TEMPLATE" in html and "custom_location" in html and "custom_server" in html
    r = csrf_post(c, "/nginx", form(custom_location="proxy_buffering off;"))
    assert (
        r.status_code == 400 and "OAS_CONTROL_PROXY_TEMPLATE" in r.text and not (conf / "app.example.com.conf").exists()
    )


def test_switches_are_saved_and_shown_again(pclient):
    data = form(
        hsts="on", frame="DENY", noindex="1", upstream_host="1", no_request_buffering="1", no_response_buffering="1"
    )
    assert csrf_post(pclient, "/nginx", data).status_code == 303
    html = pclient.get("/nginx/edit?host=app.example.com").text
    for field in ("noindex", "upstream_host", "no_request_buffering", "no_response_buffering"):
        assert f'name="{field}" value="1" checked' in html, field
    assert 'value="on" selected' in html and 'value="DENY" selected' in html
    preview = csrf_post(pclient, "/nginx/preview", data).text
    assert "Strict-Transport-Security" in preview and "proxy_request_buffering off;" in preview


def test_switches_are_off_for_a_new_site(pclient):
    html = pclient.get("/nginx/new").text
    for field in ("noindex", "upstream_host", "no_request_buffering", "no_response_buffering"):
        assert f'name="{field}" value="1">' in html, field


@pytest.fixture
def sign_in_client(make_client, conf):
    c = make_client(
        proxy_conf_dir=str(conf),
        proxy_cert_dir=str(CERTS),
        proxy_cert_path="/etc/nginx/certs/live",
        proxy_sign_in="My login=authelia http://authelia:9091",
        proxy_client_ca="Staff=/etc/nginx/ca.pem",
    )
    c.app.state.reloader = FakeReloader()
    return c


def test_sign_in_and_client_certificate_in_the_form(sign_in_client, pclient, conf):
    c = sign_in_client
    html = c.get("/nginx/new").text
    assert "My login" in html and "From Staff" in html
    data = form(sign_in="my-login", client_ca="staff", client_cert_optional="1")
    assert "auth_request" in csrf_post(c, "/nginx/preview", data).text
    assert csrf_post(c, "/nginx", data).status_code == 303
    html = c.get("/nginx/edit?host=app.example.com").text
    assert 'value="my-login" selected' in html and 'value="staff" selected' in html
    assert 'name="client_cert_optional" value="1" checked' in html
    html = c.get("/sites").text
    assert "sign-in with My login" in html and "client certificate (optional)" in html


def test_a_sign_in_that_is_gone_is_kept_until_the_user_decides(sign_in_client, make_client, conf):
    assert csrf_post(sign_in_client, "/nginx", form(sign_in="my-login")).status_code == 303
    c = make_client(proxy_conf_dir=str(conf), proxy_cert_dir=str(CERTS), proxy_cert_path="/etc/nginx/certs/live")
    c.app.state.reloader = FakeReloader()
    assert "not in OAS_CONTROL_PROXY_SIGN_IN any more" in c.get("/nginx/edit?host=app.example.com").text
    r = csrf_post(c, "/nginx/edit", form(sign_in="my-login", version=version(conf)))
    assert r.status_code == 400 and "auth_request" in (conf / "app.example.com.conf").read_text()


def test_no_choice_without_the_setting(pclient):
    html = pclient.get("/nginx/new").text
    assert 'name="sign_in"' not in html and 'name="client_ca"' not in html


@pytest.mark.parametrize("record", ['{"host": "app.exa', "", '{"host": "x", "files": [1]}', "[]", '{"host": 1}'])
def test_a_rollback_record_cut_short_is_moved_aside(pclient, conf, record):
    """A crash of the host while a change was recorded can leave the record unreadable: it is moved
    aside and reported, and later changes work."""
    files = pclient.app.state.proxy_files
    Path(files.pending).write_text(record)
    html = pclient.get("/sites").text
    assert "could not be used" in html and "proxy-pending.invalid*.json" in html
    assert not Path(files.pending).exists()
    r = csrf_post(pclient, "/nginx", form())
    assert r.status_code == 303 and (conf / "app.example.com.conf").exists()


def test_files_are_synced_before_they_replace_the_old_ones(pclient, conf, monkeypatch):
    import os

    synced = []
    real = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: (synced.append(fd), real(fd)))
    assert csrf_post(pclient, "/nginx", form()).status_code == 303
    assert len(synced) >= 4  # the record and the host file, each with its directory


def test_a_new_site_has_hsts_unless_turned_off(pclient, conf):
    html = pclient.get("/nginx/new").text
    assert '<option value="on" selected>This site, for two years</option>' in html
    assert csrf_post(pclient, "/nginx", form(hsts="on")).status_code == 303
    assert 'Strict-Transport-Security "max-age=63072000" always;' in (conf / "app.example.com.conf").read_text()
    assert csrf_post(pclient, "/nginx", form(host="b.example.com", hsts="")).status_code == 303
    assert "Strict-Transport-Security" not in (conf / "b.example.com.conf").read_text()  # a deliberate choice


def test_a_program_error_during_a_change_is_not_shown_as_a_refusal(pclient, monkeypatch, caplog):
    """A ValueError from a bug or a broken file is an error of the UI, not a reason the user can act on."""
    from oas_waf_control.web import routes_proxy

    async def broken(*_args, **_kwargs):
        raise ValueError("Expecting value: line 1 column 1 (char 0)")

    monkeypatch.setattr(routes_proxy, "apply_change", broken)
    r = csrf_post(pclient, "/nginx", form())
    assert r.status_code == 500 and "Not saved" not in r.text and "unexpected error" in r.text
    assert "an nginx change failed" in caplog.text


def test_a_refusal_during_a_change_is_shown_as_such(pclient, monkeypatch):
    from oas_waf_control.errors import ChangeRefused
    from oas_waf_control.web import routes_proxy

    async def refused(*_args, **_kwargs):
        raise ChangeRefused("app.example.com already exists")

    monkeypatch.setattr(routes_proxy, "apply_change", refused)
    r = csrf_post(pclient, "/nginx", form())
    assert r.status_code == 400 and "Not saved: app.example.com already exists." in r.text


def test_a_reload_with_warnings_shows_only_them(pclient):
    pclient.app.state.reloader = FakeReloader(True, 'nginx: [warn] the "http2" directive\nnginx: syntax is ok')
    r = csrf_post(pclient, "/nginx/reload", {})
    assert r.status_code == 200 and "[warn] the" in r.text and "syntax is ok" not in r.text
