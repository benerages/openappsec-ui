import re
from html import unescape as html_unescape
from pathlib import Path

import pytest

from conftest import csrf_post
from openappsec_ui.proxy_hosts import REQUEST_FILE, file_version, parse_host_file

CERTS = Path(__file__).parent / "fixtures" / "certs"


class FakeReloader:
    def __init__(self, ok=True, output="nginx: the configuration file syntax is ok"):
        self.ok, self.output, self.calls = ok, output, 0

    async def reload(self, names=()):
        self.calls += 1
        return self.ok, self.output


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
    data = {"host": "app.example.com", "upstream": "http://192.0.2.1:3000", "cert": "wild", "access": "private",
            "redirect_http": "1", "websockets": "1", "max_body": ""}
    data.update(kw)
    return data


def version(conf, host="app.example.com"):
    return file_version((conf / f"{host}.conf").read_text())


def test_tab_and_setup_note_when_off(client):
    html = client.get("/proxy-hosts").text
    assert 'href="/proxy-hosts"' in html and "PROXY_CONF_DIR" in html


def test_create_writes_and_reloads(pclient, conf):
    r = csrf_post(pclient, "/proxy-hosts", form())
    assert r.status_code == 303 and r.headers["location"].startswith("/proxy-hosts?done=")
    assert pclient.app.state.reloader.calls == 1
    h = parse_host_file((conf / "app.example.com.conf").read_text())
    assert h.upstream == "http://192.0.2.1:3000" and h.access == "private"
    html = pclient.get(r.headers["location"]).text
    assert "app.example.com" in html and "http://192.0.2.1:3000" in html and "Private networks" in html


def test_create_invalid_shows_errors_and_writes_nothing(pclient, conf):
    r = csrf_post(pclient, "/proxy-hosts", form(upstream="http://x:1; deny all"))
    assert r.status_code == 400 and "Upstream:" in r.text
    assert list(conf.iterdir()) == [] and pclient.app.state.reloader.calls == 0
    assert 'value="app.example.com"' in r.text  # input kept


def test_create_refuses_existing_host(pclient, conf):
    csrf_post(pclient, "/proxy-hosts", form())
    r = csrf_post(pclient, "/proxy-hosts", form(upstream="http://192.0.2.1:9"))
    assert r.status_code == 400 and "already" in r.text
    (conf / "hand.example.com.conf").write_text("server {}\n")
    r = csrf_post(pclient, "/proxy-hosts", form(host="hand.example.com"))
    assert r.status_code == 400 and "not written by openappsec-ui" in r.text


def test_failed_nginx_test_is_shown_and_rolled_back(pclient, conf):
    pclient.app.state.reloader = FakeReloader(False, 'nginx: [emerg] host not found in upstream "x"')
    r = csrf_post(pclient, "/proxy-hosts", form())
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


@pytest.mark.parametrize("path", ["/proxy-hosts/edit", "/proxy-hosts/delete"])
@pytest.mark.parametrize("confirmed", [True, False])
def test_a_refused_change_says_whether_nginx_confirmed_the_previous_files(pclient, conf, path, confirmed):
    csrf_post(pclient, "/proxy-hosts", form())
    pclient.app.state.reloader = RefusesOnce() if confirmed else FakeReloader(False, "nginx: [emerg] broken")
    r = csrf_post(pclient, path, form(access="public", version=version(conf)))
    error = re.search(r'role="alert">(.*?)</div>', r.text, re.S).group(1)
    assert r.status_code == 502 and "was not applied" in error
    assert ("nginx runs the previous" in error) is confirmed
    assert ("has not confirmed" in error) is not confirmed


def test_form_says_that_upstream_certificates_are_not_verified(pclient):
    assert "does not check the certificate" in pclient.get("/proxy-hosts/new").text


def test_edit_and_delete(pclient, conf):
    csrf_post(pclient, "/proxy-hosts", form())
    html = pclient.get("/proxy-hosts/edit?host=app.example.com").text
    assert 'value="http://192.0.2.1:3000"' in html and "readonly" in html
    r = csrf_post(pclient, "/proxy-hosts/edit", form(upstream="http://192.0.2.1:4000", websockets="",
                                                         version=version(conf)))
    assert r.status_code == 303
    h = parse_host_file((conf / "app.example.com.conf").read_text())
    assert h.upstream == "http://192.0.2.1:4000" and h.websockets is False
    r = csrf_post(pclient, "/proxy-hosts/delete", {"host": "app.example.com", "version": version(conf)})
    assert r.status_code == 303 and not (conf / "app.example.com.conf").exists()


def test_edit_unknown_host(pclient):
    assert pclient.get("/proxy-hosts/edit?host=nope.example.com").status_code == 404
    r = csrf_post(pclient, "/proxy-hosts/edit", form(host="nope.example.com"))
    assert r.status_code == 404


def test_preview(pclient):
    r = csrf_post(pclient, "/proxy-hosts/preview", form(max_body="20m"))
    text = html_unescape(r.text)
    assert "server_name app.example.com;" in text and "client_max_body_size 20m;" in text
    r = csrf_post(pclient, "/proxy-hosts/preview", form(host="bad host"))
    assert "Host name:" in r.text and "server_name" not in r.text


def test_form_lists_certificates_with_names_and_access(pclient):
    html = pclient.get("/proxy-hosts/new").text
    assert re.search(r'<option value="wild"[^>]*data-names="example.com \*.example.com"', html)
    assert ">Private networks</option>" in html or "Private networks" in html
    assert 'name="redirect_http" value="1" checked' in html


def test_watcher_not_running_message(pclient, conf):
    from openappsec_ui.proxy_hosts import Reloader

    pclient.app.state.reloader = Reloader(str(conf), timeout=0.2, interval=0.05)
    r = csrf_post(pclient, "/proxy-hosts", form())
    assert r.status_code == 502 and "reload watcher" in r.text
    assert not (conf / "app.example.com.conf").exists()


def test_warnings_after_a_successful_apply_are_shown(pclient):
    pclient.app.state.reloader = FakeReloader(True, 'nginx: [warn] "ssl_stapling" ignored, no OCSP responder URL\nok')
    r = csrf_post(pclient, "/proxy-hosts", form())
    assert r.status_code == 200 and "ssl_stapling" in html_unescape(r.text) and "Added; nginx tested and loaded the configuration" in r.text


def test_stale_edit_and_delete_are_refused(pclient, conf):
    csrf_post(pclient, "/proxy-hosts", form())
    opened = version(conf)
    assert f'name="version" value="{opened}"' in pclient.get("/proxy-hosts/edit?host=app.example.com").text
    assert f'name="version" value="{opened}"' in pclient.get("/proxy-hosts").text
    csrf_post(pclient, "/proxy-hosts/edit", form(access="public", version=opened))  # another operator
    now = (conf / "app.example.com.conf").read_text()
    for stale in (opened, ""):
        r = csrf_post(pclient, "/proxy-hosts/edit", form(upstream="http://192.0.2.1:9", version=stale))
        assert r.status_code == 409 and "changed since" in r.text
        assert "http://192.0.2.1:9" in r.text  # the input is kept
        r = csrf_post(pclient, "/proxy-hosts/delete", {"host": "app.example.com", "version": stale})
        assert r.status_code == 409 and "changed since" in r.text
    assert (conf / "app.example.com.conf").read_text() == now


def test_picked_certificate_stays_picked_after_an_error(pclient):
    r = csrf_post(pclient, "/proxy-hosts", form(upstream="nope", cert="other", cert_picked="1"))
    assert r.status_code == 400 and 'data-picked="1"' in r.text and 'name="cert_picked" value="1"' in r.text
    r = csrf_post(pclient, "/proxy-hosts", form(upstream="nope", cert="wild", cert_picked=""))
    assert 'data-picked="1"' not in r.text and 'name="cert_picked" value=""' in r.text


def test_recreated_host_is_another_version(pclient, conf):
    """Deleted and created again with the same values: an old page must not apply to the new one."""
    csrf_post(pclient, "/proxy-hosts", form())
    opened = version(conf)
    csrf_post(pclient, "/proxy-hosts/delete", {"host": "app.example.com", "version": opened})
    assert csrf_post(pclient, "/proxy-hosts", form()).status_code == 303
    assert version(conf) != opened
    assert csrf_post(pclient, "/proxy-hosts/delete", {"host": "app.example.com", "version": opened}).status_code == 409


def leave_unfinished(conf, files):
    (conf / "app.example.com.conf").write_text("half done")
    files.begin("app.example.com", None, "half done", False)


def test_unconfirmed_undo_is_shown(pclient, conf):
    assert "has not confirmed" not in pclient.get("/proxy-hosts").text
    leave_unfinished(conf, pclient.app.state.proxy_files)
    assert "has not confirmed" in pclient.get("/proxy-hosts").text


def test_unfinished_change_is_settled_in_the_background(pclient, conf, monkeypatch):
    import asyncio

    from openappsec_ui.web import app as app_module

    files = pclient.app.state.proxy_files
    leave_unfinished(conf, files)
    answers = [(None, "no answer"), OSError("disk full"), (True, "ok")]

    class Reloader:
        async def reload(self, names=()):
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer

    async def main():
        task = asyncio.create_task(app_module._settle_loop(files, Reloader()))
        while answers or files.unsettled():
            await asyncio.sleep(0.01)
        task.cancel()

    monkeypatch.setattr(app_module, "SETTLE_INTERVAL_SECONDS", 0.01)
    asyncio.run(asyncio.wait_for(main(), 5))
    assert not (conf / "app.example.com.conf").exists()


def test_unconfirmed_undo_stays_visible_while_it_is_tried_again(pclient, conf):
    """During a retry the lock is held; a change waiting for its first answer is not reported."""
    import asyncio

    from openappsec_ui.proxy_hosts import apply_change, render, settle

    files, seen = pclient.app.state.proxy_files, []

    class Looks:
        async def reload(self, names=()):
            seen.append("has not confirmed" in (await asyncio.to_thread(pclient.get, "/proxy-hosts")).text)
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
    from openappsec_ui.proxy_hosts import ProxyHost

    h = ProxyHost("app.example.com", "http://192.0.2.1:3000", "wild", "private")
    asyncio.run(apply_change(files, Looks(), h.host, render(h, pclient.app.state.settings), new=True))
    assert seen == [False, True]  # waiting for the first answer; refused and being undone
