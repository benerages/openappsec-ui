import re

from conftest import BASE_URL, csrf_post
from oas_waf_control.csrf import COOKIE as CSRF_COOKIE


def _list(client):
    return client.app.state.store.admin_list()


def test_csrf_cookie_flags(client):
    r = client.get("/settings")
    cookie = r.headers["set-cookie"]
    assert cookie.startswith("__Host-csrf=")
    assert "domain" not in cookie.lower()
    for flag in ("HttpOnly", "Secure", "SameSite=strict"):
        assert flag.lower() in cookie.lower()
    token = client.cookies.get(CSRF_COOKIE)
    assert len(token) >= 43
    assert f'<meta name="csrf" content="{token}">' in r.text


def test_add_entry(client):
    r = csrf_post(client, "/settings/admin", {"network": "2001:db8:99::4", "label": "laptop"})
    assert r.status_code == 303
    assert ("2001:db8:99::4", "laptop") in _list(client)


def test_add_invalid_rejected(client):
    r = csrf_post(client, "/settings/admin", {"network": "not-an-ip", "label": "x"})
    assert r.status_code == 400
    assert "Invalid address or network" in r.text
    assert _list(client) == [("192.0.2.0/24", "from OAS_CONTROL_ADMIN_ALLOW")]


def test_add_duplicate_rejected(client):
    r = csrf_post(client, "/settings/admin", {"network": "192.0.2.0/24", "label": "again"})
    assert r.status_code == 400
    assert "already in the list" in r.text


def test_post_without_csrf_rejected(client):
    client.get("/settings")
    r = client.post("/settings/admin", data={"network": "198.51.100.0/24", "label": "x"}, headers={"Origin": BASE_URL})
    assert r.status_code == 403
    assert len(_list(client)) == 1


def test_post_wrong_csrf_rejected(client):
    client.get("/settings")
    r = client.post(
        "/settings/admin",
        data={"network": "198.51.100.0/24", "label": "x", "csrf": "x" * 43},
        headers={"Origin": BASE_URL},
    )
    assert r.status_code == 403


def test_csrf_header_accepted(client):
    client.get("/settings")
    r = client.post(
        "/settings/admin",
        data={"network": "198.51.100.0/24", "label": "x"},
        headers={"Origin": BASE_URL, "X-CSRF-Token": client.cookies.get(CSRF_COOKIE)},
        follow_redirects=False,
    )
    assert r.status_code == 303


def test_post_wrong_origin_rejected(client):
    for origin in (
        "https://evil.example.net",
        "https://appsec.example.com.evil.example.net",
        "http://appsec.example.com",
    ):
        r = csrf_post(
            client, "/settings/admin", {"network": "198.51.100.0/24", "label": "x"}, headers={"Origin": origin}
        )
        assert r.status_code == 403, origin
    assert len(_list(client)) == 1


def test_referer_fallback(client):
    client.get("/settings")
    data = {"network": "198.51.100.0/24", "label": "x", "csrf": client.cookies.get(CSRF_COOKIE)}
    r = client.post("/settings/admin", data=data, headers={"Referer": BASE_URL + "/settings"}, follow_redirects=False)
    assert r.status_code == 303
    r = client.post("/settings/admin", data=data, follow_redirects=False)
    assert r.status_code == 403


def test_lockout_prevented(client):
    r = csrf_post(client, "/settings/admin/delete", {"network": "192.0.2.0/24"})
    assert r.status_code == 400
    assert "This is the device that you use now" in r.text
    assert _list(client) == [("192.0.2.0/24", "from OAS_CONTROL_ADMIN_ALLOW")]


def test_delete_entry(client):
    csrf_post(client, "/settings/admin", {"network": "198.51.100.0/24", "label": "x"})
    r = csrf_post(client, "/settings/admin/delete", {"network": "198.51.100.0/24"})
    assert r.status_code == 303
    assert _list(client) == [("192.0.2.0/24", "from OAS_CONTROL_ADMIN_ALLOW")]


def test_update_entry(client):
    r = csrf_post(
        client,
        "/settings/admin/update",
        {"was": "192.0.2.0/24", "network": "192.0.2.0/25", "label": "admin LAN"},
    )
    assert r.status_code == 303
    assert _list(client) == [("192.0.2.0/25", "admin LAN")]


def test_update_lockout_prevented(client):
    r = csrf_post(client, "/settings/admin/update", {"was": "192.0.2.0/24", "network": "192.0.2.128/25", "label": "x"})
    assert r.status_code == 400
    assert "This would lock you out" in r.text


def test_override_readonly(make_client):
    c = make_client(admin_allow_override=("192.0.2.10",))
    r = c.get("/settings/devices")
    assert "The operator of this server has set these addresses" in r.text
    assert 'action="/settings/admin"' not in r.text
    r = csrf_post(c, "/settings/admin", {"network": "198.51.100.0/24", "label": "x"})
    assert r.status_code == 409
    assert c.app.state.store.admin_list() == [("192.0.2.0/24", "from OAS_CONTROL_ADMIN_ALLOW")]


def test_settings_page_escapes_label(client):
    csrf_post(client, "/settings/admin", {"network": "198.51.100.0/24", "label": "<script>x</script>"})
    r = client.get("/settings/devices")
    assert "<script>x</script>" not in r.text
    assert "&lt;script&gt;" in r.text


def test_default_port_in_base_url_matches_browser_origin(make_client):
    c = make_client(base_url="https://appsec.example.com:443")
    r = csrf_post(
        c,
        "/settings/admin",
        {"network": "198.51.100.7", "label": "x"},
        headers={"Origin": "https://appsec.example.com"},
    )
    assert r.status_code == 303


def test_nondefault_port_must_match(make_client):
    c = make_client(base_url="https://appsec.example.com:8443")
    r = csrf_post(
        c,
        "/settings/admin",
        {"network": "198.51.100.7", "label": "x"},
        headers={"Origin": "https://appsec.example.com"},
    )
    assert r.status_code == 403


def test_concurrent_adds_keep_both_entries(client, monkeypatch):
    import threading
    import time

    store = client.app.state.store
    original = store.admin_list

    def slow_list():
        items = original()
        time.sleep(0.2)  # widen the read-modify-write window
        return items

    client.get("/settings")
    token = client.cookies.get(CSRF_COOKIE)
    monkeypatch.setattr(store, "admin_list", slow_list)

    def add(network):
        client.post(
            "/settings/admin",
            data={"network": network, "label": "", "csrf": token},
            headers={"Origin": BASE_URL},
            follow_redirects=False,
        )

    threads = [threading.Thread(target=add, args=(n,)) for n in ("198.51.100.1", "198.51.100.2")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    networks = [n for n, _label in original()]
    assert "198.51.100.1" in networks and "198.51.100.2" in networks


def test_refused_new_address_keeps_the_input(client):
    r = csrf_post(client, "/settings/admin", {"network": "not-an-address", "label": "Office laptop"})
    assert r.status_code == 400
    assert 'value="not-an-address"' in r.text and 'value="Office laptop"' in r.text


def test_refused_change_keeps_the_input_and_the_edit_open(client):
    r = csrf_post(
        client,
        "/settings/admin/update",
        {"was": "192.0.2.0/24", "network": "198.51.100.0/24", "label": "elsewhere"},
    )
    assert r.status_code == 400  # would lock the client out
    assert re.search(r"<details [^>]* open data-refused>", r.text)
    assert 'value="198.51.100.0/24"' in r.text and 'value="elsewhere"' in r.text
