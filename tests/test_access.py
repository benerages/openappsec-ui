import ipaddress

import pytest

from oas_waf_control.access import client_ip, effective_allow, is_allowed, normalize_network
from oas_waf_control.csrf import COOKIE as CSRF_COOKIE
from oas_waf_control.db import Store


def test_untrusted_peer_ignores_header():
    assert str(client_ip("198.51.100.9", {"x-real-ip": "192.0.2.10"}, ["203.0.113.1/32"])) == "198.51.100.9"


def test_trusted_peer_uses_header():
    assert str(client_ip("203.0.113.1", {"x-real-ip": "2001:db8::50"}, ["203.0.113.1/32"])) == "2001:db8::50"


def test_trusted_peer_without_header_is_rejected():
    # the proxy's own address must never become the client's identity
    with pytest.raises(ValueError):
        client_ip("203.0.113.1", {}, ["203.0.113.0/24"])


@pytest.mark.parametrize("value", ["nonsense", "[2001:db8::1]", "192.0.2.1, 198.51.100.1"])
def test_trusted_peer_invalid_header_is_rejected(value):
    with pytest.raises(ValueError):
        client_ip("203.0.113.1", {"x-real-ip": value}, ["203.0.113.0/24"])


def test_direct_connection_from_trusted_proxy_denied(make_client):
    c = make_client("203.0.113.1", trusted_proxies=("203.0.113.1/32",), admin_allow=("203.0.113.1", "192.0.2.0/24"))
    assert c.get("/settings").status_code == 403


def test_invalid_peer_raises():
    with pytest.raises(ValueError):
        client_ip("testclient", {}, [])


def test_ipv4_mapped_matches_v4_entry():
    assert is_allowed(client_ip("::ffff:192.0.2.10", {}, []), ["192.0.2.10"])


def test_ipv4_mapped_header():
    assert str(client_ip("203.0.113.1", {"x-real-ip": "::ffff:192.0.2.10"}, ["203.0.113.1"])) == "192.0.2.10"


def test_empty_list_denies():
    assert not is_allowed(ipaddress.ip_address("192.0.2.1"), [])


def test_cidr_and_v6():
    nets = ["192.0.2.0/24", "2001:db8:99::/48"]
    assert is_allowed(ipaddress.ip_address("192.0.2.200"), nets)
    assert is_allowed(ipaddress.ip_address("2001:db8:99::4"), nets)
    assert not is_allowed(ipaddress.ip_address("198.51.100.1"), nets)
    assert not is_allowed(ipaddress.ip_address("2001:db8:98::4"), nets)


def test_invalid_entry_is_not_skipped_silently():
    # the lists are checked at start and when stored; one that slipped through is an error
    with pytest.raises(ValueError):
        is_allowed(ipaddress.ip_address("192.0.2.1"), ["garbage", "192.0.2.1"])


def test_normalize_network():
    assert normalize_network(" 192.0.2.10 ") == "192.0.2.10"
    assert normalize_network("192.0.2.10/32") == "192.0.2.10"
    assert normalize_network("192.0.2.77/24") == "192.0.2.0/24"
    assert normalize_network("2001:DB8::50") == "2001:db8::50"
    assert normalize_network("2001:db8:99::/48") == "2001:db8:99::/48"
    for bad in ("", "example.com", "192.0.2.300", "192.0.2.0/33"):
        with pytest.raises(ValueError):
            normalize_network(bad)


def test_seed_from_env_once(settings, tmp_path):
    store = Store(str(tmp_path / "s.db"))
    try:
        assert effective_allow(settings, store) == (["192.0.2.0/24"], False)
        assert store.admin_list() == [("192.0.2.0/24", "from OAS_CONTROL_ADMIN_ALLOW")]
        store.replace_admin_list([("198.51.100.0/24", "office")])
        assert effective_allow(settings, store) == (["198.51.100.0/24"], False)
    finally:
        store.close()


def test_override_wins(settings, tmp_path):
    from dataclasses import replace

    store = Store(str(tmp_path / "s.db"))
    try:
        s = replace(settings, admin_allow_override=("203.0.113.5",))
        assert effective_allow(s, store) == (["203.0.113.5"], True)
    finally:
        store.close()


def test_forbidden_page(make_client):
    c = make_client("198.51.100.9")
    r = c.get("/")
    assert r.status_code == 403
    assert "Access denied for 198.51.100.9" in r.text
    assert CSRF_COOKIE not in r.cookies


def test_static_and_healthz_open(make_client):
    c = make_client("198.51.100.9")
    assert c.get("/healthz").status_code == 200
    assert c.get("/static/style.css").status_code == 200


def test_admin_reaches_settings(client):
    r = client.get("/settings/devices")
    assert r.status_code == 200
    assert "192.0.2.10" in r.text


def test_proxy_header_through_trusted_proxy(make_client):
    c = make_client("203.0.113.1", trusted_proxies=("203.0.113.1/32",))
    assert c.get("/settings", headers={"X-Real-IP": "192.0.2.10"}).status_code == 200
    assert c.get("/settings", headers={"X-Real-IP": "198.51.100.9"}).status_code == 403


def test_the_forbidden_page_does_not_suggest_to_admit_a_proxy(make_client, caplog):
    """The proxy's address on the admin list would let in everyone who comes through it."""
    c = make_client("203.0.113.1")
    r = c.get("/", headers={"X-Real-IP": "192.0.2.10"})
    assert r.status_code == 403 and "OAS_CONTROL_TRUSTED_PROXIES" in r.text and "Ask an administrator" not in r.text
    assert "OAS_CONTROL_TRUSTED_PROXIES" in caplog.text
    c.get("/", headers={"X-Real-IP": "192.0.2.10"})
    assert caplog.text.count("OAS_CONTROL_TRUSTED_PROXIES") == 1  # not for every request

    c = make_client("203.0.113.1", trusted_proxies=("203.0.113.1/32",))
    for headers in ({}, {"X-Real-IP": "nonsense"}):
        r = c.get("/", headers=headers)
        assert r.status_code == 403 and "X-Real-IP" in r.text and "Ask an administrator" not in r.text


def test_admin_allow_set_after_a_first_start_without_it(settings, tmp_path):
    from dataclasses import replace

    store = Store(str(tmp_path / "ui.db"))
    assert effective_allow(replace(settings, admin_allow=()), store) == ([], False)
    assert effective_allow(replace(settings, admin_allow=("192.0.2.0/24",)), store) == (["192.0.2.0/24"], False)
    store.close()


def test_an_empty_list_an_older_version_marked_as_seeded_is_seeded(settings, tmp_path):
    store = Store(str(tmp_path / "ui.db"))
    store.set_state("admin_seeded", "1")
    assert effective_allow(settings, store) == (["192.0.2.0/24"], False)
    store.close()


@pytest.mark.parametrize(
    ("entry", "stored"),
    [
        ("::ffff:192.0.2.10", "192.0.2.10"),
        ("::ffff:192.0.2.0/120", "192.0.2.0/24"),
        ("::ffff:0:0/96", "0.0.0.0/0"),
        ("::/64", "::/64"),
    ],
)
def test_an_ipv4_mapped_entry_is_the_ipv4_address(entry, stored):
    assert normalize_network(entry) == stored
    if stored != "::/64":
        assert is_allowed(ipaddress.ip_address("192.0.2.10"), [entry])  # also as written in OAS_CONTROL_TRUSTED_PROXIES


CROSS_SITE = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}


@pytest.mark.parametrize("path", ["/events?ip=192.0.2.7", "/login"])
def test_a_link_from_another_site_keeps_the_session_and_the_csrf_token(make_client, path):
    """The browser leaves the Strict cookies out: the page is asked for again from our own site, and
    no new CSRF cookie replaces the one that forms in other tabs use."""
    client = make_client(signed_in=False)
    r = client.get(path, headers=CROSS_SITE, follow_redirects=False)
    assert r.status_code == 200 and '<meta http-equiv="refresh" content="0">' in r.text
    assert "set-cookie" not in r.headers and r.headers["cache-control"] == "no-store"
    # the second request comes from the page itself
    again = client.get(path, headers={**CROSS_SITE, "Sec-Fetch-Site": "same-origin"}, follow_redirects=False)
    assert "http-equiv" not in again.text


def test_only_a_page_opened_without_cookies_is_asked_for_again(make_client):
    client = make_client()
    assert "http-equiv" not in client.get("/events", headers=CROSS_SITE).text  # has its cookies
    stranger = make_client(signed_in=False)
    frame = {**CROSS_SITE, "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"}
    assert stranger.get("/events", headers=frame, follow_redirects=False).status_code == 303
    assert stranger.post("/events/hides", headers=CROSS_SITE, follow_redirects=False).status_code == 401
    outside = make_client(ip="203.0.113.9", signed_in=False)
    assert outside.get("/events", headers=CROSS_SITE).status_code == 403


def test_a_late_seeding_does_not_undo_a_change_of_the_list(settings, tmp_path, monkeypatch):
    """Two requests see the empty list; the list is changed before the second one seeds it."""
    store = Store(str(tmp_path / "ui.db"))
    real, first = store.admin_list, []

    def slow():
        found = real()
        if not first:
            first.append(1)
            effective_allow(settings, store)
            store.replace_admin_list([("192.0.2.0/24", ""), ("198.51.100.7", "laptop")])
        return found

    monkeypatch.setattr(store, "admin_list", slow)
    assert effective_allow(settings, store) == (["192.0.2.0/24", "198.51.100.7"], False)
    store.close()
