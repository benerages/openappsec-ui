import ipaddress

import pytest

from openappsec_ui.access import client_ip, effective_allow, is_allowed, normalize_network
from openappsec_ui.csrf import COOKIE as CSRF_COOKIE
from openappsec_ui.db import Store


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
        assert store.admin_list() == [("192.0.2.0/24", "from ADMIN_ALLOW")]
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
    r = client.get("/settings")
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
    assert r.status_code == 403 and "TRUSTED_PROXIES" in r.text and "Ask an administrator" not in r.text
    assert "TRUSTED_PROXIES" in caplog.text
    c.get("/", headers={"X-Real-IP": "192.0.2.10"})
    assert caplog.text.count("TRUSTED_PROXIES") == 1  # not for every request

    c = make_client("203.0.113.1", trusted_proxies=("203.0.113.1/32",))
    for headers in ({}, {"X-Real-IP": "nonsense"}):
        r = c.get("/", headers=headers)
        assert r.status_code == 403 and "X-Real-IP" in r.text and "Ask an administrator" not in r.text
