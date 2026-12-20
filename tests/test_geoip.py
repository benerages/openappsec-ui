import os

import pytest

from mmdb_writer import country, write
from openappsec_ui import geoip
from openappsec_ui.geoip import Country, GeoIP

NETWORKS = {
    "203.0.113.0/24": country("CH", "Switzerland"),
    "198.51.100.0/25": country("DE", "Germany", key="registered_country"),  # no "country", as for some anycast nets
    "2001:db8::/32": country("FR", "France"),
}


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "country.mmdb"
    write(path, NETWORKS, ip_version=6, database_type="GeoLite2-Country")
    return path


def test_off_without_a_file():
    lookup = GeoIP("")
    assert not lookup.enabled
    assert lookup.country("203.0.113.9") is None
    assert lookup.status() == {"enabled": False}


def test_country_and_registered_country(db):
    lookup = GeoIP(str(db))
    assert lookup.enabled
    assert lookup.country("203.0.113.9") == Country("CH", "Switzerland")
    assert lookup.country("198.51.100.3") == Country("DE", "Germany")
    assert lookup.country("2001:db8::7") == Country("FR", "France")


@pytest.mark.parametrize("ip", ["192.0.2.1", "10.0.0.1", "", "not an address", "203.0.113.9 ", "::1"])
def test_no_country(db, ip):
    assert GeoIP(str(db)).country(ip) is None


def test_ipv6_in_an_ipv4_database(tmp_path):
    path = tmp_path / "v4.mmdb"
    write(path, {"203.0.113.0/24": country("CH", "Switzerland")})
    lookup = GeoIP(str(path))
    assert lookup.country("2001:db8::7") is None
    assert lookup.country("203.0.113.9") == Country("CH", "Switzerland")


def test_records_without_a_code_are_ignored(tmp_path):
    path = tmp_path / "odd.mmdb"
    write(path, {"203.0.113.0/24": {"country": {"names": {"en": "Nowhere"}}}, "198.51.100.0/24": {"city": {}}})
    lookup = GeoIP(str(path))
    assert lookup.country("203.0.113.9") is None and lookup.country("198.51.100.9") is None


def test_name_falls_back_to_the_code(tmp_path):
    path = tmp_path / "noname.mmdb"
    write(path, {"203.0.113.0/24": {"country": {"iso_code": "CH"}}})
    assert GeoIP(str(path)).country("203.0.113.9") == Country("CH", "CH")


def test_status_names_the_database_and_its_terms(db, tmp_path):
    status = GeoIP(str(db)).status()
    assert status["enabled"] and status["error"] == ""
    assert status["type"] == "GeoLite2-Country" and status["built"] == "2025-12-06"
    assert "MaxMind" in status["credit"]
    path = tmp_path / "dbip.mmdb"
    write(path, NETWORKS, ip_version=6, database_type="DBIP-Country-Lite")
    assert "DB-IP" in GeoIP(str(path)).status()["credit"]
    path = tmp_path / "other.mmdb"
    write(path, NETWORKS, ip_version=6, database_type="Something-Else")
    assert GeoIP(str(path)).status()["credit"] == ""


def test_missing_or_broken_file_says_why_and_shows_nothing(tmp_path):
    lookup = GeoIP(str(tmp_path / "missing.mmdb"))
    assert lookup.country("203.0.113.9") is None
    assert lookup.status()["error"]
    broken = tmp_path / "broken.mmdb"
    broken.write_bytes(b"not a database")
    lookup = GeoIP(str(broken))
    assert lookup.country("203.0.113.9") is None
    assert lookup.status()["error"]


def test_a_replaced_file_is_read_again(db, tmp_path, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(geoip, "_now", lambda: clock[0])
    lookup = GeoIP(str(db))
    assert lookup.country("203.0.113.9") == Country("CH", "Switzerland")
    new = tmp_path / "new.mmdb"
    write(new, {"203.0.113.0/24": country("AT", "Austria")}, ip_version=6)
    os.replace(new, db)
    assert lookup.country("203.0.113.9") == Country("CH", "Switzerland")  # not checked again yet
    clock[0] += geoip.CHECK_SECONDS + 1
    assert lookup.country("203.0.113.9") == Country("AT", "Austria")


def test_a_broken_update_keeps_the_last_good_database(db, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(geoip, "_now", lambda: clock[0])
    lookup = GeoIP(str(db))
    assert lookup.country("203.0.113.9") == Country("CH", "Switzerland")
    db.write_bytes(b"half written")
    clock[0] += geoip.CHECK_SECONDS + 1
    assert lookup.country("203.0.113.9") == Country("CH", "Switzerland")
    assert lookup.status()["error"]


def test_answers_are_cached_and_the_cache_is_bounded(db, monkeypatch):
    monkeypatch.setattr(geoip, "CACHE_SIZE", 3)
    lookup = GeoIP(str(db))
    calls = []
    real = lookup._lookup
    monkeypatch.setattr(lookup, "_lookup", lambda ip: calls.append(ip) or real(ip))
    for _ in range(3):
        lookup.country("203.0.113.9")
    assert calls == ["203.0.113.9"]
    for i in range(10):
        lookup.country(f"203.0.113.{i}")
    assert len(lookup._cache) <= 3


# --- pages ----------------------------------------------------------------


def test_pages_show_the_country(make_client, db):
    from support import add, ev

    client = make_client(geoip_db=str(db))
    add(client, ev(path="/x", source_ip="203.0.113.9"), ev(path="/y", source_ip="192.0.2.50"))
    tag = '<abbr class="cc" title="Switzerland">CH</abbr>'
    assert tag in client.get("/events").text  # group row
    html = client.get("/events?view=list").text
    assert html.count(tag) == 1  # 192.0.2.50 is in no network of the file
    assert tag in client.get("/dashboard").text
    detail = client.get("/events/1").text
    assert '<span class="cc">Switzerland</span>' in detail


def test_pages_without_geoip_db_show_no_country(client):
    from support import add, ev

    add(client, ev(source_ip="203.0.113.9"))
    for address in ("/events", "/events?view=list", "/events/1", "/dashboard"):
        assert 'class="cc"' not in client.get(address).text
    assert "Set <code>GEOIP_DB</code>" in client.get("/settings").text


def test_settings_page_tells_the_database_and_credit(make_client, db, tmp_path):
    html = make_client(geoip_db=str(db)).get("/settings").text
    assert "GeoLite2-Country, built 2025-12-06" in html and "created by MaxMind" in html
    html = make_client(geoip_db=str(tmp_path / "missing.mmdb")).get("/settings").text
    assert "missing.mmdb cannot be read" in html
