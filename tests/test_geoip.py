import os

import pytest

from mmdb_writer import country, write
from oas_waf_control import geoip
from oas_waf_control.geoip import Country, GeoIP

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
    assert status["loaded"] and status["credit"][2] == "https://www.maxmind.com"
    path = tmp_path / "dbip.mmdb"
    write(path, NETWORKS, ip_version=6, database_type="DBIP-Country-Lite")
    assert GeoIP(str(path)).status()["credit"][2] == "https://db-ip.com"
    path = tmp_path / "other.mmdb"
    write(path, NETWORKS, ip_version=6, database_type="Something-Else")
    assert GeoIP(str(path)).status()["credit"] is None


def test_status_of_a_file_without_type_or_with_an_impossible_build_time(tmp_path):
    path = tmp_path / "plain.mmdb"
    write(path, NETWORKS, ip_version=6, database_type="", build_epoch=1 << 50)
    status = GeoIP(str(path)).status()
    assert status["loaded"] and status["type"] == "MaxMind DB" and status["built"] == ""


def test_ipv4_mapped_addresses(db, tmp_path):
    assert GeoIP(str(db)).country("::ffff:203.0.113.9") == Country("CH", "Switzerland")
    path = tmp_path / "v4.mmdb"
    write(path, {"203.0.113.0/24": country("CH", "Switzerland")})
    assert GeoIP(str(path)).country("::ffff:203.0.113.9") == Country("CH", "Switzerland")


def test_a_damaged_record_gives_no_country(db, monkeypatch):
    import maxminddb

    lookup = GeoIP(str(db))
    assert lookup.status()["loaded"]

    def broken(_address):
        raise maxminddb.InvalidDatabaseError("bad pointer")

    monkeypatch.setattr(lookup._reader, "get", broken)
    assert lookup.country("203.0.113.9") is None


def test_the_error_clears_when_the_file_comes_back(db, tmp_path, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(geoip, "_now", lambda: clock[0])
    lookup = GeoIP(str(db))
    assert lookup.country("203.0.113.9") == Country("CH", "Switzerland")
    away = tmp_path / "away.mmdb"
    os.replace(db, away)
    clock[0] += geoip.CHECK_SECONDS + 1
    assert lookup.status()["error"] and lookup.status()["loaded"]
    os.replace(away, db)  # the same file again: same time, size and inode
    clock[0] += geoip.CHECK_SECONDS + 1
    assert lookup.status()["error"] == ""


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


def test_pages_show_the_country(make_client, db, policy):
    from support import add, ev

    client = make_client(geoip_db=str(db))
    add(client, ev(path="/x", source_ip="203.0.113.9"), ev(path="/y", source_ip="192.0.2.50"))
    tag = '<span class="cc" role="img" tabindex="0" title="Switzerland (CH)" aria-label="Switzerland (CH)">'
    assert tag in client.get("/events").text  # group row
    html = client.get("/events?view=list").text
    assert html.count(tag) == 1  # 192.0.2.50 is in no network of the file
    assert "/static/flags/ch.svg" in client.get("/dashboard").text
    detail = client.get("/events/1").text
    assert "<span>Switzerland</span>" in detail
    assert "<span>Switzerland</span>" in client.get("/events/1/pane").text
    client.app.state.store.add_hide("source", None, "203.0.113.9", "noise", "admin")
    hidden = client.get("/events?open=h").text
    assert "<code>203.0.113.9</code> " + tag in hidden


def test_country_names_from_the_file_are_escaped(make_client, tmp_path):
    from support import add, ev

    path = tmp_path / "evil.mmdb"
    write(path, {"203.0.113.0/24": country("<b>", "<script>x</script>")})
    client = make_client(geoip_db=str(path))
    add(client, ev(source_ip="203.0.113.9"))
    for address in ("/events", "/events?view=list", "/events/1"):
        html = client.get(address).text
        assert "<script>x</script>" not in html and "&lt;script&gt;x&lt;/script&gt;" in html
        assert "<b>" not in html


def test_pages_without_geoip_db_show_no_country(client):
    from support import add, ev

    add(client, ev(source_ip="203.0.113.9"))
    for address in ("/events", "/events?view=list", "/events/1", "/dashboard"):
        assert 'class="cc"' not in client.get(address).text
    assert "Set <code>OAS_CONTROL_GEOIP_DB</code>" in client.get("/settings/countries").text


def test_settings_page_tells_the_database_and_credit(make_client, db, tmp_path):
    html = make_client(geoip_db=str(db)).get("/settings/countries").text
    assert "GeoLite2-Country" in html and "06.12.2025" in html and "created by MaxMind" in html
    assert '<a href="https://www.maxmind.com" rel="noopener noreferrer">maxmind.com</a>' in html
    html = make_client(geoip_db=str(tmp_path / "missing.mmdb")).get("/settings/countries").text
    assert "missing.mmdb cannot be read" in html and "stays in use" not in html


def test_settings_page_says_the_last_good_file_stays(make_client, db, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(geoip, "_now", lambda: clock[0])
    client = make_client(geoip_db=str(db))
    assert "GeoLite2-Country" in client.get("/settings/countries").text
    db.write_bytes(b"half written")
    clock[0] += geoip.CHECK_SECONDS + 1
    html = client.get("/settings/countries").text
    assert "is not a readable MaxMind DB file" in html and "The file read before stays in use." in html
    assert "GeoLite2-Country" in html and "06.12.2025" in html
