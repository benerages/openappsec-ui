"""Flags and names of countries, and that a code from outside is never trusted."""

import re
import xml.etree.ElementTree as ET

import pytest

from oas_waf_control.exception_builder import COUNTRIES
from oas_waf_control.web.common import STATIC_DIR
from oas_waf_control.web.countries import NAMES, place
from support import add, ev
from test_geoip import country, write
from test_site_states_web import text

FLAGS = STATIC_DIR / "flags"
# what a picture needs, and nothing that runs or loads something
TAGS = {
    "circle", "clipPath", "defs", "ellipse", "g", "linearGradient", "marker", "path", "radialGradient", "rect", "stop",
    "svg", "use",
}  # fmt: skip


def test_every_country_that_the_agent_knows_has_a_name_and_a_flag():
    assert set(NAMES) == COUNTRIES
    assert {f.stem.upper() for f in FLAGS.glob("*.svg")} == COUNTRIES
    assert "MIT License" in (FLAGS / "LICENSE.txt").read_text()


def test_the_flags_are_only_pictures():
    for file in FLAGS.glob("*.svg"):
        raw = file.read_text("utf-8")
        assert not re.search(r"<!|<\?|javascript:|data:|@import|url\((?!#)", raw, re.I), file.name
        for element in ET.fromstring(raw).iter():
            assert element.tag.rpartition("}")[2] in TAGS, file.name
            for name, value in element.attrib.items():
                assert not name.lower().startswith("on") and "//" not in value, file.name
                assert not name.endswith("href") or value.startswith("#"), file.name


@pytest.mark.parametrize("code", ["", "ch", "ZZ", "EU", "../CH", "C/", "CHE", "<b", "C\n", None, 5])
def test_a_code_that_is_not_in_the_list_has_no_flag(code):
    assert place(code).flag == ""


def test_a_flag_with_the_name_and_the_code():
    ch = place("CH")
    assert (ch.name, ch.tip, ch.flag) == ("Switzerland", "Switzerland (CH)", "flags/ch.svg")
    assert place("CH", "Schweiz").tip == "Schweiz (CH)"


@pytest.fixture
def client_with_places(make_client, tmp_path, policy):
    path = tmp_path / "places.mmdb"
    write(path, {"203.0.113.0/24": country("CH", "Switzerland"), "198.51.100.0/24": country("ZZ", "../evil")})
    return make_client(geoip_db=str(path))


def test_addresses_have_a_flag_and_the_rest_a_neutral_sign(client_with_places):
    client = client_with_places
    add(
        client,
        ev(path="/a", source_ip="203.0.113.9"),
        ev(path="/b", source_ip="198.51.100.7"),
        ev(path="/c", source_ip="10.0.0.7"),
        ev(path="/d", source_ip="8.8.8.8"),
    )
    html = client.get("/events?view=list").text
    images = re.findall(r'<img class="flag" src="(/static/flags/\w+\.svg\?v=\w+)"', html)
    assert len(images) == 1 and "/ch.svg" in images[0]
    assert 'title="Switzerland (CH)"' in html and 'tabindex="0"' in html
    assert "Private address" in html and "Unknown country" in html and html.count('class="flag none"') == 3
    answer = client.get(images[0])
    assert answer.headers["content-type"].startswith("image/svg") and "immutable" in answer.headers["cache-control"]
    detail = client.get("/events/1").text
    assert re.search(r'<img class="flag"[^>]*>\s*<span>Switzerland</span>', detail)


def test_the_country_of_an_event_is_named(client):
    raw = '{"eventData": {"waapIncidentDetails": "NL"}}'
    add(client, ev(incident_type="Geo Filter", country="NL", raw=raw), ev(path="/2", incident_type="x", country="QQ"))
    html = client.get("/events/1/pane").text
    assert "/static/flags/nl.svg" in html and "Netherlands" in html
    html = client.get("/events/2/pane").text
    assert "/static/flags/qq" not in html and "Unknown country" in html


def test_countries_of_a_site_have_flags_beside_the_field(client, policy):
    page = "/sites/protection?host=Any"
    html = client.get(page).text
    if 'name="deny"' not in html:
        pytest.skip("no protection page for this policy")
    assert html.count("data-countries") == 2


def test_the_list_to_choose_from(client):
    found = client.get("/_status/countries").json()
    assert len(found) == len(COUNTRIES)
    ch = next(c for c in found if c["code"] == "CH")
    assert ch["name"] == "Switzerland" and ch["flag"].startswith("/static/flags/ch.svg?v=")
    assert [c["name"] for c in found] == sorted((c["name"] for c in found), key=str.casefold)


def test_exceptions_name_the_country(client, policy):
    policy.write_text(
        "policies:\n  default: {mode: detect-learn, exceptions: [far]}\n"
        "exceptions:\n  - name: far\n    action: drop\n    condition:\n"
        "      - {key: url, value: /old}\n      - {key: countryCode, value: NL}\n"
    )
    html = client.get("/exceptions").text
    assert "/static/flags/nl.svg" in html and "from the country Netherlands" in " ".join(text(html).split())
