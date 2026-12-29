"""The numbers and charts of the overview."""

import re
import sqlite3
from datetime import UTC, datetime, timedelta
from html import unescape

import pytest

from oas_waf_control.geoip import Country
from oas_waf_control.web.overview_charts import Slow, compared, sparkline
from support import add, ev

HOUR = "%Y-%m-%dT%H"


def text(html):
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", html)))


def tile(html, key):
    return re.search(rf'<li class="tile" data-tile="{key}">(.*?)</li>', html, re.S)[1]


@pytest.mark.parametrize(
    ("now", "before", "said"),
    [
        (112, 100, "12 % more than in the 24 hours before"),
        (69, 100, "31 % fewer than in the 24 hours before"),
        (103, 100, "about as many as in the 24 hours before"),
        (1200, 100, "12 times as many as in the 24 hours before"),
        (3, 5, "5 in the 24 hours before"),  # a share of so few says nothing
        (9, 0, "none in the 24 hours before"),
        (0, 0, "none in the 24 hours before"),
        (0, 300, "300 in the 24 hours before"),
        (5, None, ""),
    ],
)
def test_the_comparison_with_the_period_before(now, before, said):
    assert compared(now, before, "24 hours") == said


def test_a_sparkline_fills_its_box_and_keeps_zero_at_the_bottom():
    assert sparkline([0, 5, 10]) == "0.0,28.0 50.0,15.0 100.0,2.0"
    assert sparkline([0, 0]) == "0.0,28.0 100.0,28.0"
    assert sparkline([]) == ""


def test_the_tiles_have_the_numbers_and_the_period_before(make_client, policy, tmp_path):
    client = make_client(nginx_log_dir=str(tmp_path))
    store = client.app.state.store
    now = datetime.now(UTC)
    hours = {(now - timedelta(hours=h)).strftime(HOUR): n for h, n in ((1, 150), (30, 100), (70, 7))}
    store.add_traffic({(h, "app.example.com", "192.0.2.7"): (n, 0, 0) for h, n in hours.items()}, {})
    add(
        client,
        ev(action="Prevent"),
        *(ev(action="Prevent", minutes_ago=60 * 30 + i) for i in range(2)),
        ev(minutes_ago=60 * 70),
    )
    html = client.get("/dashboard").text
    assert "150" in text(tile(html, "requests")) and "50 % more than in the 24 hours before" in text(
        tile(html, "requests")
    )
    assert "1" in text(tile(html, "blocked")) and "2 in the 24 hours before" in text(tile(html, "blocked"))
    assert "<polyline" in tile(html, "requests")
    blocked = client.get(unescape(re.search(r'href="([^"]+)"', tile(html, "blocked"))[1])).text
    assert 'value="blocked" selected' in blocked
    assert "0 of 1" in text(tile(html, "sites"))
    assert "before" not in text(tile(client.get("/dashboard?range=7d").text, "requests"))  # nothing is that old


def test_the_kinds_of_findings_link_to_their_events(client, policy):
    add(
        client,
        ev(incident_type="SQL Injection"),
        ev(incident_type="SQL Injection, Path Traversal", path="/b"),
        ev(incident_type='<b>"x', path="/c"),
    )
    html = client.get("/dashboard").text
    part = html.split('id="kinds"')[1].split("</section>")[0]
    assert re.findall(r'class="n">(\d+)<', part) == ["2", "1", "1"]
    assert "type=SQL+Injection" in part and "<b>" not in part and "type=%3Cb%3E%22x" in part


def test_countries_are_there_only_with_a_database(client, policy, monkeypatch):
    add(client, ev(source_ip="192.0.2.7"), ev(source_ip="192.0.2.8"), ev(source_ip="198.51.100.9"))
    assert 'id="countries"' not in client.get("/dashboard").text
    geoip = client.app.state.geoip
    monkeypatch.setattr(geoip, "path", "x.mmdb")
    monkeypatch.setattr(geoip, "country", lambda ip: Country("CH", "Switzerland") if ip.startswith("192") else None)
    part = text(client.get("/dashboard").text.split('id="countries"')[1].split("</section>")[0])
    assert "Switzerland 2" in part and "Not known 1" in part


def test_the_columns_of_the_findings_open_their_day(client, policy):
    add(client, ev())
    html = unescape(client.get("/dashboard").text)
    today = re.search(r'<a class="col"[^>]* href="(/events\?view=list&from=[^"]+)"', html)
    assert today and client.get(today[1]).status_code == 200


def test_nothing_yet_is_tidy(client, policy):
    html = client.get("/dashboard").text
    assert "<polyline" not in html and 'id="kinds"' not in html and "NaN" not in html


def test_slow_answers_are_kept_for_a_while_and_quick_ones_are_not():
    clock, calls = [0.0], []
    slow = Slow(lambda: clock[0])

    def make(cost):
        def run():
            calls.append(cost)
            clock[0] += cost
            return len(calls)

        return run

    assert slow.get("a", make(0.01)) == 1 and slow.get("a", make(0.01)) == 2  # quick: always fresh
    assert slow.get("b", make(0.5)) == 3 and slow.get("b", make(0.5)) == 3
    clock[0] += 11
    assert slow.get("b", make(0.5)) == 4  # 20 times what it took
    assert slow.get("c", make(0.5)) == 5


def test_a_failure_is_not_kept():
    slow = Slow()
    with pytest.raises(sqlite3.Error):
        slow.get("a", lambda: (_ for _ in ()).throw(sqlite3.OperationalError("x")))
    assert slow.get("a", lambda: 1) == 1
