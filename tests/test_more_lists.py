"""Sorting and filtering on the overview, the exceptions, the access lists, the copies of the policy and the log."""

import re
from datetime import UTC, datetime, timedelta
from html import unescape

import pytest

from conftest import csrf_post
from oas_waf_control.events import exception_id
from oas_waf_control.timefmt import to_agent_ts
from support import add, ev
from test_access_web import LAN
from test_site_states_web import answered, hclient, text  # noqa: F401 - the fixture

POLICY = """
policies:
  default:
    mode: detect-learn
    exceptions: [scanner, home]
  specific-rules:
    - host: app.example.com
      mode: prevent-learn
      exceptions: [scanner, zebra-upload]
exceptions:
  - name: scanner
    action: drop
    condition:
      - key: url
        value: "/old"
  - name: zebra-upload
    action: skip
    condition:
      - key: url
        value: "/upload"
  - name: home
    action: accept
    comment: Home of the admin
    condition:
      - key: sourceIp
        value: "192.0.2.7"
"""


def names(html):
    return list(dict.fromkeys(re.findall(r'name="name" value="([^"]+)"', html)))


def chips(html):
    found = re.search(r'<p class="chips".*?</p>', html, re.S)
    return text(found[0]) if found else ""


@pytest.fixture
def exceptions(client, policy):
    policy.write_text(POLICY)
    add(
        client,
        *(ev(ref_id=str(i), http_host="app.example.com", exceptions=exception_id("zebra-upload")) for i in range(3)),
    )
    return client


def test_exceptions_filter_by_site_effect_and_use(exceptions):
    get = exceptions.get
    assert set(names(get("/exceptions").text)) == {"scanner", "zebra-upload", "home"}
    assert set(names(get("/exceptions?host=app.example.com").text)) == {"scanner", "zebra-upload"}
    assert names(get("/exceptions?effect=drop").text) == ["scanner"]
    assert names(get("/exceptions?used=yes").text) == ["zebra-upload"]
    html = get("/exceptions?used=no&effect=accept").text
    assert names(html) == ["home"]
    assert "1 of 3" in chips(html) and "Remove all" in chips(html)
    assert names(get("/exceptions?q=ADMIN").text) == ["home"]
    assert "Nothing matches" in get("/exceptions?q=nothing-like-it").text


def test_exceptions_say_how_often_they_were_used(exceptions):
    html = exceptions.get("/exceptions").text
    assert "Used by 3 requests" in text(html) and "Not used" in text(html)


def test_an_exception_that_stops_the_logging_is_never_called_unused(exceptions, policy):
    policy.write_text(POLICY.replace("action: drop", "action: suppressLog"))
    assert "scanner" not in names(exceptions.get("/exceptions?used=no").text)
    assert "Its use is not logged" in text(exceptions.get("/exceptions?used=&q=scanner").text)


def test_a_filtered_part_is_not_called_all(exceptions):
    assert "All exceptions" not in exceptions.get("/exceptions?host=app.example.com").text


def test_exceptions_sort(exceptions):
    others = lambda url: [n for n in names(exceptions.get(url).text) if n != "home"]  # noqa: E731
    assert others("/exceptions?sort=-used") == ["zebra-upload", "scanner"]
    assert others("/exceptions?sort=used") == ["scanner", "zebra-upload"]
    assert 'aria-sort="ascending"' in exceptions.get("/exceptions?sort=address").text  # the table of trusted addresses


def test_the_filters_of_the_exceptions_come_back_after_a_change(exceptions):
    exceptions.get("/exceptions?effect=accept&q=home")
    r = exceptions.get("/exceptions?updated=home", follow_redirects=False)
    assert r.status_code == 303 and "effect=accept" in r.headers["location"] and "q=home" in r.headers["location"]
    html = exceptions.get(r.headers["location"]).text
    assert "Exception saved" in html and names(html) == ["home"]


def test_a_refused_change_still_shows_every_exception_that_the_filter_left(exceptions):
    exceptions.get("/exceptions?effect=accept")
    r = csrf_post(exceptions, "/exceptions/delete", {"name": "home", "sha256": "old", "host": ""})
    assert r.status_code == 409 and names(r.text) == ["home"]


def test_access_lists_sort_and_filter(make_client, tmp_path):
    for name in ("proxy", "conf.d", "snippets"):
        (tmp_path / name).mkdir()
    (tmp_path / "snippets" / "lan.conf").write_text(LAN)
    (tmp_path / "snippets" / "spare.conf").write_text("allow 198.51.100.1;\nallow 198.51.100.2;\nallow all;\n")
    client = make_client(
        proxy_conf_dir=str(tmp_path / "proxy"),
        proxy_extra_conf_dir=str(tmp_path / "conf.d"),
        proxy_access_dir=str(tmp_path / "snippets"),
        proxy_access_path="/etc/nginx/snippets",
    )

    def lists(url):
        return re.findall(r'data-list="([^"]+)"', client.get(url).text)

    assert lists("/nginx/access") == ["lan", "spare"]
    assert lists("/nginx/access?sort=-addresses") == ["spare", "lan"]
    assert lists("/nginx/access?everyone=allow") == ["spare"]
    assert lists("/nginx/access?q=198.51") == ["spare"]
    assert lists("/nginx/access?everyone=<script>") == ["spare", "lan"]  # unknown: only the last order counts


def test_copies_of_the_policy_sort_and_filter(client, policy, settings):
    for mode in ("prevent-learn", "detect-learn"):
        sha = re.search(r'name="sha256" value="(\w+)"', client.get("/sites").text)[1]
        csrf_post(client, "/rules/mode", {"host": "Any", "mode": mode, "sha256": sha, "confirmed": "1"})
    get = lambda url: re.findall(r'data-backup="([^"]+)"', client.get(url).text)  # noqa: E731
    newest = get("/settings/backups")
    assert len(newest) >= 1 and get("/settings/backups?sort=time") == newest[::-1]
    assert "Nothing matches" in client.get("/settings/backups?q=nothing-like-it").text


def log_line(store, seconds, severity, message):
    at = to_agent_ts(datetime.now(UTC) - timedelta(seconds=seconds))
    raw = f'{{"eventTime": "{at}", "eventSeverity": "{severity}", "eventName": "{message}"}}'
    store.ingest([(at, message, at, "system", message, severity, raw)], [], {})


def test_the_log_sorts_and_filters(client):
    store = client.app.state.store
    for seconds, severity, message in ((30, "High", "disk 100%_full"), (20, "Info", "hello"), (10, "Critical", "stop")):
        log_line(store, seconds, severity, message)

    def lines(url):
        html = client.get(url).text
        return [unescape(m).strip() for m in re.findall(r"<summary>([^<]*)</summary>", html.split('id="log"')[1])]

    assert lines("/agent?page=1") == ["stop", "hello", "disk 100%_full"]
    assert lines("/agent?sort=time") == ["disk 100%_full", "hello", "stop"]
    assert lines("/agent?sort=-severity") == ["stop", "disk 100%_full", "hello"]
    assert lines("/agent?severity=High") == ["disk 100%_full"]
    assert lines("/agent?q=100%25_f") == ["disk 100%_full"] and lines("/agent?q=1_0") == []
    html = client.get("/agent?severity=High&kind=system").text
    assert "Severity: High" in chips(html) and '<details class="agent-log" id="log" open>' in html
    assert re.search(r'href="/agent\?kind=text&amp;[^"]*severity=High#log"', html)  # the kinds keep the filter
    assert client.get("/agent?sort=raw;--&severity=x").status_code == 200


def test_the_sites_on_the_overview(hclient):  # noqa: F811
    answered(hclient, "app.example.com", (20, 200))
    answered(hclient, "quiet.example.net", (90, 502), (5, 502))
    tiles = lambda url: re.findall(r'data-site="([^"]+)"', hclient.get(url).text)  # noqa: E731
    everything = tiles("/dashboard")
    assert everything[0] == "quiet.example.net"
    assert tiles("/dashboard?sort=name") == sorted(everything)
    html = hclient.get("/dashboard?range=7d&state=running").text
    assert re.findall(r'data-site="([^"]+)"', html) == ["app.example.com"]
    assert f"1 of {len(everything)}" in chips(html)
    asks = unescape(re.search(r'id="site-tiles" hx-get="([^"]+)"', html)[1])
    assert "range=7d" in asks and "state=running" in asks and "sort=name" in asks
    assert tiles(asks) == ["app.example.com"]  # an open page keeps the filter
