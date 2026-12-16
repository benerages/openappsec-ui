"""The sites page: rules of the policy and server blocks of nginx in one list; the menu's number."""

import re
from dataclasses import replace

import httpx
import pytest

from openappsec_ui.tuning import TuningClient
from test_events_web import add, ev

VHOST = "server {{\n    listen 443 ssl;\n    server_name {names};\n    location / {{ proxy_pass http://127.0.0.1:3003; }}\n}}\n"


@pytest.fixture
def sclient(make_client, policy, tmp_path):
    """nginx has app.example.com (own rule), git.example.org (default rule) and a wildcard site."""
    conf, extra = tmp_path / "conf", tmp_path / "extra"
    conf.mkdir()
    extra.mkdir()
    for name, names in (("app", "app.example.com"), ("git", "git.example.org"), ("wild", "*.example.net")):
        (extra / f"{name}.conf").write_text(VHOST.format(names=names))
    c = make_client(proxy_conf_dir=str(conf), proxy_extra_conf_dir=str(extra))
    c.app.state.tuning = TuningClient(c.app.state.settings, transport=httpx.MockTransport(
        lambda r: httpx.Response(200, json={"statistics": {"readinessDisplayName": "Primary School"}})))
    return c


def row(html, attribute):
    m = re.search(r'<tr class="host" ' + re.escape(attribute) + r">(.*?)</tr>", html, re.S)
    assert m, attribute
    return " ".join(re.sub(r"<(?!a |select|option)[^>]+>", " ", m.group(1)).split())


def test_a_site_with_its_own_rule_is_one_row(sclient):
    html = sclient.get("/sites").text
    app = row(html, 'data-manual="app.conf"')
    assert "http://127.0.0.1:3003" in app and "Primary School" in app
    assert '<option value="detect-learn" selected>Detect + learn' in app
    assert 'data-host="app.example.com"' not in html
    assert 'data-host="shop.example.com"' in html  # a rule nginx has no block for


def test_a_site_without_a_rule_shows_the_default_one(sclient):
    html = sclient.get("/sites").text
    git = row(html, 'data-manual="git.conf"')
    assert "default rule" in git and "<select" not in git
    assert "<select" in row(html, 'data-host="Any"') and "All other sites" in html


def test_open_events_are_counted_for_the_right_row(sclient):
    add(sclient, ev(path="/a"), ev(path="/b", host="Any", http_host="git.example.org"),
        ev(path="/c", host="Any", http_host="x.example.net"), ev(path="/d", host="Any", http_host="y.example.net"),
        ev(path="/e", host="Any", http_host="192.0.2.1"))
    html = sclient.get("/sites").text
    assert "1 open" in row(html, 'data-manual="app.conf"') and "1 open" in row(html, 'data-manual="git.conf"')
    assert "2 open" in row(html, 'data-manual="wild.conf"')
    assert "1 open" in row(html, 'data-host="Any"')
    assert 'href="/events?open=1&amp;site=git.example.org"' in html
    assert "none open" in row(html, 'data-host="shop.example.com"')


def test_every_open_link_lists_the_events(sclient):
    add(sclient, ev(path="/a"), ev(path="/b", host="Any", http_host="git.example.org"),
        ev(path="/c", host="Any", http_host="x.example.net"), ev(path="/d", host="Any", http_host="y.example.net"))
    html = sclient.get("/sites").text.replace("&amp;", "&")
    links = re.findall(r'href="(/events\?open=1&[^"]+)"', html)
    assert len(links) == 3
    for link in links:
        assert '<div class="grp' in sclient.get(link).text, link


def test_the_page_works_without_the_policy(sclient, policy):
    policy.write_text("policies: [unclosed\n")
    r = sclient.get("/sites")
    assert r.status_code == 200 and "Policy file could not be read" in r.text
    assert 'data-manual="git.conf"' in r.text and "/hosts/mode" not in r.text


def test_old_addresses_lead_here(client, policy):
    for old in ("/hosts", "/nginx?done=added&host=app.example.com"):
        r = client.get(old, follow_redirects=False)
        assert r.status_code == 308 and r.headers["location"].startswith("/sites")
    assert "Added; nginx tested" in client.get("/nginx?done=added&host=app.example.com").text


# --- the number in the menu -------------------------------------------------------------------
def count(client):
    return re.search(r'data-count="([^"]*)"', client.get("/_status/open-count").text).group(1)


def test_menu_number_follows_events_and_policy(client, policy):
    assert count(client) == ""
    add(client, ev(path="/a"), ev(path="/b"))
    assert count(client) == "2"
    rule = '    - host: "app.example.com"\n'
    policy.write_text(policy.read_text().replace(rule, rule + "      exceptions: [a]\n", 1)
                      + "\nexceptions:\n  - name: a\n    action: accept\n    url:\n      - ^/a$\n")
    assert count(client) == "1"


def test_menu_number_is_counted_once_per_state(client, policy, monkeypatch):
    from openappsec_ui.web import open_events

    calls = []
    real = open_events.scan_groups

    async def scan(*args):
        calls.append(1)
        return await real(*args)

    monkeypatch.setattr(open_events, "scan_groups", scan)
    add(client, ev(path="/a"))
    assert [count(client), count(client), client.get("/sites").status_code] == ["1", "1", 200]
    assert len(calls) == 1
    client.app.state.store.insert_event("later", "later", replace(ev(path="/z"), ref_id="z"))
    assert count(client) == "2" and len(calls) == 2


def test_menu_number_without_the_policy(client):
    assert count(client) == ""


# --- frame ------------------------------------------------------------------------------------
def test_every_static_file_is_served_under_its_own_version(client, policy):
    html = client.get("/sites").text
    urls = set(re.findall(r'(?:href|src)="(/static/[^"]+)"', html))
    assert {u.split("?")[0] for u in urls} == {"/static/style.css", "/static/app.js", "/static/htmx.min.js",
                                               "/static/theme.js", "/static/logo.svg", "/static/touch-icon.png"}
    for url in urls:
        assert "?v=" in url and client.get(url).status_code == 200, url
    css = client.get("/static/style.css").text
    fonts = re.findall(r'url\("([^"]+)"\)', css)
    assert len(fonts) == 2 and all(client.get(f"/static/{f}").status_code == 200 for f in fonts)
    assert "http://" not in css and "https://" not in css  # nothing from other servers


def test_one_menu_item_is_current(client, policy):
    for path, label in (("/", "Overview"), ("/events", "Events"), ("/tuning", "Sites"), ("/nginx/access", "Sites"),
                        ("/settings/backups", "Settings")):
        html = client.get(path).text
        side = html.split('<nav aria-label="Main">')[1].split("</nav>")[0]
        current = re.findall(r'<a [^>]*aria-current="page">(.*?)</a>', side, re.S)
        assert len(current) == 1 and label in current[0], path


def test_menu_number_follows_the_removal_of_old_events(client, policy):
    add(client, ev(path="/old", minutes_ago=60 * 24 * 5), ev(path="/new"))
    assert count(client) == "2"
    assert client.app.state.store.purge_older_than(2) == 1
    assert count(client) == "1"


def test_an_incomplete_count_is_kept_only_for_a_while(client, policy, monkeypatch):
    from openappsec_ui.web import open_events, routes_events

    add(client, ev(path="/a"))
    real, calls = routes_events.scan_groups, []

    async def scan(*args):
        calls.append(1)
        result = await real(*args)
        result.incomplete = len(calls) == 1
        return result

    now = [1000.0]
    monkeypatch.setattr(open_events, "scan_groups", scan)
    monkeypatch.setattr(open_events, "monotonic", lambda: now[0])
    count(client)
    count(client)
    assert len(calls) == 1  # a slow pattern does not cost its time again on every page
    now[0] += open_events.INCOMPLETE_SECONDS + 1
    count(client)
    assert len(calls) == 2
    now[0] += 10 * open_events.INCOMPLETE_SECONDS
    count(client)
    assert len(calls) == 2  # a complete one stays


@pytest.mark.parametrize("name", ["_", r"~^(a|b)\.example\.com$"])
def test_events_link_of_a_block_without_an_exact_name_uses_the_rule(name):
    from openappsec_ui.web.routes_sites import Site

    site = Site(name=name, names=[name], kind="file", rule="Any", events=5)
    assert site.url(view="list") == "/events?view=list&host=Any"


def test_none_open_is_only_said_when_everything_was_checked(sclient, monkeypatch):
    from openappsec_ui.web import routes_events

    add(sclient, ev(path="/a"), ev(path="/b", host="Any", http_host="git.example.org"))
    assert "none open" in row(sclient.get("/sites").text, 'data-host="shop.example.com"')
    sclient.app.state.open_cache.clear()
    monkeypatch.setattr(routes_events, "OPEN_SCAN_LIMIT", 1)
    assert "none open" not in sclient.get("/sites").text
