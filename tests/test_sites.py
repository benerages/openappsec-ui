"""The sites page: rules of the policy and server blocks of nginx in one list; the menu's number."""

import re
import textwrap
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from oas_waf_control.tuning import TuningClient
from support import add, ev, insert_event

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
    c.app.state.tuning = TuningClient(
        c.app.state.settings,
        transport=httpx.MockTransport(
            lambda r: httpx.Response(200, json={"statistics": {"readinessDisplayName": "Primary School"}})
        ),
    )
    return c


def row(html, attribute):
    m = re.search(r'<tr class="host" ' + re.escape(attribute) + r">(.*?)</tr>", html, re.S)
    assert m, attribute
    return " ".join(re.sub(r"<(?!a |select|option)[^>]+>", " ", m.group(1)).split())


def test_a_site_with_its_own_rule_is_one_row(sclient):
    html = sclient.get("/sites").text
    app = row(html, 'data-manual="app.conf"')
    assert "http://127.0.0.1:3003" in app and "Primary School" in app
    assert '<option value="detect-learn" selected>Watch only' in app
    assert 'data-host="app.example.com"' not in html
    assert 'data-host="shop.example.com"' not in html  # nginx has no block for this rule


def test_a_site_without_a_rule_shows_the_default_one(sclient):
    html = sclient.get("/sites").text
    git = row(html, 'data-manual="git.conf"')
    assert "same as the default" in git and "<select" not in git
    assert "<select" in row(html, 'data-host="Any"') and "Default for new sites" in html


def test_the_default_stands_apart_and_says_for_how_many_sites_it_is(sclient, policy):
    html = sclient.get("/sites").text
    sites, _, apart = html.partition('<tbody class="apart">')
    assert 'data-manual="git.conf"' in sites and 'data-host="Any"' not in sites
    assert 'data-host="Any"' in apart and "data-manual" not in apart
    # git.example.org and *.example.net; what the list shows does not change it
    for page in (html, sclient.get("/sites?q=Any").text):
        assert "Applies to sites without their own settings: currently 2" in page


def test_the_default_is_found_by_its_name_and_is_alone_then(sclient):
    def table(query):
        return sclient.get(f"/sites?q={query}").text.split('id="site-table"')[1].split("</table>")[0]

    alone, without = table("for+new"), table("git")
    assert alone.count("<tbody") == 1 and '<tbody class="apart">' in alone and 'data-host="Any"' in alone
    assert without.count("<tbody") == without.count("</tbody>") == 1 and "apart" not in without


def test_the_default_says_that_it_is_for_no_site_now(sclient):
    extra = Path(sclient.app.state.settings.proxy_extra_conf_dir)
    for name in ("git", "wild"):
        (extra / f"{name}.conf").unlink()
    # nginx's answer to a name that nobody serves is no site
    (extra / "default.conf").write_text(
        "server {\n    listen 443 ssl default_server;\n    server_name _;\n    return 444;\n}\n"
    )
    assert "Applies to sites without their own settings: currently none" in sclient.get("/sites").text


def test_the_default_does_not_count_sites_that_nobody_can_know(client, policy):
    html = client.get("/sites").text
    assert "Applies to sites without their own settings<" in html and "currently" not in html


def test_the_note_after_a_switch_names_the_default(sclient):
    for mode, said in (("prevent-learn", "blocks attacks"), ("inactive", "is not checked")):
        assert f"The default for new sites {said}." in sclient.get(f"/sites?now={mode}&host=Any").text
    html = sclient.get("/sites?now=prevent-learn&host=app.example.com,Any").text
    assert "app.example.com, the default for new sites block attacks." in html
    html = sclient.get("/sites?now=prevent-learn&host=Any,app.example.com").text
    assert "The default for new sites, app.example.com block attacks." in html


def test_open_events_are_counted_for_the_right_row(sclient):
    add(
        sclient,
        ev(path="/a"),
        ev(path="/b", host="Any", http_host="git.example.org"),
        ev(path="/c", host="Any", http_host="x.example.net"),
        ev(path="/d", host="Any", http_host="y.example.net"),
        ev(path="/e", host="Any", http_host="192.0.2.1"),
    )
    html = sclient.get("/sites").text
    assert "1 open" in row(html, 'data-manual="app.conf"') and "1 open" in row(html, 'data-manual="git.conf"')
    assert "2 open" in row(html, 'data-manual="wild.conf"')
    assert "1 open" in row(html, 'data-host="Any"')
    assert 'href="/events?open=1&amp;site=git.example.org"' in html


def test_a_hidden_group_is_not_counted_as_open(sclient):
    add(sclient, ev(path="/a"), ev(path="/b"), ev(path="/c", host="Any", http_host="git.example.org"))
    assert "2 open" in row(sclient.get("/sites").text, 'data-manual="app.conf"')
    sclient.app.state.store.add_hide("group", ("app.example.com", "/a", "SQL Injection", "id"), "", "noise", "admin")
    html = sclient.get("/sites").text
    assert "1 open" in row(html, 'data-manual="app.conf"') and "1 open" in row(html, 'data-manual="git.conf"')
    sclient.app.state.store.add_hide("source", None, "192.0.2.7", "noise", "admin")  # every event's address
    assert "none open" in row(sclient.get("/sites").text, 'data-manual="app.conf"')


def test_every_open_link_lists_the_events(sclient):
    add(
        sclient,
        ev(path="/a"),
        ev(path="/b", host="Any", http_host="git.example.org"),
        ev(path="/c", host="Any", http_host="x.example.net"),
        ev(path="/d", host="Any", http_host="y.example.net"),
    )
    html = sclient.get("/sites").text.replace("&amp;", "&")
    links = re.findall(r'href="(/events\?open=1&[^"]+)"', html)
    assert len(links) == 3
    for link in links:
        assert '<div class="grp' in sclient.get(link).text, link


def test_the_page_works_without_the_policy(sclient, policy):
    policy.write_text("policies: [unclosed\n")
    r = sclient.get("/sites")
    assert r.status_code == 200 and "The protection settings could not be read" in r.text
    assert 'data-manual="git.conf"' in r.text and "/rules/mode" not in r.text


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
    policy.write_text(
        policy.read_text().replace(rule, rule + "      exceptions: [a]\n", 1)
        + "\nexceptions:\n  - name: a\n    action: accept\n    url:\n      - ^/a$\n"
    )
    assert count(client) == "1"


def test_menu_number_is_counted_once_per_state(client, policy, monkeypatch):
    from oas_waf_control import open_groups

    calls = []
    real = open_groups.scan_groups

    async def scan(*args):
        calls.append(args[3])  # the check before, if only new events are checked
        return await real(*args)

    monkeypatch.setattr(open_groups, "scan_groups", scan)
    add(client, ev(path="/a"))
    assert [count(client), count(client), client.get("/sites").status_code] == ["1", "1", 200]
    assert calls == [None]
    insert_event(client.app.state.store, "later", "later", replace(ev(path="/z"), ref_id="z"))
    assert count(client) == "2" and len(calls) == 2 and calls[1] is not None


def test_menu_number_without_the_policy(client):
    """Not known is not the same as nothing to do."""
    assert count(client) == "?" and "could not be read" in client.get("/_status/open-count").text


# --- frame ------------------------------------------------------------------------------------
def test_every_static_file_is_served_under_its_own_version(client, policy):
    html = client.get("/sites").text
    urls = set(re.findall(r'(?:href|src)="(/static/[^"]+)"', html))
    assert {u.split("?")[0] for u in urls} == {
        "/static/style.css",
        "/static/app.js",
        "/static/htmx.min.js",
        "/static/theme.js",
        "/static/logo.svg",
        "/static/touch-icon.png",
    }
    for url in urls:
        assert "?v=" in url and client.get(url).status_code == 200, url
    css = client.get("/static/style.css").text
    fonts = re.findall(r'url\("([^"]+)"\)', css)
    assert len(fonts) == 2 and all(client.get(f"/static/{f}").status_code == 200 for f in fonts)
    assert "http://" not in css and "https://" not in css  # nothing from other servers


def test_one_menu_item_is_current(client, policy):
    for path, label in (
        ("/", "Overview"),
        ("/events", "Events"),
        ("/tuning", "Learning"),
        ("/nginx/access", "Sites"),
        ("/settings/backups", "Settings"),
    ):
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
    from oas_waf_control import open_groups

    add(client, ev(path="/a"))
    real, calls = open_groups.scan_groups, []

    async def scan(*args):
        calls.append(args[3])
        result = await real(*args)
        result.incomplete = len(calls) == 1
        return result

    now = [1000.0]
    monkeypatch.setattr(open_groups, "scan_groups", scan)
    monkeypatch.setattr(open_groups, "monotonic", lambda: now[0])
    count(client)
    count(client)
    assert len(calls) == 1  # a slow pattern does not cost its time again on every page
    insert_event(client.app.state.store, "later", "later", replace(ev(path="/z"), ref_id="z"))
    assert count(client) == "2" and len(calls) == 2 and calls[1] is not None  # only the new group
    now[0] += open_groups.INCOMPLETE_SECONDS + 1
    count(client)
    assert len(calls) == 3 and calls[2] is None  # everything again, as the first check was incomplete
    now[0] += 10 * open_groups.INCOMPLETE_SECONDS
    count(client)
    assert len(calls) == 3  # a complete one stays


@pytest.mark.parametrize("name", ["_", r"~^(a|b)\.example\.com$", ".example.com"])
def test_events_link_of_a_block_without_an_exact_name_uses_the_rule(name):
    from oas_waf_control.web.sites_view import Site

    site = Site(name=name, names=[name], kind="file", rule="Any", events=5)
    assert site.links(view="list") == ["/events?view=list&host=Any"]
    site.seen = {("b.example.com", ""), ("a.example.com", "")}
    assert site.links(view="list") == ["/events?view=list&site=a.example.com&site=b.example.com"]


@pytest.mark.parametrize("names", [[f"{'x' * 60}{i}.example.com" for i in range(100)], [f"a{i}.b" for i in range(201)]])
def test_names_that_do_not_fit_in_one_address_are_split(names):
    from urllib.parse import parse_qs, urlsplit

    from oas_waf_control.web.routes_events import SITES_MAX
    from oas_waf_control.web.site_rows import URL_MAX, Site

    site = Site(name="_", names=["_"], kind="file", rule="Any", seen={(n, "") for n in names})
    links = site.links(view="list")
    parts = [parse_qs(urlsplit(link).query) for link in links]
    assert len(links) > 1 and all(len(link) <= URL_MAX for link in links)
    assert all(len(p["site"]) <= SITES_MAX and "host" not in p and p["view"] == ["list"] for p in parts)
    assert sorted(n for p in parts for n in p["site"]) == sorted(names)  # each once, none from another row


def test_every_part_of_a_long_list_is_linked(sclient):
    add(sclient, *(ev(path="/a", host="Any", http_host=f"{'x' * 60}{i}.example.net") for i in range(40)))
    wild = re.search(r'data-manual="wild.conf">(.*?)</tr>', sclient.get("/sites").text, re.S).group(1)
    assert ">40 in 24 h" in wild and "</a>, continued: <a" in wild and ">part 2</a>" in wild


def test_none_open_is_only_said_when_everything_was_checked(sclient, monkeypatch):
    from oas_waf_control import open_groups

    add(sclient, ev(path="/a"), ev(path="/b", host="Any", http_host="git.example.org"))
    assert "none open" in row(sclient.get("/sites").text, 'data-manual="wild.conf"')
    sclient.app.state.open_cache.clear()
    monkeypatch.setattr(open_groups, "OPEN_SCAN_LIMIT", 1)
    assert "none open" not in sclient.get("/sites").text


@pytest.fixture
def mixed(sclient):
    """One file for three names: two with a rule each, one that the default rule decides for."""
    files = sclient.app.state.settings.proxy_extra_conf_dir
    with open(f"{files}/app.conf", "w") as fh:
        fh.write(VHOST.format(names="www.example.com app.example.com shop.example.com"))
    return sclient


def rows_of(html, filename):
    found = re.findall(rf'<tr class="host" data-manual="{re.escape(filename)}">(.*?)</tr>', html, re.S)
    return {re.sub(r"<[^>]+>", "", re.search(r'cell-title">(.*?)</span>', r, re.S).group(1)).strip(): r for r in found}


def test_a_file_whose_names_have_different_rules_is_a_row_per_rule(mixed):
    html = mixed.get("/sites").text
    rows = rows_of(html, "app.conf")
    assert set(rows) == {"www.example.com", "app.example.com", "shop.example.com"}
    assert "<select" not in rows["www.example.com"] and "same as the default" in rows["www.example.com"]
    for name in ("app.example.com", "shop.example.com"):
        assert f'name="host" value="{name}"' in rows[name] and f'data-label="{name}"' in rows[name]
    assert "also serves" in rows["app.example.com"] and "shop.example.com" in rows["app.example.com"]
    assert 'data-host="shop.example.com"' not in html  # nginx does serve it


def test_events_of_a_file_with_several_names_are_linked_by_name(mixed):
    add(
        mixed,
        ev(path="/a"),
        ev(path="/b", host="shop.example.com", http_host="shop.example.com"),
        ev(path="/c", host="Any", http_host="www.example.com"),
        ev(path="/x", host="Any", http_host="git.example.org"),
    )
    rows = rows_of(mixed.get("/sites").text, "app.conf")
    for name, row_html in rows.items():
        assert "1 open" in row_html and f"open=1&amp;site={name}" in row_html, name


def test_a_mode_for_a_wildcard_rule_is_confirmed_by_its_name(sclient, policy):
    policy.write_text(policy.read_text().replace('"shop.example.com"', '"*.example.org"'))
    git = re.search(r'data-manual="git.conf">(.*?)</tr>', sclient.get("/sites").text, re.S).group(1)
    assert 'data-label="every site of the settings *.example.org"' in git


def test_a_wildcard_rule_among_the_names_is_confirmed_by_its_name(sclient, policy):
    policy.write_text(policy.read_text().replace('"shop.example.com"', '"*.example.org"'))
    with open(f"{sclient.app.state.settings.proxy_extra_conf_dir}/git.conf", "w") as fh:
        fh.write(VHOST.format(names="git.example.org *.example.org"))
    git = re.search(r'data-manual="git.conf">(.*?)</tr>', sclient.get("/sites").text, re.S).group(1)
    assert 'data-label="every site of the settings *.example.org"' in git


def test_the_wildcard_row_lists_exactly_its_events(sclient):
    add(
        sclient,
        ev(path="/c", host="Any", http_host="x.example.net"),
        ev(path="/d", host="Any", http_host="y.example.net"),
        ev(path="/e", host="Any", http_host="192.0.2.1"),
    )
    wild = re.search(r'data-manual="wild.conf">(.*?)</tr>', sclient.get("/sites").text, re.S).group(1)
    link = re.search(r'href="(/events\?open=1[^"]+)"', wild).group(1).replace("&amp;", "&")
    html = sclient.get(link).text
    assert html.count('<div class="grp') == 2 and "/e</code>" not in html
    assert html.count('type="hidden" name="site"') == 2  # kept by the filter form


def test_the_page_works_without_the_events(sclient, monkeypatch):
    import sqlite3

    def broken(*_args, **_kw):
        raise sqlite3.DatabaseError("database disk image is malformed")

    for name in ("dashboard_events", "query_groups", "events_stamp"):
        monkeypatch.setattr(sclient.app.state.store, name, broken)
    r = sclient.get("/sites?done=added&host=app.example.com")
    assert r.status_code == 200 and "Added; nginx tested" in r.text and "The events could not be read" in r.text
    assert 'data-manual="git.conf"' in r.text and "none open" not in r.text and "0 in 24 h" not in r.text


def test_too_many_variants_of_one_site_say_nothing_about_another(sclient, monkeypatch):
    from oas_waf_control import open_groups

    monkeypatch.setattr(open_groups, "VARIANT_LIMIT", 1)
    add(
        sclient,
        ev(path="/a", host="Any", http_host="git.example.org"),
        ev(path="/a", host="Any", http_host="git.example.org", minutes_ago=9, source_ip="192.0.2.99"),
    )
    html = sclient.get("/sites").text
    assert "1 open" in row(html, 'data-manual="git.conf"') and "none open" in row(html, 'data-manual="app.conf"')


def test_learning_statistics_are_asked_a_few_at_a_time(client):
    import asyncio

    from oas_waf_control import tuning

    running, most = 0, 0

    class Slow:
        configured = True

        async def stats(self, rule):
            nonlocal running, most
            running += 1
            most = max(most, running)
            await asyncio.sleep(0.01)
            running -= 1
            return {}

    rules = [f"r{i}.example.com" for i in range(10)]
    results = asyncio.run(tuning.stats_by_rule(Slow(), rules, 5))
    assert results == {r: {} for r in rules} and most == tuning.STATS_PARALLEL


def link(html, text):
    found = re.search(r'href="(/events[^"]*)"[^>]*>\s*' + text, html)
    assert found, text
    return found.group(1).replace("&amp;", "&")


def listed(client, url):
    return int(re.search(r'<p class="muted">(\d+) (?:groups?|events?)', client.get(url).text).group(1))


def test_events_of_a_rule_that_is_gone_are_found_by_the_links(client, policy):
    gone = dict(host="old.example.org", http_host="old.example.org")
    add(client, ev(**gone), ev(path="/any", host="Any", http_host="old.example.org", minutes_ago=9))
    html = row(client.get("/sites").text, 'data-host="Any"')
    assert listed(client, link(html, "2 open")) == 2 and listed(client, link(html, "2 in 24 h")) == 2


def everything(client, html, text):
    """The number in a cell, and how many the lists it links to have together."""
    text = "(?:<strong>)?" + text
    cell = html[re.search(r">\s*" + text, html).start() :].split('title="Single')[0]
    first = link(html, text)
    parts = [p.replace("&amp;", "&") for p in re.findall(r'<a href="(/events[^"]*)">part', cell)]
    return sum(listed(client, url) for url in [first, *parts])


def test_the_links_list_only_what_the_row_counts(client, policy):
    """The default rule decided for a request of a site that has its own rule by now; and another
    event came from a rule that is gone."""
    add(
        client,
        ev(path="/gone", host="old.example.org", http_host="old.example.org"),
        ev(path="/default", host="Any", http_host="app.example.com"),
        ev(path="/own", host="app.example.com", http_host="app.example.com"),
    )
    page = client.get("/sites").text
    default, own = row(page, 'data-host="Any"'), row(page, 'data-host="app.example.com"')
    assert everything(client, default, "2 open") == 2 and everything(client, default, "2 in 24 h") == 2
    assert everything(client, own, "1 open") == 1 and everything(client, own, "1 in 24 h") == 1


def test_events_of_the_rarer_rule_are_in_the_list_too(client, policy):
    old = dict(http_host="old.example.org")
    text = policy.read_text().replace("mode: detect-learn", "mode: detect-learn\n    exceptions: [c]", 1)
    policy.write_text(text + "exceptions:\n  - name: c\n    action: skip\n    url: [^/c$]\n")
    add(
        client,
        ev(path="/a", host="Any", **old),
        ev(path="/b", host="Any", **old),
        ev(path="/c", host="old.example.org", **old),  # not open, so only the count of the day has it
    )
    html = row(client.get("/sites").text, 'data-host="Any"')
    assert everything(client, html, "3 in 24 h") == 3


def test_each_name_of_a_rule_has_a_group_of_its_own(client, policy):
    policy.write_text(policy.read_text().replace('"app.example.com"', '"*.example.com"'))
    add(client, *(ev(host="*.example.com", http_host=f"{n}.example.com", ref_id=n) for n in "abc"))
    html = row(client.get("/sites").text, 'data-host="*.example.com"')
    assert listed(client, link(html, "3 open")) == 3 and count(client) == "3"


def test_the_link_of_the_last_day_shows_yesterday_and_today(client, policy):
    add(client, ev(), *(ev(minutes_ago=60 * 24 * 3 + i, ref_id=f"o{i}") for i in range(4)))
    html = row(client.get("/sites").text, 'data-host="app.example.com"')
    assert listed(client, link(html, "1 in 24 h")) == 1


def test_the_event_list_uses_the_check_of_the_menu(client, policy, monkeypatch):
    from oas_waf_control import open_groups

    add(client, ev())
    calls = []
    real = open_groups.scan_groups

    def scan_groups(*args, **kw):
        calls.append(args[1])
        return real(*args, **kw)

    monkeypatch.setattr(open_groups, "scan_groups", scan_groups)
    assert count(client) == "1"
    assert client.get("/events?open=1").status_code == 200 and len(calls) == 1


def test_each_row_says_whether_the_site_is_examined(sclient, tmp_path):
    from datetime import UTC, datetime

    from test_protection_state import working

    working(sclient.app.state.store, datetime.now(UTC))
    extra = tmp_path / "extra"
    on = (extra / "app.conf").read_text().replace("    location", "    waf on;\n    location")
    (extra / "app.conf").write_text(on)
    (extra / "git.conf").write_text(on.replace("waf on", "waf off").replace("app.example.com", "git.example.org"))
    html = sclient.get("/sites").text
    app = row(html, 'data-manual="app.conf"')
    assert "Not checked" not in app and "Not known whether" not in app
    assert "Not checked: switched off in nginx" in row(html, 'data-manual="git.conf"')
    assert "Not known whether checked: its nginx file" in row(html, 'data-manual="wild.conf"')
    sclient.app.state.store.set_state("agent_running", "stopped")
    html = sclient.get("/sites").text
    assert "Not checked: OAS WAF is stopped" in row(html, 'data-manual="app.conf"')
    assert "Not checked: switched off in nginx" in row(html, 'data-manual="git.conf"')


def test_nginx_files_without_a_site_are_not_in_the_list(sclient):
    extra = Path(sclient.app.state.settings.proxy_extra_conf_dir)
    (extra / "00-default.conf").write_text(
        "server {\n    listen 443 ssl default_server;\n    server_name _;\n    return 444;\n}\n"
    )
    (extra / "maps.conf").write_text("map $uri $known {\n    default 0;\n}\n")
    (extra / "all.conf").write_text(VHOST.format(names="_"))  # it hands every name on, so it is a site
    html = sclient.get("/sites").text
    table, _, other = html.partition('id="other-files"')
    assert "00-default.conf" not in table and "maps.conf" not in table and "all.conf" in table
    assert "Other nginx files (2)" in other
    first, second = re.findall(r'<tr data-manual="(?:00-default|maps).conf">.*?</tr>', other, re.S)
    assert "Keep it" in first and "Remove" not in first and "Edit" in first
    assert "Settings for nginx without a site" in second and 'action="/nginx/files/delete"' in second
    assert "nobody asked nginx" not in other  # no state of a site


LISTEN = "listen 443 ssl default_server; server_name _;"


@pytest.mark.parametrize(
    "text",
    [
        "server { listen 443 ssl; server_name ~^(.+)\\.example\\.com$; location / { fastcgi_pass php:9000; } }",
        "server { listen 80; server_name ~^www\\.; return 301 https://example.com; }",
        f"server {{ {LISTEN} root /var/www/html; }}",
        f"server {{ {LISTEN} }}",  # nginx has a folder of its own for that
        f"server {{ {LISTEN} location / {{ grpc_pass grpc://app; }} }}",
        f"server {{ {LISTEN} location / {{ return 404; }} location /files {{ root /srv; }} }}",
        f"server {{ {LISTEN} location /a {{ return 404; }} }}",
        f"server {{ {LISTEN} location / {{ return 404; location /a {{ root /srv; }} }} }}",
        f"server {{ {LISTEN} location / {{ return 404; }} location ~ /.well-known/acme-challenge|/a {{ root /srv; }} }}",
        f"server {{ {LISTEN} location / {{ return 404; }} location /.well-known/acme-challenge {{ include /x; }} }}",
        f"server {{ {LISTEN} include /etc/nginx/more.conf; return 444; }}",
        f"server {{ {LISTEN} rewrite ^/a /b last; return 444; location /b {{ root /srv; }} }}",
        f"server {{ {LISTEN} return 503; error_page 503 @later; location @later {{ root /srv; }} }}",
        "server { listen 80; listen 443 ssl; ssl_reject_handshake on; }",
        f"server {{ {LISTEN} location / {{ try_files $uri @no; }} location @no {{ return 444; }} }}",
        f"server {{ {LISTEN} location / {{ try_files /none $uri @no; }} location @no {{ return 444; }} }}",
        f"server {{ {LISTEN} location / {{ try_files /index.html @no; }} location @no {{ return 444; }} }}",
        f"server {{ {LISTEN} location / {{ try_files /start/ @no; }} location @no {{ return 444; }} }}",
        f"server {{ {LISTEN} location / {{ try_files /none /index.html; }} }}",
        f"server {{ {LISTEN} location / {{ try_files /none @no; }} }}",  # nginx answers 500, or an unread file has it
        f"server {{ {LISTEN} location / {{ try_files /none @no; }} location @no {{ root /srv; }} }}",
        f"server {{ {LISTEN} location / {{ try_files /none @no; }} location @no {{ if ($a) {{ }} return 444; }} }}",
        f"server {{ {LISTEN} location / {{ rewrite ^ /b; try_files /none @no; }} location @no {{ return 444; }} }}",
        f"server {{ {LISTEN} location / {{ try_files /none =404; }} error_page 404 /a.html; location = /a.html {{ root /srv; }} }}",
        f"server {{ {LISTEN} location / {{ return 404; }} error_page 404 @a; }}",
        f"server {{ {LISTEN} location / {{ return 404; }} error_page 404 $page; }}",
        f"server {{ {LISTEN} location / {{ return 404; error_page 404 /a; }} }}",
        f"server {{ {LISTEN} error_page 404 /.well-known/acme-challenge/a; location / {{ return 404; }} "
        "location /.well-known/acme-challenge/ { root /srv; } }",
        f"server {{ {LISTEN} location /a {{ try_files /none =404; }} }}",
        "include /etc/nginx/more/*.conf;",
        "stream { server { listen 1; proxy_pass a:1; } }",
        "server { listen 80; ",
    ],
)
def test_a_file_that_may_serve_something_is_a_site(sclient, text):
    extra = Path(sclient.app.state.settings.proxy_extra_conf_dir)
    (extra / "other.conf").write_text(text)
    html = sclient.get("/sites").text
    assert 'data-manual="other.conf"' in html.partition('id="other-files"')[0] and 'id="other-files"' not in html


def test_a_link_may_be_a_site(sclient, tmp_path):
    extra = Path(sclient.app.state.settings.proxy_extra_conf_dir)
    (tmp_path / "linked").write_text(VHOST.format(names="x.example.com"))
    (extra / "link.conf").symlink_to(tmp_path / "linked")
    html = sclient.get("/sites").text
    assert "symlink" in row(html, 'data-manual="link.conf"') and 'id="other-files"' not in html


@pytest.mark.parametrize(
    "text",
    [
        "# nothing\n",
        "geoip2 /etc/nginx/country.mmdb { $country country iso_code; }\n",
        "upstream app { server 192.0.2.1; }\nlog_format a '$uri';\ngeo $x { default 0; }\n",
        "server { listen 80 default_server; return 301 https://$host$request_uri; }",
        "server { listen 443 ssl default_server; listen 443 quic; ssl_reject_handshake on; }",
        """server { listen 80 default_server; server_name _;
            location ^~ /.well-known/acme-challenge/ { root /var/www/acme; }
            location = /healthz { default_type text/plain; return 200 "ok"; }
            location / { return 301 https://$host$request_uri; } }""",
        # a return behind a try_files, so that the agent is asked first
        """server { listen 80 default_server; server_name _;
            location ^~ /.well-known/acme-challenge/ { root /var/www/acme; try_files $uri @unknown; }
            location / { try_files /none @unknown; }
            location @unknown { return 444; } }""",
        "server { listen 80; location / { try_files /none @a; } location @a { return 301 https://$host$request_uri; } }",
        "server { listen 80; location / { try_files '' /none =404; } }",
        "server { listen 80; try_files /none @unknown; location @unknown { return 444; } }",
        """server { listen 80 default_server; listen 443 ssl default_server; ssl_reject_handshake on;
            location / { try_files /none @unknown; } location @unknown { return 444; } }""",
        # what nginx refuses itself goes the same way
        """server { listen 80 default_server; error_page 400 405 /none; error_page 404 =444 @unknown;
            location / { try_files /none @unknown; } location @unknown { return 444; } }""",
    ],
)
def test_a_file_that_serves_nothing_is_no_site(sclient, text):
    extra = Path(sclient.app.state.settings.proxy_extra_conf_dir)
    (extra / "other.conf").write_text(text)
    table, _, other = sclient.get("/sites").text.partition('id="other-files"')
    assert "other.conf" in other and "other.conf" not in table


DEPLOY = Path(__file__).parent.parent / "deploy" / "nginx"


def servers_in(text):
    from oas_waf_control.nginx_syntax import parse

    top = parse(text)
    inside = [s for http in top if http.values[0] == "http" for s in http.children]
    return [text[s.start : s.end] for s in [*top, *inside] if s.values[0] == "server"]


def readme_servers():
    text = (DEPLOY.parent.parent / "README.md").read_text()
    blocks = (textwrap.dedent(b) for b in re.findall(r"^( *```nginx\n.*?)^ *```$", text, re.M | re.S))
    return [s for b in blocks if "listen 80 default_server" in b for s in servers_in(b.partition("\n")[2])]


def test_the_examples_examine_unknown_names_and_close_the_connection(settings):
    from oas_waf_control.nginx_syntax import parse
    from oas_waf_control.proxy_hosts.text import may_serve

    examples = [s for s in servers_in((DEPLOY / "nginx.conf").read_text()) if "listen 80 " in s]
    assert len(examples) == 1 and len(readme_servers()) == 1
    for text in examples + readme_servers():
        (server,) = parse(text)
        said = [s.values for s in server.children]
        assert ["listen", "80", "default_server"] in said and ["listen", "[::]:80", "default_server"] in said
        assert "return" not in [words[0] for words in said]  # that comes before the agent is asked
        inside = {s.values[-1]: [i.values for i in s.children] for s in server.children if s.values[0] == "location"}
        assert inside["/"] == [["try_files", "/none", "@unknown"]] and inside["@unknown"] == [["return", "444"]]
        assert ["waf_silent", "on"] in said  # also what the agent blocks
        refused = [words for words in said if words[0] == "error_page"]  # and what nginx refuses by itself
        assert len(refused) == 1 and {"400", "405", "414", "494"} < set(refused[0]) and refused[0][-1] == "/none"
        assert not may_serve(text, settings)


def test_the_example_of_this_interface_has_its_own_redirect():
    """The default server closes the connection, so each known name needs a server on port 80."""
    text = (DEPLOY / "conf.d" / "oas-waf-control.conf").read_text()
    lines = text.partition("# A protected application by hand")
    by_hand = re.sub(r"(?m)^# ?", "", lines[2].partition("# server {")[1] + lines[2].partition("# server {")[2])
    for part, name in ((lines[0], "appsec.example.com"), (by_hand, "app.example.com")):
        plain, tls = servers_in(part)
        assert "listen 80;" in plain and "listen 443 ssl;" in tls
        assert f"server_name {name};" in plain and f"server_name {name};" in tls
        assert "return 301 https://$host$request_uri;" in plain
        assert "listen [::]:80;" in plain and "listen [::]:443 ssl;" in tls  # else the default server answers over IPv6
