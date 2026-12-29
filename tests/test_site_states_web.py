"""The state of the sites on the overview and in the list of sites."""

import re
from datetime import UTC, datetime, timedelta
from html import unescape

import pytest

from oas_waf_control.agents import STATS
from oas_waf_control.site_health import PREFIX, Answers
from oas_waf_control.timefmt import to_agent_ts
from support import add, ev

VHOST = (
    "server {{\n    listen 443 ssl;\n    server_name {names};\n    waf {waf};\n"
    "    location / {{ proxy_pass http://127.0.0.1:3003; }}\n}}\n"
)
EXAMINED = '{"state": "ready", "connections": 4, "decisions": {"requests": 10, "passed": 10}}'


@pytest.fixture
def hclient(make_client, policy, tmp_path):
    """nginx has app, git and quiet; the agent works."""
    for name in ("conf", "extra", "logs"):
        (tmp_path / name).mkdir()
    for name, names, waf in (
        ("app", "app.example.com www.app.example.com", "on"),
        ("git", "git.example.org", "off"),
        ("quiet", "quiet.example.net", "on"),
    ):
        (tmp_path / "extra" / f"{name}.conf").write_text(VHOST.format(names=names, waf=waf))
    for name in ("app.example.com", "git.example.org", "quiet.example.net"):
        (tmp_path / "logs" / f"{name}.access.log").write_text("")
    c = make_client(
        proxy_conf_dir=str(tmp_path / "conf"),
        proxy_extra_conf_dir=str(tmp_path / "extra"),
        nginx_log_dir=str(tmp_path / "logs"),
    )
    store = c.app.state.store
    store.set_state("ingest_status", "connected")
    store.set_state("agent_running", "running")
    store.set_state(STATS, f"{to_agent_ts(datetime.now(UTC))} {EXAMINED}")
    return c


def answered(client, site, *items):
    found = Answers()
    for seconds, status in items:
        found.add(datetime.now(UTC) - timedelta(seconds=seconds), status)
    client.app.state.store.set_state(PREFIX + site, found.dump())


def text(html):
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", html)))


def tile(html, site):
    found = re.search(rf'<li class="site[^"]*" data-site="{re.escape(site)}".*?</li>', html, re.S)
    assert found, site
    return found[0]


def row(html, attribute):
    return re.search(r'<tr class="host" ' + re.escape(attribute) + r">(.*?)</tr>", html, re.S)[1]


def test_each_site_has_its_state_in_words(hclient):
    answered(hclient, "app.example.com", (20, 200))
    answered(hclient, "git.example.org", (90, 502), (10, 502))
    html = hclient.get("/dashboard").text
    assert "Running" in text(tile(html, "app.example.com"))
    assert "Service not reachable" in text(tile(html, "git.example.org"))
    assert "Not known yet" in text(tile(html, "quiet.example.net"))
    assert "1 of 3" in text(html)


def test_what_is_broken_comes_first_and_says_what_to_do(hclient):
    answered(hclient, "app.example.com", (20, 200))
    answered(hclient, "quiet.example.net", (90, 504), (10, 504))
    html = hclient.get("/dashboard").text
    order = re.findall(r'<li class="site[^"]*" data-site="([^"]+)"', html)
    assert order[0] == "quiet.example.net" and order[-1] == "app.example.com"
    assert "Check that the service runs" in text(html) and "2 answers were errors (504)" in text(html)


def test_the_list_of_sites_shows_the_three_parts(hclient):
    answered(hclient, "app.example.com", (20, 200))
    answered(hclient, "git.example.org", (20, 401))
    html = hclient.get("/sites").text
    app = text(row(html, 'data-manual="app.conf"').split('data-l="State"')[1].split("</td>")[0])
    assert "Running" in app and all(part in app for part in ("nginx", "Service", "Examined"))
    git = text(row(html, 'data-manual="git.conf"').split('data-l="State"')[1].split("</td>")[0])
    assert "Not examined" in git and "waf off" in git


def test_a_name_beside_the_first_one_finds_the_log(hclient):
    answered(hclient, "www.app.example.com", (20, 200))
    assert "Running" in text(tile(hclient.get("/dashboard").text, "app.example.com"))


def test_a_rule_without_a_site_has_no_state(hclient):
    cell = row(hclient.get("/sites").text, 'data-host="shop.example.com"').split('data-l="State"')[1].split("</td>")[0]
    assert "Running" not in cell and "Not known" not in cell


def test_names_that_nobody_serves_are_no_sites(hclient):
    """Scanners ask for any name, and nginx answers these from its default server."""
    add(hclient, ev(http_host="evil.example", host="Any"))
    assert 'class="site' in hclient.get("/dashboard").text
    assert not re.search(r'<li class="site[^"]*" data-site="evil.example"', hclient.get("/dashboard").text)


def test_a_name_in_a_log_is_text(hclient, tmp_path):
    (tmp_path / "logs" / '"><img src=x onerror=1>.access.log').write_text("")
    answered(hclient, '"><img src=x onerror=1>', (90, 502), (5, 502))
    assert "<img src=x" not in hclient.get("/dashboard").text


def test_without_logs_the_state_is_unknown_and_the_page_works(make_client, policy):
    client = make_client()
    add(client, ev())
    html = client.get("/dashboard").text
    assert "Not known yet" in text(tile(html, "app.example.com")) and "OAS_CONTROL_NGINX_LOG_DIR" in html


def test_without_the_files_of_nginx_a_name_that_only_a_scanner_asked_for_is_no_site_either(make_client, policy):
    client = make_client()
    add(client, ev(), *(ev(http_host=f"h{n}.scan.example", host="Any") for n in range(3)))
    for page in ("/dashboard", "/_status/sites"):
        assert re.findall(r'<li class="site[^"]*" data-site="([^"]+)"', client.get(page).text) == ["app.example.com"]


def test_an_open_page_gets_the_new_state(hclient):
    answered(hclient, "app.example.com", (20, 200))
    r = hclient.get("/_status/sites?range=24h")
    assert r.status_code == 200 and "<html" not in r.text
    assert "Running" in text(tile(r.text, "app.example.com"))
    assert hclient.get("/_status/sites?range=nope").status_code == 200


def test_a_stopped_agent_turns_running_sites_yellow(hclient):
    answered(hclient, "app.example.com", (20, 200))
    hclient.app.state.store.set_state("agent_running", "stopped")
    found = text(tile(hclient.get("/dashboard").text, "app.example.com"))
    assert "Not examined" in found and "Running" not in found


def test_a_log_without_a_server_block_is_a_site_only_with_a_host_name(hclient):
    hour = datetime.now(UTC).strftime("%Y-%m-%dT%H")
    counts = {(hour, name, "192.0.2.7"): (5, 0, 0) for name in ("default", "elsewhere.example.com")}
    hclient.app.state.store.add_traffic(counts, {})
    html = hclient.get("/dashboard").text
    assert 'data-site="elsewhere.example.com">\n  <a' in html and 'data-site="default">\n  <a' not in html


def test_old_numbers_of_the_agent_make_no_site_green(hclient):
    answered(hclient, "app.example.com", (20, 200))
    hclient.app.state.store.set_state(STATS, f"{to_agent_ts(datetime.now(UTC) - timedelta(hours=1))} {EXAMINED}")
    html = hclient.get("/dashboard").text
    assert '<li class="site unknown" data-site="app.example.com"' in html and "0 of 3" in text(html)


def test_the_browser_does_not_put_an_old_choice_on_another_site(hclient):
    """It would go by the place in the list after Back, and the order changes with the state of the sites."""
    html = hclient.get("/sites").text
    boxes = re.findall(r'<input type="checkbox" class="choose"[^>]*>', html)
    assert boxes and all('autocomplete="off"' in box for box in boxes)
    assert re.search(r'<form id="several"[^>]* autocomplete="off"', html)
