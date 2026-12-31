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
    found = re.search(rf'<li class="ov-site[^"]*" data-site="{re.escape(site)}".*?</li>', html, re.S)
    assert found, site
    return found[0]


def row(html, attribute):
    return re.search(r'<tr class="host" ' + re.escape(attribute) + r">(.*?)</tr>", html, re.S)[1]


def test_each_site_has_its_state_in_words(hclient):
    answered(hclient, "app.example.com", (20, 200))
    answered(hclient, "git.example.org", (90, 502), (10, 502))
    html = hclient.get("/dashboard").text
    assert "watch only" in text(tile(html, "app.example.com"))
    assert "app offline" in text(tile(html, "git.example.org"))
    assert "not known" in text(tile(html, "quiet.example.net"))
    assert "1 / 3" in text(html)


def test_what_is_broken_comes_first_and_says_what_to_do(hclient):
    answered(hclient, "app.example.com", (20, 200))
    answered(hclient, "quiet.example.net", (90, 504), (10, 504))
    html = hclient.get("/dashboard").text
    order = re.findall(r'data-site="([^"]+)"', html)
    assert order[0] == "quiet.example.net" and order[-1] == "app.example.com"
    html = hclient.get("/sites").text
    assert "Check that the app runs" in text(html) and "2 answers were errors (504)" in text(html)


def test_the_list_of_sites_shows_the_three_parts(hclient):
    answered(hclient, "app.example.com", (20, 200))
    answered(hclient, "git.example.org", (20, 401))
    html = hclient.get("/sites").text
    app = text(row(html, 'data-manual="app.conf"').split('data-l="State"')[1].split("</td>")[0])
    assert "Online" in app and all(part in app for part in ("nginx", "App", "Checked"))
    git = text(row(html, 'data-manual="git.conf"').split('data-l="State"')[1].split("</td>")[0])
    assert "Online, not checked" in git and "waf off" in git


def test_a_name_beside_the_first_one_finds_the_log(hclient):
    answered(hclient, "www.app.example.com", (20, 200))
    assert "watch only" in text(tile(hclient.get("/dashboard").text, "app.example.com"))


def test_names_that_nobody_serves_are_no_sites(hclient):
    """Scanners ask for any name, and nginx answers these from its default server."""
    add(hclient, ev(http_host="evil.example", host="Any"))
    html = hclient.get("/dashboard").text
    assert 'data-site="app.example.com"' in html and 'data-site="evil.example"' not in html


def test_a_name_in_a_log_is_text(hclient, tmp_path):
    (tmp_path / "logs" / '"><img src=x onerror=1>.access.log').write_text("")
    answered(hclient, '"><img src=x onerror=1>', (90, 502), (5, 502))
    assert "<img src=x" not in hclient.get("/dashboard").text


def test_without_logs_the_state_is_unknown_and_the_page_works(make_client, policy):
    client = make_client()
    add(client, ev())
    html = client.get("/dashboard").text
    assert "not known" in text(tile(html, "app.example.com")) and "OAS_CONTROL_NGINX_LOG_DIR" in html


def test_without_the_files_of_nginx_a_name_that_only_a_scanner_asked_for_is_no_site_either(make_client, policy):
    client = make_client()
    add(client, ev(), *(ev(http_host=f"h{n}.scan.example", host="Any") for n in range(3)))
    for page in ("/dashboard", "/_status/overview"):
        assert re.findall(r'data-site="([^"]+)"', client.get(page).text) == ["app.example.com"]


def test_an_open_page_gets_the_new_state(hclient):
    answered(hclient, "app.example.com", (20, 200))
    r = hclient.get("/_status/overview")
    assert r.status_code == 200 and "<html" not in r.text
    assert "watch only" in text(tile(r.text, "app.example.com"))


def test_a_stopped_agent_turns_running_sites_yellow(hclient):
    answered(hclient, "app.example.com", (20, 200))
    hclient.app.state.store.set_state("agent_running", "stopped")
    found = text(tile(hclient.get("/dashboard").text, "app.example.com"))
    assert "not checked" in found and "watch only" not in found


def test_a_log_without_a_server_block_is_a_site_only_with_a_host_name(hclient):
    hour = datetime.now(UTC).strftime("%Y-%m-%dT%H")
    counts = {(hour, name, "192.0.2.7"): (5, 0, 0) for name in ("default", "elsewhere.example.com")}
    hclient.app.state.store.add_traffic(counts, {})
    html = hclient.get("/dashboard").text
    assert 'data-site="elsewhere.example.com"' in html and 'data-site="default"' not in html


def test_old_numbers_of_the_agent_make_nothing_green(hclient):
    answered(hclient, "app.example.com", (20, 200))
    hclient.app.state.store.set_state(STATS, f"{to_agent_ts(datetime.now(UTC) - timedelta(hours=1))} {EXAMINED}")
    assert "Online, but not known whether checked" in hclient.get("/sites").text
    assert "Not known if checked" in text(hclient.get("/dashboard").text)


def test_the_browser_does_not_put_an_old_choice_on_another_site(hclient):
    """It would go by the place in the list after Back, and the order changes with the state of the sites."""
    html = hclient.get("/sites").text
    boxes = re.findall(r'<input type="checkbox" class="choose"[^>]*>', html)
    assert boxes and all('autocomplete="off"' in box for box in boxes)
    assert re.search(r'<form id="several"[^>]* autocomplete="off"', html)


def test_an_included_file_of_nginx_says_whether_a_site_is_checked(hclient, tmp_path):
    from oas_waf_control.proxy_hosts import parse_manual_config

    settings = hclient.app.state.settings  # /etc/nginx/conf.d is the folder "extra", and no other one is known

    def checked(lines, included=None, around="waf on;"):
        if included is not None:
            (tmp_path / "extra" / "part.inc").write_text(included)
        text = f"server {{ server_name a.example.com; {around} location / {{ {lines} proxy_pass http://a:1; }} }}"
        m = parse_manual_config(text, "a.conf", True, settings)
        return m.waf, m.waf_unread

    include = "include /etc/nginx/conf.d/part.inc;"
    assert checked(include, "waf off;") == ("off", [])
    assert checked(include, "gzip off;") == ("on", [])
    assert checked(include, "waf on;", around="") == ("on", [])
    assert checked(include, "waf {") == ("on", ["/etc/nginx/conf.d/part.inc"])  # no nginx text
    assert checked("include /etc/nginx/other/*.conf;") == ("on", ["/etc/nginx/other/*.conf"])
    # these come with nginx
    assert checked("include /etc/nginx/proxy_params; include fastcgi_params;") == ("on", [])
    # and a file of that name in another folder does not
    assert checked("include /etc/nginx/custom/proxy_params;") == ("on", ["/etc/nginx/custom/proxy_params"])


@pytest.mark.parametrize(
    ("plain", "said"),
    [
        ("location / { return 301 https://$host; }", "off"),
        ("location / { try_files /none @go; } location @go { return 301 https://$host; }", "off"),
        ("location / { try_files $uri @go; } location @go { return 301 https://$host; }", "some"),
    ],
)
def test_a_redirect_that_is_examined_is_no_part_of_the_site(settings, plain, said):
    from oas_waf_control.proxy_hosts.text import manual_waf

    text = f"server {{ listen 80; waf on; {plain} }} server {{ waf off; location / {{ proxy_pass http://a:1; }} }}"
    assert manual_waf(text, settings, with_files=True) == (said, [])


@pytest.mark.parametrize(
    ("lines", "said", "unread"),
    [
        ("waf on; root /srv; location / { try_files $uri =404; }", "on", []),
        ("waf off; location / { root /srv; }", "off", []),
        ("waf on; root /srv;", "on", []),
        ("waf on; root /srv; location /api/ { waf off; proxy_pass http://a:1; }", "some", []),
        ("waf on; location / { proxy_pass http://a:1; } location /files/ { waf off; root /srv; }", "some", []),
        ("waf on; root /srv; include other/x.conf;", "on", ["other/x.conf"]),
        ("root /srv; location / { try_files $uri =404; }", "", []),
        ("waf on; return 301 https://$host;", "", []),
        ("waf on; root /srv; return 444;", "", []),
    ],
)
def test_a_site_of_files_says_whether_it_is_checked(settings, lines, said, unread):
    from oas_waf_control.proxy_hosts import parse_manual_config

    found = parse_manual_config(f"server {{ server_name a.example.com; {lines} }}", "a.conf", True, settings)
    assert (found.waf, found.waf_unread) == (said, unread)


def test_only_what_surely_holds_is_said_about_a_file_that_cannot_be_read(hclient, tmp_path):
    text = VHOST.format(names="app.example.com", waf="on").replace("location /", "include other/x.conf; location /")
    (tmp_path / "extra" / "app.conf").write_text(text)
    answered(hclient, "app.example.com", (5, 200))
    row = hclient.get("/sites").text.split('data-manual="app.conf"')[1].split("</tr>")[0]
    assert "Checked, unless a file says otherwise that cannot be read here: other/x.conf" in row
    assert "Online" in row  # it is no fault of the site
