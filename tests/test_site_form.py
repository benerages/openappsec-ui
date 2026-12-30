"""The form of a site: what it sends stays, rare settings are folded in and their heads say what is set."""

import re
from dataclasses import replace
from datetime import UTC, datetime
from html import unescape
from html.parser import HTMLParser
from pathlib import Path

import pytest

from conftest import csrf_post
from oas_waf_control.config import Settings
from oas_waf_control.proxy_hosts import ProxyHost, file_version
from oas_waf_control.web.site_form import view
from support import FakeReloader
from test_protection_state import working

CERTS = Path(__file__).parent / "fixtures" / "certs"
SETTINGS = Settings(base_url="https://ui.example.com")
MOVED = """server {
    listen 443 ssl;
    server_name git.example.com;
    ssl_certificate /live/wild/fullchain.pem;
    ssl_certificate_key /live/wild/privkey.pem;
    location / {
        proxy_pass http://192.0.2.20:8080;
    }
}
"""


class Fields(HTMLParser):
    """Everything the form with the id proxy-form sends: each name with the values it can have."""

    def __init__(self):
        super().__init__()
        self.inside, self.select, self.found = False, "", {}

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.inside = a.get("id") == "proxy-form"
        if not (self.inside or a.get("form") == "proxy-form"):
            return
        if tag == "select":
            self.select = a["name"]
            self.found.setdefault(f"select {self.select}", set())
        elif tag == "option":
            self.found[f"select {self.select}"].add(a.get("value"))
        elif tag == "textarea":
            self.found.setdefault(f"textarea {a['name']}", set())
        elif tag in ("input", "button") and a.get("name"):
            kind = a.get("type", "text") if tag == "input" else "button"
            # what the user types is no part of the form
            value = a.get("value") if kind in ("checkbox", "radio", "button") or a["name"] == "cert_picked" else ""
            self.found.setdefault(f"{kind} {a['name']}", set()).add(value)

    def handle_endtag(self, tag):
        if tag == "form":
            self.inside = False


def fields(html):
    parser = Fields()
    parser.feed(html)
    return {name: sorted(values, key=str) for name, values in sorted(parser.found.items())}


def site(**kw):
    return {
        "host": "cloud.example.com",
        "upstream": "https://192.0.2.12:8443",
        "cert": "wild",
        "access": "file:office",
        "redirect_http": "1",
        "websockets": "1",
        "http3": "on",
        "hsts": "on",
        "custom_location": "proxy_read_timeout 300s;",
        **kw,
    }


@pytest.fixture
def dirs(tmp_path):
    for name in ("proxy", "conf.d", "snippets"):
        (tmp_path / name).mkdir()
    for name in ("office", "family", "vpn"):
        (tmp_path / "snippets" / f"{name}.conf").write_text("allow 192.0.2.0/24;\ndeny all;\n")
    (tmp_path / "conf.d" / "git.conf").write_text(MOVED)
    return tmp_path


@pytest.fixture
def full(make_client, dirs):
    """Everything is set up: access lists, HTTP/3, a sign-in and client certificates."""
    c = make_client(
        proxy_conf_dir=str(dirs / "proxy"),
        proxy_extra_conf_dir=str(dirs / "conf.d"),
        proxy_access_dir=str(dirs / "snippets"),
        proxy_cert_dir=str(CERTS),
        proxy_cert_path="/live",
        proxy_http3=True,
        proxy_sign_in="Login=authelia http://authelia:9091",
        proxy_client_ca="Staff=/ca.pem",
    )
    c.app.state.reloader = FakeReloader()
    return c


@pytest.fixture
def plain(make_client, tmp_path):
    (tmp_path / "p").mkdir()
    c = make_client(proxy_conf_dir=str(tmp_path / "p"), proxy_cert_dir=str(CERTS), proxy_cert_path="/live")
    c.app.state.reloader = FakeReloader()
    return c


def saved(c, dirs, **kw):
    assert csrf_post(c, "/nginx", site(**kw)).status_code == 303
    return file_version((dirs / "proxy" / "cloud.example.com.conf").read_text())


@pytest.fixture
def sites(full, plain, dirs):
    """The pages of the form in the cases that have different fields."""
    pages = {"new, nothing set up": plain.get("/nginx/new").text, "new": full.get("/nginx/new").text}
    version = saved(full, dirs)
    pages["edit"] = full.get("/nginx/edit?host=cloud.example.com").text
    pages["error"] = csrf_post(full, "/nginx/edit", site(version=version, max_body="20 MB")).text
    moved = csrf_post(full, "/nginx/files/move", {"name": "git.conf", "version": file_version(MOVED)})
    assert moved.status_code == 303
    pages["edit, moved from a file"] = full.get("/nginx/edit?host=git.example.com").text
    return pages


# what the form sent before it was arranged anew: taken from the pages of 1.0.0-rc.7 with fields()
ACCESS = ["file:family", "file:office", "file:vpn", "private", "public"]
COMMON = {
    "button test": ["1"],
    "checkbox no_request_buffering": ["1"],
    "checkbox no_response_buffering": ["1"],
    "checkbox noindex": ["1"],
    "checkbox upstream_host": ["1"],
    "hidden cert_picked": [""],
    "hidden csrf": [""],
    "select agent_down": ["block", "pass"],
    "select cert": ["", "other", "wild"],
    "select frame": ["", "DENY", "SAMEORIGIN"],
    "select hsts": ["", "on", "preload"],
    "select waf": ["off", "on"],
    "text check_path": [""],
    "text host": [""],
    "text max_body": [""],
    "text upstream": [""],
    "textarea custom_location": [],
    "textarea custom_server": [],
}
SET_UP = {
    "checkbox access": ACCESS,
    "checkbox client_cert_optional": ["1"],
    "select client_ca": ["", "staff"],
    "select http3": ["", "on"],
    "select sign_in": ["", "login"],
}
OWN_FILE = {"checkbox redirect_http": ["1"], "checkbox websockets": ["1"]}
BEFORE = {
    "new, nothing set up": {**COMMON, **OWN_FILE, "checkbox access": ["private", "public"]},
    "new": {**COMMON, **OWN_FILE, **SET_UP},
    "edit": {**COMMON, **OWN_FILE, **SET_UP, "hidden version": [""]},
    "error": {**COMMON, **OWN_FILE, **SET_UP, "hidden version": [""]},
    "edit, moved from a file": {
        **COMMON,
        **SET_UP,
        "hidden version": [""],
        "select agent_down": ["", "block", "pass"],
        "select waf": ["", "off", "on"],
    },
}


def test_the_form_sends_every_field_it_sent_before(sites):
    for case, html in sites.items():
        assert fields(html) == dict(sorted(BEFORE[case].items())), case


def test_no_field_stands_twice(sites):
    for case, html in sites.items():
        names = re.findall(r'<(?:select|textarea|input)[^>]* name="(\w+)"', html.split('id="proxy-form"')[1])
        assert sorted(n for n in set(names) if names.count(n) > 1) == ["access"], case


def host(**kw):
    return ProxyHost(
        **{"host": "cloud.example.com", "upstream": "http://192.0.2.12", "cert": "wild", "access": "private", **kw}
    )


def said(h, **kw):
    return {key: group.said for key, group in view(h, SETTINGS, **kw).groups.items()}


def test_a_folded_head_says_the_usual():
    assert said(host()) == {
        "waf": "Requests are checked",
        "browser": "As usual",
        "app": "As usual",
        "own": "None",
    }


def test_a_folded_head_says_what_is_set():
    h = host(http3="on", hsts="on", custom_location="proxy_read_timeout 300s;")
    assert said(h)["browser"] == "HTTP/3 on, HSTS two years" and said(h)["own"] == "1 line of your own"
    h = host(
        redirect_http=False,
        hsts="preload",
        frame="DENY",
        noindex=True,
        custom_location="a 1;\n\nb 2;",
        custom_server="location /x {\n}\n",
    )
    assert said(h)["browser"] == (
        "No redirect to HTTPS, HSTS with subdomains, never inside other pages, not for search engines"
    )
    assert said(h)["own"] == "4 lines of your own"
    assert said(host(frame="SAMEORIGIN"))["browser"] == "Only inside its own pages"


def test_the_head_of_the_checks_says_when_requests_pass_unchecked():
    assert said(host(waf="off"))["waf"] == "Requests are not checked"
    assert said(host(agent_down="block"))["waf"] == "Requests are checked, 503 if OAS WAF does not answer"
    assert said(host(waf="", agent_down="", adopted=True))["waf"] == "As nginx.conf says"


def test_the_head_of_the_connection_says_what_differs():
    h = host(max_body="20m", websockets=False, upstream_host=True, request_buffering=False, response_buffering=False)
    assert said(h)["app"] == "Requests up to 20m, no websockets, host name of the upstream, no buffering"
    assert said(host(response_buffering=False))["app"] == "No response buffering"
    # a site that was moved from a file has these in its own lines
    assert said(host(websockets=False, redirect_http=False, adopted=True)) == {
        "waf": "Requests are checked",
        "browser": "As usual",
        "app": "As usual",
        "own": "None",
    }


def opened(h, **kw):
    return sorted(key for key, group in view(h, SETTINGS, **kw).groups.items() if group.open)


def test_groups_are_folded_until_something_calls_for_them():
    assert opened(host(http3="on", custom_location="a 1;")) == []


def test_a_group_with_an_error_is_open_and_the_error_stands_at_its_field():
    errors = [
        "Maximum body size: a number with an optional k, m or g, for example 20m.",
        "Custom server configuration: Unclosed '{' starting on line 1.",
        "Address of the app: http:// or https://, a host or address.",
        "nginx did not answer.",
    ]
    form = view(host(), SETTINGS, errors=errors)
    assert opened(host(), errors=errors) == ["app", "own"]
    assert form.at["max_body"] == errors[:1] and form.at["custom_server"] == errors[1:2]
    assert form.at["upstream"] == errors[2:3] and form.groups["app"].errors == 1
    assert sum(len(found) for found in form.at.values()) == 3  # what belongs to no field stands above the form only


@pytest.mark.parametrize(
    "error, field, group",
    [
        ("Host name: a full name like app.example.com, letters, digits, dots and dashes.", "host", ""),
        ("app.example.com already exists; edit it instead.", "host", ""),
        ("Certificate: pick one of the listed certificates.", "cert", ""),
        ("Who may open the site: pick at least one of the listed choices.", "access", ""),
        # what is refused after the check comes with these words in front, see nginx_changes.attempt()
        ("Not saved: HTTP/3: without it, this site would not listen for HTTPS at all.", "http3", "browser"),
        ("Not saved: no access choice is selected; pick at least one.", "access", ""),
        ("Not saved: the access choice 'file:office' is not offered (any more); pick another one.", "access", ""),
        (
            "Not saved: this would lock you out: ui.example.com serves this UI, and your address 192.0.2.9 is "
            "not allowed by the chosen access.",
            "access",
            "",
        ),
        ("Not saved: OAS_CONTROL_PROXY_SIGN_IN does not offer 'login'.", "sign_in", ""),
        ("Not saved: OAS_CONTROL_PROXY_CLIENT_CA does not offer 'staff'.", "client_ca", ""),
        (
            "Custom server configuration: waf is set under “Checks by OAS WAF”. Take it out here.",
            "custom_server",
            "own",
        ),
        ("Sign-in: the site has an auth_request of its own for all pages.", "sign_in", ""),
        ("This site is Login itself. Behind its own sign-in, nobody could sign in any more.", "sign_in", ""),
        ("Client certificate: the site also listens without TLS.", "client_ca", ""),
        ("OAS WAF: pick one of the listed choices.", "waf", "waf"),
        ("HTTP/3: it is not set up (OAS_CONTROL_PROXY_HTTP3).", "http3", "browser"),
        ("HSTS and framing: pick one of the listed choices.", "hsts", "browser"),
        (
            "HSTS with preload needs the redirect from HTTP to HTTPS: browsers' lists accept a site only with it.",
            "hsts",
            "browser",
        ),
        ("Custom location configuration: at most 100 bytes.", "custom_location", "own"),
    ],
)
def test_each_message_of_the_check_finds_its_field(error, field, group):
    form = view(host(), SETTINGS, errors=[error])
    assert form.at[field] == [error]
    assert opened(host(), errors=[error]) == ([group] if group else [])


def test_a_group_with_a_value_that_is_not_saved_yet_is_open():
    stored = host(hsts="on")
    assert opened(host(hsts="on"), stored=stored) == [] and not view(host(hsts="on"), SETTINGS, stored=stored).unsaved
    assert opened(host(hsts="on", max_body="1g", custom_server="a 1;"), stored=stored) == ["app", "own"]
    assert opened(host(hsts="off"), stored=stored) == ["browser"]
    assert opened(host(hsts="on", waf="off"), stored=stored) == ["waf"]
    changed = view(host(hsts="on", upstream="http://192.0.2.13"), SETTINGS, stored=stored)
    assert changed.unsaved and not [g for g in changed.groups.values() if g.open]


def text(html):
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]*>", " ", html))).strip()


def heads(html):
    """The rows that fold out: name and what they say, and whether they are open."""
    rows = re.findall(r'<details class="set-row" data-group="(\w+)"( open)?>\s*<summary>(.*?)</summary>', html, re.S)
    return {key: (text(summary), bool(is_open)) for key, is_open, summary in rows}


def test_the_page_shows_the_heads_folded(sites):
    assert heads(sites["edit"]) == {
        "waf": ("Checks by OAS WAF Requests are checked", False),
        "browser": ("HTTPS and browsers HTTP/3 on, HSTS two years", False),
        "app": ("Connection to the app As usual", False),
        "own": ("nginx lines of your own 1 line of your own", False),
    }
    assert {said for said, is_open in heads(sites["new"]).values() if not is_open} == {
        "Checks by OAS WAF Requests are checked",
        "HTTPS and browsers HSTS two years",
        "Connection to the app As usual",
        "nginx lines of your own None",
    }


def test_the_page_opens_the_group_with_the_error_and_says_it_at_the_field(sites):
    html = sites["error"]
    assert {key for key, (_said, is_open) in heads(html).items() if is_open} == {"app"}
    message = "Maximum body size: a number with an optional k, m or g, for example 20m."
    assert f'<div class="note error" role="alert"><a href="#f-max_body">{message}</a></div>' in html
    field = re.search(r'<div class="sf[^"]*" id="f-max_body">.*?</div>\s*</div>', html, re.S)[0]
    assert f'<p class="sf-error" id="e-max_body">{message}</p>' in field
    assert re.search(r'<input [^>]*name="max_body"[^>]*aria-invalid="true"[^>]*aria-describedby="e-max_body"', field)
    assert "aria-invalid" not in sites["edit"]


def test_the_page_opens_the_group_whose_value_was_only_tested(full, dirs):
    version = saved(full, dirs)
    r = csrf_post(full, "/nginx/edit", site(version=version, test="1", noindex="1"))
    assert r.status_code == 200 and {key for key, (_said, is_open) in heads(r.text).items() if is_open} == {"browser"}
    assert re.search(r"<span data-unsaved>Unsaved changes</span>", r.text)
    again = full.get("/nginx/edit?host=cloud.example.com").text
    assert re.search(r"<span data-unsaved hidden>Unsaved changes</span>", again)


def facts(html):
    found = re.search(r'<dl class="site-facts">(.*?)</dl>', html, re.S)
    return dict(re.findall(r"<dt>(.*?)</dt><dd[^>]*>(.*?)</dd>", text_keeping(found[1]))) if found else {}


def text_keeping(html):
    """The text of the terms and what they say, without the signs."""
    return re.sub(r"\s+", " ", re.sub(r"<svg.*?</svg>|</?(?:span|code)[^>]*>", "", html, flags=re.S))


def test_the_page_says_first_what_the_site_is(sites, full, dirs):
    assert facts(sites["edit"]) == {
        "App": "https://192.0.2.12:8443",
        "Who may open it": "office",
        "Certificate": "wild",
        "Requests": "Checked by OAS WAF",
    }
    assert facts(sites["new"]) == {}
    version = file_version((dirs / "proxy" / "cloud.example.com.conf").read_text())
    form = site(version=version, access=["file:office", "file:vpn", "private"], waf="off", sign_in="login")
    assert csrf_post(full, "/nginx/edit", form).status_code == 303
    assert facts(full.get("/nginx/edit?host=cloud.example.com").text) == {
        "App": "https://192.0.2.12:8443",
        "Who may open it": "office and 2 more lists, with sign-in",
        "Certificate": "wild",
        "Requests": "Not checked",
    }


def test_the_facts_are_those_of_the_saved_site_while_the_form_holds_others(full, dirs):
    version = saved(full, dirs)
    r = csrf_post(full, "/nginx/edit", site(version=version, upstream="192.0.2.99", access="public"))
    assert r.status_code == 400 and 'value="192.0.2.99"' in r.text
    assert facts(r.text)["App"] == "https://192.0.2.12:8443" and facts(r.text)["Who may open it"] == "office"


def picks(html):
    """The choices of who may open the site, in their order: value, whether chosen, and the part they stand in."""
    part = html.split('id="access-choices"')[1].split("</fieldset>")[0]
    public, lists = part.split('class="who-lists"')
    found = re.findall(r'name="access" value="([^"]*)"( checked)?', lists)
    return [(v, bool(c), "lists") for v, c in found], re.findall(r'name="access" value="([^"]*)"( checked)?', public)


def test_public_stands_apart_from_the_access_lists(sites):
    lists, public = picks(sites["edit"])
    assert public == [("public", "")]
    assert [value for value, _chosen, _part in lists] == ["private", "file:family", "file:office", "file:vpn"]
    assert [value for value, chosen, _part in lists if chosen] == ["file:office"]


def test_with_many_access_lists_the_chosen_ones_come_first(full, dirs):
    for n in range(12):
        (dirs / "snippets" / f"list{n:02}.conf").write_text("allow 192.0.2.0/24;\ndeny all;\n")
    saved(full, dirs, access=["file:office", "file:list07"])
    lists, _public = picks(full.get("/nginx/edit?host=cloud.example.com").text)
    assert [value for value, _chosen, _part in lists][:3] == ["file:list07", "file:office", "private"]
    assert len(lists) == 16 and [chosen for _value, chosen, _part in lists] == [True, True] + [False] * 14


def test_an_explanation_that_needs_a_choice_names_it(sites):
    """Without scripts they all show; style.css and app.js hide those whose choice is not made."""
    html = sites["edit"]
    assert re.search(r'<p class="sf-hint" id="h-upstream" data-when="https"[^>]*>With <code>https://</code>', html)
    assert re.search(r'<p class="sf-hint when-hsts"[^>]*>A browser that has seen this', html)
    assert re.search(r'<p class="sf-hint when-preload"[^>]*>This holds for every subdomain', sites["new"])


def test_the_buttons_have_one_main_one(sites):
    for case in ("new", "edit"):
        bar = re.search(r'<div class="save-bar.*?</div>', sites[case], re.S)[0]
        buttons = re.findall(r"<button ([^>]*)>([^<]*)</button>", bar)
        # the first one is what the Enter key sends
        assert [(label, "quiet" in attrs) for attrs, label in buttons] == [
            ("Add and reload nginx" if case == "new" else "Save and reload nginx", False),
            ("Test only", True),
            ("Preview", True),
        ]
        assert "nginx tests the change first" in text(bar) and 'href="/sites"' in bar


def test_the_pages_of_a_file_keep_their_fields_and_have_the_same_buttons(full):
    """A file written by hand, and the page that moves it to the form."""
    sent = r'<(?:input|textarea|button)[^>]* name="(\w+)"'
    edit = full.get("/nginx/files/edit?name=git.conf").text.split('id="manual-proxy-form"')[1].split("</form>")[0]
    assert re.findall(sent, edit) == ["csrf", "name", "version", "content", "test"]
    move = full.get("/nginx/files/move?name=git.conf").text.split('action="/nginx/files/move"')[1].split("</form>")[0]
    assert re.findall(sent, move) == ["csrf", "name", "version", "test"]
    for part, main in ((edit, "Save and reload nginx"), (move, "Move to the form and reload nginx")):
        buttons = re.findall(r"<button ([^>]*)>([^<]*)</button>", part)
        assert [(label, "quiet" in attrs) for attrs, label in buttons] == [(main, False), ("Test only", True)]
        assert "nginx tests the change first" in part and 'href="/sites"' in part


# ---- what a review of the new form found ----

MOVED_WITH_OPTIONS = """server {
    listen 443 ssl;
    listen 443 quic;
    server_name wiki.example.com;
    ssl_certificate /live/wild/fullchain.pem;
    ssl_certificate_key /live/wild/privkey.pem;
    add_header Strict-Transport-Security "max-age=300" always;
    add_header X-Frame-Options DENY always;
    add_header X-Robots-Tag noindex always;
    auth_basic "Private";
    auth_basic_user_file /etc/nginx/pw;
    location / {
        proxy_pass http://192.0.2.20:8080;
        proxy_set_header Host other.example.com;
        proxy_request_buffering on;
    }
}
"""


def fact(h, name, **kw):
    return next((x.said, x.level) for x in view(h, SETTINGS, stored=h, **kw).facts if x.name == name)


def test_the_tile_says_not_checked_when_lines_of_the_site_turn_the_checks_off():
    assert fact(host(), "Requests") == ("Checked by OAS WAF", "ok")
    assert fact(host(waf="off"), "Requests") == ("Not checked", "warn")
    assert fact(host(custom_location="waf off;"), "Requests") == ("Not checked", "warn")
    partly = host(custom_server="location /api/ {\n    waf off;\n    proxy_pass http://192.0.2.9;\n}")
    assert fact(partly, "Requests") == ("Partly not checked: see nginx lines of your own", "warn")
    # a location without an app behind it takes no requests away from the checks
    assert fact(host(custom_server="location = /ok {\n    waf off;\n    return 204;\n}"), "Requests")[1] == "ok"
    assert fact(host(waf="off", custom_location="waf on;"), "Requests") == ("Checked by OAS WAF", "ok")
    # files that nginx itself hands out are requests too
    for lines in ("alias /srv/files/;", "root /srv;", "try_files $uri =404;", "", "if ($arg_x) { return 403; }"):
        files = f"location /files/ {{\n    waf off;\n    {lines}\n}}"
        assert fact(host(custom_server=files), "Requests")[0].startswith("Partly not checked"), lines
    files = "location /files/ {\n    alias /srv/files/;\n}"
    assert fact(host(custom_server=files), "Requests") == ("Checked by OAS WAF", "ok")
    assert fact(host(waf="off", custom_location="waf on;", custom_server=files), "Requests")[1] == "warn"
    assert fact(host(custom_location="if ($arg_x) {\n    waf off;\n}"), "Requests")[1] == "warn"
    assert fact(host(waf="", agent_down="", adopted=True), "Requests") == ("As nginx.conf says", "")
    assert fact(host(custom_location="waf off"), "Requests") == ("Checked by OAS WAF", "ok")  # no nginx text: as chosen


def test_the_head_of_the_checks_says_what_lines_of_the_site_do_to_them():
    assert said(host(custom_location="waf off;", agent_down="block"))["waf"] == (
        "Requests are not checked: nginx lines of your own turn the checks off"
    )
    partly = host(custom_server="location /api/ {\n    waf off;\n    proxy_pass http://192.0.2.9;\n}")
    assert said(partly)["waf"] == "Requests are partly not checked: see nginx lines of your own"
    assert said(host(waf="off", custom_location="waf on;"))["waf"] == (
        "Requests are checked: nginx lines of your own turn the checks on"
    )


def test_the_page_of_a_site_with_waf_off_in_its_own_lines_does_not_say_checked(full, dirs):
    saved(full, dirs, custom_location="waf off;", access="public")
    html = full.get("/nginx/edit?host=cloud.example.com").text
    assert facts(html)["Requests"] == "Not checked" and "Checked by OAS WAF</dd>" not in html
    assert heads(html)["waf"][0] == (
        "Checks by OAS WAF Requests are not checked: nginx lines of your own turn the checks off"
    )


def test_a_file_that_the_lines_of_a_site_include_is_read_too(full, dirs):
    (dirs / "snippets" / "quiet.conf").write_text("location /files/ {\n    waf off;\n    root /srv;\n}\n")
    include = "include /etc/nginx/snippets/{}.conf;"
    working(full.app.state.store, datetime.now(UTC))
    saved(full, dirs, access="public", custom_location="", custom_server=include.format("quiet"))
    page, row = "/nginx/edit?host=cloud.example.com", 'data-host="cloud.example.com"'
    assert facts(full.get(page).text)["Requests"] == "Partly not checked: see nginx lines of your own"
    assert "not a part of it" in full.get("/sites").text.split(row)[1].split("</tr>")[0]
    (dirs / "snippets" / "quiet.conf").write_text("gzip off;\n")
    assert facts(full.get(page).text)["Requests"] == "Checked by OAS WAF"
    assert "cannot be read here" not in full.get("/sites").text.split(row)[1].split("</tr>")[0]
    (dirs / "snippets" / "quiet.conf").unlink()  # nobody knows what is in it
    assert facts(full.get(page).text)["Requests"] == (
        "Checked by OAS WAF, unless nginx lines of your own say otherwise"
    )
    said = full.get("/sites").text.split(row)[1].split("</tr>")[0]
    assert "Checked, unless a file says otherwise that cannot be read here: /etc/nginx/snippets/quiet.conf" in said


def listed(c, host):
    return c.get("/sites").text.split(f'data-host="{host}"')[1].split("</tr>")[0]


def test_the_file_behind_the_chosen_access_is_read_too(full, dirs):
    settings = full.app.state.settings
    lists = f"Special={settings.proxy_access_path}/special.conf; Other=/etc/nginx/elsewhere/o.conf"
    object.__setattr__(settings, "proxy_access", lists)
    (dirs / "snippets" / "special.conf").write_text("allow 192.0.2.0/24;\ndeny all;\nwaf off;\n")
    working(full.app.state.store, datetime.now(UTC))
    saved(full, dirs, access="special")
    html = full.get("/nginx/edit?host=cloud.example.com").text
    assert facts(html)["Requests"] == "Not checked: an included file or the template turns the checks off"
    assert "Requests are not checked: an included file or the template turns the checks off" in html
    assert "waf off" in listed(full, "cloud.example.com")

    assert csrf_post(full, "/nginx", site(host="b.example.com", access="other")).status_code == 303
    html = full.get("/nginx/edit?host=b.example.com").text
    unless = "unless /etc/nginx/elsewhere/o.conf says otherwise, which cannot be read here"
    assert facts(html)["Requests"] == f"Checked by OAS WAF, {unless}"
    assert f"Requests are checked, {unless}" in html
    assert "that cannot be read here: /etc/nginx/elsewhere/o.conf" in listed(full, "b.example.com")

    # what is not saved yet goes by the file that would be written
    r = csrf_post(full, "/nginx", site(host="c.example.com", access="special", test="1"))
    assert r.status_code == 200 and "an included file or the template turns the checks off" in r.text
    # and a value that nobody can choose is no fault of the server
    assert csrf_post(full, "/nginx", site(host="c.example.com", hsts="x", frame='"; }')).status_code == 400
    # a list of the UI itself is no file that nobody can read
    assert csrf_post(full, "/nginx", site(host="d.example.com")).status_code == 303
    assert facts(full.get("/nginx/edit?host=d.example.com").text)["Requests"] == "Checked by OAS WAF"


def test_a_template_of_ones_own_is_read_too(full, dirs, tmp_path):
    template = tmp_path / "own.j2"
    object.__setattr__(full.app.state.settings, "proxy_template", str(template))
    text = "server {{ listen 443 ssl; server_name {{{{ host }}}}; {} location / {{ {{{{ access }}}} proxy_pass {{{{ upstream }}}}; }} }}\n"

    def said(line):
        template.write_text(text.format(line))
        assert (
            csrf_post(
                full, "/nginx", site(host=f"{said.n}.example.com", custom_location="", http3="", hsts="")
            ).status_code
            == 303
        )
        html = full.get(f"/nginx/edit?host={said.n}.example.com").text
        said.n += 1
        return facts(html)["Requests"]

    said.n = 1
    assert said("{{ server_options }}") == "Checked by OAS WAF"
    assert said("{{ server_options }} location /a { waf off; proxy_pass http://a:1; }") == (
        "Partly not checked: see an included file or the template"
    )
    assert said("{{ server_options }} include /etc/nginx/ssl/x.conf;") == (
        "Checked by OAS WAF, unless /etc/nginx/ssl/x.conf says otherwise, which cannot be read here"
    )


def test_the_heads_of_a_moved_site_name_what_the_file_sets():
    h = host(redirect_http=False, websockets=False, adopted=True)
    file = {"http3": "On", "hsts": "max-age=300", "frame": "DENY", "noindex": "noindex"}
    assert said(h, written=file)["browser"] == "HTTP/3, HSTS, framing and search engines as written in the file"
    assert said(replace(h, hsts="on", http3="off", frame="off"), written=file)["browser"] == (
        "HTTP/3 off, HSTS two years, framing as the app says, search engines as written in the file"
    )
    assert said(replace(h, hsts="off", noindex=True), written={"hsts": "max-age=300"})["browser"] == (
        "HSTS off, not for search engines"
    )
    file = {"upstream_host": "other.example.com", "request_buffering": "on", "response_buffering": "on"}
    assert (
        said(h, written=file)["app"] == "Host header, request buffering and response buffering as written in the file"
    )
    assert said(replace(h, upstream_host=True, request_buffering=False), written=file)["app"] == (
        "Host name of the upstream, no request buffering, response buffering as written in the file"
    )
    assert said(h, written={})["browser"] == "As usual" and said(h, written={})["app"] == "As usual"


def test_the_page_of_a_moved_site_names_in_its_heads_what_the_file_sets(full, dirs):
    (dirs / "conf.d" / "wiki.conf").write_text(MOVED_WITH_OPTIONS)
    moved = csrf_post(full, "/nginx/files/move", {"name": "wiki.conf", "version": file_version(MOVED_WITH_OPTIONS)})
    assert moved.status_code == 303
    html = full.get("/nginx/edit?host=wiki.example.com").text
    assert heads(html)["browser"] == (
        "HTTPS and browsers HTTP/3, HSTS, framing and search engines as written in the file",
        False,
    )
    assert heads(html)["app"] == (
        "Connection to the app Host header and request buffering as written in the file",
        False,
    )
    assert facts(html)["Who may open it"] == "Everybody, unless nginx lines of your own say otherwise"


def test_the_tile_of_who_may_open_it_says_what_holds():
    labels = {"file:office": "office", "private": "Private networks"}
    who = lambda h: fact(h, "Who may open it", labels=labels)  # noqa: E731
    assert who(host(access="file:office", sign_in="login", client_ca="staff")) == (
        "office, with sign-in and client certificate",
        "",
    )
    optional = host(access="file:office", sign_in="login", client_ca="staff", client_cert_optional=True)
    assert who(optional) == ("office, with sign-in, client certificate optional", "")
    assert who(host(access="public", client_ca="staff", client_cert_optional=True)) == (
        "Everybody, client certificate optional",
        "",
    )
    assert who(host(access="public", custom_server='auth_basic "Private";')) == (
        "Everybody, unless nginx lines of your own say otherwise",
        "",
    )
    assert who(host(access="public", custom_location="allow 192.0.2.0/24;\ndeny all;"))[0] == (
        "Everybody, unless nginx lines of your own say otherwise"
    )
    assert who(host(access="public", custom_server="auth_basic off;")) == ("Everybody", "")
    # anything in the own lines that may let others in is said, in words that are true whatever it does
    unless = ", unless nginx lines of your own say otherwise"
    for kw in (
        {"custom_server": "location /api/ {\n    proxy_pass http://127.0.0.1:4000;\n}"},
        {"custom_server": "include /etc/nginx/snippets/more.conf;"},
        {"custom_server": "error_page 403 @open;"},
        {"custom_location": "if ($arg_x) {\n    proxy_pass http://127.0.0.1:4000;\n}"},
        {"custom_location": "satisfy any;"},
        {"custom_location": "auth_request off;"},
        {"custom_location": "set_real_ip_from 0.0.0.0/0;"},
    ):
        assert who(host(access="file:office", sign_in="login", **kw))[0] == f"office, with sign-in{unless}", kw
    harmless = "proxy_read_timeout 300s;\nproxy_buffering off;\nadd_header X-A b;\nclient_max_body_size 1g;"
    assert who(host(access="file:office", custom_location=harmless))[0] == "office"
    api = "location /api/ {{\n    {}\n    proxy_pass http://127.0.0.1:4000;\n}}"
    assert who(host(access="public", custom_server=api.format("")))[0] == "Everybody"
    assert who(host(access="public", custom_server=api.format("deny all;")))[0] == f"Everybody{unless}"
    # a list that is gone is no list that lets somebody in
    assert who(host(access="file:gone")) == ("gone (not available any more)", "warn")
    assert who(host(access="private", extra_access=["file:gone", "file:office"])) == (
        "gone (not available any more) and 2 more lists",
        "warn",
    )


def test_the_page_marks_a_chosen_access_list_that_is_gone(full, dirs):
    saved(full, dirs)
    (dirs / "snippets" / "office.conf").unlink()
    tile = re.search(
        r"<dt>Who may open it</dt><dd[^>]*>(.*?)</dd>", full.get("/nginx/edit?host=cloud.example.com").text
    )
    assert 'class="sg warn"' in tile[1] and text(tile[1]) == "office (not available any more)"


def test_a_new_site_that_came_back_has_the_groups_open_that_hold_something():
    new = host(hsts="on")
    assert opened(new, sent=True) == [] and opened(new) == []
    changed = host(hsts="on", waf="off", noindex=True, custom_location="a 1;")
    assert opened(changed, sent=True) == ["browser", "own", "waf"]
    assert opened(host(hsts=""), sent=True) == ["browser"]  # turned off: also a choice


def test_the_page_of_a_new_site_with_an_error_keeps_what_was_entered_in_sight(full):
    form = site(host="new.example.com", upstream="bad", waf="off", noindex="1", http3="", custom_location="a 1;")
    r = csrf_post(full, "/nginx", form)
    assert r.status_code == 400
    assert {key for key, (_said, is_open) in heads(r.text).items() if is_open} == {"waf", "browser", "own"}


def test_the_messages_begin_with_the_name_of_their_field(full):
    r = csrf_post(full, "/nginx", site(host="new.example.com", upstream="bad", access=[]))
    for message, at in (
        ("Address of the app: http:// or https://, a host or address", "f-upstream"),
        ("Who may open the site: pick at least one of the listed choices.", "access-choices"),
    ):
        assert f'<a href="#{at}">{message}' in r.text
    assert "Upstream:" not in r.text and "Access:" not in r.text
    r = csrf_post(full, "/nginx", site(host="new.example.com", custom_server="waf off;"))
    assert "Custom server configuration: waf is set under “Checks by OAS WAF”. Take it out here." in r.text
    assert "in addition to Access" not in r.text and "in addition to the access lists" in r.text


def described(html, name):
    tag = re.search(rf'<(?:input|select)[^>]* name="{name}"[^>]*>', html)[0]
    found = re.search(r'aria-describedby="([^"]*)"', tag)
    return found[1].split() if found else []


def test_a_field_is_described_only_by_what_applies_to_its_choice(full, dirs):
    """What a choice hides must not be read out: a description is read even when it is hidden."""
    new = full.get("/nginx/new").text
    assert described(new, "upstream") == [] and described(new, "hsts") == ["h-hsts"]
    version = saved(full, dirs, hsts="preload")
    edit = full.get("/nginx/edit?host=cloud.example.com").text
    assert described(edit, "upstream") == ["h-upstream"] and described(edit, "hsts") == ["h-hsts", "h-preload"]
    assert '<p class="sf-hint when-preload" id="h-preload">' in edit
    form = site(version=version, hsts="", upstream="192.0.2.12")
    wrong = csrf_post(full, "/nginx/edit", form).text
    assert described(wrong, "upstream") == ["e-upstream"] and described(wrong, "hsts") == []
    # app.js keeps this in step with the choice, from what could apply
    assert re.search(r'name="upstream"[^>]* data-maybe="h-upstream"', new)
    assert re.search(r'name="hsts"[^>]* data-maybe="h-hsts h-preload"', new)


def test_the_preview_without_scripts_is_the_whole_page(full, dirs):
    version = saved(full, dirs)
    form = site(version=version, noindex="1")
    part = csrf_post(full, "/nginx/preview", form, headers={"HX-Request": "true"})
    assert part.status_code == 200 and part.text.lstrip().startswith("<h2>Configuration</h2>")
    page = csrf_post(full, "/nginx/preview", form)
    assert page.status_code == 200 and "<h1>Edit cloud.example.com</h1>" in page.text
    assert 'action="/nginx/edit"' in page.text and f'name="version" value="{version}"' in page.text
    preview = page.text.split('<div id="preview">')[1]
    assert "<h2>Configuration</h2>" in preview and "X-Robots-Tag" in preview and 'href="#preview"' in page.text
    assert re.search(r'name="noindex" value="1" checked', page.text)  # the form keeps what was entered
    assert re.search(r"<span data-unsaved>Unsaved changes</span>", page.text)
    new = csrf_post(full, "/nginx/preview", site(host="new.example.com", upstream="bad"))
    assert "<h1>Add a site</h1>" in new.text and 'action="/nginx"' in new.text
    assert '<a href="#f-upstream">Address of the app:' in new.text and '<div id="preview"></div>' in new.text


def test_a_file_that_the_own_lines_include_can_turn_the_checks_off():
    """It is not read, so nothing is said for sure."""
    unless = ", unless nginx lines of your own say otherwise"
    for kw in (
        {"custom_location": "include /etc/nginx/snippets/more.conf;"},
        {"custom_server": "location /api/ {\n    include /etc/nginx/snippets/more.conf;\n}"},
    ):
        assert fact(host(**kw), "Requests") == (f"Checked by OAS WAF{unless}", "")
        assert fact(host(waf="off", **kw), "Requests") == (f"Not checked{unless}", "warn")
        assert said(host(**kw))["waf"] == f"Requests are checked{unless}"
        assert said(host(agent_down="block", **kw))["waf"] == (
            f"Requests are checked, 503 if OAS WAF does not answer{unless}"
        )
