"""An exception that is not made from an event: entered in plain words, stored as patterns."""

import re
from datetime import datetime

import pytest

from conftest import csrf_post
from oas_waf_control.plain_exception import build_plain
from oas_waf_control.policy import PolicyFile

NOW = datetime(2026, 12, 29, 20, 0, 0)
RULES = ["Any", "app.example.com", "*.example.org"]


def build(**kw):
    base = {"action": "skip", "site": "", "path": "", "parameter": "", "rule": "", "address": "", "comment": ""}
    return build_plain(**{**base, **kw}, rules=RULES, now=NOW)


def matches(pattern, value):
    return re.fullmatch(pattern, value) is not None


def test_plain_words_become_patterns():
    exc = build(site="app.example.com", path="/search.php", parameter="user[name]", comment=" a  b ")
    assert exc.hosts == ["app.example.com"] and "hostName" not in exc.conditions and exc.comment == "a b"
    (url,), (param,) = exc.conditions["url"], exc.conditions["paramName"]
    assert matches(url, "/search.php") and not matches(url, "/searchXphp") and not matches(url, "/search.php/x")
    assert matches(param, "user[name]") and not matches(param, "username")


def test_a_star_stands_for_any_text():
    (url,) = build(path="/files/*/raw*").conditions["url"]
    assert matches(url, "/files/a/b/raw") and matches(url, "/files/a/raw.txt") and not matches(url, "/filesa")


def test_a_site_without_a_rule_is_named_in_the_exception():
    exc = build(site="wiki.example.net", path="/a")
    assert exc.hosts == ["Any"] and matches(exc.conditions["hostName"][0], "Wiki.example.net:443")
    assert build(path="/a").hosts == ["Any"] and "hostName" not in build(path="/a").conditions


def test_addresses():
    exc = build(action="drop", address="192.0.2.7, 198.51.100.0/24\n2001:db8::1")
    assert exc.conditions == {"sourceIp": ["192.0.2.7", "198.51.100.0/24", "2001:db8::1"]}


@pytest.mark.parametrize(
    ("values", "said"),
    [
        ({"site": "app.example.com"}, "path, a parameter or an address"),
        ({"path": "search"}, "begins with /"),
        ({"path": "*"}, "begins with /"),
        ({"path": "/*"}, "every path"),
        ({"path": "/a?b=1"}, "without the part after"),
        ({"address": "192.0.2.999"}, "192.0.2.999"),
        ({"path": "/a", "action": "allow"}, "effect"),
        ({"path": "/a", "site": "a b"}, "site"),
    ],
)
def test_what_is_refused(values, said):
    with pytest.raises(ValueError, match=re.escape(said)):
        build(**values)


# --- pages ---------------------------------------------------------------------------------------
def save(client, policy, **data):
    import hashlib

    sha = hashlib.sha256(policy.read_bytes()).hexdigest()
    return csrf_post(client, "/exceptions/plain", {"action": "skip", "sha256": sha, **data})


def test_the_form_is_reached_and_saves(client, policy):
    assert 'href="/exceptions/plain"' in client.get("/exceptions").text
    page = client.get("/exceptions/plain")
    assert page.status_code == 200 and "app.example.com" in page.text and "appsec.example.com<" not in page.text
    r = save(client, policy, site="app.example.com", path="/notes/save", parameter="body", comment="editor")
    assert r.status_code == 303
    done = client.get(r.headers["location"]).text
    assert "Exception saved" in done and "/notes/save" in done
    (exc,) = PolicyFile(str(policy), "").read().exceptions
    assert exc.hosts == ["app.example.com"] and exc.action == "skip" and exc.comment == "editor"
    assert client.app.state.store.get_state("policy_written_at")


def test_what_was_entered_stays_after_an_error(client, policy):
    before = policy.read_text()
    r = save(client, policy, action="accept", site="shop.example.com", path="notes", parameter="p<b>", address="x")
    assert r.status_code == 400 and policy.read_text() == before
    assert 'value="notes"' in r.text and 'value="p&lt;b&gt;"' in r.text and ">x</textarea>" in r.text
    assert re.search(r'<option value="shop.example.com" selected>', r.text)
    assert re.search(r'name="action" value="accept" checked', r.text)
    r = csrf_post(client, "/exceptions/plain", {"action": "skip", "path": "/a", "sha256": "old"})
    assert r.status_code == 409 and 'value="/a"' in r.text


def test_nobody_locks_out_the_interface_this_way(client, policy):
    before = policy.read_text()
    r = save(client, policy, action="drop", path="/exceptions*")
    assert r.status_code == 400 and "this UI" in r.text or "this interface" in r.text
    assert policy.read_text() == before


def test_the_address_of_a_form_needs_a_token(client, policy):
    data = {"action": "skip", "path": "/a", "sha256": "x"}
    assert client.post("/exceptions/plain", data=data).status_code == 403


def test_a_rule_can_be_named():
    exc = build(path="/.env", rule="base-env")
    assert matches(exc.conditions["protectionName"][0], "base-env") and not exc.conditions["url"][0] == "/.env"
    assert build(rule="base-env").conditions.keys() == {"protectionName"}
