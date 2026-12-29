import hashlib
import re
from html import unescape

import pytest

from conftest import csrf_post

APP = "app.example.com"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(client, policy, section, host=APP, **data):
    return csrf_post(client, f"/sites/protection/{section}", {"host": host, "sha256": sha(policy), **data})


def page(client, host=APP):
    return client.get("/sites/protection", params={"host": host}).text


ROW = {"uri": ["/login", "/*", ""], "limit": ["10", "300", ""], "unit": ["minute"] * 3, "comment": ["", "", ""]}


def test_base_rules_and_confidence(client, policy):
    assert ">Rules, limits, countries</a>" in client.get("/sites").text
    r = save(client, policy, "rules", base="prevent", confidence="medium")
    assert r.status_code == 303, r.text
    done = client.get(r.headers["location"]).text
    assert "Known bad paths and confidence saved." in done and '<option value="prevent" selected>Block</option>' in done
    assert client.app.state.store.get_state("policy_written_at")
    row = client.get("/sites").text.split('data-host="app.example.com"')[1].split("</tr>")[0]
    assert re.search("Known bad paths.*blocked", row, re.S) and re.search("Attacks.*reported only", row, re.S)
    text = policy.read_text()
    assert "- name: webapp-default-practice-app-example-com" in text and "base: prevent" in text
    assert '<option value="" selected>As the mode says (reported only)</option>' in page(client, "shop.example.com")


def test_entries_of_the_file_are_shown(client, policy):
    policy.write_text(
        policy.read_text().replace(
            "      minimum-confidence: high\n",
            "      minimum-confidence: high\n      rule-modes: {base-logs: detect}\n",
        )
    )
    assert "<code>base-logs</code> only write events" in page(client)


def test_limits(client, policy):
    r = save(client, policy, "limits", mode="", count=["failed-auth", "requests", "requests"], **ROW)
    assert r.status_code == 303, r.text
    assert "{uri: /login, limit: 10, unit: minute, count: failed-auth}" in policy.read_text()
    assert ">2 limits</span>" in client.get("/sites").text and 'value="/login"' in page(client)
    before = policy.read_text()
    r = save(client, policy, "limits", mode="", count=["requests"] * 3, **{**ROW, "limit": ["many", "3", ""]})
    assert r.status_code == 400 and "how many requests are allowed for /login" in r.text
    r = save(client, policy, "limits", mode="", count=["requests"] * 3, **{**ROW, "uri": ["login", "/*", ""]})
    assert r.status_code == 400 and "begins with /" in r.text and 'value="login"' in r.text  # what was entered stays
    assert policy.read_text() == before


def test_countries_and_sources(client, policy):
    assert save(client, policy, "countries", mode="prevent", allow="ch, de", deny="").status_code == 303
    assert "allow: [CH, DE]" in policy.read_text() and 'value="CH DE"' in page(client)
    r = save(client, policy, "countries", mode="", allow="Switzerland", deny="")
    assert r.status_code == 400 and "not a country code" in r.text
    assert save(client, policy, "sources", sources="192.0.2.10\n192.0.2.11", min_sources="2").status_code == 303
    assert "192.0.2.10\n192.0.2.11</textarea>" in page(client)
    r = save(client, policy, "sources", sources="192.0.2.10", min_sources="x")
    assert r.status_code == 400 and "how many different sources" in r.text


def test_the_default_rule_says_who_goes_with_it(client, policy):
    text = re.sub(r"      practices: \[webapp-default-practice\]\n", "", policy.read_text(), count=1)
    policy.write_text(text)
    assert "also for app.example.com" in page(client, "Any")


def test_conflict_token_and_unknown_rule(client, policy):
    data = {"host": APP, "sha256": "old", "base": "prevent", "confidence": "high"}
    r = csrf_post(client, "/sites/protection/rules", data)
    assert r.status_code == 409 and "base: prevent" not in policy.read_text()
    assert client.post("/sites/protection/rules", data=data).status_code == 403
    assert client.get("/sites/protection?host=gone.example.com").status_code == 404
    policy.write_text("policies: [\n")
    assert client.get(f"/sites/protection?host={APP}").status_code == 500


def test_a_rule_of_its_own_for_a_site(client, policy):
    r = csrf_post(client, "/rules/new", {"host": "New.example.com", "sha256": sha(policy)})
    assert r.status_code == 303 and "The site has a rule of its own now" in unescape(
        client.get(r.headers["location"]).text
    )
    assert "    - host: new.example.com\n      mode: detect-learn\n" in policy.read_text()
    r = csrf_post(client, "/rules/new", {"host": "new.example.com", "sha256": sha(policy)})
    assert r.status_code == 400 and "has a rule already" in r.text
    for wrong in ("", "a b", "any", "~x", "/a"):
        assert csrf_post(client, "/rules/new", {"host": wrong, "sha256": sha(policy)}).status_code == 400


@pytest.mark.parametrize("section", ["rules", "limits", "countries", "sources"])
def test_saving_what_is_shown_writes_nothing(client, policy, section):
    data = {
        "rules": {"base": "", "confidence": "high"},
        "limits": {
            "mode": "",
            "uri": ["", ""],
            "limit": ["", ""],
            "unit": ["minute"] * 2,
            "count": ["requests"] * 2,
            "comment": ["", ""],
        },
        "countries": {"mode": "", "allow": "", "deny": ""},
        "sources": {"sources": "", "min_sources": "1"},
    }[section]
    before = policy.read_text()
    assert save(client, policy, section, **data).status_code == 303
    assert policy.read_text() == before and client.app.state.store.get_state("policy_written_at") is None


def test_sites_on_the_default_say_what_it_does(client, policy):
    save(client, policy, "rules", "Any", base="prevent", confidence="high")
    page = client.get("/sites").text
    row = (
        page.split("the default, for every site")[0].rsplit("<tr", 1)[1] + page.split("the default, for every site")[1]
    )
    assert re.search("Known bad paths.*blocked", row.split("</tr>")[0], re.S)


def test_a_rule_with_an_unknown_mode(client, policy):
    data = {"host": "x.example.com", "mode": "off", "sha256": sha(policy)}
    assert csrf_post(client, "/rules/new", data).status_code == 400


def test_the_page_starts_with_what_happens_at_the_site(client, policy):
    save(client, policy, "rules", base="prevent", confidence="high")
    top = page(client).split('id="rules"')[0]
    assert re.search("Attacks.*reported only.*Known bad paths.*blocked", top, re.S)
