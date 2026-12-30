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
    r = save(client, policy, "rules", confirmed="1", base="prevent", confidence="medium")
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


def test_long_texts(client, policy):
    html = page(client)
    choices = re.search(r'<select name="up_to">(.*?)</select>', html, re.S)[1]
    assert re.findall(r">(\d+ MiB)", choices) == ["2 MiB", "4 MiB", "8 MiB", "16 MiB"]
    assert '<option value="2048" selected>2 MiB' in choices and '<option value="files" selected>Block it<' in html
    assert re.findall(r">(8 MiB|16 MiB): needs more memory<", choices) == ["8 MiB", "16 MiB"]
    assert "1088 MiB" in html and "1280 MiB" in html
    assert "<code>mem_limit</code> and <code>memswap_limit</code>" in html  # Docker refuses one without the other
    assert "Pictures, videos and other files are not meant" in html and "Block it, also" not in html
    r = save(client, policy, "texts", up_to="8192", longer="check-start")
    assert r.status_code == 303, r.text
    done = client.get(r.headers["location"]).text
    assert "Long texts saved." in done and '<option value="8192" selected>' in done
    assert "Examine only the start and let it pass</option>" in done
    assert "inspection-limit-kb: 8192" in policy.read_text()
    before = policy.read_text()
    assert save(client, policy, "texts", up_to="many", longer="files").status_code == 400
    assert policy.read_text() == before


def test_a_policy_with_other_values_for_long_texts_keeps_them(client, policy):
    line = "      minimum-confidence: high\n"
    policy.write_text(
        policy.read_text().replace(line, line + "      large-body: block\n      inspection-limit-kb: 512\n")
    )
    html = page(client)
    assert '<option value="512" selected>512 KiB</option>' in html
    assert '<option value="block" selected>Block it, also pictures, videos and other files</option>' in html
    before = policy.read_text()
    assert save(client, policy, "texts", up_to="512", longer="block").status_code == 303
    assert policy.read_text() == before


def test_the_page_can_open_with_a_longer_text_chosen(client, policy):
    before = policy.read_text()
    html = client.get("/sites/protection", params={"host": APP, "up_to": "4096"}).text
    assert '<option value="4096" selected>4 MiB</option>' in html and "4 MiB is chosen and not saved yet" in html
    assert policy.read_text() == before
    for wrong in ("1", "x", "2048"):  # nothing that the page offers, or what is there already
        html = client.get("/sites/protection", params={"host": APP, "up_to": wrong}).text
        assert "not saved yet" not in html and '<option value="2048" selected>' in html


def test_own_settings_first_keep_the_chosen_length(client, policy):
    r = csrf_post(client, "/rules/new", {"host": "new.example.com", "sha256": sha(policy), "up_to": "4096"})
    assert r.status_code == 303 and r.headers["location"].endswith("&up_to=4096#texts")
    assert "4 MiB is chosen and not saved yet" in client.get(r.headers["location"]).text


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


@pytest.mark.parametrize("section", ["rules", "texts", "limits", "countries", "sources"])
def test_saving_what_is_shown_writes_nothing(client, policy, section):
    data = {
        "rules": {"base": "", "confidence": "high"},
        "texts": {"up_to": "2048", "longer": "files"},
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
    save(client, policy, "rules", "Any", confirmed="1", base="prevent", confidence="high")
    page = client.get("/sites").text
    row = (
        page.split("the default, for every site")[0].rsplit("<tr", 1)[1] + page.split("the default, for every site")[1]
    )
    assert re.search("Known bad paths.*blocked", row.split("</tr>")[0], re.S)


def test_a_rule_with_an_unknown_mode(client, policy):
    data = {"host": "x.example.com", "mode": "off", "sha256": sha(policy)}
    assert csrf_post(client, "/rules/new", data).status_code == 400


def test_the_page_starts_with_what_happens_at_the_site(client, policy):
    save(client, policy, "rules", confirmed="1", base="prevent", confidence="high")
    top = page(client).split('id="rules"')[0]
    assert re.search("Attacks.*reported only.*Known bad paths.*blocked", top, re.S)


# --- what was entered stays ------------------------------------------------------------------
def rows_of(html):
    names = ("uri", "limit", "comment")
    return list(zip(*(re.findall(rf'<input name="{n}" value="([^"]*)"', html) for n in names), strict=True))


def test_a_wrong_number_keeps_every_row(client, policy):
    data = {"uri": ["/login", "/api/*", "/*"], "limit": ["", "2O", "300"], "comment": ["a", "b", "c"]}
    r = save(client, policy, "limits", mode="detect", unit=["second"] * 3, count=["requests"] * 3, **data)
    assert r.status_code == 400 and "how many requests are allowed for /login" in r.text
    assert rows_of(r.text)[:3] == [("/login", "", "a"), ("/api/*", "2O", "b"), ("/*", "300", "c")]
    assert '<option value="detect" selected>' in r.text.split('id="limits"')[1].split("</form>")[0]
    # and it can be corrected and saved from there
    token = re.search(r'name="sha256" value="([^"]+)"', r.text).group(1)
    assert token == sha(policy)


def test_wrong_sources_and_countries_stay_too(client, policy):
    r = save(client, policy, "sources", sources="192.0.2.10\nnot-an-address\n192.0.2.12", min_sources="two")
    assert r.status_code == 400 and "192.0.2.10\nnot-an-address\n192.0.2.12</textarea>" in r.text
    assert 'name="min_sources" value="two"' in r.text
    r = save(client, policy, "countries", mode="prevent", allow="ch, Germany", deny="AQ")
    assert r.status_code == 400 and "GERMANY" in r.text.upper()
    assert 'name="allow" value="ch Germany"' in r.text and 'name="deny" value="AQ"' in r.text


def test_after_a_change_by_somebody_else_the_input_stays(client, policy):
    old = sha(policy)
    policy.write_text(policy.read_text() + "# changed\n")
    data = {"uri": ["/login"], "limit": ["7"], "unit": ["minute"], "count": ["requests"], "comment": ["mine"]}
    r = csrf_post(client, "/sites/protection/limits", {"host": APP, "sha256": old, "mode": "", **data})
    assert r.status_code == 409 and rows_of(r.text)[0] == ("/login", "7", "mine")
    token = re.search(r'name="sha256" value="([^"]+)"', r.text).group(1)
    assert token == sha(policy)  # so it can be saved now


def test_the_answer_stands_where_the_form_is(client, policy):
    r = save(client, policy, "countries", mode="", allow="CH", deny="")
    assert r.headers["location"].endswith("#countries")
    html = client.get(r.headers["location"]).text
    assert "Countries saved." in html.split('id="countries"')[1].split("</section>")[0]
    assert "Countries saved." not in html.split('id="countries"')[0]


def test_two_limits_for_one_path_can_be_told_apart_and_saved(client, policy):
    data = {"uri": ["/api/*", "/api/*"], "limit": ["20", "300"], "unit": ["second", "minute"], "comment": ["", ""]}
    assert save(client, policy, "limits", mode="", count=["requests"] * 2, **data).status_code == 303
    policy.write_text(
        policy.read_text().replace("limit: 20, unit: second}", "limit: 20, unit: second, by: identifier}")
    )
    html = page(client)
    assert "by: identifier" in html
    places = re.findall(r'<input type="hidden" name="place" value="([^"]*)"', html)
    assert places == ["0", "1", "", ""]
    data = {"uri": ["/api/*", "/api/v2/*"], "limit": ["300", "20"], "unit": ["minute", "second"], "comment": ["", ""]}
    assert save(client, policy, "limits", mode="", count=["requests"] * 2, place=["1", "0"], **data).status_code == 303
    assert "{uri: /api/v2/*, limit: 20, unit: second, by: identifier}" in policy.read_text()
    assert "{uri: /api/*, limit: 300, unit: minute}" in policy.read_text()
    r = save(client, policy, "limits", mode="", count=["requests"] * 2, place=["x", "0"], **data)
    assert r.status_code == 400
