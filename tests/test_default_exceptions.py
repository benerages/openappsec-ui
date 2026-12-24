"""The agent uses the default rule's exceptions for a site only while the site's rule has none of its
own (see docs/agent-behavior.md): what the UI writes, warns about and marks as covered follows that."""

import hashlib
import ipaddress
from datetime import datetime
from pathlib import Path

import pytest

from conftest import csrf_post
from openappsec_ui.exception_builder import MatchBudget, Matcher, reaching
from openappsec_ui.policy import PolicyException, PolicyFile, rules_left_out
from openappsec_ui.trusted import build_trusted, covered_by
from openappsec_ui.web.exception_views import covering_details
from support import ev

APP, SHOP = "app.example.com", "shop.example.com"


def exc(name, hosts=(), action="accept", **conditions):
    return PolicyException(name, action, "", conditions or {"url": ["^/search$"]}, list(hosts))


@pytest.fixture
def pf(policy, tmp_path):
    return PolicyFile(str(policy), str(tmp_path / "backups"))


def put(pf, host, *items):
    pf.add_exceptions([(host, item) for item in items], pf.read().sha256)


def attached(pf):
    return {r.host: r.exceptions for r in pf.read().rules if r.exceptions}


def by_hand(pf, default, **rules):
    """A policy as an earlier version or an editor left it: exceptions a, b, ... attached as given."""
    path = Path(pf.path)
    text = path.read_text().replace(
        "    mode: detect-learn\n", f"    mode: detect-learn\n    exceptions: {default}\n", 1
    )
    for site, names in rules.items():
        line = f'    - host: "{site}.example.com"\n'
        assert line in text
        text = text.replace(line, f"{line}      exceptions: {names}\n")
    names = sorted({n for value in (default, *rules.values()) for n in value.strip("[]").split(", ") if n})
    text += "\nexceptions:\n" + "".join(f"  - name: {n}\n    action: accept\n    url: ['^/{n}$']\n" for n in names)
    path.write_text(text)


def sha(pf):
    return hashlib.sha256(Path(pf.path).read_bytes()).hexdigest()


# --- writing ----------------------------------------------------------------------------
def test_first_exception_of_a_site_keeps_the_default_ones(pf):
    put(pf, "Any", exc("d1"), exc("d2"))
    put(pf, APP, exc("own"), exc("own2"))
    assert attached(pf) == {"Any": ["d1", "d2"], APP: ["d1", "d2", "own", "own2"]}


def test_default_exception_reaches_sites_with_their_own(pf):
    put(pf, APP, exc("own"))
    put(pf, "Any", exc("d1"), exc("d2"))
    assert attached(pf) == {"Any": ["d1", "d2"], APP: ["own", "d1", "d2"]}


def test_exception_for_another_host_is_not_attached(pf):
    put(pf, APP, exc("own"))
    put(pf, "Any", exc("new", hostName=["^new\\.example\\.com$"]), exc("app", hostName=["(?i)^app\\.example\\.com$"]))
    put(pf, SHOP, exc("own2"))
    assert attached(pf) == {"Any": ["new", "app"], APP: ["own", "app"], SHOP: ["own2"]}


def test_an_exception_left_out_before_stays_so(pf):
    """Adding one to the site does not change what applies there otherwise."""
    by_hand(pf, "[a]", app="[b]")
    put(pf, APP, exc("own"))
    assert attached(pf) == {"Any": ["a"], APP: ["b", "own"]}


@pytest.mark.parametrize("own", ["[]", "a"])
def test_empty_list_and_single_name(pf, own):
    by_hand(pf, "a", app=own)
    put(pf, "Any", exc("d"))
    put(pf, APP, exc("own"))
    assert attached(pf) == {"Any": ["a", "d"], APP: ["a", "d", "own"]}


def test_shared_list(pf):
    by_hand(pf, "&x [a]", app="*x")
    text = Path(pf.path).read_text().split("\nexceptions:\n")[0]
    Path(pf.path).write_text(text + "\nexceptions:\n  - {name: a, action: accept, url: ['^/a$']}\n")
    put(pf, "Any", exc("d"))
    assert attached(pf) == {"Any": ["a", "d"], APP: ["a", "d"]}


def test_preview_shows_it(pf):
    put(pf, APP, exc("own"))
    diff = pf.preview_exception("Any", exc("d1"))
    assert "+      exceptions: [own, d1]" in diff


# --- what is left out ---------------------------------------------------------------------
def test_left_out(pf):
    by_hand(pf, "[a, b]", app="[c]", shop="[a, c]")
    assert rules_left_out(pf.read().exceptions) == {"a": [APP], "b": [APP, SHOP]}


def test_left_out_only_where_it_could_apply():
    def left(rule, *patterns):
        return rules_left_out([exc("d", ["Any"], hostName=list(patterns)), exc("own", [rule])]).get("d", [])

    assert left(APP, "^app\\.example\\.com$") == [APP]
    assert left("App.Example.com", "^app\\.example\\.com$") == ["App.Example.com"]
    assert left(APP, "^new\\.example\\.com$") == []
    assert left(APP, "^new\\.example\\.com$", "^app\\..*$") == [APP]
    assert left("*.example.com", "^new\\.example\\.com$") == ["*.example.com"]  # cannot tell
    assert left(APP, "(") == [APP]  # cannot tell
    # every way a client may write the name of the site
    for pattern in ("^App\\.Example\\.com$", "^app\\.example\\.com:8443$", "^app\\.example\\.com\\.$"):
        assert left(APP, pattern) == [APP], pattern
    assert left(APP, "^new\\.example\\.com:8443$") == []


def test_left_out_where_the_agent_ignores_the_host():
    """Of an Allow it reads two conditions, and both country fields come before the host."""
    conditions = {"countryCode": ["CH"], "countryName": ["Switzerland"], "hostName": ["^new\\.example\\.com$"]}
    own = exc("own", [APP])
    assert rules_left_out([exc("d", ["Any"], **conditions), own]) == {"d": [APP]}
    assert rules_left_out([exc("d", ["Any"], action="skip", **conditions), own]) == {}


def test_apply_there_too(pf):
    by_hand(pf, "[a, b]", app="[c]", shop="[a, c]")
    pf.apply_default_exceptions(pf.read().sha256)
    assert attached(pf) == {"Any": ["a", "b"], APP: ["c", "a", "b"], SHOP: ["a", "c", "b"]}
    assert rules_left_out(pf.read().exceptions) == {}


# --- what counts as covered --------------------------------------------------------------
def test_event_is_covered_only_where_the_agent_applies_it():
    everywhere, own = exc("d", ["Any"]), exc("own", [APP], url=["^/other$"])

    def names(items, **kw):
        return [e.name for e in Matcher(items, MatchBudget()).covering(ev(**kw))]

    assert names([everywhere]) == ["d"]
    assert names([everywhere, own]) == []
    assert names([everywhere, own], host=SHOP) == ["d"]
    assert names([everywhere, own], host="Any") == ["d"]
    assert names([exc("d", ["Any", APP]), own]) == ["d"]
    # also if the UI cannot tell what the site's own one does
    assert names([everywhere, exc("own", [APP], countryCode=["CH"])]) == []


def test_applied_by_mistake_only_where_the_agent_applies_it():
    three = {"paramName": ["^id$"], "sourceIp": ["192.0.2.7"], "url": ["^/not-this$"]}
    everywhere, own = exc("d", ["Any"], **three), exc("own", [APP], url=["^/other$"])
    assert reaching(ev(), [everywhere]) == ["d"]
    assert reaching(ev(), [everywhere, own]) == []
    assert reaching(ev(), [exc("d", ["Any", APP], **three), own]) == ["d"]


def test_scope_names_the_sites_left_out():
    items = [exc("d", ["Any"]), exc("own", [APP])]
    (found,) = covering_details(ev(host=SHOP), items)
    assert found["scope"] == f"the default rule, so every host except {APP}"
    (found,) = covering_details(ev(host=SHOP), items[:1])
    assert found["scope"] == "the default rule, so every host"


def test_trusted_everywhere_counts_only_where_it_applies():
    def entry(site=""):
        return build_trusted(ipaddress.ip_network("192.0.2.7"), site, "", ["Any", APP, SHOP], datetime(2026, 12, 24))

    everywhere, own = entry(), exc("own", [APP])
    assert covered_by(entry(APP), [everywhere, own]) is None
    assert covered_by(entry(), [everywhere, own]) is None
    assert covered_by(entry(SHOP), [everywhere, own]) is everywhere
    assert covered_by(entry("new.example.com"), [everywhere, own]) is everywhere
    everywhere.hosts.append(APP)
    assert covered_by(entry(APP), [everywhere, own]) is everywhere
    assert covered_by(entry(), [everywhere, own]) is everywhere


# --- the page -----------------------------------------------------------------------------
def test_page_names_what_is_left_out_and_applies_it(client, pf):
    by_hand(pf, "[a, b]", app="[c]", shop="[a, b, c]")
    html = client.get("/exceptions").text
    assert "2 exceptions of the default rule are not in force on" in html
    assert html.count(f"Not in force on {APP}") == 2
    response = csrf_post(client, "/exceptions/apply", {"sha256": sha(pf)})
    assert response.status_code == 303
    assert attached(pf)[APP] == ["c", "a", "b"]
    html = client.get(response.headers["location"]).text
    assert "now apply to every site" in html and "in force on" not in html


def test_page_without_any_left_out(client, pf):
    put(pf, APP, exc("own"))
    put(pf, "Any", exc("d"))
    assert "in force on" not in client.get("/exceptions").text


def test_apply_conflict_and_csrf(client, pf):
    by_hand(pf, "[a]", app="[b]")
    before = Path(pf.path).read_bytes()
    assert csrf_post(client, "/exceptions/apply", {"sha256": "old"}).status_code == 409
    assert client.post("/exceptions/apply", data={"sha256": sha(pf)}).status_code == 403
    assert Path(pf.path).read_bytes() == before


def test_apply_does_not_lock_out_the_ui(client, pf):
    """The UI runs at appsec.example.com."""
    by_hand(pf, "[a]", app="[b]")
    path = Path(pf.path)
    text = path.read_text().replace(APP, "appsec.example.com")
    path.write_text(text.replace("- name: a\n    action: accept", "- name: a\n    action: drop"))
    before = path.read_bytes()
    response = csrf_post(client, "/exceptions/apply", {"sha256": sha(pf)})
    assert response.status_code == 400 and "would also block this UI" in response.text
    assert path.read_bytes() == before
