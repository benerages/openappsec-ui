"""The cases of a review of the first version, which judged what is a false alarm and offered exceptions.

Each of them led to a wrong sentence or a dangerous button. So these tests do not ask whether a guard works, but whether
what the page says is true in each case: it says nothing about right or wrong, it offers nothing, and nobody can change
what it says about others."""

import re
from datetime import UTC, datetime

import pytest

import workshop_support
from oas_waf_control.web import workshop_view
from workshop_support import BLOG, POLICY, SENDERS, SHOP, again, flag, seen, write_policy

PROXIES = ("172.18.0.2", "172.18.0.3", "172.18.0.4")
CDN = ("104.16.1.1", "162.158.2.2", "172.64.3.3")


@pytest.fixture(autouse=True)
def today(monkeypatch):
    monkeypatch.setattr(workshop_support, "NOW", datetime.now(UTC).replace(hour=23, minute=0))
    monkeypatch.setattr(workshop_view, "PATIENCE", 10)


@pytest.fixture
def client(make_client, tmp_path):
    write_policy(tmp_path / "policy" / "local_policy.yaml")
    return make_client()


@pytest.fixture
def store(client):
    return client.app.state.store


def three_places(store):
    for ip, place in zip(SENDERS, ("cookie", "body", "url parameter"), strict=True):
        again(store, senders=[ip], matched_location=place)


def words_in_the_path(store):
    for ip, word in zip(SENDERS, "abc", strict=True):
        again(store, senders=[ip], path=f"/7/{word}")


def earned(store):
    """Twenty cheap requests of three networks, and one of them blocked."""
    for n, ip in enumerate(SENDERS):
        flag(store, ip, n + 1)
        flag(store, ip, n + 4, action="Prevent")


CASES = {
    "the name of the field is the path": lambda s: again(s, field="/notes/save", matched_location="url parameter"),
    "a name that stands for all numbers": lambda s: again(s, field="items[_num]"),
    "a control character in the name": lambda s: again(s, field="a\nb\x00"),
    "a header": lambda s: again(s, field="comment", matched_location="header"),
    "a cookie": lambda s: again(s, field="comment", matched_location="cookie"),
    "a referer": lambda s: again(s, field="comment", matched_location="referer parameter"),
    "three places": three_places,
    "words in the path": words_in_the_path,
    "cheap visits": earned,
    "proxies": lambda s: again(s, senders=PROXIES),
    "a CDN": lambda s: again(s, senders=CDN),
    "a body that is no form": lambda s: again(s, field="", matched_sample="payload=<script>"),
    "a rule for another port": lambda s: again(s, host="https://blog.example.com:8443", http_host=BLOG + ":8443"),
    "a base rule": lambda s: again(s, path="/old.sql", field="", signature="base-sql-dumps"),
    "critical": lambda s: again(s, severity="Critical"),
    **{
        f"the path {p}": lambda s, p=p: again(s, path=p) for p in ("/a%3bb", "/a#b", "/a%3fb", "//a", "/a/../b", "/***")
    },
}
JUDGEMENT = re.compile(
    r"false alarm|can block|not yet|look closely|not certain|probabl|safe\b|harmless|visitor|ordinary|scanner|"
    r"create exception|still examined|would have|does not learn|suggest",
    re.IGNORECASE,
)


def main_of(client):
    return client.get("/workshop").text.split('<div id="workshop"')[1].split("</main>")[0]


@pytest.mark.parametrize("name", CASES)
def test_it_never_judges_and_never_offers_anything(client, store, name):
    CASES[name](store)
    page = main_of(client)
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", page))
    text = text.replace("Control cannot tell whether it was an attack or a false alarm", "")
    text = text.replace("For none of these requests: whether it was an attack or a false alarm", "")
    assert not JUDGEMENT.search(text), JUDGEMENT.search(text)
    assert "<form" not in page and "<button" not in page and "/exceptions/new" not in page
    assert "Reported" in text or "reported" in text


def test_there_is_nothing_that_can_be_sent_to_it(client):
    """So no old result can be written into the policy, and no decision can touch other findings."""
    for path in ("/workshop", "/workshop/exception", "/workshop/decide", "/workshop/back"):
        assert client.post(path, data={"csrf": "x"}).status_code in (403, 404, 405)
    methods = {m for r in client.app.routes if getattr(r, "path", "").startswith("/workshop") for m in r.methods}
    assert methods <= {"GET", "HEAD"}


def test_places_and_methods_stay_apart(store):
    three_places(store)
    again(store, method="PUT")
    found = seen(store, now=workshop_support.NOW).repeated
    assert sorted((f.method, f.place, f.senders) for f in found) == [
        ("POST", "body", 1),
        ("POST", "cookie", 1),
        ("POST", "url parameter", 1),
        ("PUT", "body", 3),
    ]


def test_only_numbers_in_a_path_are_put_together(store):
    words_in_the_path(store)
    assert {f.route for f in seen(store, now=workshop_support.NOW).repeated} == {"/7/a", "/7/b", "/7/c"}


@pytest.mark.parametrize(
    "senders", [PROXIES, ("10.0.0.1", "192.168.0.1", "fd00::1"), ("198.51.100.1", "198.51.100.200")]
)
def test_addresses_that_one_can_have_are_one_sender(store, senders):
    again(store, senders=senders)
    [found] = seen(store, now=workshop_support.NOW).repeated
    assert found.senders == 1


def test_it_says_when_the_senders_may_be_a_proxy(client, store):
    again(store, senders=PROXIES)
    assert "real_ip_header" in main_of(client)


def test_it_says_when_a_request_names_another_sender(client, store):
    raw = '{"eventData": {"sourceIP": "104.16.1.1", "proxyIP": "198.51.100.9"}}'
    again(store, senders=CDN, raw=raw)
    page = main_of(client)
    assert "real_ip_header" in page and "X-Forwarded-For" in page


def test_it_says_nothing_of_a_proxy_without_a_reason(client, store):
    again(store)
    assert "real_ip_header" not in main_of(client)


def told(found, without=()):
    """What is said about each finding and site, for a comparison."""
    listed = [(f.site, f.method, f.route, f.place, f.field, f.requests, f.senders, f.days) for f in found.repeated]
    return [one for one in listed if one[4] not in without], {
        name: {days: part["rules"].requests for days, part in site.periods.items()}
        for name, site in found.sites.items()
    }


def test_one_sender_cannot_push_out_what_others_did(store, monkeypatch):
    """However much it sends, wherever it is, before or after the others."""
    monkeypatch.setattr("oas_waf_control.workshop.PLACES_OF_ONE", 20)
    monkeypatch.setattr("oas_waf_control.workshop.PLACES", 200)
    now = workshop_support.NOW
    for n in range(300):
        flag(store, "100.99.1.1", 5, path=f"/early{n}/x", field="flood", minutes=n)
    again(store)
    again(store, field="text", site=SHOP, senders=SENDERS[:2])
    for n in range(300):
        flag(store, "8.8.8.8", 0, path=f"/late{n}/x", field="flood", minutes=n)
        flag(store, "8.8.8.8", 1, path=f"/late{n}/x", field="flood", minutes=n)
    found = seen(store, now=now)
    listed, _sites = told(found, without=("flood",))
    assert listed == [
        (BLOG, "POST", "/notes/save", "body", "body", 9, 3, 3),
        (SHOP, "POST", "/notes/save", "body", "text", 6, 2, 3),
    ]
    assert found.left_out == 2  # and this is said
    assert found.sites[BLOG].periods[30]["attacks"].requests == 9 + 900  # nothing is missing in the sums


def test_a_flood_that_the_list_cannot_hold_is_said(client, store, monkeypatch):
    monkeypatch.setattr("oas_waf_control.workshop.PLACES_OF_ONE", 5)
    for n in range(9):
        again(store, senders=SENDERS[:1], path=f"/p{n}/x")
    assert "only in part" in main_of(client)


def test_every_kind_is_counted_for_itself(client, store):
    """Countries are no limits, and what a rule found has its senders too."""
    for days, kind in enumerate(("Geo Filter", "Request Rate Limit", "Schema Validation"), 1):
        flag(store, SENDERS[0], days, field="", incident_type=kind)
    again(store, field="", signature="base-env", path="/.env")
    part = seen(store, now=workshop_support.NOW).sites[BLOG].periods[30]
    assert (part["countries"].requests, part["limits"].requests) == (1, 2)
    assert (part["rules"].requests, part["rules"].senders) == (9, 3)


def test_an_attack_among_harmless_texts_is_among_the_examples(store):
    """A later text of the same sender in the same hour does not hide it."""
    again(store)
    flag(store, SENDERS[0], 1, severity="Critical", matched_sample="<script>the attack</script>", minutes=9)
    for n in range(8):
        flag(store, SENDERS[0], 1, minutes=n, matched_sample=f"<b>{n}</b>")
    [found] = seen(store, now=workshop_support.NOW).repeated
    samples = [e.matched_sample for e in store.get_events(found.examples).values()]
    assert "<script>the attack</script>" in samples


def test_it_says_how_many_are_not_shown_and_where_they_are(client, store):
    for n in range(5):
        again(store, matched_sample=f"<b>{n}</b>", minutes=n)
    page = main_of(client)
    assert "3 of 45" in re.sub(r"<[^>]+>|\s+", " ", page).replace("  ", " ")
    link = re.search(r'href="(/events\?[^"]*)"', page)[1].replace("&amp;", "&")
    listed = client.get(link)
    assert listed.status_code == 200 and "/notes/save" in listed.text and "45" in listed.text


# --- what Control does not know has to be said ---------------------------------------------------------------------
def text_of(client):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", main_of(client)))


def test_it_always_says_what_it_does_not_know(client, store):
    again(store)
    text = text_of(client)
    assert "whether it was an attack or a false alarm" in text and "what the agent has learned" in text


@pytest.mark.parametrize("form", ["detect-events: true", "a missing trigger"])
def test_events_that_the_policy_does_not_write_are_missed(client, tmp_path, form):
    changed = (
        POLICY.replace(form, "detect-events: false")
        if "events" in form
        else POLICY.replace(", triggers: [log]", "").replace("log-triggers:", "unused:")
    )
    write_policy(tmp_path / "policy" / "local_policy.yaml", changed)
    assert "The policy writes no event for what is only reported" in text_of(client)


def test_the_same_in_the_other_form_of_the_policy(client, tmp_path):
    text = """apiVersion: v1beta2
policies:
  default: {mode: detect-learn, threatPreventionPractices: [], accessControlPractices: [], triggers: [log]}
  specificRules:
    - {host: blog.example.com, mode: detect-learn, threatPreventionPractices: [], accessControlPractices: [], triggers: []}
logTriggers:
  - {name: log, appsecLogging: {detectEvents: VALUE}}
"""
    path = tmp_path / "policy" / "local_policy.yaml"
    write_policy(path, text.replace("VALUE", "false"))
    assert "The policy writes no event" in text_of(client)
    write_policy(path, text.replace("VALUE", "true"))
    assert "The policy writes no event" not in text_of(client)


def test_a_time_without_the_log_is_said(client, store):
    store.add_gap("2026-12-20T10:00:00.000", "2099-12-20T11:00:00.000")
    assert "did not read the log" in text_of(client)


def test_numbers_that_are_not_complete_yet_say_since_when(client, store):
    again(store, days=(1, 2))
    assert "The oldest event here is from" in text_of(client)


def test_the_switch_takes_the_address_away_too(monkeypatch):
    from oas_waf_control import own_site

    assert "/workshop" in own_site.paths()
    monkeypatch.setattr("oas_waf_control.features.WORKSHOP", False)
    assert "/workshop" not in own_site.paths()
