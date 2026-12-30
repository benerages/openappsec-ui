"""The pages about the learning: by site, what was learned, and the model."""

import json
import re
from datetime import UTC, datetime, timedelta
from html import unescape
from zoneinfo import ZoneInfo

import pytest

from oas_waf_control.timefmt import to_agent_ts
from oas_waf_control.web.learning_texts import waits_for
from oas_waf_control.web.own_rule import keep_own_site
from support import add_learned, field

APP, SHOP, INTERN = "app.example.com", "shop.example.com", "intern.example.com"
PAGES = ("/learning", f"/learning/site?host={APP}", "/learning/words", "/learning/model")
MODEL = {"name": "oas-ml-1.0", "signs": 559, "pairs": 3935, "sha256": "5f936b23c131b170", "from": "program"}


def ago(**kw):
    """In the time zone of the pages: around midnight, its day is not the one of UTC."""
    return datetime.now(ZoneInfo("Europe/Zurich")) - timedelta(**kw)


def plain(html):
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", html)).split())


def main(client, page):
    answer = client.get(page)
    assert answer.status_code == 200, page
    return answer.text.split("<main")[1].split("</main>")[0]


def rows(html):
    """Site -> the words of its row."""
    return {
        unescape(name): plain(inside)
        for name, inside in re.findall(r'<tr data-site="([^"]*)"[^>]*>(.*?)</tr>', html, re.S)
    }


def tile(html, key):
    return plain(re.search(rf'data-tile="{key}"[^>]*>(.*?)</a>', html, re.S)[1])


def model(client, said=MODEL, version="1.0.0-rc.7"):
    line = json.dumps({"kind": "stats", "connections": 2, "versions": {"agent": version, "model": said}})
    client.app.state.store.set_state("agent_stats", f"{to_agent_ts(datetime.now(UTC))} {line}")


@pytest.fixture
def store(client, policy):
    return client.app.state.store


@pytest.fixture
def full(store, client):
    model(client)
    add_learned(store, at=ago(days=20), asset=APP, since=ago(days=40), learned=100, fields=[field("q", ["order"])])
    add_learned(store, at=ago(days=9), asset=SHOP, since=ago(days=9), visitors=2, learned=0)
    add_learned(store, at=ago(hours=30), asset=INTERN, since=ago(days=10), learned=2, fields=[field("a", ["or"])])
    add_learned(
        store,
        at=ago(hours=1),
        asset=INTERN,
        since=ago(days=10),
        learned=5,
        waiting=4,
        fields=[
            field("a", ["or"]),
            field("content", ["select", "join", "<b>"], ["html_input"]),
            field("album", ["../"], ["local_file_path"], place="url_param", waits=(4, 2)),
            field("comment", ["<u>"], waits=(2, 3)),
            field("note", ["x"], waits=(2, 1)),
        ],
    )
    return store


# --- menu


def side(html):
    return html.split('<nav aria-label="Main">')[1].split("</nav>")[0]


@pytest.mark.parametrize(
    ("page", "current"),
    [
        ("/learning", "By site"),
        (f"/learning/site?host={APP}", "By site"),
        ("/learning/words", "What was learned"),
        ("/learning/model", "Model"),
        ("/tuning", "Learning On"),
        ("/agent", "Status"),
    ],
)
def test_the_menu_has_learning_with_three_pages_below_it(client, full, page, current):
    full.set_state("ingest_status", "connected")
    full.set_state("agent_running", "running")
    html = client.get(page).text
    menu = side(html)
    links = [(href, plain(text)) for href, text in re.findall(r'<a [^>]*?href="([^"]*)"[^>]*>(.*?)</a>', menu, re.S)]
    at = links.index(("/learning", "Learning On"))
    assert [text for _href, text in links[at - 1 : at + 5]] == [
        "Exceptions",
        "Learning On",
        "By site",
        "What was learned",
        "Model",
        "Status",
    ]
    assert [plain(x) for x in re.findall(r'<a [^>]*aria-current="page"[^>]*>(.*?)</a>', menu, re.S)] == [current]
    assert 'role="group" aria-label="Learning"' in menu  # says to which entry they belong, not by the look alone
    bar = html.split('<nav class="bar"')[1].split("</nav>")[0]
    assert "Learning" not in bar and ('href="#menu" aria-current="true"' in bar)


def test_nothing_learns_while_no_request_is_checked(client, policy):
    client.app.state.store.set_state("agent_running", "stopped")
    assert "On" not in side(client.get("/learning").text)


def test_nobody_says_that_it_learns_while_that_is_not_known(client, policy):
    client.app.state.store.set_state("ingest_status", "disconnected: no answer")
    client.app.state.store.set_state("agent_running", "running")
    assert ">On<" not in side(client.get("/learning").text)


def test_a_site_that_is_off_is_not_the_one_that_was_told_about(client, policy, store):
    policy.write_text(re.sub(r'(host: "shop.example.com"\n\s+mode: )\S+', r"\1inactive", policy.read_text()))
    add_learned(store, at=ago(days=1), asset=SHOP, fields=[field("q", ["a"])])
    html = main(client, "/learning")
    assert "has not told anything yet" in plain(html) and 'id="last"' not in html


def test_what_comes_next_fits_the_numbers(client, store):
    add_learned(store, at=ago(days=1), asset=APP, since=ago(days=20), visitors=10)
    assert "no word has come from three visitors on three days" in plain(main(client, f"/learning/site?host={APP}"))
    add_learned(store, at=ago(days=1), asset=SHOP, since=ago(days=1), visitors=1, fields=[field("q", ["a"])])
    said = plain(main(client, f"/learning/site?host={SHOP}"))
    assert "days to go" not in said and "More visitors are needed" in said
    add_learned(store, at=ago(days=1), asset=INTERN, since=ago(days=20), visitors=0, visitors_full=True, learned=0)
    said = plain(main(client, f"/learning/site?host={INTERN}"))
    assert "Too few" not in said and "too many visitors to count" in said
    assert "many" in rows(main(client, "/learning"))[INTERN]


def test_rules_for_the_same_site_lead_there_and_to_their_own_settings(client, policy, store):
    policy.write_text(policy.read_text().replace('host: "intern.example.com"', 'host: "https://app.example.com"'))
    html = main(client, "/learning/site?host=https://app.example.com")
    assert "host=app.example.com#sources" in html and "host=https%3A//app.example.com#sources" in html


def test_the_page_before_the_first_one_is_the_first_one(client, full):
    assert "page=" not in main(client, "/learning/words?page=0")


# --- by site


def test_the_sites_stand_with_the_least_known_first(client, full):
    html = main(client, "/learning")
    found = rows(html)
    assert list(found) == [SHOP, INTERN, APP]
    assert "Too few visitors 2 0 0" in found[SHOP] and "2 visitors in a week" in found[SHOP]
    assert "Learning 63 5 4" in found[INTERN] and "Knows it well 63 100 0" in found[APP]
    assert f'href="/learning/site?host={SHOP}"' in html
    assert tile(html, "known") == "Know their site well 1 / 3 2 still learning"
    assert tile(html, "words") == "Learned as ordinary 105 4 still wait"
    assert tile(html, "model") == "Model 1.0 oas-ml-1.0, in use"
    assert "False alarms avoided" not in html


def test_the_last_things_learned_leave_out_what_the_first_line_had(client, full):
    last = main(client, "/learning").split('id="last"')[1]
    text = plain(last)
    assert "HTML is ordinary in the field content : <b> join select" in text
    assert "order" not in text and "<b>" not in last


def test_a_site_that_has_just_begun_says_when_words_count(client, store):
    begin = ago(hours=5)
    add_learned(store, at=ago(hours=1), asset=APP, since=begin)
    found = rows(main(client, "/learning"))
    assert f"first words from {begin + timedelta(days=3):%d.%m.%Y}" in found[APP] and "Started" in found[APP]
    assert "Not known yet" in found[SHOP]


def test_a_begin_that_is_not_known_is_at_least(client, store):
    add_learned(store, at=ago(days=5), asset=APP, since=None, fields=[field("a", ["or"])])
    html = main(client, f"/learning/site?host={APP}")
    assert f"learns at least since {ago(days=5):%d.%m.%Y}" in plain(html)


def test_sites_that_are_off_are_named_below_the_list(client, policy, store):
    client.portal.call(keep_own_site, client.app)
    text = policy.read_text()
    policy.write_text(
        text.replace(
            'host: "shop.example.com"\n      mode: detect-learn', 'host: "shop.example.com"\n      mode: inactive'
        )
    )
    add_learned(store, at=ago(days=5), asset=SHOP, fields=[field("a", ["or"])])
    html = main(client, "/learning")
    assert SHOP not in rows(html) and f"off: {SHOP}" in plain(html)
    assert "appsec.example.com" not in rows(html) and "OAS WAF Control itself" in plain(html)
    assert 'id="last"' not in html
    assert client.get(f"/learning/site?host={SHOP}").status_code == 404


def test_the_default_is_there_once_somebody_has_visited_it(client, store):
    assert "Default for new sites" not in rows(main(client, "/learning"))
    add_learned(store, at=ago(days=5), asset="Any", visitors=0)
    assert "Default for new sites" not in rows(main(client, "/learning"))
    add_learned(store, at=ago(days=4.5), asset="Any", visitors=0, visitors_full=True)
    assert "Default for new sites" in rows(main(client, "/learning"))
    add_learned(store, at=ago(days=4), asset="Any", visitors=4)
    assert "Default for new sites" in main(client, "/learning")
    assert "Default for new sites" in main(client, "/learning/site?host=Any")


def test_rules_for_a_port_or_a_scheme_find_their_line(client, policy, store):
    policy.write_text(policy.read_text().replace('"shop.example.com"', '"https://shop.example.com:8443/api"'))
    add_learned(store, at=ago(days=5), asset="shop.example.com/api", since=ago(days=5), fields=[field("a", ["or"])])
    html = main(client, "/learning")
    assert "shop.example.com/api" in rows(html) and "Learning" in rows(html)["shop.example.com/api"]
    page = main(client, "/learning/site?host=shop.example.com/api")
    assert "/sites/protection?host=https%3A//shop.example.com%3A8443/api#sources" in page


def test_an_agent_that_does_not_tell_yet(client, store):
    model(client, {"sha256": "5f936b23c131b170", "from": "program"}, "1.0.0-rc.6")
    for page in ("/learning", "/learning/words", f"/learning/site?host={APP}"):
        assert "This version of OAS WAF does not tell yet what it learned" in main(client, page)
    model(client)
    html = main(client, "/learning")
    assert "does not tell yet" not in html and "has not told anything yet" in html
    assert tile(html, "known").startswith("Know their site well – ")


def test_numbers_of_before_an_older_version_say_from_when_they_are(client, full):
    model(client, {"sha256": "5f936b23c131b170", "from": "program"}, "1.0.0-rc.6")
    html = main(client, "/learning")
    found = rows(html)
    assert f"as of {ago(days=20):%d.%m.%Y}" in found[APP] and "Learning – 100 –" in found[APP]
    assert "Too few" not in html and "Knows it well" not in html
    assert tile(html, "known") == "Know their site well – Not told now"
    assert "What stands here is from before" in plain(html) and "it stands here" not in html
    text = plain(main(client, f"/learning/site?host={APP}"))
    assert f"As of {ago(days=20):%d.%m.%Y}" in text and "visitors" not in text.split("What is ordinary")[0]


def test_numbers_of_an_agent_that_says_nothing_any_more_say_from_when_they_are(client, full):
    def silent(**kw):
        _at, _, line = full.get_state("agent_stats").partition(" ")
        full.set_state("agent_stats", f"{to_agent_ts(ago(**kw))} {line}")

    silent(hours=23)  # a site where nothing changes has an old line all the same
    assert "Knows it well 63 100 0" in rows(main(client, "/learning"))[APP]
    silent(days=3)
    html = main(client, "/learning")
    assert f"as of {ago(days=3):%d.%m.%Y}" in rows(html)[APP] and "Knows it well" not in html
    assert f"has not said anything since {ago(days=3):%d.%m.%Y}" in plain(html)
    assert f"since {ago(days=3):%d.%m.%Y}" in plain(main(client, f"/learning/site?host={APP}"))


def test_unreadable_protection_settings_leave_the_page_there(client, policy, full):
    policy.write_text("policies: [")
    html = main(client, "/learning")
    assert "could not be read" in html and APP in rows(html)


def test_many_sites_can_be_searched_and_sorted(client, full):
    html = main(client, "/learning?state=well&q=app")
    assert list(rows(html)) == [APP]
    assert list(rows(main(client, "/learning?sort=-learned"))) == [APP, INTERN, SHOP]


def test_words_are_named_by_what_they_are_about(client, store):
    add_learned(store, at=ago(days=3), asset=APP)
    words = ["sql_union", "sqlf_sleep", "cmd_bash", "file_up_slash", "odd"]
    add_learned(store, at=ago(days=1), asset=APP, fields=[field("a", words[:2]), field("b", words, ["free_text"])])
    last = main(client, "/learning").split('id="last"')[1]
    assert "Words of databases are ordinary in the field a : union sleep" in plain(last)
    assert "Text, commands and other content are ordinary in the field b : bash up slash odd union sleep" in plain(last)
    assert 'title="file_up_slash"' in last
    for text in ("databases", "up slash", "sql_union"):
        assert "union" in main(client, f"/learning/words?q={text}").split("<tbody>")[1], text
    assert "tbody" in main(client, "/learning/words?q=text+bash")


# --- one site


def test_a_site_shows_its_fields(client, full):
    html = main(client, f"/learning/site?host={INTERN}")
    text = plain(html)
    assert "5 learned" in text and "4 of them this week" in text and "63 visitors" in text
    found = [plain(x) for x in re.findall(r"<tr>(.*?)</tr>", html.split("<tbody>")[1], re.S)]
    assert [x.split()[0] for x in found] == ["a", "content", "album", "comment", "note"]
    assert "form field" in found[1] and "HTML" in found[1] and "ordinary" in found[1]
    assert found[2] == "album address ../ file paths 4 visitors, 2 of 3 days one more day"
    assert found[3].endswith("2 of 3 visitors one more visitor") and found[4].endswith("still waits")
    assert "<u>" not in html and "&lt;u&gt;" in html
    assert "Begin again" in text and "Learn faster" in text
    assert f"/sites/protection?host={INTERN}#sources" in html


def test_a_site_says_how_much_was_left_out(client, store):
    add_learned(store, at=ago(days=1), asset=APP, left_out=1234, visitors=1000, visitors_full=True)
    text = plain(main(client, f"/learning/site?host={APP}"))
    assert "1,234 more fields" in text and "more than 1,000 visitors" in text


def test_words_that_have_no_place_in_the_list_are_counted(client, store):
    known = [field("a", [f"w{n:02}" for n in range(20)]), field("b", ["or"], waits=(2, 1))]
    add_learned(store, at=ago(days=1), asset=APP, learned=1025, fields=known)
    assert "1,005 more words are ordinary, but have no place in this list" in plain(
        main(client, f"/learning/site?host={APP}")
    )
    add_learned(store, at=ago(hours=1), asset=APP, learned=20, fields=known)
    assert "no place in this list" not in plain(main(client, f"/learning/site?host={APP}"))


def test_what_is_ordinary_in_all_fields_with_html_says_so(client, store):
    add_learned(store, at=ago(days=2), asset=APP)
    add_learned(store, at=ago(days=1), asset=APP, fields=[field("", [], ["html_input"], place="html_input")])
    text = plain(main(client, f"/learning/site?host={APP}"))
    assert "all fields with HTML HTML enough visitors, or a trusted address ordinary" in text
    text += plain(main(client, "/learning/words")) + plain(main(client, "/learning"))
    assert "HTML is ordinary in all fields with HTML" in text
    assert "without a name" not in text and "html_input" not in text


@pytest.mark.parametrize(
    ("sources", "days", "said"),
    [
        (2, 3, ("2 of 3 visitors", "one more visitor")),
        (2, 1, ("2 of 3 visitors, 1 of 3 days", "still waits")),
        (4, 1, ("4 visitors, 1 of 3 days", "2 more days")),
        (4, 3, ("4 visitors", "still waits")),
        (4, 0, ("4 visitors", "still waits")),  # with a learning service the agent does not know the days
        (2, 0, ("2 of 3 visitors", "still waits")),
    ],
)
def test_what_is_missing(sources, days, said):
    assert waits_for(sources, days) == said


@pytest.mark.parametrize("host", ["", "gone.example.net", "appsec.example.com", "<script>"])
def test_an_unknown_site_is_not_found(client, full, host):
    answer = client.get("/learning/site", params={"host": host})
    assert answer.status_code == 404 and "<script>" not in answer.text.split("<main")[1]


# --- what was learned


def test_all_entries_with_search_and_filters(client, full):
    html = main(client, "/learning/words")
    found = lambda page: [plain(x) for x in re.findall(r"<tr data-word>(.*?)</tr>", main(client, page), re.S)]  # noqa: E731
    assert len(found("/learning/words")) == 6 and "app.example.com" in found("/learning/words")[-1]
    assert [x.split()[-1] for x in found("/learning/words?state=waiting")] == ["day", "visitor", "waits"]
    assert len(found("/learning/words?q=html")) == 1
    assert len(found(f"/learning/words?site={APP}")) == 1
    assert "Nothing matches these filters" in main(client, "/learning/words?q=nothing-like-it")
    assert "<b>" not in html and 'data-l="Site"' in html


def test_a_long_list_has_pages(client, store):
    add_learned(store, at=ago(days=1), asset=APP, fields=[field(f"f{n:03}", ["or"]) for n in range(130)])
    assert "page=2" in main(client, "/learning/words")
    second = main(client, "/learning/words?page=2")
    assert (
        second.count("<tr data-word>") == 30 and main(client, "/learning/words?page=99").count("<tr data-word>") == 30
    )


def test_sites_without_a_rule_are_left_out(client, full):
    add_learned(full, at=ago(days=1), asset="gone.example.net", fields=[field("secret", ["or"])])
    assert "gone.example.net" not in main(client, "/learning/words") + main(client, "/learning")


# --- the model


def test_the_model_says_what_it_is(client, full):
    text = plain(main(client, "/learning/model"))
    assert "oas-ml-1.0 in use" in text and "559 signs of attacks, and 3,935 pairs" in text
    assert "part of OAS WAF 1.0.0-rc.7" in text and "5f936b23c131b170" in text and "Apache 2.0" in text
    assert "1. The model looks for signs" in text


def test_a_model_of_your_own_and_an_older_agent(client, policy):
    model(client, {"name": None, "signs": 12, "pairs": 0, "sha256": "ab", "from": "option"})
    text = plain(main(client, "/learning/model"))
    assert "Your own model" in text and "Apache" not in text and "12 signs" in text
    assert tile(main(client, "/learning"), "model") == "Model own from your own file"
    model(client, {"sha256": "5f936b23c131b170", "from": "program"}, "1.0.0-rc.6")
    text = plain(main(client, "/learning/model"))
    assert "5f936b23c131b170" in text and "does not tell the name" in text and "signs of attacks" not in text


@pytest.mark.parametrize(
    "said", [None, 7, [], {"name": 5, "signs": "x", "pairs": -1, "sha256": [], "from": {}}, {"name": "<b>" * 900}]
)
def test_an_odd_model_breaks_no_page(client, policy, said):
    model(client, said)
    for page in PAGES:
        html = main(client, page)
        assert "<b><b>" not in html and len(html) < 40_000


def test_the_learning_service_is_told_on_the_page_of_the_model(client, make_client, full):
    assert 'href="/tuning"' in main(client, "/learning/model") and 'href="/tuning"' in main(client, "/learning")
    alone = make_client(tuning_url="")
    text = plain(main(alone, "/learning/model"))
    assert "optional, not installed" in text and "Two more containers" in text and "compose.learning.yaml" in text
    assert 'href="/tuning"' not in main(alone, "/learning")


def test_the_address_of_before_leads_there(client, policy):
    answer = client.get("/settings/learning", follow_redirects=False)
    assert answer.status_code in (303, 307, 308) and answer.headers["location"] == "/learning/model"


def test_a_new_database_has_pages_without_an_error(client, policy):
    for page in PAGES:
        assert "note error" not in main(client, page)
