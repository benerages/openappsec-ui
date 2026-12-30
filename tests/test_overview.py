"""The overview."""

import re
from datetime import UTC, datetime, timedelta
from html import unescape

import pytest

from oas_waf_control.agents import STATS
from oas_waf_control.db import slot_of
from oas_waf_control.site_health import PREFIX, Answers
from oas_waf_control.timefmt import to_agent_ts
from oas_waf_control.web.open_events import OpenSummary
from oas_waf_control.web.overview import Todo, lines_of
from oas_waf_control.web.overview_texts import all_sites
from support import add, ev
from test_site_states_web import EXAMINED, answered, hclient  # noqa: F401 - the fixture
from test_site_states_web import text as words


def text(html):
    return words(html).strip()


def tile(html, key):
    found = re.search(rf'<a class="ov-tile (\w+)" data-tile="{key}".*?</a>', html, re.S)
    return found[1], text(found[0])


def todo(html):
    return [text(line) for line in re.findall(r"<li data-todo.*?</li>", html, re.S)]


def summary(html):
    return text(re.search(r'<details class="fold".*?</summary>', html, re.S)[0])


def site(html, name):
    return re.search(rf'<li class="ov-site[^"]*" data-site="{re.escape(name)}".*?</li>', html, re.S)[0]


@pytest.fixture
def good(hclient, policy, tmp_path, told):  # noqa: F811
    """All three sites answer and are examined. One of them blocks."""
    rule = '"app.example.com"\n      mode: '
    policy.write_text(policy.read_text().replace(rule + "detect-learn", rule + "prevent-learn", 1))
    path = tmp_path / "extra" / "git.conf"
    path.write_text(path.read_text().replace("waf off", "waf on"))
    for name in ("app.example.com", "git.example.org", "quiet.example.net"):
        answered(hclient, name, (20, 200))
    return hclient


def test_a_good_day_is_green_and_folded_in(good):
    html = good.get("/").text
    assert tile(html, "sites") == ("ok", "Sites online 3 / 3 1 protected, 2 watch only")
    assert tile(html, "open") == ("calm", "Open events 0 Nothing open")
    assert '<details class="fold" id="sites-fold">' in html  # not open
    assert summary(html) == "Sites 3 online 2 watch only"
    assert todo(html) == []


def test_the_sites_stay_open_if_the_browser_says_so(good):
    good.cookies.set("oas_sites", "open", domain="appsec.example.com")
    assert '<details class="fold" id="sites-fold" open>' in good.get("/").text


def test_a_service_without_an_answer(good):
    answered(good, "quiet.example.net", (7300, 200), (90, 502), (10, 502))
    html = good.get("/").text
    assert tile(html, "sites") == ("warn", "Sites online 2 / 3 1 app offline")
    assert tile(html, "open")[0] == "calm" and tile(html, "open")[1].startswith("Open events 0")
    assert re.fullmatch(r"quiet\.example\.net App offline since \d\d:\d\d", todo(html)[0])
    assert summary(html) == "Sites 2 online 1 not online 2 watch only"
    assert re.findall(r'data-site="([^"]+)"', html)[0] == "quiet.example.net"  # problems first
    assert "app offline" in text(site(html, "quiet.example.net"))


def test_it_is_never_green_if_requests_are_not_examined(good):
    good.app.state.store.set_state("agent_running", "stopped")
    now = datetime.now(UTC)
    good.app.state.store.add_unexamined(now - timedelta(minutes=30), now)
    html = good.get("/").text
    assert tile(html, "sites") == ("bad", "Sites online 3 / 3 Nothing is checked")
    assert 'class="alarm bad"' in html  # above everything
    assert len(todo(html)) == 1 and todo(html)[0].startswith("All sites Not checked since")


def test_it_is_never_green_if_that_is_not_known(good):
    store = good.app.state.store
    store.set_state(STATS, f"{to_agent_ts(datetime.now(UTC) - timedelta(hours=1))} {EXAMINED}")
    assert tile(good.get("/").text, "sites") == ("calm", "Sites online 3 / 3 Not known if checked")
    store.set_state(STATS, f"{to_agent_ts(datetime.now(UTC))} {EXAMINED}")
    store.set_state(PREFIX + "quiet.example.net", "")
    html = good.get("/").text
    assert tile(html, "sites") == ("calm", "Sites online 2 / 3 1 not known")
    assert summary(html) == "Sites 2 online 2 watch only 1 not known" and todo(html) == []


def test_a_site_that_is_not_examined_on_purpose_is_no_problem(good, tmp_path):
    """`waf off;` in nginx, or its protection is off in the policy."""
    path = tmp_path / "extra" / "git.conf"
    path.write_text(path.read_text().replace("waf on", "waf off"))
    html = good.get("/").text
    assert tile(html, "sites") == ("ok", "Sites online 3 / 3 1 protected, 1 not checked")
    assert todo(html) == [] and summary(html) == "Sites 3 online 1 watch only"
    assert "not checked" in text(site(html, "git.example.org")) and 'class="ov-site ok"' in site(
        html, "git.example.org"
    )
    good.app.state.store.set_state("agent_running", "stopped")  # then all of them are
    assert tile(good.get("/").text, "sites")[0] == "bad"


def test_a_site_of_which_nothing_is_known_says_when_it_answered_last(good):
    answered(good, "quiet.example.net", (3 * 3600, 200))
    assert re.search(r"last answer \d\d:\d\d", text(site(good.get("/").text, "quiet.example.net")))


def test_the_bars_of_a_site_have_its_hours_and_those_before_are_not_known(good):
    now = datetime.now(UTC)
    hour = lambda n: (now - timedelta(hours=n)).strftime("%Y-%m-%dT%H")  # noqa: E731
    good.app.state.store.add_traffic(
        {},
        {},
        hours={
            (hour(0), "app.example.com"): (5, 0, 0),
            (hour(1), "app.example.com"): (0, 4, 1),
            (hour(2), "app.example.com"): (0, 4, 2),
        },
    )
    bars = site(good.get("/").text, "app.example.com")
    assert re.search(r'data-h="(\w+)"', bars)[1] == "u" * 21 + "bwo"
    assert "app offline" in re.search(r'aria-label="(24 hours[^"]*)"', bars)[1]


def test_requests_and_findings_per_half_hour(good):
    now = datetime.now(UTC)
    store = good.app.state.store
    store.add_traffic({}, {}, slots={slot_of(now): 1200, slot_of(now - timedelta(hours=30)): 99})
    add(good, ev(action="Prevent", minutes_ago=0), ev(action="Detect", override="None", minutes_ago=0, path="/b"))
    html = unescape(good.get("/").text)
    assert tile(html, "requests")[1].startswith("Requests in 24 hours 1,200")
    assert tile(html, "blocked")[1].startswith("Blocked 1 0.1 %")
    assert "1,199 passed, 1 blocked" in html and "1 blocked, 1 found, not blocked" in html
    assert html.count('data-chart="requests"') == 1 and "NaN" not in html
    link = re.search(r'data-tile="blocked" href="([^"]+)"', html)[1]
    assert good.get(link).status_code == 200


def test_a_time_without_examination_is_hatched_and_stays_to_be_seen_for_a_day(good):
    now = datetime.now(UTC)
    good.app.state.store.add_unexamined(now - timedelta(hours=5, minutes=30), now - timedelta(hours=5))
    html = good.get("/").text
    assert re.match(r"All sites 30 minutes not checked, \d\d:\d\d", todo(html)[0])
    assert 'fill="url(#hatch-requests)"' in html and 'class="k-gap"' in html
    assert tile(html, "sites")[0] == "ok"  # it is over


def test_a_short_time_without_examination_is_hatched_and_nothing_to_do(good):
    now = datetime.now(UTC)
    good.app.state.store.add_unexamined(now - timedelta(hours=5, minutes=4), now - timedelta(hours=5))
    html = good.get("/").text
    assert todo(html) == [] and 'class="k-gap"' in html


def closing(html, key):
    line = next(x for x in re.findall(r"<li data-todo.*?</li>", html, re.S) if f'value="{key}"' in x)
    fields = dict(re.findall(r'name="(key|mark|back)" value="([^"]*)"', line))
    assert fields["back"] == "/dashboard"  # also in the part that an open page asks for
    return fields


def test_what_is_over_can_be_closed_until_it_happens_again(good):
    from conftest import csrf_post

    store, now = good.app.state.store, datetime.now(UTC)
    store.add_unexamined(now - timedelta(hours=5), now - timedelta(hours=4))
    fields = closing(good.get("/_status/overview").text, "times-unexamined")
    assert csrf_post(good, "/settings/messages/close", fields).headers["location"] == "/dashboard"
    html = good.get("/").text
    assert todo(html) == [] and "Open events 0" in tile(html, "open")[1] and 'class="k-gap"' in html
    store.add_unexamined(now - timedelta(hours=2), now - timedelta(hours=1))
    assert todo(good.get("/").text)[0].startswith("All sites 2 times not checked")


def test_what_is_open_stands_below_the_problems_and_three_lines_are_enough(good):
    add(good, *(ev(action="Detect", override="None", path=f"/p{n}", source_ip=f"192.0.2.{n}") for n in range(5)))
    answered(good, "quiet.example.net", (90, 502), (10, 502))
    html = good.get("/").text
    lines = todo(html)
    assert len(lines) == 3 and lines[0].startswith("quiet.example.net")
    assert lines[1] == "app.example.com 1 request found, not blocked, Database attack"
    # the tile, its link and the menu count the same: events. A problem is none of them.
    assert "3 more open events" in text(html) and tile(html, "open")[1].startswith("Open events 5")
    assert re.search(r'data-tile="open" href="/events\?open=1"', html)


def test_with_many_problems_the_rest_of_them_and_the_events_have_a_link_each():
    problems = [Todo("bad", f"s{n}.example.com", "App offline", "/sites") for n in range(5)]
    shown, more = lines_of(problems, [], 7)
    assert shown == problems[:3]
    assert [(x.what, x.href) for x in more] == [("2 more problems", "/sites"), ("7 open events", "/events?open=1")]
    assert [x.what for x in lines_of(problems[:3], [], 1)[1]] == ["1 open event"]
    assert lines_of(problems[:1], [], 0) == (problems[:1], [])
    elsewhere = Todo("look", "Notifications", "Nobody is notified", "/settings/notifications")
    shown, more = lines_of([*problems, elsewhere], [], 0)  # the page of the sites does not have it
    assert shown == [*problems[:3], elsewhere] and [x.what for x in more] == ["2 more problems"]


def test_old_events_alone_have_their_link(good, monkeypatch):
    async def old(*_args):
        return OpenSummary(total=5)

    monkeypatch.setattr("oas_waf_control.web.routes_dashboard.open_summary", old)
    html = good.get("/").text
    assert todo(html) == [] and re.search(r'<li class="more"><a href="/events\?open=1">5 open events', html)


def test_that_nobody_hears_of_a_lost_protection_is_a_line_that_can_be_closed(good, monkeypatch):
    from conftest import csrf_post

    monkeypatch.setattr(good.app.state.notifier, "somebody_hears", lambda: False)
    html = good.get("/").text
    assert todo(html)[0].startswith("Notifications Nobody is notified when the protection is down")
    assert 'href="/settings/notifications#notify"' in html and tile(html, "sites")[0] == "ok"
    csrf_post(good, "/settings/messages/close", closing(html, "nobody-told"))
    assert todo(good.get("/").text) == []


def test_an_unreadable_policy_and_an_open_door_are_things_to_do(good, policy):
    policy.write_text("policies: [unclosed\n")
    good.app.state.store.replace_admin_list([("0.0.0.0/0", "")])
    html = good.get("/").text
    assert tile(html, "open") == ("calm", "Open events – Not known")
    assert tile(html, "sites")[0] == "calm"
    assert [line.split()[0] for line in todo(html)] == ["Protection", "OAS"]


def test_without_logs_the_page_works_and_says_why(make_client, policy):
    client = make_client()
    add(client, ev())
    html = client.get("/").text
    assert "OAS_CONTROL_NGINX_LOG_DIR" in html and "%" not in tile(html, "blocked")[1]


def test_an_empty_installation_is_tidy(client, policy):
    html = client.get("/").text
    assert tile(html, "sites")[0] in ("calm", "bad") and "NaN" not in html


def test_names_are_text(good, tmp_path):
    name = '"><img src=x onerror=1>.example.com'
    (tmp_path / "logs" / f"{name}.access.log").write_text("")
    good.app.state.store.add_traffic({(slot_of(datetime.now(UTC))[:13], name, "192.0.2.1"): (1, 0, 0)}, {})
    add(good, ev(incident_type='<b>"x', action="Prevent", http_host=name))
    html = good.get("/").text
    assert "<img src=x" not in html and "<b>&#34;x" not in html and '<b>"x' not in html


def test_an_open_page_asks_again(good):
    r = good.get("/_status/overview")
    assert r.status_code == 200 and "<html" not in r.text and tile(r.text, "sites")[0] == "ok"


def test_the_range_of_an_old_bookmark_leads_to_the_numbers(good):
    r = good.get("/dashboard?range=7d", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/events/numbers?range=7d"


def test_the_own_site_is_none_of_them(good, tmp_path):
    from test_site_states_web import VHOST

    (tmp_path / "extra" / "ui.conf").write_text(VHOST.format(names="appsec.example.com", waf="off"))
    assert "/ 3" in tile(good.get("/").text, "sites")[1]


def test_answers_that_only_control_got(good):
    a = Answers()
    a.note_asked(datetime.now(UTC) - timedelta(minutes=3), 200)
    good.app.state.store.set_state(PREFIX + "quiet.example.net", a.dump())
    assert tile(good.get("/").text, "sites")[0] == "ok"


# --- what moved to other pages ----------------------------------------------------------------------


def test_the_settings_say_how_sites_are_asked_and_can_switch_it_off(good):
    from conftest import csrf_post
    from oas_waf_control.site_asker import is_on

    store = good.app.state.store
    store.set_state("nginx_peer", "172.30.80.1")
    store.set_state("asked_from", "172.30.80.3")
    html = good.get("/settings/outages").text
    part = text(html.split('id="asking"')[1].split("</section>")[0])
    assert "https://172.30.80.1" in part and "172.30.80.3" in part
    assert csrf_post(good, "/settings/asking", {"on": ""}).status_code == 303
    assert not is_on(store) and 'aria-checked="false"' in good.get("/settings/outages").text
    assert good.post("/settings/asking", data={"on": "1"}).status_code == 403 and not is_on(store)
    csrf_post(good, "/settings/asking", {"on": "1"})
    assert is_on(store)


def test_the_page_agent_has_the_times_without_examination(good):
    now = datetime.now(UTC)
    good.app.state.store.add_unexamined(now - timedelta(days=3, minutes=30), now - timedelta(days=3))
    good.app.state.store.add_unexamined(now - timedelta(minutes=2), now, part=True)
    part = text(good.get("/agent").text.split('id="gaps"')[1].split("</section>")[0])
    assert "30 minutes" in part and "only a part" in part


def test_the_page_events_helps_somebody_who_is_blocked_and_leads_to_the_numbers(good):
    html = good.get("/events?open=1").text
    assert "Visitor blocked?" in html and 'href="/events/numbers"' in html


def test_what_is_open_is_looked_up_before_somebody_asks(make_client, policy):
    """Without a request: only the application is there."""
    import asyncio

    from oas_waf_control.web import app as web

    client = make_client()
    add(client, ev())

    async def once():
        task = asyncio.create_task(web._open_loop(client.app))
        while not client.app.state.open_cache:
            await asyncio.sleep(0.01)
        task.cancel()

    client.portal.call(lambda: asyncio.wait_for(once(), 5))
    assert client.app.state.open_cache


def choose(client, *shown):
    """Save the page with a tick at these sites only."""
    from conftest import csrf_post

    names = re.findall(r'name="site" value="([^"]+)"', client.get("/dashboard/sites").text)
    assert csrf_post(client, "/dashboard/sites", {"site": names, "shown": list(shown)}).status_code == 303
    return names


def test_a_hidden_site_does_not_count_and_is_no_problem(good):
    answered(good, "quiet.example.net", (90, 502), (10, 502))
    assert tile(good.get("/").text, "sites") == ("warn", "Sites online 2 / 3 1 app offline")
    assert choose(good, "app.example.com", "git.example.org") == [
        "app.example.com",
        "git.example.org",
        "quiet.example.net",
    ]
    html = good.get("/").text
    assert tile(html, "sites") == ("ok", "Sites online 2 / 2 1 protected, 1 watch only")
    assert summary(html) == "Sites 2 online 1 watch only 1 hidden"
    assert todo(html) == [] and 'data-site="quiet.example.net"' not in html
    assert re.search(r'<a class="small" href="/sites">([^<]*)</a>', html)[1] == all_sites(3)
    page = good.get("/dashboard/sites").text
    assert len(re.findall(r'name="shown"[^>]* checked', page)) == 2
    choose(good, "app.example.com", "git.example.org", "quiet.example.net")
    assert tile(good.get("/").text, "sites")[1].startswith("Sites online 2 / 3")


def test_the_choice_is_in_the_audit_log_and_nothing_is_if_it_stays(good):
    choose(good, "app.example.com", "git.example.org")
    choose(good, "app.example.com", "git.example.org")
    choose(good, "app.example.com", "quiet.example.net")
    found = [(x.action, x.details) for x in reversed(good.app.state.store.audit(9))]
    assert found == [
        ("Sites on the overview chosen", "hidden: quiet.example.net"),
        ("Sites on the overview chosen", "hidden: git.example.org\nshown again: quiet.example.net"),
    ]


def test_all_hidden_and_a_site_that_came_since(good):
    from conftest import csrf_post

    choose(good)
    html = good.get("/").text
    assert tile(html, "sites") == ("calm", "Sites online 0 / 0 3 hidden") and 'href="/dashboard/sites"' in html
    csrf_post(good, "/dashboard/sites", {"site": ["app.example.com"], "shown": ["app.example.com"]})
    assert tile(good.get("/").text, "sites")[1].startswith("Sites online 1 / 1")  # the others stay hidden


def test_a_removed_site_is_not_hidden_later(good):
    from oas_waf_control.app_state import app_state
    from oas_waf_control.web.overview_hidden import KEY, hidden_sites
    from oas_waf_control.web.unused_rules import forget

    store = good.app.state.store
    choose(good, "app.example.com", "git.example.org")
    forget(app_state(good.app), {"quiet.example.net"})
    assert hidden_sites(store) == frozenset()
    store.set_state(KEY, "{broken")
    assert hidden_sites(store) == frozenset() and good.get("/").status_code == 200
