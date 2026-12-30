"""Beginning again, forgetting a field, and the question whether another program is behind a site now."""

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from conftest import csrf_post
from oas_waf_control import learning_orders, programs
from oas_waf_control.policy import PolicyFile, PolicyWriteError
from oas_waf_control.proxy_hosts import file_version
from support import FakeReloader, add_learned, field
from test_learning_web import MODEL, ago, main, model, plain, tile
from test_proxy_web import CERTS, form
from test_remove_site import APP, GONE, POLICY, SHOP, fields

A, B = "3f0c9a1be2d47785", "00000000000000ff"
C, D, E = "0000000000000001", "0000000000000002", "0000000000000003"
OLD, NEW = "http://192.0.2.1:3000", "http://192.0.2.9:3000"
SITE = f"/learning/site?host={APP}"


@pytest.fixture
def dirs(tmp_path):
    for name in ("conf", "extra", "logs"):
        (tmp_path / name).mkdir()
    return tmp_path


@pytest.fixture
def make_ready(make_client, policy, dirs):
    """nginx has app from the form and shop by hand; the agent has told what it learned about both."""

    def make(**kw):
        policy.write_text(POLICY)
        (dirs / "extra" / "shop.conf").write_text(hand(OLD))
        c = make_client(
            proxy_conf_dir=str(dirs / "conf"),
            proxy_extra_conf_dir=str(dirs / "extra"),
            proxy_cert_dir=str(CERTS),
            proxy_cert_path="/etc/nginx/certs/live",
            nginx_log_dir=str(dirs / "logs"),
            **{"tuning_url": "", **kw},
        )
        c.app.state.reloader = FakeReloader()
        model(c)
        known = [field("content", ["sql_select"], ["html_input"], key=A), field("", [], ["html_input"], "html_input")]
        add_learned(c.app.state.store, ago(days=1), asset=APP, since=ago(days=20), fields=known, avoided=86, waiting=2)
        add_learned(c.app.state.store, ago(days=1), asset=SHOP, since=ago(days=20), fields=known[:1], avoided=0)
        assert csrf_post(c, "/nginx", form(host=APP, upstream=OLD)).status_code == 303
        c.get("/sites")
        return c

    return make


@pytest.fixture
def site(make_ready):
    return make_ready()


def two(root, api):
    """A file by hand with two places; no `root`: the first one is closed."""
    first = f"proxy_pass {root};" if root else "return 503;"
    return f"server {{ server_name {SHOP}; location / {{ {first} }} location /api {{ proxy_pass {api}; }} }}\n"


def hand(to, name=SHOP):
    return f"server {{\n    listen 443 ssl;\n    server_name {name};\n    waf on;\n    location / {{ proxy_pass {to}; }}\n}}\n"


def orders(policy):
    path = Path(policy).parent / "learning.json"
    return json.loads(path.read_text())["sites"] if path.exists() else {}


def confirm(client, action, data):
    """The question, then what its form sends."""
    asked = csrf_post(client, action, data)
    assert asked.status_code == 200, asked.text
    return asked, csrf_post(client, action, fields(asked.text, action))


def save_app(client, dirs, upstream, **kw):
    text = (dirs / "conf" / f"{APP}.conf").read_text()
    return csrf_post(client, "/nginx/edit", form(host=APP, upstream=upstream, version=file_version(text), **kw))


def question(html):
    found = re.search(r"<section[^>]*data-program.*?</section>", html, re.S)
    return plain(found[0]) if found else ""


def answer(client, html, said):
    data = fields(re.search(r"<section[^>]*data-program.*?</section>", html, re.S)[0], "/learning/program")
    return csrf_post(client, "/learning/program", {**data, "answer": said})


def audit(client):
    return [(a.action, a.details, a.result) for a in client.app.state.store.audit(limit=5)]


# begin again


def test_begin_again_asks_and_then_writes_the_order(site, policy):
    assert 'action="/learning/begin"' in main(site, SITE)
    asked = csrf_post(site, "/learning/begin", {"host": APP})
    assert asked.status_code == 200 and orders(policy) == {}
    said = plain(asked.text)
    assert "3 words and types" in said and "Exceptions, protection settings" in said
    assert "can be blocked" in said  # the site blocks attacks
    done = csrf_post(site, "/learning/begin", fields(asked.text, "/learning/begin"))
    assert done.status_code == 303 and done.headers["location"] == SITE
    at = datetime.fromisoformat(orders(policy)[APP]["begin"]).replace(tzinfo=UTC)
    assert abs(datetime.now(UTC) - at) < timedelta(seconds=10)
    assert audit(site)[0] == ("Learning of a site begun again", APP, "done")


def test_without_the_token_nothing_happens(site, policy):
    for path in ("/learning/begin", "/learning/forget", "/learning/program"):
        assert site.post(path, data={"host": APP, "confirmed": "1"}).status_code == 403
    assert orders(policy) == {}


def test_the_page_waits_for_oas_waf_and_then_says_when_it_was_done(site, policy):
    confirm(site, "/learning/begin", {"host": APP})
    html = main(site, SITE)
    assert "waiting for OAS WAF" in plain(html) and 'hx-get="/learning/site/orders?host=app.example.com"' in html
    assert 'action="/learning/begin"' not in html  # it is under way
    waits = site.get(f"/learning/site/orders?host={APP}")
    assert waits.status_code == 200 and "HX-Refresh" not in waits.headers and "hx-get" in waits.text
    begin = orders(policy)[APP]["begin"]
    add_learned(site.app.state.store, datetime.now(UTC), asset=APP, since=begin, done={"begin": begin}, avoided=0)
    assert site.get(f"/learning/site/orders?host={APP}").headers["HX-Refresh"] == "true"
    html = main(site, SITE)
    assert "waiting for OAS WAF" not in plain(html) and "site/orders" not in html
    assert re.search(r"Begun again .*Today \d\d:\d\d, done", plain(html))
    assert 'action="/learning/begin"' in html
    gone = plain(main(site, "/learning/words?state=gone"))
    assert "forgotten by a person" in gone


def give(site, policy, ago_seconds, asset=APP, key=""):
    path = learning_orders.OrdersFile(str(policy.parent / "learning.json"))
    at = datetime.now(UTC) - timedelta(seconds=ago_seconds)
    path.forget(asset, [key], at) if key else path.begin([asset], at)


def test_an_order_is_done_only_once_oas_waf_says_so(site, policy):
    """It begins anew before that is saved, and would do it once more after a restart."""
    give(site, policy, 5)
    begin = orders(policy)[APP]["begin"]
    add_learned(site.app.state.store, datetime.now(UTC), asset=APP, since=begin, done={}, avoided=0)
    assert "waiting for OAS WAF" in plain(main(site, SITE))


def test_after_two_minutes_without_an_answer_it_says_where_to_look(site, policy):
    give(site, policy, 130)
    said = plain(main(site, SITE))
    assert "has not answered" in said and "learning.json" in said and "Status" in said
    assert 'action="/learning/begin"' in main(site, SITE)  # to try it again


def test_what_was_refused_before_does_not_count_for_ever(site, policy):
    """After the learning service is gone, a site without a rule gets no new line."""
    store = site.app.state.store
    for asset in ("old.example.org", APP, SHOP):
        add_learned(store, ago(hours=1), asset=asset, done=None, refused="service")
    assert "learning service" in plain(main(site, SITE))
    add_learned(store, ago(minutes=10), asset=SHOP, avoided=0)  # the newest word counts for all
    assert 'action="/learning/begin"' in main(site, SITE)
    add_learned(store, ago(minutes=5), asset="old.example.org", done=None, refused="service")
    assert 'action="/learning/begin"' in main(site, SITE)
    assert csrf_post(site, "/learning/begin", {"host": APP, "confirmed": "1"}).status_code == 303
    assert set(orders(policy)) == {APP}


def test_after_a_clock_was_ahead_it_says_from_when_on_it_can_be_done(site, policy):
    ahead = (datetime.now(UTC) + timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%S")
    done = {"begin": ahead, "fields": {}}
    add_learned(site.app.state.store, ago(minutes=1), asset=APP, fields=[field("q", ["a"], key=A)], done=done)
    for path, data in (("begin", {}), ("forget", {"place": "body", "name": "q"})):
        r = csrf_post(site, f"/learning/{path}", {"host": APP, "confirmed": "1", **data})
        assert (
            r.status_code == 409
            and "clock was ahead" in plain(r.text)
            and "possible again after this time: " in plain(r.text)
        )
    assert orders(policy) == {}


def test_after_a_clock_was_a_little_ahead_the_next_order_waits(site, policy):
    ahead = (datetime.now(UTC) + timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%S")
    add_learned(site.app.state.store, ago(minutes=1), asset=APP, done={"begin": ahead}, avoided=0)
    confirm(site, "/learning/begin", {"host": APP})
    assert orders(policy)[APP]["begin"] > ahead
    assert "waiting for OAS WAF" in plain(main(site, SITE))


def test_an_order_that_a_learning_service_keeps_from_being_done_is_said(site, policy):
    give(site, policy, 5)
    add_learned(site.app.state.store, datetime.now(UTC), asset=APP, done=None, refused="service")
    html = main(site, SITE)
    assert "learning service" in plain(html) and "waiting for OAS WAF" not in plain(html)
    assert 'action="/learning/begin"' not in html and 'action="/learning/forget"' not in html


def test_a_refusal_counts_although_the_clock_of_oas_waf_is_behind(site, policy):
    add_learned(site.app.state.store, ago(minutes=5), asset=APP, done=None, refused="service")
    give(site, policy, 5)
    said = plain(main(site, SITE))
    assert "not done, because of" in said and "waiting for OAS WAF" not in said


def test_a_refused_order_is_not_called_unanswered_after_the_service_is_gone(site, policy):
    """OAS WAF never does it, so it has to be asked for again."""
    give(site, policy, 600)
    add_learned(site.app.state.store, ago(minutes=9), asset=APP, done=None, refused="service")
    before = learning_orders.to_agent_ts(ago(days=2))[:19]
    add_learned(site.app.state.store, ago(minutes=1), asset=APP, done={"begin": before}, avoided=0)
    html = main(site, SITE)
    assert "has not answered" not in plain(html) and "ask for it again" in plain(html)
    assert 'action="/learning/begin"' in html


def test_beside_a_learning_service_nothing_is_offered(make_ready, policy):
    site = make_ready(tuning_url="http://oas-learnd")
    html = main(site, SITE)
    assert 'action="/learning/begin"' not in html and 'action="/learning/forget"' not in html
    assert "learning service" in plain(html)
    r = csrf_post(site, "/learning/begin", {"host": APP, "confirmed": "1"})
    assert r.status_code == 409 and orders(policy) == {}


@pytest.mark.parametrize("said", [MODEL, {"sha256": "5f936b23c131b170", "from": "program"}])
def test_an_agent_that_cannot_forget_is_not_asked_to(make_client, policy, said):
    client = make_client(tuning_url="")
    model(client, said, "1.0.0-rc.6")
    add_learned(client.app.state.store, ago(days=1), asset=APP, fields=[field("q", ["a"])])
    html = main(client, SITE)
    assert "/learning/begin" not in html and "/learning/forget" not in html
    assert "This version of OAS WAF cannot forget yet" in plain(html)


def test_a_damaged_file_is_said_and_left_alone(site, policy):
    path = policy.parent / "learning.json"
    path.write_text("{")
    assert "learning.json" in plain(main(site, SITE))
    r = csrf_post(site, "/learning/begin", {"host": APP, "confirmed": "1"})
    assert r.status_code == 500 and "learning.json" in plain(r.text) and path.read_text() == "{"
    assert audit(site)[0][2] == "failed"


def test_what_is_learned_for_several_sites_says_so(site):
    add_learned(site.app.state.store, ago(days=1), asset="Any", fields=[field("q", ["a"], key=B)])
    r = csrf_post(site, "/learning/begin", {"host": "Any"})
    assert "every site without settings of its own" in plain(r.text)


# one field


def test_forgetting_a_field(site, policy):
    html = main(site, SITE)
    assert html.count('action="/learning/forget"') == 1  # the other field has no key
    data = fields(html, "/learning/forget")
    asked, done = confirm(site, "/learning/forget", data)
    assert "Forget the field content?" in plain(asked.text) and "suspicious again" in plain(asked.text)
    assert done.status_code == 303 and done.headers["location"] == SITE
    assert list(orders(policy)[APP]["fields"]) == [A]
    assert audit(site)[0] == ("Field forgotten in the learning", f"{APP}, body, content", "done")
    html = main(site, SITE)
    assert 'action="/learning/forget"' not in html and "waiting for OAS WAF" in plain(html)
    until = orders(policy)[APP]["fields"][A]
    add_learned(site.app.state.store, datetime.now(UTC), asset=APP, since=ago(days=20), done={"fields": {A: until}})
    assert re.search(r"Forgotten: content, Today \d\d:\d\d, done", plain(main(site, SITE)))


@pytest.mark.parametrize("data", [{"host": "x.example.com"}, {"host": APP, "place": "body", "name": "nope"}])
def test_an_unknown_field_or_site_is_not_found(site, policy, data):
    assert csrf_post(site, "/learning/forget", {**data, "confirmed": "1"}).status_code == 404
    assert orders(policy) == {}


# false alarms avoided


def test_false_alarms_avoided(site):
    html = main(site, "/learning")
    assert tile(html, "avoided") == "False alarms avoided 86 in 7 days would have been blocked without learning"
    assert "looks like the ordinary use" in plain(html)
    said = plain(main(site, SITE))
    assert "86 false alarms avoided" in said and "looks like the ordinary use" in said


def test_a_site_that_only_watches_would_have_blocked_nothing(site, policy):
    said = plain(main(site, f"/learning/site?host={SHOP}"))
    assert "0 false alarms avoided in 7 days, would have been listed as an attack without learning" in said
    assert "would have been blocked" not in said and "looks like the ordinary use" in said
    assert "only watches" in plain(main(site, "/learning"))  # some of the sum are of such a site
    policy.write_text(POLICY.replace("prevent-learn", "detect-learn"))
    html = main(site, "/learning")
    assert tile(html, "avoided").endswith("would have been listed without learning")
    policy.write_text(POLICY.replace("detect-learn", "prevent-learn"))
    assert "only watches" not in plain(main(site, "/learning"))


def test_an_agent_that_does_not_count_them_has_no_tile(client, policy):
    model(client)
    add_learned(client.app.state.store, ago(days=1), asset=APP, fields=[field("q", ["a"], key=A)])
    assert "avoided" not in main(client, "/learning") and "avoided" not in main(client, SITE)


# another program


def test_another_address_asks_whether_another_program_is_behind_it(site, dirs, policy):
    r = save_app(site, dirs, NEW)
    html = main(site, r.headers["location"])
    said = question(html)
    assert "Is another program behind it now?" in said and APP in said and OLD in said and NEW in said
    assert "Yes, begin again" in said and "No, the same one has moved" in said
    assert html.index("data-program") < html.index("Set the chosen sites")
    for page in ("/sites", "/learning", SITE):
        assert question(main(site, page)) == said
    assert question(main(site, f"/learning/site?host={SHOP}")) == "" and orders(policy) == {}


def test_the_question_names_the_part_of_the_site_that_changed(site, dirs):
    path = dirs / "extra" / "shop.conf"
    path.write_text(two(OLD, OLD))
    site.get("/sites")
    path.write_text(two(OLD, NEW))
    assert "its requests for /api to another address" in question(main(site, "/sites"))
    path.write_text(two(NEW, NEW))
    assert "its requests to another address" in question(main(site, "/sites"))


@pytest.mark.parametrize("to", ["http://192.0.2.1:3001", "https://192.0.2.1:3000", OLD])
def test_the_same_address_asks_nothing(site, dirs, to):
    assert question(main(site, save_app(site, dirs, to).headers["location"])) == ""


def test_other_changes_of_the_form_ask_nothing(site, dirs):
    assert question(main(site, save_app(site, dirs, OLD, max_body="20m").headers["location"])) == ""


def test_a_test_or_a_refused_change_asks_nothing(site, dirs):
    save_app(site, dirs, NEW, test="1")
    site.app.state.reloader = FakeReloader(ok=False)
    save_app(site, dirs, NEW)
    assert question(main(site, "/sites")) == ""


def test_the_same_one_has_moved(site, dirs, policy):
    html = main(site, save_app(site, dirs, NEW).headers["location"])
    r = answer(site, html, "same program")
    assert r.status_code == 303 and "stays" in plain(main(site, r.headers["location"]))
    assert question(main(site, "/sites")) == "" and orders(policy) == {}
    assert audit(site)[0] == ("Said whether another program is behind a site", f"{APP}, same program", "done")
    assert question(main(site, save_app(site, dirs, "http://192.0.2.10").headers["location"]))  # the next change


def test_another_program_begins_again_and_shows_what_belonged_to_the_old_one(site, dirs, policy):
    html = main(site, save_app(site, dirs, NEW).headers["location"])
    r = answer(site, html, "another program")
    assert r.status_code == 303 and urlsplit(r.headers["location"]).path == "/learning/program"
    assert set(orders(policy)) == {APP, f"{APP}/admin"}
    html = main(site, r.headers["location"])
    said = plain(html)
    assert question(html) == "" and "waiting for OAS WAF" in said
    assert "allow only the finding on /one" in said and "allow whole request on /two" in said
    assert "/both" not in said and "/all" not in said  # these are for other sites too
    assert f"/sites/protection?host={APP}#sources" in html
    assert "blocks no attacks" in said and not re.search(r"<(input|option)[^>]* (checked|selected)", html)
    assert question(main(site, "/sites")) == ""
    # an exception goes with the form that there is, and the page comes back
    gone = csrf_post(site, "/exceptions/delete", fields(html, "/exceptions/delete"))
    assert urlsplit(gone.headers["location"]).path == "/learning/program"
    html = main(site, gone.headers["location"])
    assert "Exception deleted" in plain(html) and "/one" not in plain(html) and "/two" in plain(html)
    # so does the mode, for each rule of the site
    assert html.count("/sites/protection?host=app.example.com/admin#sources") == 1
    for n, rule in enumerate((APP, f"{APP}/admin"), 1):
        assert fields(html, "/rules/mode")["host"] == [rule]
        watched = csrf_post(site, "/rules/mode", fields(html, "/rules/mode"))
        assert urlsplit(watched.headers["location"]).path == "/learning/program"
        assert {r.host: r.mode for r in PolicyFile(str(policy), "").read().rules}[rule] == "detect-learn"
        html = main(site, watched.headers["location"])
        assert plain(html).count("“Watch only” already") == n
    assert 'action="/rules/mode"' not in html


def test_a_file_by_hand_asks_too(site, dirs):
    path = dirs / "extra" / "shop.conf"
    data = {"name": "shop.conf", "content": hand(NEW), "version": file_version(path.read_text())}
    r = csrf_post(site, "/nginx/files/edit", data)
    assert r.status_code == 303 and SHOP in question(main(site, r.headers["location"]))
    path.write_text(hand("http://$unknown"))
    assert question(main(site, "/sites")) == ""


def test_a_site_with_the_default_says_for_whom_it_begins_again(site, dirs, policy):
    """Such sites learn together, and an exception with the host of one of them is for that one only."""
    name = "plain.example.net"
    only = "  - {name: one, action: skip, url: [/mine], hostName: [plain\\.example\\.net]}\n"
    policy.write_text(POLICY.replace("exceptions: [for-all]", "exceptions: [for-all, one]", 1) + only)
    add_learned(site.app.state.store, ago(hours=1), asset="Any", fields=[field("q", ["a"], key=B)])
    path = dirs / "extra" / "plain.conf"
    path.write_text(hand(OLD, name))
    site.get("/sites")
    path.write_text(hand(NEW, name))
    html = main(site, "/sites")
    assert "for every site without settings of its own" in question(html)
    said = plain(main(site, answer(site, html, "another program").headers["location"]))
    assert set(orders(policy)) == {"Any"} and "/mine" in said and "/all" not in said
    assert "“Watch only” already" in said


def test_a_name_for_many_takes_along_the_sites_with_rules_of_their_own(site, dirs, policy):
    """But not one that nginx serves in another block."""
    rule = "    - {{host: {}, mode: prevent-learn, practices: [base], triggers: [log], exceptions: [{}]}}\n"
    hosts = {"a.example.org": "one", "a.example.org/api": "", "b.example.org": "", "x.c.example.org": ""}
    more = "".join(rule.format(host, own) for host, own in hosts.items())
    only = "  - {name: one, action: skip, url: [/mine]}\n"
    policy.write_text(POLICY.replace("\npractices:", f"{more}\npractices:", 1) + only)
    for name in ("b.example.org", "*.c.example.org"):
        (dirs / "extra" / f"{name[-13:]}.conf").write_text(hand(OLD, name))
    path = dirs / "extra" / "many.conf"
    path.write_text(hand(OLD, "*.example.org"))
    site.get("/sites")
    path.write_text(hand(NEW, "*.example.org"))
    html = main(site, "/sites")
    assert "every site under *.example.org" in question(html)
    assert "It also begins again for a.example.org and a.example.org/api." in question(html)
    html = main(site, answer(site, html, "another program").headers["location"])
    assert set(orders(policy)) == {"*.example.org", "a.example.org", "a.example.org/api"}
    assert "/mine" in plain(html) and html.count('action="/rules/mode"') == 2


def test_the_question_comes_also_if_the_list_was_never_open(site, dirs):
    site.app.state.store.set_state(programs.STATE, "")
    assert question(main(site, save_app(site, dirs, NEW).headers["location"]))


def test_an_old_answer_is_not_taken(site, dirs, policy):
    html = main(site, save_app(site, dirs, NEW).headers["location"])
    save_app(site, dirs, "http://192.0.2.10")
    r = answer(site, html, "another program")
    assert r.status_code == 409 and orders(policy) == {} and "192.0.2.10" in question(r.text)


def test_a_site_about_which_nothing_is_known_is_not_asked_about(site, dirs, policy):
    nothing_known(site, policy)
    assert question(main(site, save_app(site, dirs, NEW).headers["location"])) == ""


def nothing_known(site, policy, **more):
    """OAS WAF has told about both parts of the site that it has seen nothing there, but for `more`."""
    policy.write_text(re.sub(r"exceptions: \[for-all, app-1.*", "exceptions: [for-all]", POLICY))
    for asset in (APP, f"{APP}/admin"):
        add_learned(site.app.state.store, datetime.now(UTC), asset=asset, **{"avoided": 0, "visitors": 0, **more})


@pytest.mark.parametrize("more", [{"visitors": 1}, {"visitors_full": True}, {"avoided": 1}, {"left_out": 1}])
def test_a_site_that_somebody_visited_is_asked_about(site, dirs, policy, more):
    nothing_known(site, policy, **more)
    assert APP in question(main(site, save_app(site, dirs, NEW).headers["location"]))


def test_a_site_about_which_oas_waf_has_not_told_yet_is_asked_about(site, dirs, policy):
    nothing_known(site, policy)
    with site.app.state.store.change() as db:
        db.execute("DELETE FROM learned_sites WHERE asset = ?", (f"{APP}/admin",))
    assert APP in question(main(site, save_app(site, dirs, NEW).headers["location"]))


def test_a_part_that_is_off_is_nothing_to_ask_about(site, dirs, policy):
    nothing_known(site, policy)
    part = "host: app.example.com/admin\n      mode: "
    policy.write_text(policy.read_text().replace(f"{part}prevent-learn", f"{part}inactive"))
    with site.app.state.store.change() as db:
        db.execute("DELETE FROM learned_sites WHERE asset = ?", (f"{APP}/admin",))
    assert question(main(site, save_app(site, dirs, NEW).headers["location"])) == ""


def test_a_site_that_learns_from_named_addresses_is_asked_about(site, dirs, policy):
    """What these send is ordinary at once, and OAS WAF tells it only later."""
    nothing_known(site, policy)
    data = {"host": APP, "sources": "192.0.2.10", "min_sources": "1"}
    page = site.get(f"/sites/protection?host={APP}").text
    data["sha256"] = re.search(r'name="sha256" value="([^"]*)"', page)[1]
    r = csrf_post(site, "/sites/protection/sources", data)
    assert r.status_code == 303 and "192.0.2.10" in policy.read_text(), r.text
    assert APP in question(main(site, save_app(site, dirs, NEW).headers["location"]))


def test_beside_a_learning_service_the_answer_says_what_stays(make_ready, dirs, policy):
    site = make_ready(tuning_url="http://oas-learnd")
    html = main(site, save_app(site, dirs, NEW).headers["location"])
    assert "Yes, another one" in question(html) and "begin again" not in question(html)
    said = plain(main(site, answer(site, html, "another program").headers["location"]))
    assert "What was learned stays" in said and "/one" in said and orders(policy) == {}


def test_if_the_order_cannot_be_written_the_question_stays(site, dirs, policy):
    (policy.parent / "learning.json").write_text("{")
    html = main(site, save_app(site, dirs, NEW).headers["location"])
    r = answer(site, html, "another program")
    assert r.status_code == 500 and "learning.json" in plain(r.text) and question(r.text)


def test_the_page_afterwards_without_a_site(site):
    assert site.get("/learning/program").status_code == 404
    assert site.get("/learning/program?host=nobody.example").status_code == 404


# a site that is removed


def test_a_removed_site_begins_again_if_it_ever_comes_back(site, dirs, policy):
    give(site, policy, 500, key=A)
    text = (dirs / "conf" / f"{APP}.conf").read_text()
    _asked, r = confirm(site, "/nginx/delete", {"host": APP, "version": file_version(text)})
    assert r.status_code == 303
    found = orders(policy)
    assert set(found) == {APP, f"{APP}/admin"} and set(found[APP]) == {"begin"}
    at = datetime.fromisoformat(found[APP]["begin"]).replace(tzinfo=UTC)
    assert datetime.now(UTC) - at < timedelta(seconds=10)
    assert csrf_post(site, "/nginx", form(host=APP, upstream=NEW)).status_code == 303
    assert question(main(site, "/sites")) == ""  # there is nothing left to ask about


@pytest.mark.parametrize("fails", ["write", "read"])
def test_a_removed_site_whose_settings_stay_is_asked_about_when_it_comes_back(site, dirs, policy, monkeypatch, fails):
    def cannot(*_args):
        raise PolicyWriteError("no space left")

    text = (dirs / "conf" / f"{APP}.conf").read_text()
    data = {"host": APP, "version": file_version(text)}
    if fails == "read":
        policy.write_text("{")
        confirm(site, "/nginx/delete", data)
        policy.write_text(POLICY)
    else:
        with monkeypatch.context() as patch:
            patch.setattr(PolicyFile, "change", cannot)
            assert confirm(site, "/nginx/delete", data)[1].status_code == 500
    assert not (dirs / "conf" / f"{APP}.conf").exists() and orders(policy) == {}
    assert csrf_post(site, "/nginx", form(host=APP, upstream=NEW)).status_code == 303
    assert APP in question(main(site, "/sites"))


def test_unused_settings_that_go_begin_again_too(site, policy):
    confirm(site, "/rules/unused/remove", {"host": GONE})
    assert set(orders(policy)) == {GONE}


def test_unused_settings_that_go_say_if_the_order_cannot_be_written(site, policy):
    (policy.parent / "learning.json").write_text("{")
    _asked, r = confirm(site, "/rules/unused/remove", {"host": GONE})
    assert r.status_code == 500 and "may still count" in plain(r.text)
    action, said, result = audit(site)[0]
    assert (action, result) == ("Protection settings removed", "done") and GONE in said and "may still count" in said


def test_a_removed_site_whose_order_cannot_be_written_says_so(site, dirs, policy):
    (policy.parent / "learning.json").write_text("{")
    text = (dirs / "conf" / f"{APP}.conf").read_text()
    _asked, r = confirm(site, "/nginx/delete", {"host": APP, "version": file_version(text)})
    assert r.status_code == 500 and "was removed" in plain(r.text) and "learning.json" in plain(r.text)
    assert "may still count" in plain(r.text)
    action, said, result = audit(site)[0]
    assert (action, result) == ("Site removed", "done") and APP in said and "may still count" in said
    assert csrf_post(site, "/nginx", form(host=APP, upstream=NEW)).status_code == 303
    (policy.parent / "learning.json").unlink()
    html = main(site, "/sites")
    assert APP in question(html) and answer(site, html, "another program").status_code == 303
    assert set(orders(policy)) == {"Any", APP}


def test_old_orders_are_tidied(site, policy):
    from oas_waf_control.web.begin_again import tidy

    app = site.app.state
    give(site, policy, 10 * 86400)
    give(site, policy, 10 * 86400, asset="gone.example.org")
    give(site, policy, 10 * 86400, asset=SHOP)
    begin = orders(policy)[APP]["begin"]
    add_learned(app.store, datetime.now(UTC), asset=APP, since=ago(days=20), done={"begin": begin})
    assert tidy(app.store, app.settings, 0) == 2 and set(orders(policy)) == {SHOP}
    policy.write_text("{")
    give(site, policy, 10 * 86400, asset="other.example.org")
    assert tidy(app.store, app.settings, 0) == 0  # without them nobody knows which sites there are


def test_two_fields_of_the_same_name_are_two_orders(site, policy):
    fields = [field("q", ["a"], key=A), field("q", ["b"], place="url_param", key=B), field("z", ["c"], key=C)]
    add_learned(site.app.state.store, ago(hours=1), asset=APP, since=ago(days=20), fields=fields, avoided=0)
    path = learning_orders.OrdersFile(str(policy.parent / "learning.json"))
    path.forget(APP, [A, B, D, E], datetime.now(UTC))
    html = main(site, SITE)
    assert html.count('action="/learning/forget"') == 1  # only for z
    note = plain(re.search(r'<div id="orders".*?</div>', html, re.S)[0])
    assert "Forget q (address) at" in note and "Forget q (form field) at" in note
    assert note.count("Forget a field at") == 2
    done = {"fields": {A: orders(policy)[APP]["fields"][A]}}
    add_learned(
        site.app.state.store, datetime.now(UTC), asset=APP, since=ago(days=20), fields=fields[1:], done=done, avoided=0
    )
    html = main(site, SITE)
    assert re.search(r"Forgotten: q \(form field\), Today", plain(html)) and "Forget q (address) at" in plain(html)


def test_a_field_with_several_keys_is_one_order(site, policy):
    fields = [field("q", ["a"], key=A), field("q", ["b"], waits=(2, 1), key=B)]
    add_learned(site.app.state.store, ago(hours=1), asset=APP, since=ago(days=20), fields=fields, avoided=0)
    learning_orders.OrdersFile(str(policy.parent / "learning.json")).forget(APP, [A, B], datetime.now(UTC))
    given = orders(policy)[APP]["fields"]
    add_learned(
        site.app.state.store,
        datetime.now(UTC),
        asset=APP,
        since=ago(days=20),
        fields=fields[1:],
        done={"fields": {A: given[A]}},
    )
    said = plain(main(site, SITE))
    assert said.count("Forget q at") == 1 and "Forgotten: q" not in said  # a part of it is still to come


# where the question comes from


@pytest.mark.parametrize("page", ["/learning", f"/learning/site?host={SHOP}"])
def test_a_file_that_was_changed_elsewhere_is_asked_about_on_the_pages_of_the_learning(site, dirs, page):
    (dirs / "extra" / "shop.conf").write_text(hand(NEW))
    assert SHOP in question(main(site, page))


def test_a_further_part_in_the_own_lines_of_a_site_is_asked_about(site, dirs):
    api = "location /api/ {{\n    proxy_pass {};\n}}"
    r = save_app(site, dirs, OLD, custom_server=api.format(OLD), access="public")
    assert r.status_code == 303 and question(main(site, r.headers["location"])) == ""
    r = save_app(site, dirs, OLD, custom_server=api.format(NEW), access="public")
    said = question(main(site, r.headers["location"]))
    assert "its requests for /api/ to another address" in said and APP in said


def test_servers_in_a_file_of_their_own_are_asked_about(site, dirs):
    servers = dirs / "extra" / "upstreams.conf"
    servers.write_text("upstream app { server 192.0.2.1:3000; }\n")
    (dirs / "extra" / "shop.conf").write_text(hand("http://app"))
    save_app(site, dirs, "http://app")
    assert question(main(site, "/sites")) == ""  # the same server under a name
    servers.write_text("upstream app { server 192.0.2.9:3000; }\n")
    said = question(main(site, "/sites"))
    assert APP in said and SHOP in said and "192.0.2.9:3000" in said
