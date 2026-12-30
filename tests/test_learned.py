"""What the agent says about its learning: read, kept and judged."""

import asyncio
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from conftest import FIXTURES
from oas_waf_control import learned
from oas_waf_control.db import SCHEMA_VERSION, Store
from oas_waf_control.ingest import LogFollower
from oas_waf_control.learned import FEW, GONE, IN_FORCE, KNOWN_WELL, LEARNING, STARTED, UNKNOWN, WAITING
from oas_waf_control.timefmt import to_agent_ts
from oas_waf_control.web.learning_texts import TYPES
from oas_waf_control.web.learning_view import kinds_of, plain_word
from support import add_learned, field, insert_agent_line, learned_line, parse_line
from test_ingest import FakeDocker, log_body, settings

NOW = datetime(2026, 12, 30, 18, 0, tzinfo=UTC)
WIKI = "wiki.example.com"


def at(**ago):
    return NOW - timedelta(**ago)


@pytest.fixture
def store(tmp_path):
    store = Store(str(tmp_path / "x.db"))
    yield store
    store.close()


def groups(store, **kw):
    return learned.groups(store, None, **kw)[0]


def words(store, state=IN_FORCE):
    return {w for g in groups(store, state=state) for w in g.words}


def dump(store):
    return [
        tuple(r)
        for sql in ("SELECT * FROM learned_sites", "SELECT * FROM learned_words ORDER BY 1, 2, 3, 4, 5")
        for r in store._q(sql)
    ]


# --- one line


def test_a_line_is_read():
    said = parse_line(learned_line(at=NOW, fields=[field("content", ["select"], ["html_input"])])).said
    assert (said.time, said.asset, said.visitors) == ("2026-12-30T18:00:00.000", WIKI, 63)
    assert [(e.place, e.name, e.kind, e.word, e.in_force) for e in said.entries] == [
        ("body", "content", "w", "select", True),
        ("body", "content", "t", "html_input", True),
    ]


@pytest.mark.parametrize(
    "wrong",
    [
        {"asset": ""},
        {"asset": 7},
        {"asset": "a" * 3000},
        {"time": "soon"},
        {"since": "soon"},
        {"part": 2},
        {"part": 0},
        {"parts": 100_000},
        {"part": True},
        {"visitors": -1},
        {"visitors": "63"},
        {"visitors": 1e400},
        {"learned": 10**30},
        {"waiting": None},
        {"left_out": 1.5},
        {"fields": {}},
        {"fields": ["x"]},
        {"fields": [{"place": "body", "name": "x", "words": "select", "types": [], "in_force": True}]},
        {"fields": [{"place": "body", "name": "x", "words": [["a"]], "types": [], "in_force": True}]},
        {"fields": [{"place": "body", "name": "x", "words": ["a"], "types": [], "in_force": 1}]},
        {"fields": [{"place": "body", "words": ["a"], "types": [], "in_force": True}]},
        {"fields": [{"place": "body", "name": str(n), "words": ["a"], "in_force": True} for n in range(5000)]},
        {"fields": [{"place": "body", "name": "x", "words": [str(n) for n in range(5000)], "in_force": True}]},
    ],
)
def test_a_broken_line_changes_nothing(store, wrong):
    add_learned(store, at=at(hours=2), fields=[field("content", ["select"])])
    before = dump(store)
    line = learned_line(at=NOW, **wrong)
    assert parse_line(line).said is None
    docker = FakeDocker(body=log_body(f"2026-12-13T21:45:00.100000000Z {line}"))
    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(docker)).run_once())
    assert store.get_state("ingest_status") == "disconnected: log stream ended"
    assert dump(store) == before and store.query_agent_log()[1] == 0


def test_long_names_are_cut_and_odd_letters_can_be_stored(store):
    add_learned(store, at=NOW, fields=[field("n" * 500, ["\ud800"], place="p" * 500)])
    (found,) = groups(store)
    assert len(found.name) == 100 and len(found.place) == 100 and found.words == ("?",)


def test_the_log_brings_the_lines_and_does_not_keep_them(store):
    line = learned_line(at="2026-12-13T21:45:00", fields=[field("content", ["select"])])
    docker = FakeDocker(body=log_body(f"2026-12-13T21:45:00.100000000Z {line}"))
    for _ in range(2):
        asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(docker)).run_once())
    assert words(store) == {"select"} and store.query_agent_log()[1] == 0


# --- what is kept


def test_the_first_line_is_not_new_and_a_later_word_is(store):
    add_learned(store, at=at(days=2), fields=[field("content", ["select"]), field("album", ["../"], waits=(4, 2))])
    assert learned.sites(store, NOW)[WIKI].new == 0 and learned.newest(store, None, 5) == []
    add_learned(store, at=at(days=1), fields=[field("content", ["select", "join"]), field("album", ["../"])])
    assert learned.sites(store, NOW)[WIKI].new == 2
    found = learned.newest(store, None, 5)
    assert [(g.name, g.words, g.at) for g in found] == [
        ("content", ("join",), to_agent_ts(at(days=1))),
        ("album", ("../",), to_agent_ts(at(days=1))),
    ]
    assert learned.sites(store, NOW + timedelta(days=7))[WIKI].new == 0


def test_a_first_list_in_several_lines_is_not_new_either(store):
    for part, name in ((1, "a"), (2, "b"), (3, "c")):
        add_learned(store, at=at(days=1), part=part, parts=3, fields=[field(name, ["select"])])
    assert learned.sites(store, NOW)[WIKI].new == 0


def test_a_line_that_is_read_again_changes_nothing(store):
    lines = [
        dict(at=at(days=3), fields=[field("content", ["select", "join"])]),
        dict(at=at(days=2), part=1, parts=2, fields=[field("content", ["select"])]),
        dict(at=at(days=2), part=2, parts=2, fields=[field("q", ["order"], waits=(2, 1))]),
        dict(at=at(days=1), fields=[field("content", ["select", "union"])]),
    ]
    for line in lines:
        add_learned(store, **line)
    before = dump(store)
    for line in lines:
        add_learned(store, **line)
    assert dump(store) == before


def test_what_is_not_named_any_more_is_gone_only_when_every_part_is_there(store):
    add_learned(
        store, at=at(days=3), fields=[field("a", ["select"]), field("b", ["join"]), field("c", ["or"], waits=(2, 1))]
    )
    add_learned(store, at=at(days=1), part=2, parts=2, fields=[field("b", ["join"])])
    assert words(store) == {"select", "join"}
    add_learned(store, at=at(days=1), part=1, parts=2, fields=[])
    assert words(store) == {"join"} and words(store, GONE) == {"select"}
    assert words(store, WAITING) == set()  # it was never ordinary
    assert groups(store, state=GONE)[0].at == to_agent_ts(at(days=1))


def numbered(first, last):
    return [f"w{n:02}" for n in range(first, last + 1)]


def test_a_field_without_a_place_in_a_list_of_ordinary_ones_is_not_gone(store):
    """They stand by their place and name, so one before the last one would have had a place."""
    first = [field("a", ["select"]), field("b", ["join", "old"]), field("c", ["last"])]
    add_learned(store, at=at(days=3), fields=first)
    add_learned(store, at=at(days=1), left_out=1, fields=[field("b", ["join"])])
    assert words(store) == {"join", "last"} and words(store, GONE) == {"select", "old"}


def test_a_field_is_gone_if_only_waiting_ones_had_no_place(store):
    add_learned(store, at=at(days=3), fields=[field("a", ["join"]), field("b", ["select"])])
    add_learned(store, at=at(days=1), left_out=30, fields=[field("a", ["join"]), field("q", ["or"], waits=(2, 1))])
    assert words(store) == {"join"} and words(store, GONE) == {"select"}


def test_what_waits_leaves_with_the_next_list_even_if_that_is_cut(store):
    add_learned(store, at=at(days=3), fields=[field("a", ["join"]), field("b", ["or"], waits=(2, 1))])
    add_learned(store, at=at(days=1), left_out=30, fields=[field("a", ["join"])])
    assert words(store, WAITING) == set() and words(store) == {"join"}


def test_a_field_that_gets_a_place_in_a_cut_list_is_perhaps_not_new(store):
    a, b, c, d = (field(name, [name]) for name in "abcd")
    add_learned(store, at=at(days=5), left_out=2, fields=[a, b])
    add_learned(store, at=at(days=4), part=1, parts=2, left_out=1, fields=[field("a0", ["x"]), b])
    add_learned(store, at=at(days=4), part=2, parts=2, left_out=1, fields=[c])
    assert words(store) == {"x", "b", "c"} and words(store, GONE) == {"a"}
    assert [g.words for g in learned.newest(store, None, 5)] == [("x",)]
    assert learned.sites(store, NOW)[WIKI].new == 1
    add_learned(store, at=at(days=3), fields=[field("a0", ["x"]), b, c, d])  # now all of them are there
    add_learned(store, at=at(days=2), fields=[field("a0", ["x"]), b, c, d, field("e", ["e"])])
    assert [g.words for g in learned.newest(store, None, 5)] == [("e",), ("x",)]


@pytest.mark.parametrize("is_type", [False, True])
def test_a_field_with_more_words_than_a_line_names(store, is_type):
    """It has 25, and the line names the first 20 by the alphabet."""
    said = lambda names: [field("a", [], names) if is_type else field("a", names)]  # noqa: E731
    known = lambda state=IN_FORCE: {w for g in groups(store, state=state) for w in g.words + g.types}  # noqa: E731
    add_learned(store, at=at(days=5), fields=said(numbered(0, 19)))
    add_learned(store, at=at(days=4), fields=said(numbered(3, 22)))  # three went, so three others have a place
    assert known() == set(numbered(3, 22)) and known(GONE) == set(numbered(0, 2))
    assert learned.sites(store, NOW)[WIKI].new == 0 and learned.newest(store, None, 5) == []
    add_learned(store, at=at(days=3), fields=said(["w03a", *numbered(3, 21)]))
    assert known() == {"w03a", *numbered(3, 22)}  # the last one has no place now, but is still there
    assert learned.sites(store, NOW)[WIKI].new == 1
    add_learned(store, at=at(days=2), fields=said(numbered(3, 21)))  # all have a place
    assert known() == set(numbered(3, 21)) and known(GONE) == {"w03a", "w22", *numbered(0, 2)}
    add_learned(store, at=at(days=1), fields=said(numbered(3, 22)))
    assert learned.sites(store, NOW)[WIKI].new == 1


def test_a_word_that_waited_is_new_wherever_it_stands(store):
    add_learned(store, at=at(days=5), fields=[field("a", numbered(0, 19)), field("a", ["w50"], waits=(4, 2))])
    add_learned(store, at=at(days=4), fields=[field("a", [*numbered(1, 19), "w50"])])
    assert [g.words for g in learned.newest(store, None, 5)] == [("w50",)]


def test_what_comes_back_or_waits_again_has_a_new_time(store):
    for days, fields in ((9, [field("a", ["select"])]), (8, []), (7, [field("a", ["select"])])):
        add_learned(store, at=at(days=days), fields=fields)
    assert [g.at for g in groups(store, state=IN_FORCE)] == [to_agent_ts(at(days=7))] and not words(store, GONE)
    add_learned(store, at=at(days=6), fields=[field("a", ["select"], waits=(2, 1))])
    (found,) = groups(store)
    assert (found.state, found.sources, found.days) == (WAITING, 2, 1)


def test_a_time_ahead_does_not_hide_what_comes_later(store):
    """The clock was wrong when the agent wrote."""
    add_learned(store, at=NOW + timedelta(days=400), fields=[field("a", ["select"])])
    add_learned(store, at=at(days=2), fields=[field("a", ["select"])], horizon=NOW)
    add_learned(store, at=at(days=1), fields=[field("a", ["select", "join"])], horizon=NOW)
    site = learned.sites(store, NOW)[WIKI]
    assert (site.at, site.new) == (to_agent_ts(at(days=1)), 1)


def test_a_time_ahead_for_a_moment_does_not_make_what_is_new_old(store):
    add_learned(store, at=at(days=20), horizon=NOW)
    add_learned(store, at=at(days=2), horizon=NOW, fields=[field("q", ["a"])])
    add_learned(store, at=at(days=-10), horizon=NOW, fields=[field("q", ["a"])])
    add_learned(store, at=at(hours=1), horizon=NOW, fields=[field("q", ["a"])])
    assert learned.sites(store, NOW)[WIKI].new == 1


def test_an_older_line_of_a_clock_that_is_ahead_changes_nothing(store):
    add_learned(store, at=at(days=-10), horizon=NOW, visitors=9)
    add_learned(store, at=at(days=-9), horizon=NOW, visitors=1)
    assert learned.sites(store, NOW)[WIKI].visitors == 9


def test_without_a_horizon_the_clock_here_counts(store):
    now = datetime.now(UTC)
    for days, visitors in ((0, 9), (1, 1)):
        line = learned_line(now - timedelta(days=days), visitors=visitors)
        store.ingest([], [], {}, [parse_line(line).said])
    assert learned.sites(store)[WIKI].visitors == 9


def test_the_place_of_a_field_is_as_long_as_the_agent_writes_it(store):
    add_learned(store, at=at(days=1), fields=[field("q", ["a"], place="p" * 100), field("q", ["b"], place="p" * 99)])
    assert len(groups(store)) == 2


def test_the_number_of_sites_and_words_has_an_end(store, monkeypatch):
    monkeypatch.setattr(learned, "MOST_SITES", 2)
    monkeypatch.setattr(learned, "MOST_WORDS", 3)
    for n in range(4):
        add_learned(store, at=NOW, asset=f"s{n}", fields=[field("a", [f"w{i}" for i in range(9)])])
    assert set(learned.sites(store, NOW)) == {"s0", "s1"} and len(dump(store)) == 2 + 2 * 3


def test_ordinary_words_take_the_place_of_waiting_ones_and_then_of_gone_ones(store, monkeypatch):
    monkeypatch.setattr(learned, "MOST_WORDS", 4)
    add_learned(store, at=at(days=9), asset=WIKI, fields=[field("a", ["old"])])
    add_learned(store, at=at(days=8), asset=WIKI, fields=[field("a", ["late"])])
    add_learned(store, at=at(days=7), fields=[field("b", ["one"]), field("q", ["x", "y", "z"], waits=(2, 1))])
    assert (words(store), words(store, GONE), len(words(store, WAITING))) == ({"one"}, {"old", "late"}, 1)
    add_learned(store, at=at(days=6), fields=[field("b", ["one", "two", "three"]), field("q", ["v"], waits=(2, 1))])
    assert (words(store), words(store, GONE), words(store, WAITING)) == ({"one", "two", "three"}, {"late"}, set())


def test_ever_new_waiting_fields_do_not_fill_a_site(store):
    a = field("a", ["join"])
    for n in range(110):
        waiting = [field(f"x{n}_{i}", ["or"], waits=(2, 1)) for i in range(199)]
        add_learned(store, at=at(hours=2 * (120 - n)), left_out=50, learned=1, fields=[a, *waiting])
    assert len(dump(store)) == 1 + 200
    add_learned(store, at=NOW, left_out=50, learned=2, fields=[a, field("newfield", ["cmd_ls"]), *waiting[:198]])
    assert words(store) == {"join", "cmd_ls"} and learned.sites(store, NOW)[WIKI].new == 1


def test_gone_words_leave_after_90_days(store):
    add_learned(store, at=at(days=200), fields=[field("a", ["old", "kept"])])
    add_learned(store, at=at(days=91), fields=[field("a", ["kept", "late"])])
    add_learned(store, at=at(days=89), fields=[field("a", ["kept"])])
    assert words(store, GONE) == {"old", "late"}
    assert learned.purge(store, 90, NOW) == 1
    assert words(store, GONE) == {"late"} and words(store) == {"kept"}


def test_lines_that_a_version_before_kept_in_the_log_are_used(tmp_path):
    path = str(tmp_path / "x.db")
    store = Store(path)
    line = learned_line(at=at(days=1), fields=[field("content", ["select"])])
    insert_agent_line(store, "ts1", "h1", to_agent_ts(at(days=1)), "system", "", "", line)
    insert_agent_line(store, "ts2", "h2", to_agent_ts(at(days=1)), "system", "", "", '{"kind":"other"}')
    store._db.executescript("DROP TABLE learned_words; DROP TABLE learned_sites; PRAGMA user_version = 11")
    store.close()
    store = Store(path)
    assert store._q("PRAGMA user_version")[0][0] == SCHEMA_VERSION >= 12
    assert words(store) == {"select"} and [x.raw for x in store.query_agent_log()[0]] == ['{"kind":"other"}']
    store.close()


@pytest.mark.parametrize("odd", [{"part": 1, "parts": 2}, {"part": 1, "parts": 0}, {"part": 3, "parts": 1}])
def test_a_list_without_all_its_parts_is_not_the_first_one(tmp_path, odd):
    path = str(tmp_path / "x.db")
    store = Store(path)
    times = [datetime.now(UTC) - timedelta(days=days) for days in (30, 30, 20, 10, 1)]
    for n, (when, more) in enumerate(zip(times, (odd, odd, {}, {}, {}), strict=True)):
        line = learned_line(at=when, fields=[field("q", ["old"] if n < 3 else ["old", "new"])], **more)
        insert_agent_line(store, f"t{n}", f"h{n}", to_agent_ts(when), "system", "", "", line)
    store._db.executescript("DROP TABLE learned_words; DROP TABLE learned_sites; PRAGMA user_version = 11")
    store.close()
    store = Store(path)
    assert [g.words for g in learned.newest(store, None, 9)] == [("new",)]
    store.close()


def test_of_many_such_lines_only_those_that_say_something_are_read(tmp_path, monkeypatch):
    """The first complete list of each site, the last one of each of the last days, and the last one before them."""
    path = str(tmp_path / "x.db")
    store = Store(path)
    now = datetime.now(UTC).replace(hour=12, microsecond=0)
    lists = 0
    for days in range(30, 0, -1):
        for hour in (0, 4, 8):
            when = now - timedelta(days=days, hours=hour)
            for part in (1, 2):
                if (days, hour, part) == (30, 8, 2):
                    continue  # the first one is not complete
                known = [field("a" if part == 1 else "b", [f"w{n:02}" for n in range(30 - days, 31)])]
                line = learned_line(at=when, part=part, parts=2, fields=known)
                insert_agent_line(store, f"t{lists}", f"h{lists}", to_agent_ts(when), "system", "", "", line)
                lists += 1
    broken = '{"kind":"learned","time":'
    insert_agent_line(store, "tx", "hx", to_agent_ts(now), "system", "", "", broken)
    store._db.executescript("DROP TABLE learned_words; DROP TABLE learned_sites; PRAGMA user_version = 11")
    store.close()
    taken = []
    take = learned.take
    monkeypatch.setattr(learned, "take", lambda db, said, horizon: (taken.append(said.time), take(db, said, horizon)))
    store = Store(path)
    assert store.query_agent_log()[1] == 0
    assert taken[0] == taken[1] == to_agent_ts(now - timedelta(days=30, hours=4))
    assert taken == sorted(taken) and 14 <= len(taken) <= 20
    site = learned.sites(store, now)[WIKI]
    assert site.at == to_agent_ts(now - timedelta(days=1)) and words(store) == {"w29", "w30"}
    store.close()


# --- how the lists are asked


def test_search_filters_and_pages(store):
    add_learned(
        store, at=at(days=2), fields=[field("content", ["select"], ["html_input"]), field("q", ["or"], waits=(2, 1))]
    )
    add_learned(store, at=at(days=1), asset="b.example.com", fields=[field("album", ["100%"])])
    names = lambda **kw: [g.name for g in groups(store, **kw)]  # noqa: E731
    assert names() == ["album", "content", "q"]
    assert names(order="site") == ["album", "content", "q"] and names(order="site", falling=True)[-1] == "album"
    assert names(asset=WIKI) == ["content", "q"] and names(state=WAITING) == ["q"]
    assert (
        names(text="WIKI sel") == ["content"]
        and names(text="html", types=TYPES) == ["content"]
        and names(text="%") == ["album"]
    )
    assert learned.groups(store, None, per_page=2, page=2)[1] == 3
    assert [g.name for g in learned.groups(store, None, per_page=2, page=2)[0]] == ["q"]
    assert learned.groups(store, ["b.example.com"])[1] == 1  # the sites that there are


def test_a_search_finds_a_field_with_all_that_it_may_hold(store):
    add_learned(
        store, at=at(days=1), fields=[field("b", ["cmd_bash", "file_up_slash"], ["free_text"]), field("c", ["cmd_x"])]
    )
    for text in ("up slash", "text bash", "slash bash b"):
        [found] = groups(store, text=text, types=TYPES)
        assert found.words == ("cmd_bash", "file_up_slash") and found.types == ("free_text",), text
    assert groups(store, text="text cmd_x", types=TYPES) == []


def test_every_word_and_type_has_a_kind_or_shows_itself():
    group = learned.Group("", WIKI, "body", "a", 1, ("_x", "cmd", "cmd_cat", "new_word"), ("odd_type", "urls"), 0, 0)
    assert kinds_of(group) == ["odd type", "links", "commands"]
    assert [plain_word(w) for w in group.words] == ["_x", "cmd", "cat", "new_word"]


def test_the_lines_of_a_real_agent_are_read(store):
    lines = (FIXTURES / "learned.jsonl").read_text().splitlines()
    store.ingest([], [], {}, [parse_line(line).said for line in lines])
    found = learned.sites(store, NOW)
    assert (found["Any"].learned, found["shop.example.com"].waiting) == (0, 2)
    assert [(g.place, g.name, g.words, g.sources) for g in groups(store)] == [
        ("url", "/items/_num", ("cmd_cat",), 4),
        ("url_param", "q", ("attr_quote_tag",), 4),
    ]


def test_a_long_list_of_a_real_agent_has_words_beyond_what_it_names(store):
    """200 fields in four lines; 35 more fields and many words had no place."""
    lines = (FIXTURES / "learned-long.jsonl").read_text().splitlines()
    for _ in range(2):
        store.ingest([], [], {}, [parse_line(line).said for line in lines])
    site = learned.sites(store, NOW)[WIKI]
    known = learned.fields(store, WIKI)
    assert (site.learned, site.left_out, site.new, len(known)) == (2785, 35, 0, 200)
    assert sum(len(g.words) + len(g.types) for g in known) == 2377
    assert {len(g.words) for g in known} == set(range(1, 21))


# --- how well a site is known


def known(days=20, visitors=9, count=100, new=0, since=True, full=False):
    begin = to_agent_ts(at(days=days))
    return learned.Site(WIKI, to_agent_ts(NOW), begin, not since, visitors, full, count, 0, 0, new)


@pytest.mark.parametrize(
    ("site", "state"),
    [
        (None, UNKNOWN),
        (known(days=2.99, count=0), STARTED),
        (known(days=2.99, count=0, visitors=0), STARTED),
        (known(days=2.99, count=1), LEARNING),
        (known(days=3, count=0), LEARNING),
        (known(days=3, visitors=2), FEW),
        (known(days=3, visitors=3), LEARNING),
        (known(days=3, visitors=0, full=True), LEARNING),  # there were more than had a place
        (known(visitors=2, full=True), KNOWN_WELL),
        (known(days=99, visitors=2), FEW),
        (known(days=13.99), LEARNING),
        (known(days=14), KNOWN_WELL),
        (known(days=14, since=False), KNOWN_WELL),
        (known(days=14, visitors=3), KNOWN_WELL),
        (known(days=14, count=0), LEARNING),
        (known(new=3), KNOWN_WELL),
        (known(new=4), LEARNING),
        (known(count=10, new=2), KNOWN_WELL),
        (known(count=10, new=3), LEARNING),
        (known(days=-5, count=0), STARTED),
    ],
)
def test_the_state_of_a_site(site, state):
    assert learned.state_of(site, NOW) == state


@pytest.mark.parametrize(
    ("site", "state"),
    [(known(), LEARNING), (known(visitors=0), LEARNING), (known(days=2, count=0), STARTED), (None, UNKNOWN)],
)
def test_numbers_of_before_do_not_make_a_site_known_well(site, state):
    assert learned.state_of(site, NOW, is_current=False) == state


def test_without_a_begin_the_first_line_counts(store):
    add_learned(store, at=at(days=20), since=None)
    add_learned(store, at=at(days=1), since=None)
    site = learned.sites(store, NOW)[WIKI]
    assert site.is_least and site.since == to_agent_ts(at(days=20))
    add_learned(store, at=NOW, since=at(days=30))
    site = learned.sites(store, NOW)[WIKI]
    assert not site.is_least and site.since == to_agent_ts(at(days=30))
