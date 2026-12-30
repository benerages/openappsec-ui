"""What a person tells the agent to forget: the file beside the policy, and what the agent says about it."""

import json
import os
from datetime import UTC, datetime, timedelta

import pytest

from oas_waf_control import learned, textfiles
from oas_waf_control import learning_orders as orders
from oas_waf_control.db import Store
from oas_waf_control.learned import GONE, IN_FORCE
from oas_waf_control.learning_orders import OrdersFile, OrdersNotWritten, OrdersUnreadable
from support import add_learned, field, learned_line, parse_line

NOW = datetime(2026, 12, 30, 20, 15, 0, 700000, tzinfo=UTC)
WIKI, SHOP = "wiki.example.com", "shop.example.com"
KEPT = timedelta(days=orders.KEPT_DAYS)
A, B = "3f0c9a1be2d47785", "00000000000000ff"


def at(**ago):
    return NOW - timedelta(**ago)


@pytest.fixture
def store(tmp_path):
    store = Store(str(tmp_path / "x.db"))
    yield store
    store.close()


@pytest.fixture
def file(tmp_path):
    return OrdersFile(str(tmp_path / "learning.json"))


def on_disk(file):
    with open(file.path) as fh:
        return json.load(fh)


# the file


def test_the_file_has_the_form_that_was_agreed(file):
    file.begin([WIKI], NOW)
    file.forget(WIKI, [A], NOW + timedelta(minutes=5))
    assert on_disk(file) == {
        "version": 1,
        "sites": {WIKI: {"begin": "2026-12-30T20:15:00", "fields": {A: "2026-12-30T20:20:00"}}},
    }
    assert os.stat(file.path).st_mode & 0o777 == 0o644
    assert os.listdir(os.path.dirname(file.path)) == ["learning.json"]


def test_without_a_file_there_are_no_orders(file):
    assert file.read() == {}


def test_beginning_again_takes_the_place_of_what_was_ordered_for_its_fields(file):
    file.forget(WIKI, [A, B], at(hours=1))
    file.begin([WIKI, SHOP], NOW)
    assert file.read() == {
        WIKI: orders.Orders("2026-12-30T20:15:00.000", {}),
        SHOP: orders.Orders("2026-12-30T20:15:00.000", {}),
    }


def test_a_second_order_in_the_same_second_is_another_one(file):
    file.begin([WIKI], NOW)
    file.begin([WIKI], NOW)
    assert on_disk(file)["sites"][WIKI]["begin"] == "2026-12-30T20:15:01"


def test_an_order_of_a_clock_that_was_wrong_does_not_stay_ahead(file):
    file.begin([WIKI], NOW + timedelta(days=400))
    file.begin([WIKI], NOW)
    assert on_disk(file)["sites"][WIKI]["begin"] == "2026-12-30T20:15:00"


def test_an_order_is_later_than_what_is_done(file):
    """The agent does none that is not, so after a clock was a little ahead the next one is ahead too."""
    done = {WIKI: {"": "2026-12-30T20:17:00.000", A: "2026-12-30T20:18:00.000"}}
    file.begin([WIKI, SHOP], NOW, done)
    file.forget(WIKI, [A, B], NOW, done)
    sites = on_disk(file)["sites"]
    assert sites[WIKI] == {
        "begin": "2026-12-30T20:17:01",
        "fields": {A: "2026-12-30T20:18:01", B: "2026-12-30T20:17:02"},
    }
    assert sites[SHOP] == {"begin": "2026-12-30T20:15:00"}


def test_an_order_that_the_agent_would_not_do_is_not_given(file):
    done = {WIKI: {"": "2026-12-30T20:45:00.000"}}
    for give in (lambda: file.begin([SHOP, WIKI], NOW, done), lambda: file.forget(WIKI, [A], NOW, done)):
        with pytest.raises(orders.OrdersTooEarly) as caught:
            give()
        assert caught.value.possible_at == datetime(2026, 12, 30, 20, 41, 1, tzinfo=UTC)
    assert not os.path.exists(file.path)
    file.begin([WIKI], caught.value.possible_at, done)
    assert on_disk(file)["sites"][WIKI]["begin"] == "2026-12-30T20:45:01"


@pytest.mark.parametrize(
    "text",
    [
        "{",
        "[]",
        "\\xff",
        '{"version":2,"sites":{}}',
        '{"version":1}',
        '{"version":1,"sites":{"a":{"begin":"soon"}}}',
        # the agent takes one form of a time only, and refuses the whole file for another one
        '{"version":1,"sites":{"a":{"begin":"2026-12-30T20:15:00Z"}}}',
        '{"version":1,"sites":{"a":{"begin":"2026-12-30T20:15:00+02:00"}}}',
        '{"version":1,"sites":{"a":{"begin":"2026-12-30T20:15:00.000"}}}',
        '{"version":1,"sites":{"a":{"begin":"2026-12-30 20:15:00"}}}',
        '{"version":1,"sites":{"a":{"begin":"2026-12-30"}}}',
        '{"version":1,"sites":{"a":{"begin":"2026-1-30T20:15:00"}}}',
        '{"version":1,"sites":{"a":{"begin":"1969-12-31T20:15:00"}}}',
        '{"version":1,"sites":{"a":{"fields":{"3f0c9a1be2d47785":"2026-12-30"}}}}',
        '{"version":1,"sites":{"' + "ä" * 2049 + '":{}}}',
        '{"version":1,"sites":{"\\ud800":{}}}',
        '{"version":1,"sites":{"a":{"fields":{"x":"2026-12-30T20:15:00"}}}}',
        '{"version":1,"sites":{"a":[]}}',
        '{"version":1,"sites":{}}' + " " * orders.MOST_BYTES,
        "[" * 100_000,
    ],
)
def test_a_damaged_file_is_not_written_over(file, text):
    with open(file.path, "w") as fh:
        fh.write(text)
    with pytest.raises(OrdersUnreadable):
        file.read()
    with pytest.raises(OrdersUnreadable):
        file.begin([WIKI], NOW)
    assert open(file.path).read() == text


def test_a_link_is_not_followed(file, tmp_path):
    (tmp_path / "other").write_text('{"version":1,"sites":{}}')
    os.symlink(tmp_path / "other", file.path)
    with pytest.raises(OrdersUnreadable):
        file.begin([WIKI], NOW)


def test_what_a_later_version_adds_stays(file):
    with open(file.path, "w") as fh:
        fh.write('{"version":1,"by":"x","sites":{"a.example":{"note":"y","begin":"2026-12-29T00:00:00"}}}')
    file.begin([WIKI], NOW)
    said = on_disk(file)
    assert said["by"] == "x" and said["sites"]["a.example"] == {"note": "y", "begin": "2026-12-29T00:00:00"}


def test_the_limits_of_the_agent_are_kept(file, monkeypatch):
    monkeypatch.setattr(orders, "MOST_FIELDS", 1)
    file.forget(WIKI, [A], NOW)
    with pytest.raises(OrdersNotWritten):
        file.forget(WIKI, [B], NOW)
    monkeypatch.setattr(orders, "MOST_SITES", 1)
    with pytest.raises(OrdersNotWritten):
        file.begin([SHOP], NOW)
    assert list(file.read()) == [WIKI]


def test_a_name_that_is_too_long_for_the_agent_is_not_written(file):
    file.begin(["ä" * 2048], NOW)
    with pytest.raises(OrdersNotWritten):
        file.begin(["ä" * 2049], NOW)
    assert list(file.read()) == ["ä" * 2048]


def test_a_file_that_becomes_a_link_or_grows_meanwhile_is_not_read(tmp_path, monkeypatch):
    """What is opened counts, not what stood there a moment before."""
    path, other = tmp_path / "learning.json", tmp_path / "other"
    path.write_text("mine")
    other.write_text("another file")
    was = os.lstat(path)
    path.unlink()
    path.symlink_to(other)
    monkeypatch.setattr(textfiles.os, "lstat", lambda _path: was)
    assert textfiles.read_file(str(path)) is None
    path.unlink()
    path.write_text("larger")
    assert textfiles.read_file(str(path), 4) is None and textfiles.read_file(str(path), 6) == "larger"
    path.unlink()
    os.mkfifo(path)
    assert textfiles.read_file(str(path)) is None
    is_open = len(os.listdir("/proc/self/fd"))
    assert textfiles.read_file(str(tmp_path)) is None and len(os.listdir("/proc/self/fd")) == is_open


def test_a_folder_that_cannot_be_written_is_said(file):
    os.chmod(os.path.dirname(file.path), 0o500)
    try:
        with pytest.raises(OrdersNotWritten):
            file.begin([WIKI], NOW)
    finally:
        os.chmod(os.path.dirname(file.path), 0o700)


def test_old_orders_leave_once_they_are_done_or_their_site_is_gone(file):
    old = at(days=91)
    file.begin(["done.example", "not-done.example", "gone.example"], old)
    file.forget("fields.example", [A, B], old)
    file.begin(["new.example"], at(days=89))
    done = {("done.example", ""), ("fields.example", A), ("new.example", "")}
    removed = file.tidy(
        lambda asset, key, until: (asset, key) in done, lambda asset: asset != "gone.example", KEPT, NOW
    )
    assert removed == 3
    kept = file.read()
    assert set(kept) == {"not-done.example", "fields.example", "new.example"}
    assert set(kept["fields.example"].fields) == {B}
    before = os.stat(file.path).st_mtime_ns
    assert file.tidy(lambda *_: False, lambda _: True, KEPT, NOW) == 0 and os.stat(file.path).st_mtime_ns == before


def test_nothing_to_tidy_writes_no_file(file):
    assert file.tidy(lambda *_: True, lambda _: False, KEPT, NOW) == 0 and not os.path.exists(file.path)


# what the agent says


def words(store, state=IN_FORCE):
    return {w for g in learned.groups(store, None, state=state)[0] for w in g.words}


def test_the_new_members_of_a_line_are_read():
    line = learned_line(
        "2026-12-30T20:15:05",
        fields=[field("q", ["a"], key=A)],
        avoided=86,
        done={"begin": "2026-12-30T20:15:00", "fields": {A: "2026-12-30T20:20:00"}},
    )
    said = parse_line(line).said
    assert (said.avoided, said.done_begin, said.refused) == (86, "2026-12-30T20:15:00.000", False)
    assert said.done_fields == {A: "2026-12-30T20:20:00.000"} and said.entries[0].key == A
    said = parse_line(learned_line("2026-12-30T20:15:05", done=None, refused="service")).said
    assert said.refused and (said.done_begin, said.done_fields, said.avoided) == ("", {}, None)


@pytest.mark.parametrize(
    "more",
    [
        {"avoided": -1},
        {"done": []},
        {"done": {"begin": "x"}},
        {"done": {"fields": {"x": "2026-12-30T20:20:00"}}},
        {"done": {"fields": {A: "x"}}},
        {"refused": 1},
        {"fields": [{**field("q", ["a"]), "id": "../x"}]},
    ],
)
def test_odd_new_members_make_a_line_broken(more):
    assert parse_line(learned_line("2026-12-30T20:15:05", **more)).said is None


def test_what_was_forgotten_with_the_site_is_gone_by_a_person(store):
    add_learned(store, at(days=9), asset=WIKI, fields=[field("q", ["old"], key=A), field("w", ["x"], waits=(2, 1))])
    begin = "2026-12-30T20:15:00"
    add_learned(store, at(seconds=-5), asset=WIKI, since=begin, fields=[], done={"begin": begin}, avoided=0)
    assert words(store) == set() and words(store, GONE) == {"old"}
    [gone] = learned.groups(store, None, state=GONE)[0]
    assert gone.forgotten
    site = learned.sites(store, NOW)[WIKI]
    assert site.avoided == 0 and site.takes_orders and site.since == "2026-12-30T20:15:00.000"
    assert learned.done(store, WIKI).begin == ("2026-12-30T20:15:00.000", "2026-12-30T20:15:05.000")


def test_a_word_that_comes_back_is_new_and_ordinary_again(store):
    add_learned(store, at(days=9), asset=WIKI, fields=[field("q", ["old"], key=A)])
    begin = "2026-12-30T20:15:00"
    more = {"asset": WIKI, "since": begin, "done": {"begin": begin}}
    add_learned(store, at(seconds=-5), **more)
    add_learned(store, at(days=-4), **more, fields=[field("q", ["old"], key=A)])
    [group] = learned.groups(store, None)[0]
    assert group.state == IN_FORCE and not group.forgotten and group.at == "2027-01-03T20:15:00.000"
    assert learned.sites(store, at(days=-5))[WIKI].new == 1
    # the agent goes on saying what it has done: that changes nothing
    add_learned(store, at(days=-5), **more, fields=[field("q", ["old"], key=A)])
    assert words(store) == {"old"}
    # also not after this has forgotten that it was done
    with store.change() as db:
        db.execute("DELETE FROM learned_done")
    add_learned(store, at(days=-6), **more, fields=[field("q", ["old"], key=A)])
    assert words(store) == {"old"} and words(store, GONE) == set()


def test_what_was_forgotten_with_a_field_is_gone_even_if_the_list_is_cut(store):
    fields = [field("b", ["one"], key=B), field("z", ["two"], key=A), field("z", ["three"], waits=(2, 1), key=A)]
    add_learned(store, at(days=9), asset=WIKI, fields=fields)
    done = {"fields": {A: "2026-12-30T20:15:00"}}
    add_learned(store, at(seconds=-5), asset=WIKI, fields=[fields[0]], left_out=3, done=done)
    assert words(store) == {"one"} and words(store, GONE) == {"two"}
    assert [g.forgotten for g in learned.groups(store, None, state=GONE)[0]] == [True]
    assert learned.done(store, WIKI).fields == {A: ("2026-12-30T20:15:00.000", "2026-12-30T20:15:05.000")}


def test_what_the_agent_drops_by_itself_was_not_forgotten_by_a_person(store):
    add_learned(store, at(days=9), asset=WIKI, fields=[field("q", ["old"], key=A)])
    add_learned(store, at(days=8), asset=WIKI)
    assert [g.forgotten for g in learned.groups(store, None, state=GONE)[0]] == [False]


def test_a_refusal_is_known_also_after_another_order_was_done(store):
    add_learned(store, at(minutes=2), asset=WIKI, done=None, refused="service")
    assert learned.sites(store, NOW)[WIKI].refuses and learned.done(store, WIKI).refused_at
    add_learned(store, at(minutes=1), asset=WIKI)
    assert not learned.sites(store, NOW)[WIKI].refuses and learned.done(store, WIKI).refused_at
    add_learned(store, NOW, asset=WIKI, done={"begin": "2026-12-30T20:15:00"})
    assert learned.done(store, WIKI).refused_at and not learned.sites(store, NOW)[WIKI].refuses


def test_an_agent_without_ids_takes_no_orders(store):
    add_learned(store, NOW, asset=WIKI, fields=[field("q", ["a"])])
    site = learned.sites(store, NOW)[WIKI]
    assert not site.takes_orders and site.avoided is None


def test_a_field_is_known_by_all_its_keys(store):
    fields = [field("q", ["a"], key=A), field("q", ["b"], waits=(2, 1), key=B), field("p", ["c"], key=A[::-1])]
    add_learned(store, NOW, asset=WIKI, fields=fields)
    assert learned.keys(store, WIKI) == {("body", "q"): {A, B}, ("body", "p"): {A[::-1]}}


def test_keys_leave_with_the_words(store):
    add_learned(store, at(days=200), asset=WIKI, fields=[field("q", ["a"], key=A)])
    add_learned(store, at(days=199), asset=WIKI, done={"begin": "2026-06-14T00:00:00"}, fields=[])
    learned.purge(store, 90, NOW)
    assert learned.keys(store, WIKI) == {}


def test_what_was_done_long_ago_is_not_done_anew(store):
    """The agent goes on saying it."""
    done = {"begin": "2026-06-14T00:00:00", "fields": {A: "2026-06-14T00:00:01"}}
    said = {"asset": WIKI, "done": done}
    add_learned(store, at(days=199), **said, fields=[])
    before = learned.done(store, WIKI)
    add_learned(store, at(days=150), **said, fields=[field("q", ["a"], key=A)])
    learned.purge(store, 90, NOW)
    add_learned(store, NOW, **said, fields=[field("q", ["a"], key=A)])
    assert learned.done(store, WIKI) == before
    assert [g.at for g in learned.groups(store, None, state=IN_FORCE)[0]] == [
        learned.to_agent_ts(at(days=150))[:19] + ".000"
    ]


@pytest.mark.parametrize("seconds", [0, 2, 5])
@pytest.mark.parametrize("key", ["", A])
def test_what_was_learned_until_the_order_was_done_went_by_it_too(store, seconds, key):
    """Also with a list that is cut."""
    first, late = field("b", ["one"], key=B), field("z", ["two"], key=A)
    add_learned(store, at(days=9), asset=WIKI, fields=[first], left_out=3)
    add_learned(store, at(seconds=-seconds), asset=WIKI, fields=[first, late], left_out=2)
    given = "2026-12-30T20:15:00"
    done = {"fields": {A: given}} if key else {"begin": given}
    add_learned(store, at(seconds=-6), asset=WIKI, fields=[first] if key else [], left_out=3, done=done)
    [gone] = [g for g in learned.groups(store, None, state=GONE)[0] if g.name == "z"]
    assert gone.words == ("two",) and gone.forgotten


def test_what_went_before_the_agent_said_that_it_is_done_was_forgotten_by_a_person(store):
    """It says so only once that is saved, and may say what it knows in between."""
    add_learned(store, at(days=9), asset=WIKI, fields=[field("p", ["b"], key=B), field("q", ["a"], key=A)])
    add_learned(store, at(days=1), asset=WIKI, fields=[field("q", ["a"], key=A)])
    begin = "2026-12-30T20:15:00"
    add_learned(store, at(seconds=-2), asset=WIKI, since=begin, fields=[])
    add_learned(store, at(seconds=-9), asset=WIKI, since=begin, fields=[], done={"begin": begin})
    assert {g.name: g.forgotten for g in learned.groups(store, None, state=GONE)[0]} == {"q": True, "p": False}


# how far an order is


@pytest.mark.parametrize(
    ("ago", "until", "refused", "state"),
    [
        (0, "", "", orders.WAITS),
        (120, "", "", orders.WAITS),
        (121, "", "", orders.LATE),
        (999, "same", "", orders.DONE),
        (999, "later", "", orders.LATE),  # it did another one, by a clock that was ahead
        (999, "before", "", orders.LATE),
        (5, "", "later", orders.REFUSED),
        (5, "", "before", orders.WAITS),
        (5, "same", "later", orders.DONE),
    ],
)
def test_how_far_an_order_is(ago, until, refused, state):
    given = NOW - timedelta(seconds=ago)
    times = {"": "", "same": given, "later": given + timedelta(seconds=1), "before": given - timedelta(seconds=1)}

    def text(key):
        return learned.to_agent_ts(times[key]) if key else ""

    assert orders.how_far(learned.to_agent_ts(given), text(until), text(refused), NOW) == state
