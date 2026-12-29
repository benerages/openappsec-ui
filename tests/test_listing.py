"""Sorting and filtering of lists, the same everywhere."""

from dataclasses import dataclass

import pytest

from oas_waf_control.web.listing import Column, Facet, Listing, Query

COLUMNS = (
    Column("name", "Name", lambda r: r.name),
    Column("size", "Size", lambda r: r.size, falling=True),
    Column("kind", "Kind", lambda r: r.kind),
)
FACETS = (
    Facet("kind", "Kind", {"a": "Kind A", "b": "Kind B"}, lambda r: (r.kind,)),
    Facet("big", "Big", {"1": "Big ones"}, lambda r: ("1",) if r.size > 10 else ()),
)


@dataclass
class Row:
    name: str
    size: int = 0
    kind: str = "a"


ROWS = [Row("m", 5), Row("Z", 20, "b"), Row("a", 20), Row("last", 99, "b")]


def listing(*params, **kw):
    query = Query.read(list(params), COLUMNS, FACETS)
    kw.setdefault("text", lambda r: r.name)
    return Listing("/things", ROWS, COLUMNS, FACETS, query, tie=lambda r: r.name.lower(), **kw)


def names(found):
    return [r.name for r in found.rows]


def test_the_default_order_and_the_order_by_a_column():
    assert names(listing()) == ["a", "last", "m", "Z"]
    assert names(listing(("sort", "size"))) == ["m", "a", "Z", "last"]
    assert names(listing(("sort", "-size"))) == ["last", "a", "Z", "m"]  # equal ones stay in the order of their names


def test_a_title_sorts_and_then_turns_round():
    found = listing()
    assert found.titles["size"].href == "/things?sort=-size" and found.titles["size"].aria == "none"  # the most first
    assert found.titles["name"].href == "/things?sort=name"
    found = listing(("sort", "-size"), ("kind", "b"))
    assert found.titles["size"].href == "/things?sort=size&kind=b" and found.titles["size"].aria == "descending"
    assert listing(("sort", "name")).titles["name"].aria == "ascending"


def test_filters_are_combined_and_can_be_removed_one_by_one():
    found = listing(("kind", "b"), ("big", "1"), ("q", "LA"))
    assert names(found) == ["last"] and (found.shown, found.total) == (1, 4)
    chips = {(c.label, c.value): c.href for c in found.chips}
    assert chips[("Kind", "Kind B")] == "/things?q=LA&big=1"
    assert chips[("Search", "LA")] == "/things?kind=b&big=1"
    assert found.clear == "/things"


def test_every_word_has_to_be_there():
    rows = listing(("q", "l  st"))
    assert names(rows) == ["last"]


@pytest.mark.parametrize(
    "param",
    [
        ("sort", "raw; DROP TABLE x"),
        ("sort", "--size"),
        ("kind", "c"),
        ("kind", "<script>"),
        ("nobody", "x"),
        ("q", "  "),
    ],
)
def test_unknown_values_from_the_address_are_dropped(param):
    found = listing(param)
    assert len(found.rows) == 4 and not found.chips and not found.query.pairs()


def test_a_search_is_cut_to_a_sane_length():
    assert len(listing(("q", "x" * 5000)).query.text) == 100


def test_pinned_rows_keep_their_place_but_not_against_a_filter():
    pinned = {"pin": lambda r: 1 if r.name == "a" else 0}
    assert names(listing(("sort", "-size"), **pinned)) == ["last", "Z", "m", "a"]
    assert names(listing(("kind", "b"), **pinned)) == ["last", "Z"]


def test_a_value_links_to_its_filter_and_keeps_the_others():
    found = listing(("kind", "b"), ("sort", "name"))
    assert found.only("big", "1") == "/things?sort=name&kind=b&big=1"
    assert found.only("kind", "a") == "/things?sort=name&kind=a"


def test_the_prefix_keeps_two_lists_of_a_page_apart():
    query = Query.read([("t.sort", "name"), ("sort", "size")], COLUMNS, FACETS, prefix="t.")
    found = Listing("/x", ROWS, COLUMNS, FACETS, query, tie=lambda r: r.name, keep=[("sort", "size")])
    assert query.sort == "name" and found.titles["size"].href == "/x?sort=size&t.sort=-size"
