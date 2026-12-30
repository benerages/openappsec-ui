"""Learning: how well OAS WAF knows each site, what it learned, and the model."""

from __future__ import annotations

from datetime import timedelta
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from .. import learned
from ..app_state import state
from ..learned import IN_FORCE, WELL_DAYS, Group
from ..timefmt import parse_agent_time
from . import learning_texts as t
from . import learning_view as view
from .common import render
from .learning_view import Row
from .listing import Column, Facet, Listing, remember

router = APIRouter()

LAST = 5  # things learned last on the first page
PER_PAGE = 100
WORDS = "/learning/words"

SITE_COLUMNS = [
    Column[Row]("name", t.SITE, lambda row: row.name.lower()),
    Column[Row]("state", t.TITLE, lambda row: row.rank),
    Column[Row]("visitors", t.VISITORS, lambda row: -1 if row.visitors is None else row.visitors, falling=True),
    Column[Row]("learned", t.LEARNED, lambda row: row.site.learned if row.site else -1, falling=True),
    Column[Row]("new", t.NEW, lambda row: -1 if row.new is None else row.new, falling=True),
]
SITE_FACETS = [Facet[Row]("state", t.STATE, t.STATES, lambda row: (row.state,))]
WORD_COLUMNS = [
    Column[Group]("time", t.SINCE, lambda group: group.at, falling=True),
    Column[Group]("site", t.SITE, lambda group: group.asset),
    Column[Group]("field", t.FIELD, lambda group: group.name),
]


def _page(request: Request, template: str, context: dict) -> Response:
    has_questions = state(request).tuning.configured
    return render(request, template, {"t": t, "has_questions": has_questions, "model": view.model(request), **context})


@router.get("/learning")
def by_site(request: Request) -> Response:
    at = view.clock(request)
    found = view.sites(request, at)
    listed = Listing(
        "/learning",
        found.rows,
        SITE_COLUMNS,
        SITE_FACETS,
        remember(request, "/learning", SITE_COLUMNS, SITE_FACETS),
        tie=lambda row: row.name.lower(),
        text=lambda row: row.name,
        first=lambda row: row.rank,
    )
    last = learned.newest(state(request).store, found.assets, LAST)
    return _page(
        request,
        "learning.html",
        {
            "found": found,
            "listed": listed,
            "off": t.off(found.off[: view.NAMED], len(found.off[view.NAMED :])) if found.off else "",
            "last": view.entries(last, found, at),
            "now": at.moment(at.now.isoformat()),
            "tiles": view.tiles(found, view.model(request)),
        },
    )


@router.get("/learning/site")
def one_site(request: Request, host: str = "") -> Response:
    at = view.clock(request)
    found = view.sites(request, at)
    row = next((row for row in found.rows if host in (row.asset, row.rule)), None)
    if row is None:
        raise HTTPException(404, t.NOT_THERE)
    site, days = row.site, 0
    begin = parse_agent_time(site.since) if site else None
    if begin is not None:
        days = -((at.now - begin - WELL_DAYS) // timedelta(days=1))
    first_words = at.day(site.since, learned.FIRST_DAYS) if site else ""
    known = learned.fields(state(request).store, row.asset)
    listed = sum(len(group.words) + len(group.types) for group in known if group.state == IN_FORCE)
    missing = site.learned - listed if site else 0
    much = site is not None and site.new > max(learned.WELL_NEW, learned.WELL_SHARE * site.learned)
    return _page(
        request,
        "learning_site.html",
        {
            "found": found,
            "row": row,
            "since": t.learns_since(at.day(site.since), site.is_least) if site else "",
            "new": t.of_this_week(site.new, much) if site and not row.as_of else "",
            "ahead": t.of_before(row.as_of) if row.as_of else t.ahead(row.state, days, first_words),
            "no_place": t.no_place(missing) if missing > 0 else "",
            "fields": view.entries(known, found, at, since_first=True),
        },
    )


@router.get(WORDS)
def all_words(request: Request, page: str = "") -> Response:
    at = view.clock(request)
    found = view.sites(request, at)
    names = {row.asset: row.name for row in sorted(found.rows, key=lambda row: row.name.lower())}
    facets = [
        Facet[Group]("site", t.SITE, names, lambda group: (group.asset,)),
        Facet[Group](
            "state",
            t.STATE,
            {key: t.WORD_STATES[value] for key, value in t.STATE_KEYS.items()},
            lambda group: (),
        ),
    ]
    query = remember(request, WORDS, WORD_COLUMNS, facets)

    def find(number: int) -> tuple[list[Group], int]:
        return learned.groups(
            state(request).store,
            found.assets,
            asset=query.chosen.get("site", ""),
            state=t.STATE_KEYS.get(query.chosen.get("state", "")),
            text=query.text,
            order=query.sort or "time",
            falling=query.falling if query.sort else None,
            page=number,
            per_page=PER_PAGE,
            types=t.TYPES,
            begins=t.WORD_KINDS,
        )

    number = int(page) if page.isascii() and page.isdigit() and len(page) < 7 else 1
    rows, total = find(max(1, number))
    pages = max(1, -(-total // PER_PAGE))
    if number > pages:  # a page behind the last one: show the last one
        number = pages
        rows, total = find(number)

    def url(n: int) -> str:
        return f"{WORDS}?{urlencode([*query.pairs(), ('page', str(n))])}"

    listed = Listing(WORDS, rows, WORD_COLUMNS, facets, query, tie=lambda group: 0, total=total)
    return _page(
        request,
        "learning_words.html",
        {
            "found": found,
            "listed": listed,
            "entries": view.entries(rows, found, at),
            "previous": url(number - 1) if number > 1 else "",
            "next": url(number + 1) if number < pages else "",
        },
    )


@router.get("/learning/model")
def model_page(request: Request) -> Response:
    return _page(request, "learning_model.html", {})


@router.get("/settings/learning")
def moved() -> Response:
    """Where the learning service was explained before."""
    return RedirectResponse("/learning/model", status_code=303)
