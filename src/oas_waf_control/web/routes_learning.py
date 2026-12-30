"""Learning: how well OAS WAF knows each site, what it learned, and the model."""

from __future__ import annotations

from datetime import timedelta
from urllib.parse import urlencode

from fastapi import APIRouter, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse, Response

from .. import learned
from ..app_state import state
from ..csrf import verify_csrf
from ..learned import IN_FORCE, WELL_DAYS, Group
from ..learning_orders import OrdersNotWritten, OrdersTooEarly, OrdersUnreadable
from ..timefmt import parse_agent_time
from . import begin_again, programs_view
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


def _page(request: Request, template: str, context: dict, status_code: int = 200) -> Response:
    shown = {"t": t, "has_questions": state(request).tuning.configured, "model": view.model(request), **context}
    return render(request, template, shown, status_code)


@router.get("/learning")
def by_site(request: Request) -> Response:
    programs_view.look(state(request))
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
            "avoided_help": t.avoided_help(
                any(not row.watches for row in found.rows), any(row.watches for row in found.rows)
            ),
            "questions": programs_view.questions(request),
        },
    )


def _row(found: view.Sites, host: str) -> Row:
    row = next((row for row in found.rows if host in (row.asset, *row.rules)), None)
    if row is None:
        raise HTTPException(404, t.NOT_THERE)
    return row


@router.get("/learning/site")
def one_site(request: Request, host: str = "") -> Response:
    return _site_page(request, host)


def _site_page(request: Request, host: str, message: str = "", status_code: int = 200) -> Response:
    programs_view.look(state(request))
    at = view.clock(request)
    found = view.sites(request, at)
    row = _row(found, host)
    site, days = row.site, 0
    begin = parse_agent_time(site.since) if site else None
    if begin is not None:
        days = -((at.now - begin - WELL_DAYS) // timedelta(days=1))
    first_words = at.day(site.since, learned.FIRST_DAYS) if site else ""
    known = learned.fields(state(request).store, row.asset)
    listed = sum(len(group.words) + len(group.types) for group in known if group.state == IN_FORCE)
    missing = site.learned - listed if site else 0
    much = site is not None and site.new > max(learned.WELL_NEW, learned.WELL_SHARE * site.learned)
    given = begin_again.orders(request, [row.asset], at)
    return _page(
        request,
        "learning_site.html",
        {
            "found": found,
            "row": row,
            "since": t.learns_since(at.day(site.since), site.is_least) if site else "",
            "new": t.of_this_week(site.new, much) if site and not row.as_of else "",
            "ahead": t.of_before(row.as_of) if row.as_of else t.ahead(row.state, days, first_words, site),
            "avoided": site.avoided if site and not row.as_of else None,
            "without_learning": t.WITHOUT_LEARNING_WATCHED if row.watches else t.WITHOUT_LEARNING,
            "avoided_help": t.avoided_help(not row.watches, row.watches),
            "no_place": t.no_place(missing) if missing > 0 else "",
            "fields": view.entries(known, found, at, since_first=True),
            "message": message or given.error,
            "orders": given,
            "cannot": begin_again.cannot(request),
            "keys": learned.keys(state(request).store, row.asset),
            "questions": programs_view.questions(request, row.asset),
        },
        status_code,
    )


@router.get("/learning/site/orders")
def open_orders(request: Request, host: list[str] = Query([])) -> Response:
    """What a page still waits for. Once that is over, the whole page is loaded again."""
    given = begin_again.orders(request, host, view.clock(request))
    answer = render(request, "_orders.html", {"t": t, "orders": given})
    if not given.is_open:
        answer.headers["HX-Refresh"] = "true"
    return answer


def _order(request: Request, row: Row, keys: set[str]) -> Response:
    """`keys`: of the field to forget, none for the whole site."""
    if reason := begin_again.cannot(request):
        return _site_page(request, row.asset, reason, 409)
    try:
        begin_again.give(request, [row.asset], keys)
    except (OrdersUnreadable, OrdersNotWritten) as exc:
        status = 409 if isinstance(exc, OrdersTooEarly) else 500
        return _site_page(request, row.asset, begin_again.failed(request, exc), status)
    return RedirectResponse(begin_again.site_url(row.asset), status_code=303)


def _ask(
    request: Request, row: Row, title: str, button: str, action: str, said: list[str], name: str = "", place: str = ""
) -> Response:
    fields = [("host", row.asset), *([("place", place), ("name", name)] if place else []), ("confirmed", "1")]
    context = {"title": title, "button": button, "action": action, "said": said, "fields": fields}
    return _page(request, "learning_ask.html", {**context, "back": begin_again.site_url(row.asset)})


@router.post("/learning/begin")
def begin_site(
    request: Request, host: str = Form(""), confirmed: str = Form(""), csrf: str | None = Form(None)
) -> Response:
    """Forget everything about a site. With a question."""
    verify_csrf(request, csrf)
    row = _row(view.sites(request, view.clock(request)), host)
    if confirmed or begin_again.cannot(request):
        return _order(request, row, set())
    goes = t.what_goes(row.site.learned, row.site.waiting) if row.site else ""
    said = [goes, begin_again.shared(row.asset), t.ANEW, begin_again.meanwhile(request, row.rule), t.STAYS]
    return _ask(request, row, t.begin_title(row.name), t.BEGIN_AGAIN, "/learning/begin", said)


@router.post("/learning/forget")
def forget_field(
    request: Request,
    host: str = Form(""),
    place: str = Form(""),
    name: str = Form(""),
    confirmed: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    """Forget what is ordinary in one field. With a question."""
    verify_csrf(request, csrf)
    row = _row(view.sites(request, view.clock(request)), host)
    keys = learned.keys(state(request).store, row.asset).get((place, name))
    if not keys:
        raise HTTPException(404, t.NOT_THERE)
    if confirmed or begin_again.cannot(request):
        return _order(request, row, keys)
    said = [t.WORDS_AGAIN, begin_again.shared(row.asset), t.ANEW, begin_again.meanwhile(request, row.rule)]
    label = view.field_label(place, name)
    return _ask(request, row, t.forget_title(label), t.FORGET, "/learning/forget", said, name, place)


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

    number = max(1, int(page)) if page.isascii() and page.isdigit() and len(page) < 7 else 1
    rows, total = find(number)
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
