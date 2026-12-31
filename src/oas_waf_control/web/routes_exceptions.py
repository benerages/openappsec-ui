"""Exceptions: create one from an event, list all, delete."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Collection
from dataclasses import replace
from datetime import UTC, datetime
from functools import partial
from typing import Any
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse, Response

from ..app_state import state
from ..audit import did
from ..csrf import verify_csrf
from ..events import Event, exception_id
from ..exception_builder import (
    ACTION_LABELS,
    FIELDS,
    OFFERED_ACTIONS,
    PARAM_KEYS,
    ConditionSuggestion,
    MatchBudget,
    allows_whole_request,
    any_name_of,
    build_exception,
    default_action,
    default_condition_text,
    matches,
    path_readings,
    rules_of_event,
    suggest_param_patterns,
    suggest_url_patterns,
    validate_conditions,
)
from ..exception_limits import (
    END,
    LIMIT_LABELS,
    METHOD,
    PLACE,
    and_so_on,
    end_is_unreadable,
    end_of,
    has_ended,
    in_places,
    place_of,
    time_left,
    unknown_keys,
)
from ..exception_width import NAMELESS, Width, is_body, is_for_all, open_doubts, width
from ..older_version import way_back
from ..policy import (
    DEFAULT_HOST,
    UNREADABLE,
    PolicyConflict,
    PolicyException,
    PolicyInvalid,
    PolicySnapshot,
    PolicyWriteError,
    comes_back,
    rules_left_out,
    rules_with_own_exceptions,
)
from ..policy_changes import exception_title
from ..timefmt import fmt_agent_time
from ..trusted import ALL_SITES, build_trusted, covered_by, is_trusted, read_networks
from .common import DEFAULT_LABEL, policy_file, render
from .display import readable
from .ended_exceptions import remember as remember_ended
from .ended_exceptions import remembered
from .exception_views import (
    ACTION_CHOICES,
    AUTO,
    DOTS,
    NOT_CONFIRMED,
    back_param,
    check_ui_reachable,
    covering_details,
    meaning_of,
    preselected,
    safe_back,
    similar_paths,
    site_choices,
    stored_event,
    without_name,
)
from .limit_form import AS_IT_IS, KEEP, NO_END, Lasts, check_known, how_long, known, limit_fields
from .listing import Column, Facet, Listing, before, remember
from .policy_writes import CONFLICT, mark_written, write_error
from .programs_view import page_url

router = APIRouter()

# radio buttons on the create and edit forms
NEED_FIELD = "Select at least one field."
EDIT_KEYS = [key for key, _label, _getter in FIELDS]
CHOICE_KEYS = (PLACE, METHOD)  # boxes to tick, not a text
EDIT_LABELS = {key: label for key, label, _getter in FIELDS}


def _read(request: Request) -> PolicySnapshot:
    """The policy; whatever is wrong with the file becomes a message."""
    try:
        return policy_file(request).read()
    except Exception as exc:
        raise PolicyInvalid(f"{UNREADABLE}: {exc}") from exc


def _quoted(values: list[str]) -> list[dict[str, str]]:
    return [{"text": readable(v), "pattern": v} for v in values]


def sentence(exc: PolicyException) -> dict:
    """An exception in words, for the list: what it does, to what, where, and what that means.
    Conditions on an unknown key are listed under `other` with their name."""
    cond = exc.conditions
    skips_parameter = exc.action == "skip" and any(key in PARAM_KEYS for key in cond)
    skips_rule = exc.action == "skip" and "protectionName" in cond
    verb = ACTION_LABELS.get(exc.action, exc.action)
    in_words = {key for key, _label, _getter in FIELDS} | {PLACE, METHOD, END}
    sites = _quoted(cond.get("hostName", []))
    limited = DEFAULT_HOST not in exc.hosts and [s["text"] for s in sites] != exc.hosts
    return {
        "verb": verb,
        "skips_parameter": skips_parameter,
        "skips_rule": skips_rule,
        "found_by": _quoted(cond.get("protectionName", [])),
        "countries": _quoted(cond.get("countryCode", [])),
        "params": _quoted(cond.get("paramName", [])),
        "body": NAMELESS if "paramName" in cond and all(is_body(name, exc) for name in cond["paramName"]) else "",
        "places": in_places(cond.get(PLACE, ()), short="paramName" in cond),
        "methods": cond.get(METHOD, []),
        "param_values": _quoted(cond.get("paramValue", [])),
        "paths": _quoted(cond.get("url", [])),
        "sites": sites,
        "rules": exc.hosts if sites and limited else [],  # when they say more than the sites
        "sources": _quoted(cond.get("sourceIp", [])),
        "other": {key: values for key, values in cond.items() if key not in in_words},
        "meaning": width(exc),
        "every_site": DEFAULT_HOST in exc.hosts and "hostName" not in cond,
    }


EDIT_CONFLICT = (
    "The protection settings were changed in the meantime. This is the exception as it is now; make your changes again."
)


ELSEWHERE_CHANGED = (
    "The protection settings were changed in the meantime, but not this exception. What you entered is still here and "
    "not saved yet: save it again."
)


EVERY_HOST = (
    "This exception counts for every site, also for those with settings of their own. "
    "Keep the field Site to limit it to this one."
)
BROAD_HOST = "The field Site of this exception can match more than this site alone."
NO_EVENT_MATCH = (
    "These conditions do not match this event. The patterns for site, path, parameter and value "
    "are matched against the whole value (for example ^/path/.*$)."
)
RAW_VALUE = (
    "The event shows the value in lower case and decoded. Except for “Allow only the finding”, OAS WAF also compares the "
    "value as it was sent, which the UI cannot check."
)


def _split_form_lines(text: str) -> list[str]:
    """Split textarea input on CR/LF line endings only, keeping other Unicode characters intact."""
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


async def _cond_texts(request: Request) -> dict[str, str | None]:
    """Read raw cond_* fields before FastAPI converts empty Form(None) strings into None."""
    form = await request.form()
    result: dict[str, str | None] = {}
    for key in EDIT_KEYS:
        name = f"cond_{key}"
        if name in form:
            value = form.get(name)
            result[key] = value if isinstance(value, str) else ""
        else:
            result[key] = None
    for key in CHOICE_KEYS:
        ticked = [value for value in form.getlist(f"cond_{key}") if isinstance(value, str) and value]
        result[key] = "\n".join(ticked) if ticked else None
    return result


def how_long_as_it_is(lasts: str = Form(KEEP), until: str = Form("")) -> Lasts:
    """For an exception that is there: what the form does not say stays."""
    return Lasts(lasts, until)


def _chosen(texts: dict[str, str | None] | None, key: str) -> list[str]:
    return ((texts or {}).get(key) or "").split("\n") if (texts or {}).get(key) else []


def _picked(fields: Collection[str], texts: dict[str, str | None] | None) -> set[str]:
    """The conditions of the form: the fields that are ticked, and the choices, which have no box before them."""
    return {field for field in fields if field not in CHOICE_KEYS} | {k for k in CHOICE_KEYS if _chosen(texts, k)}


def _suggestions(request: Request, event: Event, placed: bool) -> list[ConditionSuggestion]:
    if event.by_country_or_limit:  # they are for the path
        return []
    store = state(request).store
    suggestions = suggest_url_patterns(event, similar_paths(request, event, placed=placed))
    if event.matched_parameter and event.path:
        params = store.similar_parameters(
            event.host, event.http_host, event.path, event.incident_type, event_time=event.event_time
        )
        suggestions.extend(suggest_param_patterns(event, params))
    return suggestions


def _build(
    request: Request,
    event: Event,
    fields: list[str],
    action: str,
    comment: str,
    expected_sha256: str | None = None,
    texts: dict[str, str | None] | None = None,
    lasts: Lasts = NO_END,
) -> PolicyException:
    """The exception for the form input; raises ValueError for invalid input. With
    expected_sha256, raises PolicyConflict when the policy read here is another version, so
    that the checks made here hold for the version that is written."""
    when = fmt_agent_time(event.event_time, state(request).settings.tz)
    comment = comment.strip() or f"From event {when} ({event.incident_type or 'unknown type'})"
    snapshot = _read(request)
    if expected_sha256 is not None and snapshot.sha256 != expected_sha256:
        raise PolicyConflict("the protection settings changed since the form was loaded")
    overrides = {key: _split_form_lines(val) for key, val in (texts or {}).items() if val is not None}
    selected = _picked(fields, texts)
    if end := lasts.read(request):
        selected.add(END)
        overrides[END] = [end]
    check_known(request, selected)
    exc = build_exception(
        event,
        selected,
        action,
        comment,
        datetime.now(ZoneInfo(state(request).settings.tz)),
        taken={e.name for e in snapshot.exceptions},
        overrides=overrides,
    )
    if not exc.conditions:
        raise ValueError(NEED_FIELD)
    hosts = [rule.host for rule in snapshot.rules]
    exc = replace(exc, hosts=rules_of_event(event, hosts))
    check_ui_reachable(request, exc, hosts)
    return exc


def _form(
    request: Request,
    event: Event,
    *,
    fields: list[str] | None = None,
    action: str = "",
    comment: str = "",
    back: str = "",
    n: int = 0,
    message: str = "",
    status_code: int = 200,
    auto_action: bool | None = None,
    texts: dict[str, str | None] | None = None,
    sure: Collection[str] = (),
    lasts: Lasts = NO_END,
) -> Response:
    is_new = fields is None
    if fields is None:
        fields = list(preselected(event, known(request)))
        texts = {PLACE: place_of(event)} if PLACE in fields else texts
    selected, places = _picked(fields, texts), _chosen(texts, PLACE)
    limits = limit_fields(request, places=places, methods=_chosen(texts, METHOD), lasts=lasts, sent=event.method)
    action = action or default_action(event, selected)
    rows = []
    for key, label, getter in FIELDS:
        raw = getter(event)
        default_text = default_condition_text(event, key, placed=bool(places))
        entered = None if texts is None else texts.get(key)
        text = default_text if entered is None else entered
        has_value = bool(raw) or bool(text.strip())
        rows.append(
            {
                "key": key,
                "label": label,
                "why": without_name(event) if key == "paramName" else "",
                "value": raw,
                "text": text,
                "checked": key in selected and has_value,
                "disabled": not has_value,
            }
        )
    try:
        snapshot = _read(request)
        sha256, hosts = snapshot.sha256, [r.host for r in snapshot.rules]
        budget = MatchBudget()
        existing = covering_details(
            event, snapshot.exceptions, budget, state(request).store, state(request).settings.tz
        )
        match_incomplete = budget.incomplete
    except PolicyInvalid as exc:
        sha256, hosts, existing, match_incomplete = "", [], [], False
        message = message or str(exc)
    target = " and ".join(rules_of_event(event, hosts))
    suggestions = _suggestions(request, event, bool(places))
    meaning = None
    if sha256:
        try:
            draft = _build(request, event, sorted(selected), action, "", texts=texts, lasts=lasts)
            meaning = meaning_of(request, draft, event)
        except (ValueError, PolicyInvalid):  # the message says why, or it is said once something is entered
            pass
    return render(
        request,
        "exception_new.html",
        {
            "event": event,
            "rows": rows,
            "action": action,
            "choices": ACTION_CHOICES,
            "comment": comment,
            "sha256": sha256,
            "auto_action": is_new if auto_action is None else auto_action,
            "limits": limits,
            "method": event.method,
            "target": target,
            "message": message,
            "dots": "" if path_readings(event.path) else DOTS,
            "n": n,
            "existing": existing,
            "match_incomplete": match_incomplete,
            "suggestions": suggestions,
            "meaning": meaning,
            "sure": sure,
            "without_name": without_name(event),
            "back": safe_back(back),
            "back_q": back_param(safe_back(back)),
        },
        status_code=status_code,
    )


@router.get("/exceptions/new")
def new_exception(request: Request, event: int, back: str = "", n: int = 0) -> Response:
    return _form(request, stored_event(request, event), back=back, n=n)


def _meaning(request: Request, meaning: Width | None, sure: Collection[str], error: str = "") -> Response:
    context = {"meaning": meaning, "sure": sure, "error": error}
    return render(request, "_exception_meaning.html", context)


@router.post("/exceptions/meaning")
def meaning(
    request: Request,
    event: int = Form(...),
    fields: list[str] = Form(default=[]),
    action: str = Form(AUTO),
    sure: list[str] = Form(default=[]),
    texts: dict[str, str | None] = Depends(_cond_texts),
    lasts: Lasts = Depends(how_long),
    csrf: str | None = Form(None),
) -> Response:
    """What the exception in the form lets through; it follows what is entered."""
    verify_csrf(request, csrf)
    ev = stored_event(request, event)
    try:
        effect = default_action(ev, _picked(fields, texts)) if action == AUTO else action
        exc = _build(request, ev, fields, effect, "", texts=texts, lasts=lasts)
    except (ValueError, PolicyInvalid) as err:
        return _meaning(request, None, sure, str(err))
    return _meaning(request, meaning_of(request, exc, ev), sure)


@router.post("/exceptions/preview")
def preview(
    request: Request,
    event: int = Form(...),
    fields: list[str] = Form(default=[]),
    action: str = Form("accept"),
    comment: str = Form(""),
    texts: dict[str, str | None] = Depends(_cond_texts),
    lasts: Lasts = Depends(how_long),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    ev = stored_event(request, event)
    try:
        exc = _build(request, ev, fields, action, comment, texts=texts, lasts=lasts)
        diff = policy_file(request).preview_exception(exc.hosts[0], exc)
    except (ValueError, PolicyInvalid) as err:
        return render(request, "_exception_preview.html", {"error": str(err) or NEED_FIELD}, status_code=200)
    warnings = []
    if DEFAULT_HOST in exc.hosts:
        if "hostName" not in exc.conditions:
            warnings.append(EVERY_HOST)
        else:
            expected_host = default_condition_text(ev, "hostName")
            if not expected_host or exc.conditions["hostName"] != [expected_host]:
                warnings.append(BROAD_HOST)
    budget = MatchBudget()
    if action != "drop" and "url" in exc.conditions and not path_readings(ev.path):
        warnings.append(DOTS)
    elif not matches(ev, exc, budget) and not budget.incomplete:
        warnings.append(f"{NO_EVENT_MATCH} {RAW_VALUE}" if "paramValue" in exc.conditions else NO_EVENT_MATCH)
    return render(request, "_exception_preview.html", {"diff": diff, "error": "", "warnings": warnings})


@router.post("/exceptions")
def create(
    request: Request,
    event: int = Form(...),
    fields: list[str] = Form(default=[]),
    action: str = Form("accept"),
    comment: str = Form(""),
    sha256: str = Form(""),
    back: str = Form(""),
    n: int = Form(0),
    auto: str = Form(""),
    sure: list[str] = Form(default=[]),
    texts: dict[str, str | None] = Depends(_cond_texts),
    lasts: Lasts = Depends(how_long),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    ev = stored_event(request, event)
    if action == AUTO:
        action = default_action(ev, _picked(fields, texts))
    kept: dict[str, Any] = {
        "fields": fields,
        "action": action,
        "comment": comment,
        "back": back,
        "n": n,
        "auto_action": auto == "1",
        "texts": texts,
        "sure": sure,
        "lasts": lasts,
    }
    if not _picked(fields, texts):
        return _form(request, ev, **kept, message=NEED_FIELD, status_code=400)
    try:
        exc = _build(request, ev, fields, action, comment, sha256, texts=texts, lasts=lasts)
        if open_doubts(meaning_of(request, exc, ev).doubts, sure):
            return _form(request, ev, **kept, message=NOT_CONFIRMED, status_code=400)
        policy_file(request).add_exception(exc.hosts[0], exc, sha256)
    except PolicyConflict:
        return _form(request, ev, **kept, message=CONFLICT, status_code=409)
    except (ValueError, PolicyInvalid) as err:
        return _form(request, ev, **kept, message=f"Not saved: {err}", status_code=400)
    except PolicyWriteError as err:
        return _form(request, ev, **kept, message=write_error(err), status_code=500)
    mark_written(request)
    return RedirectResponse(_event_page(event, back, n, saved=exc.name), status_code=303)


def _event_page(event: int, back: str, n: int = 0, **done: str) -> str:
    return f"/events/{event}?" + urlencode({**({"n": n} if n else {}), "back": safe_back(back), **done})


UNLOGGED = "suppressLog"  # an exception with this effect leaves no event, so nothing is known about its use


def _sources(exc: PolicyException) -> str:
    return " ".join(exc.conditions.get("sourceIp", ()))


def _listed(
    request: Request, exceptions: list[PolicyException], hosts: list[str], uses: dict[str, int], host: str
) -> Listing:
    """All exceptions, those for trusted addresses too: a filter counts for both parts of the page."""

    has_any_end = any(END in e.conditions for e in exceptions)
    tz = state(request).settings.tz

    def used(exc: PolicyException) -> int:
        return uses.get(exc.name, 0)

    columns = [
        Column[PolicyException]("name", "What it does", lambda e: exception_title(e, tz).lower()),
        Column[PolicyException]("address", "Address", _sources),
        Column[PolicyException]("site", "For", lambda e: sorted(h.lower() for h in e.hosts)),
        Column[PolicyException]("comment", "Comment", lambda e: e.comment.lower()),
        Column[PolicyException]("used", "Used", used, falling=True),
        Column[PolicyException]("ends", "End", lambda e: end_of(e) or datetime.max.replace(tzinfo=UTC)),
    ]
    facets = [
        Facet[PolicyException](
            "host",
            "Site",
            {h: DEFAULT_LABEL if h == DEFAULT_HOST else h for h in hosts},
            lambda e: e.hosts,
        ),
        Facet[PolicyException]("effect", "Effect", ACTION_LABELS, lambda e: [e.action]),
        Facet[PolicyException](
            "used",
            "Used",
            {"yes": "Used", "no": "Never used"},
            lambda e: [] if e.action == UNLOGGED else ["yes" if used(e) else "no"],
        ),
        Facet[PolicyException](
            "ends",
            "End",
            {"yes": "With an end", "no": "Without an end"} if has_any_end else {},
            lambda e: [] if not has_any_end else ["yes" if END in e.conditions else "no"],
        ),
    ]
    query = remember(request, "/exceptions", columns, facets, changed=request.method != "GET")
    if host:  # the answer to a change says it in the form, not in the address
        query.chosen["host"] = host
    return Listing(
        "/exceptions",
        exceptions,
        columns,
        facets,
        query,
        tie=lambda e: 0,  # as in the policy
        text=lambda e: " ".join(
            [e.name, exception_title(e, tz), e.comment, *(v for c in e.conditions.values() for v in c)]
        ),
    )


def _end_shown(exc: PolicyException, now: datetime) -> dict[str, Any]:
    """What the list says about the end of an exception."""
    over = has_ended(exc, now)
    return {
        "over": over,
        "unreadable": end_is_unreadable(exc),
        "left": "" if over else time_left(exc, now),
        "at": " ".join(exc.conditions[END]),
    }


def _for_older(exceptions: list[PolicyException], titles: dict[str, str]) -> dict[str, Any]:
    """What happens to the exceptions on the way back to a version of OAS WAF without a place, a method or an end."""
    found = way_back(exceptions)
    return {
        **{
            kind: [titles[exc.name] for exc in getattr(found, kind)] for kind in ("changed", "wider", "blocks", "ended")
        },
        "gone": len(found.gone),
        "comes_back": {
            rule: [titles[name] for name in names] for rule, names in comes_back(exceptions, found.gone).items()
        },
    }


def _list(
    request: Request,
    host: str = "",
    message: str = "",
    status_code: int = 200,
    updated: str = "",
    trusted: Collection[str] = (),
    form: dict[str, str] | None = None,
    applied: bool = False,
    deleted: bool = False,
    back: Collection[str] = (),
    ended: str = "",
    older: bool = False,
) -> Response:
    """The page. `ended`: the name of the exception that was just ended; `older`: they were just made ready for an older OAS WAF. `back`: rules that have just lost their last own exception, see comes_back. `trusted`: the names of entries just added; `form`: input for a trusted address that was
    not saved, `message` says why; `applied`: the default rule's exceptions were just attached to every rule."""
    try:
        snapshot = _read(request)
    except PolicyInvalid as exc:
        return render(
            request,
            "exceptions.html",
            {
                "exceptions": [],
                "trusted": [],
                "sha256": "",
                "host": host,
                "labels": ACTION_LABELS,
                "updated": "",
                "broad": set(),
                "message": message or str(exc),
            },
            status_code=status_code,
        )
    hosts = [r.host for r in snapshot.rules if not r.own]
    host = host if host in hosts else ""
    by_id = state(request).store.counts_by_exception()
    uses = {e.name: by_id.get(exception_id(e.name), 0) for e in snapshot.exceptions}
    listed = _listed(request, snapshot.exceptions, hosts, uses, host)
    items = listed.rows
    left_out = rules_left_out(snapshot.exceptions)
    title = partial(exception_title, tz=state(request).settings.tz)
    titles = {e.name: title(e) for e in snapshot.exceptions}
    now = datetime.now(UTC)
    entered = form or {}
    return render(
        request,
        "exceptions.html",
        {
            "exceptions": [(e, sentence(e)) for e in items if not is_trusted(e)],
            "trusted": [(e, sentence(e)) for e in items if is_trusted(e)],
            "added": [e.conditions["sourceIp"][0] for e in items if e.name in trusted and is_trusted(e)],
            "sites": site_choices(request, hosts),
            "form": form,
            "sha256": snapshot.sha256,
            "host": host,
            "listed": listed,
            "uses": uses,
            "labels": ACTION_LABELS,
            "message": message,
            "updated": updated,
            "updated_title": titles.get(updated, updated),
            "title": title,
            "broad": {e.name for e in items if allows_whole_request(e) or is_for_all(e)},
            "ends": {e.name: _end_shown(e, now) for e in items if e.conditions.get(END)},
            "ended_title": next((x["title"] for x in remembered(state(request).store, [exception_id(ended)])), ""),
            "ended_error": state(request).ended_error,
            "older": older,
            "for_older": _for_older(snapshot.exceptions, titles),
            "cannot_read": {
                name: and_so_on([LIMIT_LABELS[key].lower() for key in keys])
                for name, keys in unknown_keys(snapshot.exceptions, known(request)).items()
            },
            "limits": limit_fields(request, lasts=Lasts(entered.get("lasts", ""), entered.get("until", ""))),
            "left_out": left_out,
            "left_out_rules": sorted({rule for rules in left_out.values() for rule in rules}),
            "applied": applied,
            "deleted": deleted,
            "comes_back": {
                e.name: {rule: [titles[name] for name in names] for rule, names in found.items()}
                for e in items
                if (found := comes_back(snapshot.exceptions, [e.name]))
            },
            "came_back": [
                rule for rule in back if rule in hosts and rule not in rules_with_own_exceptions(snapshot.exceptions)
            ],
            "of_default": [titles[e.name] for e in snapshot.exceptions if DEFAULT_HOST in e.hosts],
        },
        status_code=status_code,
    )


@router.get("/exceptions")
def list_exceptions(
    request: Request,
    host: str = "",
    updated: str = "",
    applied: str = "",
    trusted: list[str] = Query([]),
    trust: str = "",
    deleted: str = "",
    back: list[str] = Query([]),
    ended: str = "",
    older: str = "",
) -> Response:
    """`trust`: an address to fill into the open form."""
    if (updated or applied or trusted or deleted or ended or older) and (again := before(request, "/exceptions")):
        return RedirectResponse(again, status_code=303)  # with the filters from before the change
    form = {"address": trust, "site": ALL_SITES, "comment": ""} if trust else None
    return _list(
        request,
        host,
        updated=updated,
        trusted=trusted,
        applied=applied == "1",
        form=form,
        deleted=deleted == "1",
        back=back,
        ended=ended,
        older=older == "1",
    )


@router.post("/exceptions/apply")
def apply_default(request: Request, sha256: str = Form(""), csrf: str | None = Form(None)) -> Response:
    """Put the default rule's exceptions in force where a site's own ones keep them out."""
    verify_csrf(request, csrf)
    try:
        snapshot = _read(request)
        if snapshot.sha256 != sha256:
            raise PolicyConflict("the protection settings changed since the page was loaded")
        left_out = rules_left_out(snapshot.exceptions)
        rules = [rule.host for rule in snapshot.rules]
        for exc in snapshot.exceptions:
            if exc.name in left_out:
                check_ui_reachable(request, exc, rules)
        policy_file(request).apply_default_exceptions(sha256)
    except PolicyConflict:
        return _list(request, message=CONFLICT, status_code=409)
    except (ValueError, PolicyInvalid) as err:
        return _list(request, message=f"Not saved: {err}", status_code=400)
    except PolicyWriteError as err:
        return _list(request, message=write_error(err), status_code=500)
    mark_written(request)
    return RedirectResponse("/exceptions?applied=1", status_code=303)


@router.post("/exceptions/trusted")
def trust(
    request: Request,
    address: str = Form(""),
    site: str = Form(ALL_SITES),
    comment: str = Form(""),
    sha256: str = Form(""),
    lasts: Lasts = Depends(how_long),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    form = {"address": address, "site": site, "comment": comment, "lasts": lasts.lasts, "until": lasts.until}
    try:
        snapshot = _read(request)
        if snapshot.sha256 != sha256:
            raise PolicyConflict("the protection settings changed since the form was loaded")
        rules = [rule.host for rule in snapshot.rules if not rule.own]
        if site != ALL_SITES and site not in site_choices(request, rules):
            raise ValueError(f"unknown site: {site}")
        now = datetime.now(ZoneInfo(state(request).settings.tz))
        taken = {e.name for e in snapshot.exceptions}
        entries: list[PolicyException] = []
        end = lasts.read(request)
        check_known(request, [END] if end else [])
        for network in read_networks(address):  # one exception each, so that each can be removed alone
            exc = build_trusted(network, site, comment, rules, now, taken, end)
            if known := covered_by(exc, snapshot.exceptions):
                raise ValueError(f"{exc.conditions['sourceIp'][0]} is already trusted there by {known.name}")
            taken.add(exc.name)
            entries.append(exc)
        policy_file(request).add_exceptions([(exc.hosts[0], exc) for exc in entries], sha256)
    except PolicyConflict:
        return _list(request, message=CONFLICT, status_code=409, form=form)
    except (ValueError, PolicyInvalid) as err:
        return _list(request, message=f"Not saved: {err}", status_code=400, form=form)
    except PolicyWriteError as err:
        return _list(request, message=write_error(err), status_code=500, form=form)
    mark_written(request)
    return RedirectResponse(
        f"/exceptions?{urlencode({'trusted': [e.name for e in entries]}, doseq=True)}", status_code=303
    )


NOT_THERE = "This exception is not there any more. A temporary one is deleted at its end."


@router.post("/exceptions/end")
def end_now(
    request: Request,
    name: str = Form(""),
    sha256: str = Form(""),
    host: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    """Delete an exception before its end."""
    verify_csrf(request, csrf)
    host = host.strip()
    try:
        exceptions = _read(request).exceptions
        found = [e for e in exceptions if e.name == name]
        if not found:
            return _list(request, host, message=NOT_THERE, status_code=409)
        if len(found) > 1:
            raise ValueError("there are two exceptions with this name; correct it in the file")
        exc = found[0]
        if END not in exc.conditions:
            raise ValueError("this exception has no end; delete it instead")
        policy_file(request).remove_exception(name, sha256)
    except PolicyConflict:
        return _list(request, host, message=CONFLICT, status_code=409)
    except (ValueError, PolicyInvalid) as err:
        return _list(request, host, message=f"Not ended: {err}", status_code=400)
    except PolicyWriteError as err:
        return _list(request, host, message=write_error(err), status_code=500)
    mark_written(request)
    remember_ended(state(request), exc)
    did(request, [f"name: {name}"])
    again = comes_back(exceptions, [name])
    query = urlencode([*([("host", host)] if host else []), ("ended", name), *(("back", rule) for rule in again)])
    return RedirectResponse(f"/exceptions?{query}", status_code=303)


@router.post("/exceptions/older")
def make_ready_for_older(request: Request, sha256: str = Form(""), csrf: str | None = Form(None)) -> Response:
    """Take out what an older OAS WAF cannot read, so that it does not refuse all protection settings."""
    verify_csrf(request, csrf)
    try:
        exceptions = _read(request).exceptions
        found = way_back(exceptions)
        if not found:
            raise ValueError("no exception has a place, a method or an end")
        for exc in found.changed:
            check_ui_reachable(request, exc)
        policy_file(request).change_exceptions(found.changed, sorted(found.gone), sha256)
    except PolicyConflict:
        return _list(request, message=CONFLICT, status_code=409)
    except (ValueError, PolicyInvalid) as err:
        return _list(request, message=f"Not changed: {err}", status_code=400)
    except PolicyWriteError as err:
        return _list(request, message=write_error(err), status_code=500)
    mark_written(request)
    query = urlencode([("older", "1"), *(("back", rule) for rule in comes_back(exceptions, found.gone))])
    return RedirectResponse(f"/exceptions?{query}", status_code=303)


@router.post("/exceptions/delete")
def delete(
    request: Request,
    name: str = Form(""),
    sha256: str = Form(""),
    host: str = Form(""),
    event: int = Form(0),
    back: str = Form(""),
    program: list[str] = Form([]),
    csrf: str | None = Form(None),
) -> Response:
    """`event`: the page of this event is the one to go back to. `program`: the page about a new program behind these
    sites is."""
    verify_csrf(request, csrf)
    host = host.strip()
    try:
        exceptions = _read(request).exceptions
        if all(e.name != name for e in exceptions):
            return _list(request, host, message=NOT_THERE, status_code=409)
        again = comes_back(exceptions, [name])
        policy_file(request).remove_exception(name, sha256)
    except PolicyConflict:
        return _list(request, host, message=CONFLICT, status_code=409)
    except PolicyInvalid as err:
        return _list(request, host, message=f"Not deleted: {err}", status_code=400)
    except PolicyWriteError as err:
        return _list(request, host, message=write_error(err), status_code=500)
    mark_written(request)
    for exc in exceptions:
        if exc.name == name and END in exc.conditions:
            remember_ended(state(request), exc)
    if event and not again:
        return RedirectResponse(_event_page(event, back, deleted="1"), status_code=303)
    if program and not again:
        return RedirectResponse(page_url(program, deleted="1"), status_code=303)
    query = urlencode([*([("host", host)] if host else []), ("deleted", "1"), *(("back", rule) for rule in again)])
    return RedirectResponse(f"/exceptions?{query}", status_code=303)


# --- edit -----------------------------------------------------------------------------------
def _existing(request: Request, name: str) -> tuple[PolicyException, str]:
    snapshot = _read(request)
    for item in snapshot.exceptions:
        if item.name == name:
            return item, snapshot.sha256
    raise HTTPException(status_code=404, detail=NOT_THERE)


def _entered(
    request: Request, exc: PolicyException, values: dict[str, str], lasts: Lasts | None = None
) -> dict[str, list[str]]:
    """The conditions of the form. An end needs the name of the site in the exception: if nothing in it says for whom it
    is, the names of the rules it belongs to come into it."""
    found = {key: _split_form_lines(values.get(key, "")) for key in (*EDIT_KEYS, *CHOICE_KEYS)}
    if lasts is None or lasts.lasts == KEEP:
        return {**found, END: exc.conditions.get(END, [])}
    end = lasts.read(request)
    if end and not any(map(str.strip, [*found["hostName"], *found["sourceIp"]])) and DEFAULT_HOST not in exc.hosts:
        found["hostName"] = [any_name_of(host) for host in exc.hosts]
    return {**found, END: [end] if end else []}


def _texts(exc: PolicyException) -> dict[str, str]:
    """The conditions as the form shows them."""
    return {key: "\n".join(exc.conditions.get(key, [])) for key in (*EDIT_KEYS, *CHOICE_KEYS)}


def _version(exc: PolicyException) -> str:
    """Of this exception alone: whether it is still as the form showed it, whatever else changed in the file."""
    about = json.dumps([exc.name, exc.action, exc.comment, exc.conditions, exc.hosts])
    return hashlib.sha256(about.encode("utf-8", "replace")).hexdigest()


def _multiline(exc: PolicyException) -> list[str]:
    """Condition keys with a value that one line per value in the form cannot keep as it is."""
    return [key for key, values in exc.conditions.items() if any(v and _split_form_lines(v) != [v] for v in values)]


def _edit_form(
    request: Request,
    exc: PolicyException,
    sha256: str,
    *,
    action: str | None = None,
    comment: str | None = None,
    texts: dict[str, str] | None = None,
    message: str = "",
    status_code: int = 200,
    sure: Collection[str] = (),
    meaning: Width | None = None,
    lasts: Lasts = AS_IT_IS,
) -> Response:
    if texts is None:
        texts = _texts(exc)
        meaning = _change(exc, exc)
    ticked = {key: [value for value in texts.get(key, "").split("\n") if value] for key in CHOICE_KEYS}
    limits = limit_fields(request, places=ticked[PLACE], methods=ticked[METHOD], lasts=lasts, has=exc.conditions)
    extra = [k for k in exc.conditions if k not in (*EDIT_KEYS, *CHOICE_KEYS, END)]
    actions = list(OFFERED_ACTIONS) + ([exc.action] if exc.action not in OFFERED_ACTIONS else [])
    return render(
        request,
        "exception_edit.html",
        {
            "exc": exc,
            "sha256": sha256,
            "was": _version(exc),
            "action": exc.action if action is None else action,
            "comment": exc.comment if comment is None else comment,
            "actions": actions,
            "choices": ACTION_CHOICES,
            "meaning": meaning,
            "sure": sure,
            "rows": [{"key": k, "label": EDIT_LABELS[k], "text": texts.get(k, "")} for k in EDIT_KEYS],
            "limits": limits,
            "extra": extra,
            "multiline": _multiline(exc),
            "message": message,
        },
        status_code=status_code,
    )


def _check_edit(
    request: Request, exc: PolicyException, action: str, conditions: dict[str, list[str]]
) -> dict[str, list[str]]:
    if action not in OFFERED_ACTIONS and action != exc.action:
        raise ValueError(f"action not offered: {action}")
    extra = {k: values for k, values in exc.conditions.items() if k not in (*EDIT_KEYS, *CHOICE_KEYS, END)}
    multiline = _multiline(exc)
    if multiline:
        raise ValueError(
            f"a value of {', '.join(multiline)} spans several lines, which the UI cannot edit; "
            "change it in the file with the protection settings"
        )
    # one that has only conditions the UI does not edit is still an exception without the others
    cleaned = {**(validate_conditions(conditions) if any(map(any, conditions.values())) or not extra else {}), **extra}
    check_known(request, cleaned, exc.conditions)
    check_ui_reachable(request, replace(exc, action=action, conditions=cleaned))
    return cleaned


def _change(old: PolicyException, new: PolicyException) -> Width:
    """How far the changed exception reaches. What it did before needs no new confirmation."""
    before = {doubt.text for doubt in width(old).doubts if (old.action, old.conditions) == (new.action, new.conditions)}
    after = width(new)
    return replace(after, doubts=tuple(doubt for doubt in after.doubts if doubt.text not in before))


@router.get("/exceptions/edit")
def edit_exception(request: Request, name: str) -> Response:
    try:
        exc, sha256 = _existing(request, name)
    except PolicyInvalid as err:
        return _list(request, message=str(err), status_code=500)
    return _edit_form(request, exc, sha256)


@router.post("/exceptions/edit/preview")
def edit_preview(
    request: Request,
    name: str = Form(...),
    action: str = Form(""),
    comment: str = Form(""),
    entered: dict[str, str | None] = Depends(_cond_texts),
    lasts: Lasts = Depends(how_long_as_it_is),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    try:
        exc, _sha = _existing(request, name)
    except PolicyInvalid as err:
        return render(request, "_exception_preview.html", {"error": str(err)})
    texts = {key: value or "" for key, value in entered.items()}
    try:
        conditions = _check_edit(request, exc, action, _entered(request, exc, texts, lasts))
        diff = policy_file(request).preview_update(name, action, comment.strip(), conditions)
    except (ValueError, PolicyInvalid) as err:
        return render(request, "_exception_preview.html", {"error": str(err)})
    return render(
        request,
        "_exception_preview.html",
        {
            "diff": diff,
            "error": "",
            "unchanged": not diff,
            "warnings": [],
        },
    )


@router.post("/exceptions/edit/meaning")
def edit_meaning(
    request: Request,
    name: str = Form(...),
    action: str = Form(""),
    sure: list[str] = Form(default=[]),
    entered: dict[str, str | None] = Depends(_cond_texts),
    lasts: Lasts = Depends(how_long_as_it_is),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    try:
        exc, _sha = _existing(request, name)
        texts = {key: value or "" for key, value in entered.items()}
        conditions = _check_edit(request, exc, action, _entered(request, exc, texts, lasts))
    except (ValueError, PolicyInvalid) as err:
        return _meaning(request, None, sure, str(err))
    return _meaning(request, _change(exc, replace(exc, action=action, conditions=conditions)), sure)


@router.post("/exceptions/edit")
def edit_save(
    request: Request,
    name: str = Form(...),
    action: str = Form(""),
    comment: str = Form(""),
    sha256: str = Form(""),
    was: str = Form(""),
    sure: list[str] = Form(default=[]),
    entered: dict[str, str | None] = Depends(_cond_texts),
    lasts: Lasts = Depends(how_long_as_it_is),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    try:
        exc, current_sha = _existing(request, name)
    except PolicyInvalid as err:
        return _list(request, message=str(err), status_code=500)
    texts = {key: value or "" for key, value in entered.items()}
    kept: dict[str, Any] = {"action": action, "comment": comment, "texts": texts, "sure": sure, "lasts": lasts}
    try:
        if current_sha != sha256:
            # the checks below read this version; the write must not apply them to another one
            raise PolicyConflict("the protection settings changed since the form was loaded")
        conditions = _check_edit(request, exc, action, _entered(request, exc, texts, lasts))
        kept["meaning"] = _change(exc, replace(exc, action=action, conditions=conditions))
        if open_doubts(kept["meaning"].doubts, sure):
            return _edit_form(request, exc, sha256, **kept, message=NOT_CONFIRMED, status_code=400)
        new_sha = policy_file(request).update_exception(name, action, comment.strip(), conditions, sha256)
    except PolicyConflict:
        # if it changed itself, show it as it is now: the rejected input together with the new
        # checksum would let a second click overwrite the change made in the meantime
        try:
            current, current_sha = _existing(request, name)
        except HTTPException:
            return _list(request, message=CONFLICT, status_code=409)
        except PolicyInvalid as err:
            return _list(request, message=str(err), status_code=409)
        if was != _version(current):
            return _edit_form(request, current, current_sha, message=EDIT_CONFLICT, status_code=409)
        try:
            conditions = _check_edit(request, current, action, _entered(request, current, texts, lasts))
            kept["meaning"] = _change(current, replace(current, action=action, conditions=conditions))
        except (ValueError, PolicyInvalid):  # said when it is saved again
            pass
        return _edit_form(request, current, current_sha, **kept, message=ELSEWHERE_CHANGED, status_code=409)
    except (ValueError, PolicyInvalid) as err:
        return _edit_form(request, exc, sha256, **kept, message=f"Not saved: {err}", status_code=400)
    except PolicyWriteError as err:
        return _edit_form(request, exc, sha256, **kept, message=write_error(err), status_code=500)
    if new_sha != sha256:
        mark_written(request)
    params = {"host": exc.hosts[0]} if exc.hosts else {}
    params["updated"] = name
    return RedirectResponse(f"/exceptions?{urlencode(params)}", status_code=303)
