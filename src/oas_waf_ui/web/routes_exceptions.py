"""Exceptions: create one from an event, list all, delete."""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import replace
from datetime import datetime
from typing import Any
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse, Response

from ..app_state import state
from ..csrf import verify_csrf
from ..events import Event
from ..exception_builder import (
    ACTION_LABELS,
    FIELDS,
    OFFERED_ACTIONS,
    PARAM_KEYS,
    ConditionSuggestion,
    MatchBudget,
    allows_whole_request,
    avoidable,
    blocks_ui,
    build_exception,
    default_action,
    default_condition_text,
    fewer_values_hint,
    field_names,
    for_action,
    matches,
    overlooked_fields,
    overlooked_values,
    suggest_param_patterns,
    suggest_url_patterns,
    validate_conditions,
)
from ..policy import (
    DEFAULT_HOST,
    UNREADABLE,
    PolicyConflict,
    PolicyException,
    PolicyInvalid,
    PolicySnapshot,
    PolicyWriteError,
    rules_left_out,
)
from ..trusted import ALL_SITES, build_trusted, covered_by, is_trusted, read_networks
from .common import known_sites, policy_file, render, ui_host
from .display import readable
from .exception_views import (
    AUTO,
    back_param,
    covering_details,
    describe,
    preselected,
    safe_back,
    stored_event,
    too_wide,
)
from .policy_writes import CONFLICT, mark_written, write_error

router = APIRouter()

# radio buttons on the create and edit forms
ACTION_CHOICES = {
    "skip": "Skip inspection: the checked parameter is not inspected, the rest of the request still is. "
    "Without a parameter, nothing in the request is inspected. Still logged.",
    "accept": "Allow: the whole request passes, even an attack in another parameter. Still logged.",
    "suppressLog": "Stop logging only: the request is no longer logged; whether it is blocked does not change",
    "drop": "Drop: matching requests are always blocked, also harmless ones",
}
EDIT_ACTION_CHOICES = {
    **ACTION_CHOICES,
    "skip": "Skip inspection: the parameter named in the exception is not inspected, the rest of the request "
    "still is. Without a parameter, nothing in the request is inspected. Still logged.",
}
NEED_FIELD = "Select at least one field."
EDIT_KEYS = [key for key, _label, _getter in FIELDS]
EDIT_LABELS = {key: label for key, label, _getter in FIELDS}


def _read(request: Request) -> PolicySnapshot:
    """The policy; whatever is wrong with the file becomes a message."""
    try:
        return policy_file(request).read()
    except Exception as exc:
        raise PolicyInvalid(f"{UNREADABLE}: {exc}") from exc


def _quoted(values: list[str]) -> list[dict[str, str]]:
    return [{"text": readable(v), "pattern": v} for v in values]


def _avoidable_note(
    request: Request,
    exc: PolicyException,
    saving: str = "Open it and save it to fix that.",
    action: str | None = None,
    texts: dict[str, str] | None = None,
) -> str:
    """A warning for a block that can be avoided. `saving` only if saving the form as it is shown, with
    `action` and `texts` if they differ from the exception, works and fixes it."""
    if not avoidable(exc):
        return ""
    try:
        action = exc.action if action is None else action
        fixed = _check_edit(request, exc, action, _entered(_texts(exc) if texts is None else texts))
    except ValueError:
        return f"{AVOIDABLE} {AVOIDABLE_PATTERN}"
    return f"{AVOIDABLE} {AVOIDABLE_PATTERN if avoidable(replace(exc, action=action, conditions=fixed)) else saving}"


def overlooked_note(exc: PolicyException, on_its_page: bool = False) -> str:
    """A warning for an exception that the agent reads differently from how it is written."""
    label = ACTION_LABELS.get(exc.action, exc.action)
    edit = "" if on_its_page else " Edit it to fix that."
    if any(key not in EDIT_KEYS for key in exc.conditions):
        edit = " Change it in the policy file to fix that."
    instead = " Or choose Skip inspection, which checks everything." if exc.action == "accept" else ""
    if ignored := overlooked_fields(exc):
        return (
            f"With the effect {label} the agent checks only two fields and ignores {field_names(ignored)}, so this "
            f"applies to more requests than it says.{edit} Leave out a field.{instead}"
        )
    if lost := overlooked_values(exc):
        return (
            f"With the effect {label} the agent reads only the first two values of {field_names(lost)} and ignores "
            f"the rest.{edit} {fewer_values_hint(lost)}{instead}"
        )
    return ""


def sentence(exc: PolicyException) -> dict:
    """An exception in words, for the list: what it does, to what, where, and what that means.
    Conditions on an unknown key are listed under `other` with their name."""
    cond = exc.conditions
    skips_parameter = exc.action == "skip" and any(key in PARAM_KEYS for key in cond)
    verb = {
        "skip": "Skip" if skips_parameter else "Skip inspection",
        "accept": "Allow",
        "suppressLog": "Stop logging only",
        "drop": "Drop",
    }.get(exc.action, exc.action)
    known = {key for key, _label, _getter in FIELDS}
    sites = _quoted(cond.get("hostName", []))
    limited = DEFAULT_HOST not in exc.hosts and [s["text"] for s in sites] != exc.hosts
    return {
        "verb": verb,
        "skips_parameter": skips_parameter,
        "params": _quoted(cond.get("paramName", [])),
        "param_values": _quoted(cond.get("paramValue", [])),
        "paths": _quoted(cond.get("url", [])),
        "sites": sites,
        "rules": exc.hosts if sites and limited else [],  # when they say more than the sites
        "sources": _quoted(cond.get("sourceIp", [])),
        "other": {key: values for key, values in cond.items() if key not in known},
        "effect": describe(exc)["effect"],
        "every_site": DEFAULT_HOST in exc.hosts and "hostName" not in cond,
    }


EDIT_CONFLICT = "The policy was changed in the meantime. This is the exception as it is now; make your changes again."


def check_ui_reachable(request: Request, exc: PolicyException, rule_names: list[str] | None = None) -> None:
    """Refuse a Drop that could also block this UI, and with it the way to undo it. `rule_names`: the
    rules of the policy, read here if not given."""
    host = ui_host(request)
    if rule_names is None and exc.action == "drop" and host:
        rule_names = [rule.host for rule in policy_file(request).read().rules]
    if blocks_ui(exc, host, rule_names):
        raise ValueError(
            f"a Drop exception here would also block this UI ({host}). Attach it to a host's own "
            f"rule, or keep a Host condition that leaves {host} out."
        )


EVERY_HOST = (
    "This exception applies to every host, also to hosts with their own rule. "
    "Keep a single-host Host condition to limit it to this host."
)
BROAD_HOST = (
    "This exception is attached to the default rule and its Host condition can match more than this host alone."
)
AVOIDABLE = (
    "A request that writes the host name another way, in capitals, with a port or with a dot at the end, "
    "may avoid this block."
)
AVOIDABLE_PATTERN = (
    "Start each Host pattern with (?i) and end it with \\.?(:[0-9]*)?$, or leave out the Host condition if "
    "the exception is attached to the site's own rule."
)
NO_EVENT_MATCH = (
    "These conditions do not match this event. Host, URL, parameter and value regexes "
    "are matched against the whole value (for example ^/path/.*$)."
)
RAW_VALUE = (
    "The event shows the value in lower case and decoded. The agent also compares the value as it was sent, which "
    "the UI cannot check."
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
    return result


def _suggestions(request: Request, event: Event) -> list[ConditionSuggestion]:
    if event.by_country_or_limit:  # they are for the path
        return []
    store = state(request).store
    paths = store.similar_paths(
        event.host, event.http_host, event.matched_parameter, event.incident_type, event_time=event.event_time
    )
    suggestions = suggest_url_patterns(event, paths)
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
) -> PolicyException:
    """The exception for the form input; raises ValueError for invalid input. With
    expected_sha256, raises PolicyConflict when the policy read here is another version, so
    that the checks made here hold for the version that is written."""
    comment = comment.strip() or f"From event {event.event_time} ({event.incident_type or 'unknown type'})"
    snapshot = _read(request)
    if expected_sha256 is not None and snapshot.sha256 != expected_sha256:
        raise PolicyConflict("the policy changed since the form was loaded")
    overrides = (
        {key: _split_form_lines(val) for key, val in texts.items() if val is not None} if texts is not None else None
    )
    exc = build_exception(
        event,
        set(fields),
        action,
        comment,
        datetime.now(ZoneInfo(state(request).settings.tz)),
        taken={e.name for e in snapshot.exceptions},
        overrides=overrides,
    )
    if not exc.conditions:
        raise ValueError(NEED_FIELD)
    hosts = [rule.host for rule in snapshot.rules]
    if exc.hosts[0] not in hosts:
        exc = replace(exc, hosts=[DEFAULT_HOST])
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
) -> Response:
    selected = set(preselected(event) if fields is None else fields)
    action = action or default_action(event, selected)
    rows = []
    for key, label, getter in FIELDS:
        raw = getter(event)
        default_text = default_condition_text(event, key)
        entered = None if texts is None else texts.get(key)
        text = default_text if entered is None else entered
        has_value = bool(raw) or bool(text.strip())
        rows.append(
            {
                "key": key,
                "label": label,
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
        existing = covering_details(event, snapshot.exceptions, budget)
        match_incomplete = budget.incomplete
    except PolicyInvalid as exc:
        sha256, hosts, existing, match_incomplete = "", [], [], False
        message = message or str(exc)
    target = event.host if event.host in hosts else DEFAULT_HOST
    suggestions = _suggestions(request, event)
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
            "auto_action": fields is None if auto_action is None else auto_action,
            "target": target,
            "message": message,
            "n": n,
            "existing": existing,
            "match_incomplete": match_incomplete,
            "suggestions": suggestions,
            "back": safe_back(back),
            "back_q": back_param(safe_back(back)),
        },
        status_code=status_code,
    )


@router.get("/exceptions/new")
def new_exception(request: Request, event: int, back: str = "", n: int = 0) -> Response:
    return _form(request, stored_event(request, event), back=back, n=n)


@router.post("/exceptions/preview")
def preview(
    request: Request,
    event: int = Form(...),
    fields: list[str] = Form(default=[]),
    action: str = Form("accept"),
    comment: str = Form(""),
    texts: dict[str, str | None] = Depends(_cond_texts),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    ev = stored_event(request, event)
    try:
        exc = _build(request, ev, fields, action, comment, texts=texts)
        diff = policy_file(request).preview_exception(exc.hosts[0], exc)
    except (ValueError, PolicyInvalid) as err:
        return render(request, "_exception_preview.html", {"error": str(err) or NEED_FIELD}, status_code=200)
    warnings = []
    if DEFAULT_HOST in exc.hosts:
        if "hostName" not in exc.conditions:
            warnings.append(EVERY_HOST)
        else:
            expected_host = default_condition_text(ev, "hostName")
            if (
                not expected_host
                or exc.conditions["hostName"] != for_action(action, {"hostName": [expected_host]})["hostName"]
            ):
                warnings.append(BROAD_HOST)
    if avoidable(exc):
        warnings.append(f"{AVOIDABLE} {AVOIDABLE_PATTERN}")
    budget = MatchBudget()
    if not matches(ev, exc, budget) and not budget.incomplete:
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
    texts: dict[str, str | None] = Depends(_cond_texts),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    ev = stored_event(request, event)
    if action == AUTO:
        action = default_action(ev, fields)
    kept: dict[str, Any] = {
        "fields": fields,
        "action": action,
        "comment": comment,
        "back": back,
        "n": n,
        "auto_action": auto == "1",
        "texts": texts,
    }
    if not fields:
        return _form(request, ev, **kept, message=NEED_FIELD, status_code=400)
    try:
        exc = _build(request, ev, fields, action, comment, sha256, texts=texts)
        policy_file(request).add_exception(exc.hosts[0], exc, sha256)
    except PolicyConflict:
        return _form(request, ev, **kept, message=CONFLICT, status_code=409)
    except (ValueError, PolicyInvalid) as err:
        return _form(request, ev, **kept, message=f"Not saved: {err}", status_code=400)
    except PolicyWriteError as err:
        return _form(request, ev, **kept, message=write_error(err), status_code=500)
    mark_written(request)
    target = safe_back(back)
    separator = "&" if "?" in target else "?"
    return RedirectResponse(f"{target}{separator}{urlencode({'saved': exc.name})}", status_code=303)


def _site_choices(request: Request, rule_names: list[str]) -> list[str]:
    """What an address can be trusted for: the rules, and the sites that have none of their own."""
    rules = [name for name in rule_names if name != DEFAULT_HOST]
    have = {name.strip().lower().rstrip(".") for name in rules}
    return rules + [site for site in known_sites(request) if site not in have]


def _list(
    request: Request,
    host: str = "",
    message: str = "",
    status_code: int = 200,
    updated: str = "",
    trusted: Collection[str] = (),
    form: dict[str, str] | None = None,
    applied: bool = False,
) -> Response:
    """The page. `trusted`: the names of entries just added; `form`: input for a trusted address that was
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
                "hosts": [],
                "labels": ACTION_LABELS,
                "updated": "",
                "broad": set(),
                "wide": [],
                "message": message or str(exc),
            },
            status_code=status_code,
        )
    hosts = [r.host for r in snapshot.rules]
    host = host if host in hosts else ""
    items = [e for e in snapshot.exceptions if not host or host in e.hosts]
    left_out = rules_left_out(snapshot.exceptions)
    return render(
        request,
        "exceptions.html",
        {
            "exceptions": [(e, sentence(e)) for e in items if not is_trusted(e)],
            "trusted": [(e, sentence(e)) for e in items if is_trusted(e)],
            "added": [e.conditions["sourceIp"][0] for e in items if e.name in trusted and is_trusted(e)],
            "sites": _site_choices(request, hosts),
            "form": form,
            "sha256": snapshot.sha256,
            "host": host,
            "hosts": hosts,
            "labels": ACTION_LABELS,
            "message": message,
            "updated": updated,
            "avoidable": {e.name: note for e in items if (note := _avoidable_note(request, e))},
            "broad": {e.name for e in items if allows_whole_request(e)},
            "overlooked": {e.name: note for e in items if (note := overlooked_note(e))},
            "wide": too_wide(items),
            "left_out": left_out,
            "left_out_rules": sorted({rule for rules in left_out.values() for rule in rules}),
            "applied": applied,
        },
        status_code=status_code,
    )


@router.get("/exceptions")
def list_exceptions(
    request: Request, host: str = "", updated: str = "", applied: str = "", trusted: list[str] = Query([])
) -> Response:
    return _list(request, host, updated=updated, trusted=trusted, applied=applied == "1")


@router.post("/exceptions/apply")
def apply_default(request: Request, sha256: str = Form(""), csrf: str | None = Form(None)) -> Response:
    """Put the default rule's exceptions in force where a site's own ones keep them out."""
    verify_csrf(request, csrf)
    try:
        snapshot = _read(request)
        if snapshot.sha256 != sha256:
            raise PolicyConflict("the policy changed since the page was loaded")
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
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    form = {"address": address, "site": site, "comment": comment}
    try:
        snapshot = _read(request)
        if snapshot.sha256 != sha256:
            raise PolicyConflict("the policy changed since the form was loaded")
        rules = [rule.host for rule in snapshot.rules]
        if site != ALL_SITES and site not in _site_choices(request, rules):
            raise ValueError(f"unknown site: {site}")
        now = datetime.now(ZoneInfo(state(request).settings.tz))
        taken = {e.name for e in snapshot.exceptions}
        entries: list[PolicyException] = []
        for network in read_networks(address):  # one exception each: the agent reads only two values of one
            exc = build_trusted(network, site, comment, rules, now, taken)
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


@router.post("/exceptions/delete")
def delete(
    request: Request, name: str = Form(""), sha256: str = Form(""), host: str = Form(""), csrf: str | None = Form(None)
) -> Response:
    verify_csrf(request, csrf)
    host = host.strip()
    try:
        policy_file(request).remove_exception(name, sha256)
    except PolicyConflict:
        return _list(request, host, message=CONFLICT, status_code=409)
    except PolicyInvalid as err:
        return _list(request, host, message=f"Not deleted: {err}", status_code=400)
    except PolicyWriteError as err:
        return _list(request, host, message=write_error(err), status_code=500)
    mark_written(request)
    target = f"/exceptions?{urlencode({'host': host})}" if host else "/exceptions"
    return RedirectResponse(target, status_code=303)


# --- edit -----------------------------------------------------------------------------------
def _existing(request: Request, name: str) -> tuple[PolicyException, str]:
    snapshot = _read(request)
    for item in snapshot.exceptions:
        if item.name == name:
            return item, snapshot.sha256
    raise HTTPException(status_code=404, detail="Exception not found")


def _entered(values: dict[str, str]) -> dict[str, list[str]]:
    return {key: _split_form_lines(values.get(key, "")) for key in EDIT_KEYS}


def _texts(exc: PolicyException) -> dict[str, str]:
    """The conditions as the form shows them."""
    return {key: "\n".join(exc.conditions.get(key, [])) for key in EDIT_KEYS}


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
) -> Response:
    if texts is None:
        texts = _texts(exc)
    extra = [k for k in exc.conditions if k not in EDIT_KEYS]
    actions = list(OFFERED_ACTIONS) + ([exc.action] if exc.action not in OFFERED_ACTIONS else [])
    return render(
        request,
        "exception_edit.html",
        {
            "exc": exc,
            "sha256": sha256,
            "action": exc.action if action is None else action,
            "comment": exc.comment if comment is None else comment,
            "actions": actions,
            "choices": EDIT_ACTION_CHOICES,
            "broad": allows_whole_request(exc),
            "avoidable": _avoidable_note(request, exc, "Save it to fix that.", action, texts),
            "rows": [{"key": k, "label": EDIT_LABELS[k], "text": texts.get(k, "")} for k in EDIT_KEYS],
            "extra": extra,
            "multiline": _multiline(exc),
            "message": message,
            "overlooked": overlooked_note(exc, on_its_page=True),
        },
        status_code=status_code,
    )


def _check_edit(
    request: Request, exc: PolicyException, action: str, conditions: dict[str, list[str]]
) -> dict[str, list[str]]:
    if action not in OFFERED_ACTIONS and action != exc.action:
        raise ValueError(f"action not offered: {action}")
    extra = [k for k in exc.conditions if k not in EDIT_KEYS]
    if extra:
        raise ValueError(
            f"this exception uses conditions the UI cannot edit ({', '.join(extra)}); change it in the policy file"
        )
    multiline = _multiline(exc)
    if multiline:
        raise ValueError(
            f"a value of {', '.join(multiline)} spans several lines, which the UI cannot edit; "
            "change it in the policy file"
        )
    cleaned = for_action(action, validate_conditions(conditions, action), before=exc.action)
    check_ui_reachable(request, replace(exc, action=action, conditions=cleaned))
    return cleaned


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
    cond_hostName: str = Form(""),  # noqa: N803 - the form field names the policy key
    cond_url: str = Form(""),
    cond_paramName: str = Form(""),  # noqa: N803 - the form field names the policy key
    cond_paramValue: str = Form(""),  # noqa: N803 - the form field names the policy key
    cond_sourceIp: str = Form(""),  # noqa: N803 - the form field names the policy key
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    try:
        exc, _sha = _existing(request, name)
    except PolicyInvalid as err:
        return render(request, "_exception_preview.html", {"error": str(err)})
    texts = {
        "hostName": cond_hostName,
        "url": cond_url,
        "paramName": cond_paramName,
        "paramValue": cond_paramValue,
        "sourceIp": cond_sourceIp,
    }
    try:
        conditions = _check_edit(request, exc, action, _entered(texts))
        diff = policy_file(request).preview_update(name, action, comment.strip(), conditions)
    except (ValueError, PolicyInvalid) as err:
        return render(request, "_exception_preview.html", {"error": str(err)})
    weak = avoidable(replace(exc, action=action, conditions=conditions))
    return render(
        request,
        "_exception_preview.html",
        {
            "diff": diff,
            "error": "",
            "unchanged": not diff,
            "warnings": [f"{AVOIDABLE} {AVOIDABLE_PATTERN}"] if weak else [],
        },
    )


@router.post("/exceptions/edit")
def edit_save(
    request: Request,
    name: str = Form(...),
    action: str = Form(""),
    comment: str = Form(""),
    sha256: str = Form(""),
    cond_hostName: str = Form(""),  # noqa: N803 - the form field names the policy key
    cond_url: str = Form(""),
    cond_paramName: str = Form(""),  # noqa: N803 - the form field names the policy key
    cond_paramValue: str = Form(""),  # noqa: N803 - the form field names the policy key
    cond_sourceIp: str = Form(""),  # noqa: N803 - the form field names the policy key
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    try:
        exc, current_sha = _existing(request, name)
    except PolicyInvalid as err:
        return _list(request, message=str(err), status_code=500)
    texts = {
        "hostName": cond_hostName,
        "url": cond_url,
        "paramName": cond_paramName,
        "paramValue": cond_paramValue,
        "sourceIp": cond_sourceIp,
    }
    kept: dict[str, Any] = {"action": action, "comment": comment, "texts": texts}
    try:
        if current_sha != sha256:
            # the checks below read this version; the write must not apply them to another one
            raise PolicyConflict("the policy changed since the form was loaded")
        conditions = _check_edit(request, exc, action, _entered(texts))
        new_sha = policy_file(request).update_exception(name, action, comment.strip(), conditions, sha256)
    except PolicyConflict:
        # show the exception as it is now: the rejected input together with the new checksum
        # would let a second click overwrite the change made in the meantime
        try:
            current, current_sha = _existing(request, name)
        except HTTPException:
            return _list(request, message=CONFLICT, status_code=409)
        except PolicyInvalid as err:
            return _list(request, message=str(err), status_code=409)
        return _edit_form(request, current, current_sha, message=EDIT_CONFLICT, status_code=409)
    except (ValueError, PolicyInvalid) as err:
        return _edit_form(request, exc, sha256, **kept, message=f"Not saved: {err}", status_code=400)
    except PolicyWriteError as err:
        return _edit_form(request, exc, sha256, **kept, message=write_error(err), status_code=500)
    if new_sha != sha256:
        mark_written(request)
    params = {"host": exc.hosts[0]} if exc.hosts else {}
    params["updated"] = name
    return RedirectResponse(f"/exceptions?{urlencode(params)}", status_code=303)
