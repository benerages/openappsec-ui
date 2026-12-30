"""Sites: base rules, confidence, long texts, limits, countries and the sources that teach, for one rule of the policy."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import replace
from urllib.parse import urlencode

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from ..app_state import state
from ..audit import FAILED, came_out
from ..csrf import verify_csrf
from ..policy import DEFAULT_HOST, MODES, PolicyConflict, PolicyInvalid, PolicyWriteError
from ..protection import (
    BLOCK_MODES,
    CONFIDENCES,
    COUNTS,
    LONG_FILES_TOO,
    LONG_TEXT_CHOICES,
    RULE_MODES,
    TEXTS_CHOICES,
    TEXTS_MEMORY,
    UNITS,
    Limit,
    Protection,
    ProtectionFile,
    effective,
    size,
)
from ..switching import what_happens
from .common import policy_file, render, site_label
from .own_rule import own_hosts, write_own_site
from .policy_writes import CONFLICT, mark_written, write_error
from .switch_view import Question, ask

router = APIRouter()

PAGE = "/sites/protection"
BLANK_ROWS = 2  # for new limits
KEPT = " What you entered is still here."
SAVED = {
    "rules": "Saved.",
    "texts": "Long texts saved.",
    "limits": "Request limit saved.",
    "countries": "Countries saved.",
    "sources": "Addresses saved.",
    "added": "The site has protection settings of its own now.",
}


def _page(
    request: Request,
    host: str,
    *,
    shown: Protection | None = None,
    sha256: str = "",
    message: str = "",
    done: str = "",
    done_at: str = "",
    up_to: int | None = None,
    status_code: int = 200,
) -> Response:
    """`shown`: what was entered and not saved, with the version of the file that it was for. `up_to`: a longer
    text that is chosen and not saved, in KiB."""
    file = policy_file(request)
    try:
        snapshot, found = file.read(), ProtectionFile(file).read()
    except Exception as exc:  # noqa: BLE001 - whatever is wrong with the file, the page says so
        return render(request, "protection.html", {"host": host, "p": None, "message": str(exc)}, status_code=500)
    if host not in found:
        raise HTTPException(404, "There are no such protection settings.")
    p = shown or found[host]
    known = found[host].texts_kb
    if shown is None and up_to in TEXTS_CHOICES and up_to != known:
        p, chosen = replace(p, texts_kb=up_to), size(up_to)
    else:
        chosen = ""
    lengths = sorted({*TEXTS_CHOICES, *(kb for kb in (known, p.texts_kb) if isinstance(kb, int))})
    keeps_block = found[host].long_texts in LONG_FILES_TOO
    mode = next((rule.mode for rule in snapshot.rules if rule.host == host), "")
    return render(
        request,
        "protection.html",
        {
            "host": host,
            "label": site_label(host),
            "is_default": host == DEFAULT_HOST,
            "mode": MODES.get(mode, mode),
            "p": p,
            "effect": effective(mode, found[host]),
            "site_mode": mode.removesuffix("-learn") or "detect",
            "attacks": p.web_mode or mode.removesuffix("-learn") or "detect",
            "sha256": sha256 or snapshot.sha256,
            # they go with a change of the default rule
            "with_it": [name for name, one in found.items() if "rules" in one.inherited]
            if host == DEFAULT_HOST
            else [],
            "rows": [*p.limits, *(Limit("", 0) for _ in range(BLANK_ROWS))],
            "rule_modes": RULE_MODES,
            "block_modes": BLOCK_MODES,
            "confidences": CONFIDENCES,
            "text_lengths": {kb: size(kb) + (": needs more memory" if kb in TEXTS_MEMORY else "") for kb in lengths},
            "more_memory": {size(kb): mib for kb, mib in TEXTS_MEMORY.items()},
            "long_texts": LONG_TEXT_CHOICES | (LONG_FILES_TOO if keeps_block else {}),
            "chosen_length": chosen,
            "units": UNITS,
            "counts": COUNTS,
            "message": message,
            "done": done,
            "done_at": done_at,
        },
        status_code=status_code,
    )


@router.get(PAGE)
def protection_page(request: Request, host: str = DEFAULT_HOST, saved: str = "", up_to: str = "") -> Response:
    if host in own_hosts(state(request)):  # nothing to set there
        return RedirectResponse("/sites", status_code=303)
    return _page(request, host, done=SAVED.get(saved, ""), done_at=saved, up_to=_length(up_to))


def _length(text: str) -> int | None:
    return int(text) if re.fullmatch("[0-9]{1,5}", text) else None


def _save(
    request: Request, host: str, section: str, sha256: str, csrf: str | None, enter: Callable[[Protection], Protection]
) -> Response:
    verify_csrf(request, csrf)
    file = ProtectionFile(policy_file(request))
    shown = None
    try:
        found = file.read().get(host)
        if found is None:
            raise PolicyInvalid("there are no such protection settings any more")
        shown = enter(found)
        new_sha = file.change(shown, [section], sha256)
    except PolicyConflict:
        # `shown` is the policy as it is now with what was entered, so it can be saved from here
        return _page(request, host, shown=shown, message=f"{CONFLICT}{KEPT if shown else ''}", status_code=409)
    except (ValueError, PolicyInvalid) as exc:
        return _page(request, host, shown=shown, sha256=sha256, message=f"Not saved: {exc}", status_code=400)
    except PolicyWriteError as exc:
        return _page(request, host, shown=shown, sha256=sha256, message=write_error(exc), status_code=500)
    if new_sha != sha256:
        mark_written(request)
    return RedirectResponse(f"{PAGE}?{urlencode({'host': host, 'saved': section})}#{section}", status_code=303)


def _words(text: str) -> list[str]:
    return [word for word in re.split(r"[\s,;]+", text) if word]


@router.post(PAGE + "/rules")
def save_rules(
    request: Request,
    host: str = Form(""),
    base: str = Form(""),
    confidence: str = Form(""),
    confirmed: str = Form(""),
    sha256: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    def enter(p: Protection) -> Protection:
        return replace(p, base=base, confidence=confidence)

    if not confirmed:  # what then blocks for the first time is a question
        verify_csrf(request, csrf)
        file = policy_file(request)
        protection = ProtectionFile(file)
        try:
            plan = what_happens(file, protection.changed(enter(protection.read()[host]), ["rules"]))
            asks = bool(plan.block_known) and file.sha256() == sha256
        except (ValueError, KeyError, PolicyInvalid, OSError):
            asks = False  # _save says what is wrong
        if asks:
            fields = [
                ("host", host),
                ("base", base),
                ("confidence", confidence),
                ("sha256", sha256),
                ("confirmed", "1"),
            ]
            place = "sites without their own settings" if host == DEFAULT_HOST else host
            back = f"{PAGE}?{urlencode({'host': host})}#rules"
            title = f"Protect private files at {place}?"
            return ask(request, Question(title, "Block them", f"{PAGE}/rules", fields, plan, back))
    return _save(request, host, "rules", sha256, csrf, enter)


@router.post(PAGE + "/texts")
def save_texts(
    request: Request,
    host: str = Form(""),
    up_to: str = Form(""),
    longer: str = Form(""),
    sha256: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    def enter(p: Protection) -> Protection:
        return replace(p, texts_kb=_length(up_to) or up_to, long_texts=longer)

    return _save(request, host, "texts", sha256, csrf, enter)


@router.post(PAGE + "/limits")
def save_limits(
    request: Request,
    host: str = Form(""),
    mode: str = Form(""),
    uri: list[str] = Form([]),
    limit: list[str] = Form([]),
    unit: list[str] = Form([]),
    count: list[str] = Form([]),
    comment: list[str] = Form([]),
    place: list[str] = Form([]),
    sha256: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    def enter(p: Protection) -> Protection:
        places = place or [""] * len(uri)
        if not len(uri) == len(limit) == len(unit) == len(count) == len(comment) == len(places):
            raise ValueError("the form is not complete")
        if any(one and not (one.isdigit() and len(one) < 6) for one in places):
            raise ValueError("the form is not complete")
        also = {one.place: one.also for one in p.limits}
        limits = []
        for path, number, a, b, c, at in zip(uri, limit, unit, count, comment, places, strict=True):
            if path.strip():
                before = int(at) if at else None
                limits.append(Limit(path, number, a, b, c, before, also.get(before, "")))
        return replace(p, limits_mode=mode, limits=limits)

    return _save(request, host, "limits", sha256, csrf, enter)


@router.post(PAGE + "/countries")
def save_countries(
    request: Request,
    host: str = Form(""),
    mode: str = Form(""),
    allow: str = Form(""),
    deny: str = Form(""),
    sha256: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    def enter(p: Protection) -> Protection:
        return replace(p, countries_mode=mode, allow=_words(allow), deny=_words(deny))

    return _save(request, host, "countries", sha256, csrf, enter)


@router.post(PAGE + "/sources")
def save_sources(
    request: Request,
    host: str = Form(""),
    sources: str = Form(""),
    min_sources: str = Form(""),
    sha256: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    def enter(p: Protection) -> Protection:
        return replace(p, sources=_words(sources), min_sources=min_sources)

    return _save(request, host, "sources", sha256, csrf, enter)


@router.post("/rules/own")
def take_over_own_rule(request: Request, csrf: str | None = Form(None)) -> Response:
    """Put the rule for this interface in the place of one by hand that could block it."""
    verify_csrf(request, csrf)
    write_own_site(state(request), take_over=True)
    if state(request).own_site_error:
        came_out(request, FAILED)
    return RedirectResponse("/sites", status_code=303)


@router.post("/rules/new")
def add_rule(
    request: Request,
    host: str = Form(""),
    mode: str = Form(""),
    sha256: str = Form(""),
    up_to: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    """A rule of its own for a site that nginx has and the default rule decides for, by default with its mode. `up_to`: the
    longer text for which the site needs one, see protection_page."""
    verify_csrf(request, csrf)
    host = host.strip().lower()
    if not re.fullmatch(r"(?:\*\.)?[a-z0-9_-]+(?:\.[a-z0-9_-]+)*", host) or host == DEFAULT_HOST.lower():
        raise HTTPException(400, "Not a host name.")
    try:
        ProtectionFile(policy_file(request)).add_rule(host, sha256, mode)
    except PolicyConflict:
        return _page(request, DEFAULT_HOST, message=CONFLICT, status_code=409)
    except PolicyInvalid as exc:
        return _page(request, DEFAULT_HOST, message=f"Not saved: {exc}", status_code=400)
    except PolicyWriteError as exc:
        return _page(request, DEFAULT_HOST, message=write_error(exc), status_code=500)
    mark_written(request)
    more, place = ({"up_to": up_to}, "#texts") if _length(up_to) in TEXTS_CHOICES else ({}, "")
    return RedirectResponse(f"{PAGE}?{urlencode({'host': host, 'saved': 'added', **more})}{place}", status_code=303)
