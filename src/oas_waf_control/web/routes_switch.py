"""Switching the sites: one, several or all of them, and back to the default."""

from __future__ import annotations

from collections.abc import Callable
from functools import partial
from urllib.parse import urlencode

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response
from ruamel.yaml.comments import CommentedMap

from ..app_state import state
from ..csrf import verify_csrf
from ..policy import MODES, PolicyConflict, PolicyFile, PolicyInvalid, PolicyWriteError
from ..policy_changes import exception_title
from ..switching import Mutation, Plan, modes_set, rule_removed, what_happens
from ..threads import in_thread
from .common import policy_file, site_label
from .policy_writes import CONFLICT, mark_written, write_error
from .programs_view import page_url
from .sites_view import sites_page
from .switch_view import Question, ask

router = APIRouter()


async def _change(
    request: Request,
    sha256: str,
    mutate: Callable[[PolicyFile], Mutation],
    question: Callable[[Plan], Question | None],
    done: dict[str, str],
    back: str = "",
) -> Response:
    """Ask, or write. `question`: None if there is nothing to ask. `done`: for the note afterwards, see now_so. `back`: where to go then instead."""
    file = policy_file(request)

    def look() -> tuple[Mutation, Question | None]:
        change = mutate(file)
        asked = question(what_happens(file, change))
        if asked is not None and file.sha256() != sha256:
            raise PolicyConflict("the protection settings changed since the page was loaded")
        return change, asked

    try:
        change, asked = await in_thread(look)
        if asked is not None:
            return await in_thread(ask, request, asked)
        new_sha256 = await in_thread(file.change, sha256, change)
    except PolicyConflict:
        return await sites_page(request, 409, message=CONFLICT)
    except PolicyInvalid as exc:
        return await sites_page(request, 400, message=f"Not saved: {exc}")
    except PolicyWriteError as exc:
        return await sites_page(request, 500, message=write_error(exc))
    if new_sha256 != sha256:
        await in_thread(mark_written, request)
    return RedirectResponse(back or f"/sites?{urlencode(done)}", status_code=303)


@router.post("/rules/mode")
@router.post("/hosts/mode")  # the old address, for pages loaded before an update
async def set_mode(
    request: Request,
    host: str = Form(""),
    mode: str = Form(""),
    confirmed: str = Form(""),
    sha256: str = Form(""),
    program: list[str] = Form([]),
    csrf: str | None = Form(None),
) -> Response:
    """`program`: from the page about a new program behind these sites."""
    verify_csrf(request, csrf)

    def question(plan: Plan) -> Question | None:
        if confirmed or not (plan.block_attacks or plan.block_known):
            return None
        fields = [("host", host), ("mode", mode), ("sha256", sha256), ("confirmed", "1")]
        return Question(f"Set {site_label(host)} to “{MODES[mode]}”?", MODES[mode], "/rules/mode", fields, plan)

    def mutate(file: PolicyFile) -> Mutation:
        change = modes_set(file, [host], mode)

        def of_a_rule(doc: CommentedMap) -> None:
            file.rule(doc, host)  # refuses an unknown one
            change(doc)

        return of_a_rule

    back = page_url(program, watched="1") if program and mode.startswith("detect") else ""
    return await _change(request, sha256, mutate, question, {"now": mode, "host": host}, back)


@router.post("/rules/modes")
async def set_modes(
    request: Request,
    host: list[str] = Form([]),
    everywhere: str = Form("", alias="all"),
    mode: str = Form(""),
    nothing_blocks: str = Form(""),
    confirmed: str = Form(""),
    sha256: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    """Several sites at once, or all of them. Always with a question."""
    verify_csrf(request, csrf)

    def question(plan: Plan) -> Question | None:
        if confirmed:
            return None
        fields = [("all", "1")] if everywhere else [("host", one) for one in host]
        fields += [("mode", mode), ("sha256", sha256), ("confirmed", "1")]
        what = "all sites" if everywhere else f"{len(host)} site{'' if len(host) == 1 else 's'}"
        title = f"{MODES[mode]} everywhere" if everywhere else f"Set {what} to “{MODES[mode]}”"
        # with the mode detect one expects that nothing is blocked any more
        choice = bool(plan.still_block) if everywhere and mode.startswith("detect") else None
        return Question(
            f"{title}?",
            title,
            "/rules/modes",
            fields,
            plan,
            nothing_blocks=choice or None,
        )

    chosen = None if everywhere else host
    mutate = partial(modes_set, hosts=chosen, mode=mode, nothing_blocks=bool(everywhere and nothing_blocks))
    return await _change(request, sha256, mutate, question, {"now": mode, "host": "" if everywhere else ",".join(host)})


@router.post("/rules/remove")
async def remove_rule(
    request: Request,
    host: str = Form(""),
    confirmed: str = Form(""),
    sha256: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    """The site goes back to the default settings."""
    verify_csrf(request, csrf)

    def question(plan: Plan) -> Question | None:
        if confirmed:
            return None
        exceptions = policy_file(request).read().exceptions
        gone = tuple(exception_title(exc, state(request).settings.tz) for exc in exceptions if exc.hosts == [host])
        fields = [("host", host), ("sha256", sha256), ("confirmed", "1")]
        title = f"Use the default for {host}?"
        return Question(title, "Use the default", "/rules/remove", fields, plan, gone=gone)

    return await _change(request, sha256, partial(rule_removed, host=host), question, {"now": "default", "host": host})
