"""The question before a change that switches sites: what blocks then, and what does not."""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from fastapi import Request
from fastapi.responses import Response

from ..app_state import state
from ..db import Reported
from ..exception_limits import has_ended
from ..policy import DEFAULT_HOST, PolicyFile, RulePlace, rule_for_host
from ..policy_changes import exception_title
from ..protection import ProtectionFile
from ..switching import Plan
from ..trusted import is_trusted, trusts
from .common import policy_file, render

DAYS = 7  # of events that a question looks back
SHOWN = 10  # of the requests that would have been blocked
SEVERITIES = {
    "critical": ("Critical",),
    "high": ("Critical", "High"),
    "medium": ("Critical", "High", "Medium"),
}


@dataclass
class Question:
    """What the page shows before a change is made."""

    title: str
    button: str
    action: str
    fields: list[tuple[str, str]]  # the form as it was sent
    plan: Plan
    back: str = "/sites"
    nothing_blocks: bool | None = None  # whether everything only reports then; None: that is no choice here
    gone: tuple[str, ...] = ()  # exceptions that go with a rule


def _nginx_sites(request: Request) -> list[str]:
    files = state(request).proxy_files
    if files is None:
        return []
    try:
        names = [host.host for host, _version in files.entries()]
        return names + [name for one in files.manual_entries() for name in one.server_names if name != "_"]
    except OSError:
        return []


def _sites(request: Request, rules: Collection[str]) -> dict[str, list[str]]:
    """Rule -> the sites of nginx that it decides for. Without any, the rule stands for one. `rules`: all of them."""
    found: dict[str, list[str]] = {rule: [] for rule in rules}
    for name in _nginx_sites(request):
        found.get(rule_for_host(rules, name), []).append(name)
    return found


def _would_have_been_blocked(request: Request, plan: Plan, file: PolicyFile) -> list[Reported]:
    """What was only reported in the last days, and the change would have blocked."""
    since = datetime.now(UTC) - timedelta(days=DAYS)
    protection = ProtectionFile(file).read()
    store = state(request).store
    found: list[Reported] = []
    for what, hosts in (("attacks", plan.block_attacks), ("known", plan.block_known)):
        reported: dict[tuple[str, ...] | None, list[Reported]] = {}  # by severities
        for host in hosts:
            # a site that gets settings of its own has had those of the default until now
            confidence = protection[host if host in protection else DEFAULT_HOST].confidence
            severities = SEVERITIES.get(confidence, SEVERITIES["critical"]) if what == "attacks" else None
            if severities not in reported:
                reported[severities] = store.only_reported(since, severities)
            found += [one for one in reported[severities] if _decides(plan.after, host, one)]
    # what the engine finds can be ordinary; what the base rules find hardly ever is
    return sorted(found, key=lambda one: (bool(one.signature), -one.count))


def _decides(rules: Collection[str], host: str, one: Reported) -> bool:
    """Whether this rule decides about such a request then. Its events may still name another one."""
    place = RulePlace.of(host)
    if place.path:
        return one.site == place.name and one.path.startswith(place.path)
    return rule_for_host(rules, one.site) == host


def ask(request: Request, question: Question, status_code: int = 200) -> Response:
    file = policy_file(request)
    plan, snapshot = question.plan, file.read()
    sites = _sites(request, [*plan.after, *(rule.host for rule in snapshot.rules)])
    blocked = _would_have_been_blocked(request, plan, file)
    names = [name for host in plan.block_attacks for name in (sites[host] or [host])]
    return render(
        request,
        "switch.html",
        {
            "q": question,
            "plan": plan,
            "sites": sites,
            "default": DEFAULT_HOST,
            "starts": names,
            "blocked": blocked[:SHOWN],
            "more_blocked": len(blocked) - SHOWN,
            "days": DAYS,
            "trusted": any(is_trusted(exc) and not has_ended(exc) for exc in snapshot.exceptions),
            "own_trusted": trusts(snapshot.exceptions, str(getattr(request.state, "client_ip", ""))),
            "drops": [
                exception_title(exc, state(request).settings.tz)
                for exc in snapshot.exceptions
                if exc.action == "drop" and exc.hosts
            ],
        },
        status_code=status_code,
    )
