"""Whether a service profile is good enough to build on, from the report about it.

How many paths a profile knows says little: a route such as /{path*} knows them all. What counts is
that routes with a fixed part are in use, that the traffic does not contradict it, and that the service has fields
for free text, because that is where harmless input looks like an attack."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .service_profile import Source, differs
from .service_report import MIN_COVERAGE

MIN_ROUTES = 10  # different ones in use; many paths can belong to one route, such as /static/{path*}
MIN_PATHS = 20  # different ones; below it a low share of known paths can be chance
MIN_CONTRADICTED = 3  # routes; fewer can be single mistakes of the AI
NOT_COMPARED = "Not compared yet"
NOT_RECOMMENDED = "Not recommended"


@dataclass(frozen=True)
class Verdict:
    label: str
    kind: str  # the class of the pill
    why: str

    @property
    def usable(self) -> bool:
        """Whether exceptions may be made from the profile: it was compared, and nothing speaks against it."""
        return self.label not in (NOT_COMPARED, NOT_RECOMMENDED)


def verdict(report: dict[str, Any] | None, source: Source) -> Verdict:
    """What to tell the user. `report` is None if there is none; one of an older version lacks what is needed."""
    if not report or "free_fields" not in report:
        return Verdict(NOT_COMPARED, "none", "Compare the profile with your traffic first.")
    if wrong := _wrong(report, source):
        return Verdict(NOT_RECOMMENDED, "bad", wrong)
    fields, used, named = report["free_fields"], report["fields_used"], report["named"]
    needed = min(MIN_ROUTES, report["nameable"])
    if not fields:
        return Verdict(
            "No benefit", "none", "The service has no free-text field in its forms or API, so there is little to learn."
        )
    if named < needed:
        return Verdict(
            "Not enough traffic yet",
            "wait",
            f"{named} of the {needed} different routes needed. Use the service, then compare again.",
        )
    if not used:
        return Verdict(
            "Not enough traffic yet",
            "wait",
            "Nothing was sent to a free-text field yet. Save something in the service, then compare again.",
        )
    return Verdict(
        "Recommended",
        "ok",
        f"Your traffic uses {named} different routes it knows, and {used} of {fields} free-text field{'' if fields == 1 else 's'} in its forms or API "
        f"{'is' if used == 1 else 'are'} in use.",
    )


def _wrong(report: dict[str, Any], source: Source) -> str:
    """Why the profile does not describe this service, "" if nothing says so."""
    if mismatch := differs(report["sources"], source):
        return mismatch
    if not report["nameable"]:
        return "None of its routes has a fixed part, so it would fit any service."
    judged = report["paths"] - report["broad"]  # a route that fits everything says nothing
    known = report["known"] - report["broad"]
    if judged >= MIN_PATHS and known * 100 < MIN_COVERAGE * judged:
        return f"It knows only {known} of {judged} paths in use. Is it the right service and version?"
    contradicted = report["contradicted"]
    if contradicted >= MIN_CONTRADICTED and contradicted * 10 > report["routes_seen"]:
        return f"The service answers methods on {contradicted} routes that do not accept them according to the profile."
    return ""
