"""The way back to a version of OAS WAF that reads no place, no method and no end in an exception. It refuses all
protection settings because of one, so these keys have to go before the version changes."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field, replace

from .exception_limits import PLACE, has_ended, limits_in
from .exception_width import is_plain_name
from .policy import PolicyException


@dataclass(frozen=True)
class WayBack:
    """What happens to the exceptions. All but the changed ones are deleted."""

    changed: list[PolicyException] = field(default_factory=list)  # as they are afterwards
    wider: list[PolicyException] = field(default_factory=list)  # they would count for more requests
    blocks: list[PolicyException] = field(default_factory=list)  # they block something: without them it gets through
    ended: list[PolicyException] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(self.changed or self.gone)

    @property
    def gone(self) -> set[str]:
        return {exc.name for exc in (*self.wider, *self.blocks, *self.ended)}


def _without_place(exc: PolicyException) -> PolicyException | None:
    """Only a place beside the plain name of a field can go: what is found in this field is then ignored in every place.
    Not if the exception is for the whole request: for the name of a header, a parameter in the address would do then."""
    names = exc.conditions.get("paramName", ())
    if exc.action != "skip" or limits_in(exc) != [PLACE] or not names:
        return None
    rest = replace(exc, conditions={key: values for key, values in exc.conditions.items() if key != PLACE})
    return rest if all(is_plain_name(name, rest) for name in names) else None


def way_back(exceptions: Iterable[PolicyException]) -> WayBack:
    found = WayBack()
    for exc in exceptions:
        if not limits_in(exc):
            continue
        if has_ended(exc):
            found.ended.append(exc)
        elif rest := _without_place(exc):
            found.changed.append(rest)
        else:
            (found.blocks if exc.action == "drop" else found.wider).append(exc)
    return found
