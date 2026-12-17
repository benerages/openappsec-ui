"""Flagged requests that wait for a decision: counted for the menu, the overview and the sites."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, time, timedelta
from time import monotonic
from zoneinfo import ZoneInfo

from fastapi import Request

from ..db import EventFilter, EventGroup
from .common import in_thread, policy_file
from .routes_events import DEFAULT_DAYS, scan_groups

CACHED = 4  # periods kept: the overview's three and the event list's default
INCOMPLETE_SECONDS = 60  # an incomplete count is tried again after this time, not on every page


@dataclass
class OpenSummary:
    """Groups of events that no exception in the policy covers."""

    groups: list[EventGroup] = field(default_factory=list)  # checked ones, newest first
    total: int = 0  # with the older groups that were not checked
    events: int = 0  # of the checked groups
    unchecked: int = 0  # older groups that were not checked; part of the total
    variants_capped: bool = False  # some groups had too many events to look at each; they count as open
    sites: dict[tuple[str, str], int] = field(default_factory=dict)  # (site, rule) -> groups
    error: str = ""  # why the policy could not be read; nothing is counted then

    @property
    def partial(self) -> bool:
        """Whether a site that is not in `sites` may still have open groups."""
        return bool(self.error or self.unchecked or self.variants_capped)


def default_since(request: Request) -> datetime:
    """Start of the period the event list shows without dates."""
    zone = ZoneInfo(request.app.state.settings.tz)
    day = datetime.now(zone).date() - timedelta(days=DEFAULT_DAYS)
    return datetime.combine(day, time.min, zone).astimezone(UTC)


async def open_summary(request: Request, since: datetime) -> OpenSummary:
    """Counted again only when the events or the policy have changed, or when it was incomplete."""
    state = request.app.state
    async with state.open_lock:
        try:
            snapshot = await in_thread(policy_file(request).read)
        except Exception as exc:  # noqa: BLE001 - pages that show this number work without the policy
            return OpenSummary(error=str(exc))
        stamp = (snapshot.sha256, await in_thread(state.store.events_stamp))
        cached = state.open_cache.get(since)
        if cached and cached[0] == stamp and (cached[2] is None or monotonic() < cached[2]):
            return cached[1]
        scan = await scan_groups(
            state.store, EventFilter(since=since, until=None, flagged_only=True), snapshot.exceptions
        )
        sites: dict[tuple[str, str], int] = {}
        for places in scan.sites.values():
            for place in places:
                sites[place] = sites.get(place, 0) + 1
        summary = OpenSummary(
            scan.open,
            len(scan.open) + scan.unchecked,
            sum(g.count for g in scan.open),
            scan.unchecked,
            scan.variants_capped,
            sites,
        )
        state.open_cache.pop(since, None)
        while len(state.open_cache) >= CACHED:
            state.open_cache.pop(next(iter(state.open_cache)))
        until = monotonic() + INCOMPLETE_SECONDS if scan.incomplete else None
        state.open_cache[since] = (stamp, summary, until)
        return summary
