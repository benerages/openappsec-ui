"""Flagged requests that wait for a decision: counted for the menu, the overview and the sites."""

from __future__ import annotations

from datetime import UTC, datetime, time, timedelta
from zoneinfo import ZoneInfo

from fastapi import Request

from ..db import EventFilter
from ..open_groups import OpenSummary, cached_scan, load_hides, split_hidden, summarize
from ..threads import in_thread
from .common import policy_file
from .routes_events import DEFAULT_DAYS


def default_since(request: Request) -> datetime:
    """Start of the period the event list shows without dates."""
    zone = ZoneInfo(request.app.state.settings.tz)
    day = datetime.now(zone).date() - timedelta(days=DEFAULT_DAYS)
    return datetime.combine(day, time.min, zone).astimezone(UTC)


async def open_summary(request: Request, since: datetime) -> OpenSummary:
    """Checked again only for what changed: new events, removed ones or the policy; or when it was incomplete."""
    try:
        snapshot = await in_thread(policy_file(request).read)
    except Exception as exc:  # noqa: BLE001 - pages that show this number work without the policy
        return OpenSummary(error=str(exc))
    state = request.app.state
    event_filter = EventFilter(since=since, until=None, flagged_only=True, without_checks=True)
    scan = await cached_scan(
        state.open_lock, state.open_cache, state.store, event_filter, snapshot.exceptions, snapshot.sha256
    )
    split = split_hidden(scan, await load_hides(state.store))
    return await summarize(state.store, event_filter, scan, split)
