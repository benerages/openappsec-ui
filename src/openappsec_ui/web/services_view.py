"""What the pages of a service share: its stored profile and the events of its site."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException, Request

from ..app_state import state
from ..db import EventFilter, EventGroup, ServiceProfile
from ..service_profile import Source

PAGE = "/services/site"
MAX_EVENT_GROUPS = 5000
type GroupKey = tuple[str, str, str, str]  # host, path, attack type, parameter


def stored_service(request: Request, site: str) -> ServiceProfile:
    stored = state(request).store.service_profile(site)
    if stored is None:
        raise HTTPException(status_code=404, detail="No service is entered for this site")
    return stored


def service_source(stored: ServiceProfile) -> Source:
    return Source(tuple(stored.repos.split()), stored.ref, stored.prefix)


def _event_filter(request: Request, site: str, param: str | None = None) -> EventFilter:
    since = datetime.now(UTC) - timedelta(days=state(request).settings.retention_days)
    return EventFilter(since=since, until=None, sites=(site,), param=param, flagged_only=True)


def site_events(request: Request, site: str, param: str | None = None) -> list[EventGroup]:
    """The events of a site in which the agent found something, the newest groups first."""
    found = _event_filter(request, site, param)
    return state(request).store.query_groups(found, per_page=MAX_EVENT_GROUPS, order="recent")[0]


def event_sources(request: Request, site: str, groups: Iterable[EventGroup]) -> dict[GroupKey, set[str]]:
    keys = [(g.host, g.path, g.incident_type, g.matched_parameter) for g in groups]
    return state(request).store.group_sources(_event_filter(request, site), keys)
