"""What the event list shows of the hides: marks, the rows of groups that came back and the
"Hidden" tab's lists. The routes that change hides are in routes_hides."""

from __future__ import annotations

import json
from typing import Any

from ..db import EventFilter, EventGroup, Hide
from ..open_groups import HideIndex, Scan, Split, group_key
from ..threads import in_thread

REASON_LABELS = {"bad_actor": "Bad actor", "noise": "Noise"}
# what the two mean, where somebody chooses
REASON_CHOICES = {"noise": "Noise: for good", "bad_actor": "Bad actor: until one is not blocked"}


async def hide_view(
    store,
    event_filter: EventFilter,
    index: HideIndex | None,
    scan: Scan | None,
    split: Split | None,
    segment: str,
    groups: list[EventGroup],
) -> dict[str, Any]:
    """What the event list shows of the hides: marks, the came-back rows and, on "Hidden", the hides."""
    view: dict[str, Any] = {
        "split": split,
        "came_back": split.came_back if split else {},
        "marks": marks(index, scan, split, groups) if segment == "all" else {},
        "row_hides": {},
        "other_group_hides": [],
        "source_hides": [],
        "reason_labels": REASON_LABELS,
        "reason_choices": REASON_CHOICES,
        "group_key_json": group_key_json,
        "ended_events": set(),
    }
    ended = [*index.expired_groups.values(), *index.expired_sources.values()] if index else []
    if ended and segment in ("open", "hidden"):
        view["ended_events"] = set(await in_thread(store.get_events, [h.expired_event_id for h in ended]))
    if segment != "hidden" or split is None or index is None:
        return view
    view["row_hides"] = {g.latest_id: hide for g, hide in split.hidden}
    listed = {group_key(g) for g, _hide in split.hidden}
    others = [h for h in index.groups.values() if h.key not in listed] + list(index.expired_groups.values())
    view["other_group_hides"] = sorted(others, key=lambda h: (h.created_at, h.id), reverse=True)
    sources = sorted(
        [*index.sources.values(), *index.expired_sources.values()], key=lambda h: (h.created_at, h.id), reverse=True
    )
    counts = await in_thread(store.count_by_source, event_filter, [h.source_ip for h in sources])
    view["source_hides"] = [(h, counts.get(h.source_ip, 0)) for h in sources]
    return view


def source_hide(index: HideIndex, source_ip: str) -> Hide | None:
    """The hide of this source address for the event page: the active one, else one that ended."""
    if not source_ip:
        return None
    return index.sources.get(source_ip) or index.expired_sources.get(source_ip)


def marks(index: HideIndex | None, scan: Scan | None, split: Split | None, groups: list[EventGroup]) -> dict[int, Hide]:
    """Latest id -> the hide, for the listed groups that "Hidden" has: the checked groups a hide
    covers (an exception beats it), and older groups with a group hide. Without a check (the
    policy cannot be read), every group with a group hide."""
    if index is None:
        return {}
    hidden = {group_key(g): hide for g, hide in split.hidden} if split else {}
    checked = set(scan.keys) if scan else set()
    found = {}
    for g in groups:
        key = group_key(g)
        hide = hidden.get(key) or (index.for_group(g) if key not in checked else None)
        if hide is not None:
            found[g.latest_id] = hide
    return found


def group_key_json(g: EventGroup) -> str:
    """The group's key as the hide form sends it."""
    return json.dumps(list(group_key(g)))
