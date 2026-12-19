"""What the event list shows of the hides: marks, the rows of groups that came back and the
"Hidden" tab's lists. The routes that change hides are in routes_hides."""

from __future__ import annotations

import json
from typing import Any

from ..db import EventFilter, EventGroup
from ..open_groups import HideIndex, Split, group_key
from ..threads import in_thread

REASON_LABELS = {"bad_actor": "Bad actor", "noise": "Noise"}


async def hide_view(
    store, event_filter: EventFilter, index: HideIndex | None, split: Split | None, segment: str
) -> dict[str, Any]:
    """What the event list shows of the hides: marks, the came-back rows and, on "Hidden", the hides."""
    view: dict[str, Any] = {
        "hide_index": index,
        "split": split,
        "came_back": split.came_back if split else {},
        "hidden_count": len(split.hidden) if split else 0,
        "hide_rows": [],
        "row_hides": {},
        "other_group_hides": [],
        "source_hides": [],
        "reason_labels": REASON_LABELS,
        "group_key_json": group_key_json,
    }
    if segment != "hidden" or split is None or index is None:
        return view
    view["hide_rows"] = split.hidden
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


def group_key_json(g: EventGroup) -> str:
    """The group's key as the hide form sends it."""
    return json.dumps(list(group_key(g)))
