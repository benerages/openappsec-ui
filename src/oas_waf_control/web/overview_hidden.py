"""Which sites the overview leaves out, such as internal ones and those that hardly anybody visits. One choice for all
users. It is about this page only: the sites stay protected, their events count, and an outage is still a notification."""

from __future__ import annotations

import json
from collections.abc import Collection

from ..db import Store

KEY = "overview_hidden"  # in the table "state": the names in lower case


def hidden_sites(store: Store) -> frozenset[str]:
    try:
        names = json.loads(store.get_state(KEY) or "[]")
    except ValueError:
        return frozenset()
    return frozenset(name for name in names if isinstance(name, str)) if isinstance(names, list) else frozenset()


def hide(store: Store, names: Collection[str]) -> None:
    store.set_state(KEY, json.dumps(sorted({name.lower() for name in names})))


def show_again(store: Store, names: Collection[str]) -> None:
    """For sites that were removed: one with the same name later is a new one."""
    hidden = hidden_sites(store)
    if not hidden.isdisjoint(names):
        hide(store, hidden.difference(names))
