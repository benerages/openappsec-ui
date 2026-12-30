"""What was told to the agent to forget, how far that is, and whether it can, see ../learning_orders.py."""

from __future__ import annotations

import logging
import os
from collections import Counter
from collections.abc import Collection
from dataclasses import dataclass, field, replace
from datetime import timedelta
from urllib.parse import urlencode

from fastapi import Request

from .. import learned
from ..app_state import state
from ..config import Settings
from ..db import Store
from ..learning_orders import (
    DONE,
    LATE,
    NAME,
    REFUSED,
    WAITS,
    OrdersFile,
    OrdersNotWritten,
    OrdersTooEarly,
    OrdersUnreadable,
    how_far,
)
from ..policy import DEFAULT_HOST, HostRule, RulePlace, asset_of
from . import learning_texts as t
from .common import effects, policy_file, policy_of
from .learning_view import Clock, clock, field_label, label, model, place_label
from .unused_rules import is_pattern

log = logging.getLogger(__name__)

SHOWN = 5  # orders that are done
UNFINISHED_FIRST = (WAITS, LATE, REFUSED, DONE)


def orders_file(settings: Settings) -> OrdersFile:
    return OrdersFile(os.path.join(os.path.dirname(settings.policy_path), NAME))


def give(request: Request, assets: Collection[str], keys: Collection[str] = ()) -> None:
    """Tell the agent to forget these, or only these fields. Raises OrdersUnreadable or OrdersNotWritten."""
    file, done = orders_file(state(request).settings), learned.all_done(state(request).store, assets)
    if not keys:
        file.begin(assets, done=done)
    for asset in assets if keys else ():
        file.forget(asset, keys, done=done)


def failed(request: Request, exc: Exception) -> str:
    if isinstance(exc, OrdersTooEarly):
        return t.too_early(clock(request).moment(exc.possible_at.isoformat()))
    path = orders_file(state(request).settings).path
    return (t.unreadable if isinstance(exc, OrdersUnreadable) else t.not_written)(path, str(exc))


def site_url(asset: str) -> str:
    return "/learning/site?" + urlencode({"host": asset})


def cannot(request: Request) -> str:
    """Why the agent cannot forget, or ""."""
    used = model(request)
    if used is not None and used.is_older:
        return t.CANNOT_OLDER
    if state(request).tuning.configured:
        return t.CANNOT_SERVICE
    told = learned.sites(state(request).store)
    try:
        there = {asset_of(rule.host) for rule in policy_file(request).read().rules}
    except Exception:  # noqa: BLE001 - other pages say that the policy cannot be read
        there = set(told)
    # The agent says it in each line. About a site that is gone or off there may be no more of them, so the last counts.
    last = max((site for asset, site in told.items() if asset in there), key=lambda site: site.at, default=None)
    if last is None:
        return t.CANNOT_TELL
    if last.refuses:
        return t.CANNOT_SERVICE
    return "" if last.takes_orders else t.CANNOT_OLDER


def is_shared(asset: str) -> bool:
    """Whether several sites learn under it."""
    name = RulePlace.of(asset).name
    return asset == DEFAULT_HOST or is_pattern(name)


def shared(asset: str) -> str:
    return t.shared(label(asset), asset == DEFAULT_HOST) if is_shared(asset) else ""


def meanwhile(request: Request, rule: str) -> str:
    """What happens until it has learned again."""
    try:
        does = effects(request, [one for one in policy_file(request).read().rules if one.host == rule]).get(rule)
    except Exception:  # noqa: BLE001 - other pages say that the policy cannot be read
        does = None
    return t.LONGER_WATCHED if does is not None and does.attacks == "detect" else t.LONGER


@dataclass(frozen=True)
class Order:
    asset: str
    keys: frozenset[str]  # of a field, "" for the whole site
    said: str
    how: str  # see how_far()
    time: str


@dataclass
class Orders:
    assets: list[str]
    items: list[Order] = field(default_factory=list)
    error: str = ""
    path: str = ""

    @property
    def unfinished(self) -> list[Order]:
        return [one for one in self.items if one.how != DONE]

    @property
    def is_open(self) -> bool:
        return any(one.how in (WAITS, LATE) for one in self.items)

    @property
    def is_waiting(self) -> bool:
        return any(one.how == WAITS for one in self.items)

    def waiting_for(self, keys: Collection[str] = ("",)) -> bool:
        """Whether something was asked for a moment ago; the whole site if nothing is said."""
        return any(one.how == WAITS and one.keys & set(keys) for one in self.items)

    def done(self, fields: bool) -> list[str]:
        """The last ones that were done, the newest first."""
        return [one.said for one in self.items if one.how == DONE and ("" not in one.keys) == fields][:SHOWN]

    @property
    def url(self) -> str:
        return "/learning/site/orders?" + urlencode([("host", asset) for asset in self.assets])


def orders(request: Request, assets: Collection[str], at: Clock) -> Orders:
    """What was asked for these, the newest first."""
    store, file = state(request).store, orders_file(state(request).settings)
    found = Orders(sorted(assets), path=file.path)
    try:
        given = file.read()
    except OrdersUnreadable as exc:
        found.error = failed(request, exc)
        return found
    sites = learned.sites(store, at.now) if given else {}
    items: dict[tuple[str, ...], Order] = {}  # a field can have several keys, that is still one order
    for asset in found.assets:
        if asset not in given:
            continue
        told, site = learned.done(store, asset), sites.get(asset)
        # as long as its newest line says that it does none, that is so for each, whatever the clocks say
        refuses = site is not None and site.refuses
        known = learned.keys(store, asset)
        fields = {key: one for one, keys in known.items() for key in keys}
        same = Counter(field_label(*one) for one in known)
        for key, time in [*([("", given[asset].begin)] if given[asset].begin else []), *given[asset].fields.items()]:
            until, done_at = (told.fields.get(key) if key else told.begin) or ("", "")
            how = how_far(time, until, max(told.refused_at, time) if refuses else told.refused_at, at.now)
            what = field_label(*fields[key]) if key in fields else t.A_FIELD if key else ""
            if key in fields and same[what] > 1:
                what = f"{what} ({place_label(fields[key][0])})"
            said = (
                t.was_done(what, at.moment(time), at.moment(done_at))
                if how == DONE
                else t.order_of(label(asset), what, at.moment(time))
            )
            one = Order(asset, frozenset([key]), said, how, time)
            place = (asset, *fields.get(key, (key,)))
            if (other := items.get(place)) is not None:  # done once all of it is
                first = min(other, one, key=lambda order: UNFINISHED_FIRST.index(order.how))
                one = replace(first, keys=other.keys | one.keys, time=max(other.time, one.time))
            items[place] = one
    found.items = sorted(items.values(), key=lambda one: one.time, reverse=True)
    return found


def site_removed(request: Request, rules: Collection[HostRule]) -> str:
    """Whatever is added under these names later begins anew. The reason if that could not be written."""
    try:
        rest = {asset_of(rule.host) for rule in policy_file(request).read().rules}
        if gone := sorted({asset_of(rule.host) for rule in rules} - rest):
            give(request, gone)
    except (OrdersUnreadable, OrdersNotWritten) as exc:
        return failed(request, exc)
    except Exception as exc:  # the site is gone all the same
        log.exception("could not note that a removed site begins again")
        return str(exc)
    return ""


def tidy(store: Store, settings: Settings, days: int) -> int:
    """Drop old orders that are done or whose site is gone."""
    file = orders_file(settings)
    if not os.path.lexists(file.path):
        return 0
    try:
        assets = {asset_of(rule.host) for rule in policy_of(settings).read().rules}
    except Exception as exc:  # noqa: BLE001 - then nobody knows which sites there are
        log.debug("the policy could not be read: %s", exc)
        return 0

    def is_done(asset: str, key: str, given: str) -> bool:
        told = learned.done(store, asset)
        return max(told.begin[0] if told.begin else "", told.fields.get(key, ("",))[0] if key else "") >= given

    return file.tidy(is_done, lambda asset: asset in assets, timedelta(days=days))
