"""Asks a site whether its service answers, if nobody has visited it for a while.

The question goes to nginx, as one of a visitor would, with the name of the site in it: never to the address that this
name has elsewhere, and never on to where an answer points. nginx is either the one of OAS_CONTROL_NGINX_ADDRESS, or
the one that brings the requests to this interface: it is known by the address they come from, which is the gateway of
the network if nginx runs in the network of the host.

It asks for "/", or for the check address of the site if somebody entered one: where nginx itself answers "/", for
example with a redirect, another path on the same site reaches its service.

The questions are no visits. A mark in the user agent that nobody else knows keeps them out of the counts, and the
address they come from out of the events. They teach the agent nothing: it learns only from senders with real answers
of at least three addresses of a site, and these ask for one, without any parameter."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import math
import re
import secrets
import ssl
from collections.abc import Awaitable, Callable, Collection, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx

from .config import Settings
from .db import Store
from .events import Event
from .site_health import NGINX_GONE, NO_ANSWER_IN_TIME, PREFIX, Answers, Hours, note_hour, stored
from .threads import in_thread

log = logging.getLogger(__name__)

AGENT = "OAS-WAF-Control site check"
QUIET = 15 * 60  # seconds without a visitor
AGAIN = 5 * 60  # seconds between two questions to the same site
TICK = 5.0  # seconds between two looks; each asks its share of the sites
START = 60.0  # seconds for the access logs to be read first
AWAY = 60.0  # seconds until nginx is tried again if it cannot be reached
RESTART = 30.0  # seconds that nginx may be away without a word
SITES_EVERY = 60.0  # seconds that the list of sites is kept
CONNECT, ANSWER = 4.0, 20.0  # seconds
PAGE = 16384  # bytes of a refusal that are looked at
# what is in the pages with which nginx and OAS WAF refuse a request. A service can be an nginx as well: then nothing
# is claimed either.
REFUSALS = (b"<center>nginx", b"<center>openresty", b"<dl><dt>Reference number</dt>", b"<dl><dt>Referenznummer</dt>")

# keys of the table "state"
_SWITCH, _MARK, _PEER, _FROM, _REACHED = "ask_sites", "ask_mark", "nginx_peer", "asked_from", "ask_reached"
KEPT = 4  # own addresses
START_PAGE = "/"
_CHECK = "check_path:"  # and the name of a site, in lower case
_PATHS = "asked_paths"  # the check addresses entered last: the log of the agent can still hold events about them
KEPT_PATHS = 200
_LAST = "asked_last:"  # what the last question to a site got, under the name that its answers have
PATH_MAX = 200  # characters
# one path in the form in which nginx and the agent have it too: nothing to decode, no parameter and no way back
_PATH = re.compile(r"(?!/?.*//)(?!.*/\.\.?(?:/|\Z))/[A-Za-z0-9._~!$&'()*+,;=:@/-]*")

# with these nginx refuses by itself, and a service can too: the page tells which of both it was
REFUSED = frozenset({400, 403, 408, 413, 414, 421, 429, 431})

REFUSED_NAME = 1  # instead of a status: nginx does not know the name of the site
CLOSED = 444  # nginx closed the connection without an answer


def wrong_path(text: str) -> str:
    """Why this is no check address, "" if it is one. None at all stands for the start page."""
    if not text or (len(text) <= PATH_MAX and _PATH.fullmatch(text)):
        return ""
    return (
        "Check address: only a path on this site, such as /health. It begins with one “/” and has no host name, no “?”, "
        "“#”, “%” or blank."
    )


def check_paths(store: Store) -> dict[str, str]:
    """Name of a site in lower case -> its check address, only for sites with one."""
    return {key.removeprefix(_CHECK): path for key, path in store.states(_CHECK).items() if path}


def path_of(paths: Mapping[str, str], names: Collection[str]) -> str:
    """The check address of the site with these names, "" for none."""
    return next((paths[name.lower()] for name in names if name.lower() in paths), "")


def keep_check_path(store: Store, names: Collection[str], path: str, kept: Collection[str] = ()) -> None:
    """`names`: all of one site, so that it stays if one of them goes. `kept`: what the answers of the site are kept
    under, if it is another name. The next question goes there soon, and what the last one got says nothing any more."""
    own = {name.lower() for name in names}
    is_path = bool(path) and path != START_PAGE
    with store.answers_lock:
        for name in own:
            if is_path or store.get_state(_CHECK + name):
                store.set_state(_CHECK + name, path if is_path else "")
        if is_path:
            others = [p for p in (store.get_state(_PATHS) or "").split() if p != path]
            store.set_state(_PATHS, " ".join([path, *others][:KEPT_PATHS]))
        for key, answers in stored(store).items():
            if key.lower() in own or key in kept:
                answers.asked = answers.refused = 0
                store.set_state(PREFIX + key, answers.dump())
                store.set_state(_LAST + key, "")


def forget_check_paths(store: Store, names: Collection[str]) -> None:
    """`names`: in lower case."""
    for prefix in (_CHECK, _LAST):
        for key, value in store.states(prefix).items():
            if value and key.removeprefix(prefix).lower() in names:
                store.set_state(key, "")


def asked_paths(store: Store) -> frozenset[str]:
    """Every path that Control asks for, or did a while ago."""
    return frozenset({START_PAGE, *(store.get_state(_PATHS) or "").split(), *check_paths(store).values()})


def known_mark(store: Store) -> str:
    """The user agent of the questions, "" before the first one."""
    mark = store.get_state(_MARK)
    return f"{AGENT} {mark}" if mark else ""


def is_question(line: str, mark: str) -> bool:
    """Whether a line of an access log is about one of the questions."""
    return bool(mark) and mark in line


def own_mark(store: Store) -> str:
    """The user agent of the questions. It ends with something that only this installation knows, so nobody can keep
    requests out of the counts with it."""
    if not known_mark(store):
        store.set_state(_MARK, secrets.token_hex(8))
    return known_mark(store)


def is_on(store: Store) -> bool:
    return store.get_state(_SWITCH) != "off"


def set_on(store: Store, on: bool) -> None:
    store.set_state(_SWITCH, "on" if on else "off")


def asked_from(store: Store) -> frozenset[str]:
    """The addresses that Control had when it asked."""
    return frozenset((store.get_state(_FROM) or "").split())


def is_own_question(e: Event, own: frozenset[str], paths: Collection[str]) -> bool:
    """Whether an event is about a question of Control: nothing else in its container asks nginx for these `paths`."""
    if e.source_ip not in own or (e.method, e.query) != ("GET", "") or e.path not in paths:
        return False
    return AGENT in e.raw or "httpRequestHeaders" not in e.raw


@dataclass(frozen=True)
class Door:
    """Where nginx is. `chosen`: by the settings, so it is there also after nginx was started again."""

    url: str
    chosen: bool


def door(settings: Settings, store: Store) -> Door | None:
    if settings.nginx_address:
        return Door(settings.nginx_address, True)
    peer = store.get_state(_PEER)
    if not peer:
        return None
    base = urlsplit(settings.base_url)
    host = f"[{peer}]" if ":" in peer else peer
    return Door(f"{base.scheme}://{host}" + (f":{base.port}" if base.port else ""), False)


def note_peer(settings: Settings, store: Store, peer: str) -> None:
    """A request to this interface came from here with the address of its visitor in a header."""
    try:
        address = ipaddress.ip_address(peer.partition("%")[0])
        trusted = [ipaddress.ip_network(entry, strict=False) for entry in settings.trusted_proxies]
    except ValueError:
        return
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.is_private and any(address in network for network in trusted) and store.get_state(_PEER) != str(address):
        store.set_state(_PEER, str(address))


@dataclass(frozen=True)
class Question:
    """What nginx is asked for a site."""

    name: str
    path: str = START_PAGE


@dataclass(frozen=True)
class Said:
    status: int
    by_nginx: bool = False


@dataclass(frozen=True)
class Last:
    """The last question to a site and what it got."""

    at: int
    said: Said


def last_questions(store: Store) -> dict[str, Last]:
    """By the names that the answers are kept under. A question of before 1.0.0-rc.8 is not in it."""
    found = {}
    for key, text in store.states(_LAST).items():
        try:
            at, status, by_nginx = map(int, text.split())
        except ValueError:
            continue
        found[key.removeprefix(_LAST)] = Last(at, Said(status, bool(by_nginx)))
    return found


def _is_ssl(exc: BaseException | None) -> bool:
    while exc is not None:
        if isinstance(exc, ssl.SSLError):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


class SiteAsker:
    """`sites`: what its answers are kept under -> the question about the site. It is called in a thread."""

    def __init__(
        self,
        settings: Settings,
        store: Store,
        sites: Callable[[], Mapping[str, Question]],
        *,
        now: Callable[[], datetime] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        pause: Callable[[float], Awaitable[Any]] = asyncio.sleep,
    ) -> None:
        self.settings, self.store = settings, store
        self.trouble = ""  # why it cannot ask, for the settings page
        self._sites, self._transport, self._pause = sites, transport, pause
        self._now = now or (lambda: datetime.now(UTC))
        self._known: Mapping[str, Question] = {}
        self._known_at = float("-inf")

    def look_again(self) -> None:
        """The list of sites is read again before the next question."""
        self._known_at = float("-inf")

    def _due(self) -> dict[str, Question]:
        """Those that nobody has asked for the longest time, so many that every site has its turn in five minutes."""
        now = self._now().timestamp()
        if now - self._known_at >= SITES_EVERY:
            self._known, self._known_at = self._sites(), now
        answers = stored(self.store)
        waiting = []
        for key, question in self._known.items():
            a = answers.get(key) or Answers()
            if now - a.visited >= QUIET and now - a.asked >= AGAIN:
                waiting.append((a.asked, key, question))
        share = math.ceil(len(self._known) * TICK / AGAIN)
        return {key: question for _asked, key, question in sorted(waiting, key=lambda w: w[:2])[:share]}

    async def _ask(self, client: httpx.AsyncClient, url: str, question: Question, agent: str) -> Said:
        name = question.name
        headers = {"Host": name, "User-Agent": agent, "Accept": "text/html,*/*;q=0.8", "Connection": "close"}
        try:
            async with (
                asyncio.timeout(ANSWER + CONNECT),
                client.stream("GET", url + question.path, headers=headers, extensions={"sni_hostname": name}) as r,
            ):
                await self._note_own_address(r)
                if r.status_code not in REFUSED:
                    return Said(r.status_code)
                page = b""
                async for chunk in r.aiter_bytes():
                    page += chunk
                    if len(page) >= PAGE:
                        break
                return Said(r.status_code, any(mark in page for mark in REFUSALS))
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            return Said(REFUSED_NAME, True) if _is_ssl(exc) else Said(NGINX_GONE)
        except (httpx.TimeoutException, TimeoutError):
            return Said(NO_ANSWER_IN_TIME)
        except httpx.HTTPError:  # nginx says 502 if the service does that
            return Said(CLOSED, True)

    async def _note_own_address(self, response: httpx.Response) -> None:
        stream = response.extensions.get("network_stream")
        found = stream.get_extra_info("client_addr") if stream is not None else None
        if not found:
            return
        own = (await in_thread(self.store.get_state, _FROM) or "").split()
        if found[0] not in own:
            await in_thread(self.store.set_state, _FROM, " ".join([found[0], *own][:KEPT]))

    def _note(self, key: str, said: Said) -> None:
        now = self._now()
        hours: Hours = {}
        with self.store.answers_lock:
            answers = Answers.load(self.store.get_state(PREFIX + key))
            answers.note_asked(now, said.status, said.by_nginx)
            if not said.by_nginx:
                note_hour(hours, answers, now, said.status)
            rows = {(hour, key): row for hour, row in hours.items()}
            last = f"{int(now.timestamp())} {said.status} {int(said.by_nginx)}"
            self.store.add_traffic({}, {PREFIX + key: answers.dump(), _LAST + key: last}, hours=rows)

    async def look(self) -> bool:
        """Ask the sites whose turn it is. False if nginx cannot be reached."""
        if not await in_thread(is_on, self.store):
            self.trouble = ""
            return True
        way = await in_thread(door, self.settings, self.store)
        if way is None:
            self.trouble = "It is not known where nginx is. Set OAS_CONTROL_NGINX_ADDRESS."
            return False
        due = await in_thread(self._due)
        if not due:
            return True
        agent = await in_thread(own_mark, self.store)
        async with httpx.AsyncClient(
            verify=False,
            trust_env=False,  # a proxy of the environment would lead elsewhere
            follow_redirects=False,
            timeout=httpx.Timeout(ANSWER, connect=CONNECT),
            transport=self._transport,
        ) as client:
            questions = list(due.items())
            found = await asyncio.gather(*(self._ask(client, way.url, q, agent) for _key, q in questions))
            if all(said.status == NGINX_GONE for said in found):
                if not way.chosen or await in_thread(self.store.get_state, _REACHED) != way.url:
                    self.trouble = f"nginx cannot be reached at {way.url}."
                    return False
                await self._pause(RESTART)
                found = await asyncio.gather(*(self._ask(client, way.url, q, agent) for _key, q in questions))
        is_gone = all(said.status == NGINX_GONE for said in found)
        if not is_gone and await in_thread(self.store.get_state, _REACHED) != way.url:
            await in_thread(self.store.set_state, _REACHED, way.url)
        self.trouble = f"nginx cannot be reached at {way.url}." if is_gone else ""
        for (key, _question), said in zip(questions, found, strict=True):
            await in_thread(self._note, key, said)
        return True

    async def run(self) -> None:
        await self._pause(START)
        while True:
            try:
                reached = await self.look()
            except Exception:  # keep the loop alive
                log.exception("asking the sites failed")
                reached = False
            await self._pause(TICK if reached else AWAY)
