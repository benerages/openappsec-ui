"""Whether nginx would still find the containers of the apps if it started now.

nginx looks for the names in its files when it starts, and does not start if it cannot find one, so no site is there
then. Once it runs it goes on without them, and nobody notices that a container was removed or renamed.

Docker answers for the names of containers only in a network that nginx is in too, and only while they run. A name can
also come from somewhere else that cannot be seen from here, such as the name server of the network. So nothing is said
about a name that was never seen as one of a container, nor if anything about nginx itself is not known."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import httpx

from .agent_status import parse_docker_time
from .asked_sites import PASSES, servers_of
from .config import Settings
from .db import Store
from .ingest import docker_base_url
from .nginx_syntax import ParseError, Statement, parse
from .site_asker import door
from .site_text import expanded
from .threads import in_thread

log = logging.getLogger(__name__)

EVERY = 60.0  # seconds between two looks
TIMEOUT = 5.0
LASTS = timedelta(minutes=5)  # shorter ones are restarts and updates
STEADY = timedelta(minutes=2)  # an nginx that has run for so long has found all names
NEVER = datetime.max.replace(tzinfo=UTC)  # for a name that nginx has from elsewhere
STATE = "container_names"  # of the table "state": name -> when a container had it last, as JSON

FOUND = frozenset({"running", "paused"})  # Docker answers for these names
STOPPED = frozenset({"exited", "created", "dead"})
NO_NAMES = frozenset({"host", "bridge", "none"})  # networks in which Docker answers for no name
OWN_FILES = frozenset({"/etc/hosts", "/etc/resolv.conf", "/etc/nsswitch.conf"})  # they can say anything

_ADDRESS = re.compile(r"(?:[a-z]+://)?([a-z0-9][a-z0-9_.-]*)(?::[0-9]+)?(?:/.*)?", re.DOTALL)


# --- the files of nginx -----------------------------------------------------------------------------------


def _host(address: str) -> str:
    """Also the name of a group; "" for a socket, an IPv6 address and one with a variable, which nginx looks for later."""
    found = _ADDRESS.fullmatch(address.lower()) if "$" not in address else None
    return found[1] if found else ""


def _hosts(statements: Iterable[Statement], groups: Mapping[str, Collection[str]]) -> Iterable[str]:
    for s in statements:
        if s.values[0] in PASSES and len(s.values) == 2:
            host = _host(s.values[1])
            yield from groups.get(host, (host,))
        yield from _hosts(s.children, groups)


def _groups(texts: Iterable[str], settings: Settings) -> dict[str, set[str]]:
    """The upstream blocks: name -> the hosts of its servers that nginx has to find when it starts."""
    found: dict[str, set[str]] = {}
    for text in texts:
        try:
            blocks = [s for s in expanded(parse(text), settings) if s.values[0] == "upstream" and len(s.values) == 2]
        except ParseError:
            continue
        for block in blocks:
            servers = [s.values for s in block.children if s.values[0] == "server" and "resolve" not in s.values]
            found[block.values[1].lower()] = {_host(values[1]) for values in servers if len(values) > 1}
    return found


def app_names(texts: Collection[str], settings: Settings) -> dict[str, set[str]]:
    """Name of a site in lower case -> the names behind it that can be those of containers. One with a dot is none."""
    groups, found = _groups(texts, settings), {}
    for site, servers in servers_of(texts, settings).items():
        hosts = {host for server in servers for host in _hosts(server, groups)}
        if names := {host for host in hosts if host not in ("", "localhost") and "." not in host}:
            found[site] = names
    return found


# --- the containers ---------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Gone:
    name: str
    is_stopped: bool  # else there is no container with this name where nginx looks for it
    since: datetime | None
    nginx_runs: bool = True


@dataclass
class _Container:
    id: str
    names: set[str]  # in lower case
    state: str
    networks: frozenset[str]
    addresses: set[str]


def _listed(item: dict[str, Any]) -> _Container:
    labels, networks = item.get("Labels") or {}, (item.get("NetworkSettings") or {}).get("Networks") or {}
    names = {name.lstrip("/") for name in item.get("Names") or []}
    if labels.get("com.docker.compose.oneoff", "").lower() != "true":
        names.add(labels.get("com.docker.compose.service", ""))
    return _Container(
        item["Id"],
        {name.lower() for name in names if name},
        item["State"],
        # in a swarm the containers of a name can be on other hosts
        frozenset() if "com.docker.swarm.service.name" in labels else frozenset(networks) - NO_NAMES,
        {address for n in networks.values() for address in (n.get("IPAddress"), n.get("GlobalIPv6Address")) if address},
    )


def _aliases(data: dict[str, Any], shared: Collection[str]) -> set[str]:
    """Those in the networks `shared`: Docker answers for an alias in no other one."""
    networks = (data.get("NetworkSettings") or {}).get("Networks") or {}
    found = [n for name, n in networks.items() if name in shared]
    return {name.lower() for n in found for key in ("Aliases", "DNSNames") for name in n.get(key) or []}


def _names_of_its_own(nginx: dict[str, Any]) -> set[str]:
    """What nginx finds in the hosts file that Docker writes for it."""
    host = nginx.get("HostConfig") or {}
    links = list(host.get("Links") or [])
    for network in ((nginx.get("NetworkSettings") or {}).get("Networks") or {}).values():
        links += network.get("Links") or []
    names = [re.split("[:=]", entry)[0] for entry in host.get("ExtraHosts") or []]
    return {name.lower() for name in [*names, *(re.split("[:/]", link)[-1] for link in links)]}


class ContainerWatch:
    """Looks once a minute, so that no page has to ask Docker."""

    def __init__(
        self,
        settings: Settings,
        store: Store,
        sites: Callable[[], Mapping[str, Collection[str]]],
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        """`sites`: the names behind each site, see app_names()."""
        self.transport = transport
        self.gone: Mapping[str, Gone] = {}  # by the name of the container; empty as well if nothing is known
        self._settings, self._store, self._sites = settings, store, sites
        self._first: dict[str, datetime] = {}  # since when a name has not been found
        self._aliases: dict[tuple[str, frozenset[str], frozenset[str]], set[str]] = {}

    async def run(self) -> None:
        while True:
            try:
                await self.look()
            except Exception:  # keep the loop alive
                log.exception("looking for the containers of the apps failed")
            await asyncio.sleep(EVERY)

    async def look(self, now: datetime | None = None) -> None:
        found: list[Gone] = []
        try:
            base = docker_base_url(self._settings.docker_host)
            async with httpx.AsyncClient(base_url=base, transport=self.transport, timeout=TIMEOUT) as client:
                found = await self._look(client, now or datetime.now(UTC))
        except (httpx.HTTPError, httpx.InvalidURL, ValueError, TypeError, KeyError, AttributeError) as exc:
            log.debug("the containers of the apps are not known: %r", exc)
        finally:
            self.gone = {gone.name: gone for gone in found}

    async def _look(self, client: httpx.AsyncClient, now: datetime) -> list[Gone]:
        wanted = {name for names in (await in_thread(self._sites)).values() for name in names}
        self._first = {name: at for name, at in self._first.items() if name in wanted}
        way = await in_thread(door, self._settings, self._store)
        if not wanted or way is None:
            return []
        everything = [_listed(item) for item in await self._get(client, "/containers/json", all="1")]
        host = urlsplit(way.url).hostname or ""
        possible = [c for c in everything if host in c.names or host in c.addresses]
        if len(possible) != 1:
            return []
        nginx = possible[0]
        wanted -= nginx.names
        near = [c for c in everything if c.networks & nginx.networks]
        if wanted - {name for c in near if c.state in FOUND for name in c.names}:
            await self._add_aliases(client, near, nginx.networks)

        seen = {n: at for n, at in (await in_thread(self._seen)).items() if n in wanted}
        found = []
        for name in wanted if nginx.networks else ():
            there = [c for c in near if name in c.names]
            if any(c.state in FOUND for c in there):
                seen[name] = now
            elif all(c.state in STOPPED for c in there) and (there or name in seen):
                self._aliases = {}  # another container can have got the name: the next look asks again
                if now - self._first.setdefault(name, now) >= LASTS:
                    since = await self._ended(client, there) if there else seen[name]
                    found.append(Gone(name, bool(there), since, nginx.state in FOUND))
                continue
            self._first.pop(name, None)
        if found:
            data = await self._get(client, f"/containers/{nginx.id}/json")
            if not OWN_FILES.isdisjoint(mount.get("Destination") for mount in data.get("Mounts") or []):
                found = []
            started = parse_docker_time(data["State"].get("StartedAt") or "")
            is_steady = data["State"].get("Running") and started is not None and now - started >= STEADY
            own = _names_of_its_own(data)
            for gone in list(found):
                after = is_steady and started is not None and gone.since is not None and started > gone.since
                if gone.name in own or after:  # nginx knows the name from somewhere else
                    found.remove(gone)
                    seen.pop(gone.name, None)
                if after:  # also when nginx starts again, until a container has the name
                    self._first[gone.name] = NEVER
        await in_thread(self._store.set_state, STATE, json.dumps({n: at.isoformat() for n, at in seen.items()}))
        return found

    def _seen(self) -> dict[str, datetime]:
        try:
            return {n: datetime.fromisoformat(at) for n, at in json.loads(self._store.get_state(STATE) or "{}").items()}
        except (ValueError, TypeError, AttributeError):
            return {}

    async def _add_aliases(
        self, client: httpx.AsyncClient, containers: Iterable[_Container], of_nginx: frozenset[str]
    ) -> None:
        """The list does not have them. Each container is asked once, and again if its name or the networks that it
        shares with nginx change, or a name is not found."""
        kept = {}
        for c in containers:
            shared = c.networks & of_nginx
            key = (c.id, frozenset(c.names), shared)
            if key not in self._aliases:
                self._aliases[key] = _aliases(await self._get(client, f"/containers/{c.id}/json"), shared)
            kept[key] = self._aliases[key]
            c.names |= kept[key]
        self._aliases = kept

    async def _ended(self, client: httpx.AsyncClient, containers: Iterable[_Container]) -> datetime | None:
        """When the last of them stopped, or was made if it never ran."""
        ends = []
        for c in containers:
            data = await self._get(client, f"/containers/{c.id}/json")
            ended = parse_docker_time(data["State"].get("FinishedAt") or "")
            ends.append(ended or parse_docker_time(data.get("Created") or ""))
        return max((at for at in ends if at is not None), default=None)

    async def _get(self, client: httpx.AsyncClient, path: str, **params: str) -> Any:
        answer = await client.get(path, params=params)
        answer.raise_for_status()
        return answer.json()
