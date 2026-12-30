"""What may be entered as a target, and which addresses are never contacted.

Admins enter targets, and OAS WAF Control shares networks with programs that trust whoever reaches them: the agent, the
proxy of the Docker API, CrowdSec, the learning service. So each connection is checked, after the name was resolved and
for the very address that is used then:

- never the API of Docker on any host, by its usual ports;
- never this machine itself, addresses of one link, and what is no address of a single host;
- never a network that Control is in, unless OAS_CONTROL_NOTIFY_ALLOW names it;
- never the services that Control is set up to use, also if their network is allowed;
- for a webhook, which each user enters alone, also no other private address, unless OAS_CONTROL_NOTIFY_ALLOW names it.

The servers in the settings (ntfy, mail, sign of life) may have any other address, also a private one: many run ntfy in
their own network."""

from __future__ import annotations

import copy
import ipaddress
import re
import socket
import struct
from collections.abc import Callable, Iterable
from urllib.parse import urlsplit

from ..config import Settings
from ..trusted import PRIVATE

MAX_URL = 1000
DOCKER_API = (2375, 2376)  # whoever reaches it owns the host
_TOPIC = re.compile(r"[-_A-Za-z0-9]{1,64}")
_HOST = re.compile(r"(?!-)[A-Za-z0-9_-]{1,63}(?:\.(?!-)[A-Za-z0-9_-]{1,63})*\.?")
_MAIL = re.compile(r"(?!-)[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@([A-Za-z0-9.-]{1,253})")
_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
_THIS_NET = ipaddress.IPv4Network("0.0.0.0/8")

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class Failed(Exception):
    """A message that did not go out; the text is for the user and holds nothing that a server said but a number."""


class Refused(Failed):
    """A target that is not taken, or that is never contacted."""


def read_topic(text: str) -> str:
    text = text.strip()
    if not _TOPIC.fullmatch(text):
        raise Refused("A topic of ntfy has 1 to 64 letters, digits, hyphens or underscores.")
    return text


def read_mail(text: str) -> str:
    text = text.strip()
    found = _MAIL.fullmatch(text)
    if not found or not _HOST.fullmatch(found[1]):
        raise Refused("Enter one mail address, such as name@example.com.")
    return text


def read_host(text: str) -> str:
    text = text.strip()
    try:
        return str(ipaddress.ip_address(text.strip("[]")))
    except ValueError:
        if not _HOST.fullmatch(text) or len(text) > 253:
            raise Refused("Enter the name or the address of the server, without http:// and without a path.") from None
    return text


def read_port(text: str) -> int:
    if not re.fullmatch("[0-9]{1,5}", text.strip()) or not 0 < int(text) < 65536:
        raise Refused("A port is a number from 1 to 65535.")
    return int(text)


def split_url(url: str) -> tuple[bool, str, int, str]:
    """Whether it is https, the host, the port and the rest."""
    parts = urlsplit(url)
    secure = parts.scheme == "https"
    rest = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return secure, parts.hostname or "", parts.port or (443 if secure else 80), rest


def read_url(text: str) -> str:
    text = text.strip()
    problem = Refused("Enter a web address that begins with https:// or http://, without a user name or a password.")
    if not text.isascii() or not text.isprintable() or " " in text or "\\" in text or len(text) > MAX_URL:
        raise problem
    try:
        parts = urlsplit(text)
        has_port = parts.port != 0
    except ValueError:
        raise problem from None
    if parts.scheme not in ("http", "https") or "@" in parts.netloc or not parts.hostname or not has_port:
        raise problem
    try:
        read_host(parts.hostname)
    except Refused:
        raise problem from None
    return text


def host_of(url: str) -> str:
    """What a page may show of an address whose rest is a secret."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.hostname}" + (f":{parts.port}" if parts.port else "") if url else ""


def _lines(path: str) -> list[list[str]]:
    try:
        with open(path, encoding="ascii") as fh:
            return [line.split() for line in fh]
    except (OSError, UnicodeDecodeError):
        return []


def near_networks() -> list[str]:
    """The networks that this machine or container is in itself, from what the kernel says."""
    found = []
    for line in _lines("/proc/net/route")[1:]:
        if len(line) >= 8 and line[2] == "00000000" and line[1] != "00000000":
            address, mask = (socket.inet_ntoa(struct.pack("=L", int(line[i], 16))) for i in (1, 7))
            found.append(f"{address}/{mask}")
    for line in _lines("/proc/net/if_inet6"):
        address = ":".join(line[0][i : i + 4] for i in range(0, 32, 4))
        found.append(f"{address}/{int(line[2], 16)}")
    return found


def own_addresses() -> list[str]:
    """The addresses of this machine or container."""
    found, last = [], ""
    for line in _lines("/proc/net/fib_trie"):
        if line[:1] == ["|--"]:
            last = line[1]
        elif line[-2:] == ["host", "LOCAL"]:
            found.append(last)
    return found + [str(ipaddress.ip_interface(n).ip) for n in near_networks() if ":" in n]


def has_way_out() -> bool:
    """Whether there is a route to anywhere but the networks beside us. Where the kernel does not say, we do not know
    better."""
    four, six = _lines("/proc/net/route"), _lines("/proc/net/ipv6_route")
    if not four and not six:
        return True
    return any(line[1] == line[7] == "00000000" for line in four[1:] if len(line) >= 8) or any(
        set(line[0]) == {"0"} and line[1] == "00" and line[-1] != "lo" for line in six if len(line) >= 10
    )


def resolve_name(host: str) -> list[str]:
    try:
        found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    return list(dict.fromkeys(str(item[4][0]) for item in found))


def _plain(text: str) -> IPAddress:
    """The address that is meant: also the IPv4 one inside an IPv6 one."""
    address = ipaddress.ip_address(text.partition("%")[0])
    if isinstance(address, ipaddress.IPv6Address):
        inner = address.ipv4_mapped or address.sixtofour
        if address in _NAT64:
            inner = ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
        return inner or address
    return address


def _is_of_one_machine(address: IPAddress) -> bool:
    """Not this machine, and not something else than a single one."""
    return not (
        address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
        or (address.version == 4 and address in _THIS_NET)
    )


def _is_private(address: IPAddress) -> bool:
    return any(address.version == network.version and address in network for network in PRIVATE)


def _is_in(address: IPAddress, networks: Iterable[str]) -> bool:
    found = (ipaddress.ip_network(network, strict=False) for network in networks)
    return any(address.version == network.version and address in network for network in found)


class Guard:
    def __init__(
        self,
        settings: Settings,
        near: Callable[[], list[str]] = near_networks,
        resolve: Callable[[str], list[str]] = resolve_name,
        own: Callable[[], list[str]] = own_addresses,
    ) -> None:
        self._allow = settings.notify_allow
        self.private = True
        self._near, self._resolve, self._own = near, resolve, own
        self._services: list[tuple[str, int]] = [(settings.agent_container, 0)]
        for url in (settings.docker_host, settings.tuning_url, settings.crowdsec_lapi_url):
            try:
                parts = urlsplit(url)
                if parts.hostname:
                    self._services.append((parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)))
            except ValueError:  # what uses it says so
                continue

    def for_webhooks(self) -> Guard:
        """The same, but private addresses only where they are allowed by name."""
        other = copy.copy(self)
        other.private = False
        return other

    def _addresses_of(self, host: str) -> list[tuple[str, IPAddress]]:
        host = host.strip("[]")
        try:
            return [(host, _plain(host))]
        except ValueError:
            return [(text, _plain(text)) for text in self._resolve(host)]

    def addresses(self, host: str, port: int) -> list[str]:
        """Where a connection to this host may go. Raises Refused if nowhere, Failed if nobody knows the name."""
        found = self._addresses_of(host)
        if not found:
            raise Failed("The name of the server is not known here.")
        near, own = self._near(), {_plain(text) for text in self._own()}

        def services(there: int | None) -> set[IPAddress]:
            """The addresses of the services, or of those with this port. Asked only when it matters: the name of one
            that does not run is looked for outside, which takes its time."""
            names = {name for name, p in self._services if there in (None, p)}
            return {address for name in names for _text, address in self._addresses_of(name)}

        def may(address: IPAddress) -> bool:
            if not _is_of_one_machine(address) or address in own or port in DOCKER_API:
                return False
            if not _is_in(address, near):
                if not self.private and _is_private(address) and not _is_in(address, self._allow):
                    return False
                return address not in services(port)
            return _is_in(address, self._allow) and address not in services(None)

        allowed = [text for text, address in found if may(address)]
        if not allowed:
            if not self.private and any(_is_private(a) and not _is_in(a, near) for _text, a in found):
                raise Refused(
                    "A webhook does not go to a private address, unless OAS_CONTROL_NOTIFY_ALLOW names its network. "
                    "The README explains it."
                )
            raise Refused(
                "This address is not contacted: it is OAS WAF Control itself, beside it, or a port of Docker. "
                "The README says how to allow a network."
            )
        return allowed
