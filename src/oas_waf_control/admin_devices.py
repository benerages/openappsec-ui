"""The admin list as devices. It is stored as addresses with labels; those with the same label are one device."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_network

from .access import normalize_network

Items = list[tuple[str, str]]  # address or network, label
_FROM_VARIABLE = re.compile(r"from [A-Z][A-Z_]*_ADMIN_ALLOW")  # see access.SEED_LABEL, also of earlier versions


class Changed(Exception):
    """The device is not as it was when the page was opened."""


@dataclass(frozen=True)
class Device:
    name: str  # "": none was given
    networks: tuple[str, ...]

    @property
    def four(self) -> list[str]:
        return [n for n in self.networks if ":" not in n]

    @property
    def six(self) -> list[str]:
        return [n for n in self.networks if ":" in n]

    @property
    def key(self) -> str:
        """For the address of its row on the page."""
        return key_of(self.networks[0])


def key_of(network: str) -> str:
    return "d-" + re.sub(r"[^0-9a-f]", "-", network)


def name_of(label: str) -> str:
    label = label.strip()
    return "" if _FROM_VARIABLE.fullmatch(label) else label


def devices(items: Items) -> list[Device]:
    """Those with a name, then each address without one by itself."""
    named: dict[str, list[str]] = {}
    for network, label in items:
        if name := name_of(label):
            named.setdefault(name, []).append(network)
    unnamed = [Device("", (network,)) for network, label in items if not name_of(label)]
    return [Device(name, tuple(networks)) for name, networks in named.items()] + unnamed


def own_device(found: Sequence[Device], ip: IPv4Address | IPv6Address) -> Device | None:
    """The one that a client at `ip` uses: of several that cover it, the one that says it most exactly."""
    covering = [
        (net.prefixlen, -i, device)
        for i, device in enumerate(found)
        for net in (ip_network(normalize_network(network)) for network in device.networks)
        if net.version == ip.version and ip in net
    ]
    return max(covering, key=lambda c: c[:2])[2] if covering else None


def entered(fields: Sequence[str]) -> list[str]:
    """The addresses in the fields, each with one or several. ValueError names the one that is none."""
    found: list[str] = []
    for text in (part for field in fields for part in re.split(r"[\s,;]+", field) if part):
        try:
            network = normalize_network(text)
        except ValueError:
            raise ValueError(text) from None
        if network not in found:
            found.append(network)
    return found


def _check(items: Items, was: Sequence[str]) -> None:
    """`was` has to be all of a device: an address that it got since must not stay behind unnoticed."""
    if not any(set(was) == set(device.networks) for device in devices(items)):
        raise Changed


def without(items: Items, was: Sequence[str]) -> Items:
    _check(items, was)
    return [(network, label) for network, label in items if network not in was]


def changed(items: Items, was: Sequence[str], networks: Sequence[str], name: str) -> Items:
    """The device with the addresses `was` gets other ones and another name, at its place in the list."""
    _check(items, was)
    first = next(i for i, (network, _label) in enumerate(items) if network in was)
    before = [entry for entry in items[:first] if entry[0] not in was]
    after = [entry for entry in items[first:] if entry[0] not in was]
    return [*before, *((network, name) for network in networks), *after]
