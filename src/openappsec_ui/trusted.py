"""Trusted addresses: what comes from them is still inspected and logged, but not blocked.

There is no list of its own. An entry is an Allow exception with nothing but a source address and, for a
site without a rule of its own, a host. So the policy file stays the only place that decides, and an
exception of that form written by hand is an entry too."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Collection, Iterable
from dataclasses import replace
from datetime import datetime

from .exception_builder import (
    any_spelling,
    exception_name,
    has_netmask,
    overlooked_fields,
    overlooked_values,
    regex_literal,
)
from .policy import DEFAULT_HOST, PolicyException, rules_left_out

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

ALL_SITES = ""
MAX_AT_ONCE = 50
# how large a network may be; wider ones are taken only inside the ranges for private use
MIN_PREFIX = {4: 16, 6: 32}
_MAPPED = ipaddress.IPv6Network("::ffff:0:0/96")
_PRIVATE = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10")
]


def _within(inner: Network, outer: Network) -> bool:
    if isinstance(inner, ipaddress.IPv4Network):
        return isinstance(outer, ipaddress.IPv4Network) and inner.subnet_of(outer)
    return isinstance(outer, ipaddress.IPv6Network) and inner.subnet_of(outer)


def read_network(text: str) -> Network:
    """An address or network as entered. Raises ValueError for anything else and for a network so large
    that trusting it would switch off the protection for much of the internet."""
    text = text.strip()
    if not text:
        raise ValueError("Enter an address or a network.")
    try:
        if "%" in text:  # fe80::1%eth0: the zone means something on one machine only
            raise ValueError(text)
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise ValueError(f"not an IP address or network: {text}") from None
    size = network
    if _within(_MAPPED, network):
        size = ipaddress.ip_network("0.0.0.0/0")  # it holds every IPv4 client in the form explained below
    elif isinstance(network, ipaddress.IPv6Network) and network.prefixlen >= 96:
        if mapped := network.network_address.ipv4_mapped:
            # as large as the IPv4 network in it, but written as entered: a server with one socket for both
            # sees its IPv4 clients this way, and the agent does not take the two forms for the same
            size = ipaddress.ip_network((mapped, network.prefixlen - 96))
    if size.prefixlen < MIN_PREFIX[size.version] and not any(_within(size, p) for p in _PRIVATE):
        raise ValueError(
            f"{network} is too large to trust: at least /{MIN_PREFIX[4]} for IPv4 and /{MIN_PREFIX[6]} for IPv6, "
            "unless it is a private network"
        )
    return network


def read_networks(text: str) -> list[Network]:
    """The addresses and networks as entered, one per line or separated by commas or spaces. One that
    another of them contains is left out. Raises ValueError as read_network does, and for too many."""
    found = list(dict.fromkeys(read_network(part) for part in re.split(r"[\s,;]+", text) if part))
    if not found:
        raise ValueError("Enter an address or a network.")
    if len(found) > MAX_AT_ONCE:
        raise ValueError(f"{len(found)} addresses are too many at once; enter at most {MAX_AT_ONCE}")
    return [n for n in found if not any(n != other and _within(n, other) for other in found)]


def written(network: Network) -> str:
    """The network as the policy holds it: one address without a prefix length."""
    return str(network.network_address if network.prefixlen == network.max_prefixlen else network)


def is_trusted(exc: PolicyException) -> bool:
    """Whether the exception is an entry of the list: in force, nothing but addresses and hosts, and read
    by the agent as it is written."""
    values = [value for found in exc.conditions.values() for value in found]
    return (
        exc.action == "accept"
        and all(exc.conditions.values())
        and all(value.strip() for value in values)
        and not any(has_netmask(value) for value in exc.conditions.get("sourceIp", []))  # the agent cannot read it
        and bool(exc.hosts)
        and bool(exc.conditions.get("sourceIp"))
        and set(exc.conditions) <= {"sourceIp", "hostName"}
        and not overlooked_fields(exc)
        and not overlooked_values(exc)
    )


def _host_pattern(site: str) -> str:
    return any_spelling("^" + regex_literal(site) + "$")


def _own_rule(site: str, rule_names: Iterable[str]) -> str | None:
    wanted = site.strip().lower().rstrip(".")
    return next((n for n in rule_names if n != DEFAULT_HOST and n.strip().lower().rstrip(".") == wanted), None)


def build_trusted(
    network: Network, site: str, comment: str, rule_names: Collection[str], now: datetime, taken: Collection[str] = ()
) -> PolicyException:
    """The entry for one address or network. A site's own rule takes it if there is one; a site without
    one gets an exception on the default rule, limited to its name."""
    address = written(network)
    conditions = {"sourceIp": [address]}
    host = DEFAULT_HOST
    if site != ALL_SITES:
        if own := _own_rule(site, rule_names):
            host = own
        else:
            conditions = {"hostName": [_host_pattern(site)], **conditions}
    return PolicyException(
        name=exception_name(f"trusted {address}", now, taken),
        action="accept",
        comment=" ".join(comment.split()) or "Trusted address",
        conditions=conditions,
        hosts=[host],
    )


def covered_by(new: PolicyException, existing: Collection[PolicyException]) -> PolicyException | None:
    """The entry that already trusts everything the new one would. `existing`: all exceptions of the policy."""
    left_out = rules_left_out(existing)
    if DEFAULT_HOST in new.hosts:  # the rules it would be attached to as well
        wanted = set(rules_left_out([*existing, replace(new, name="")]).get("", []))
    else:
        wanted = set(new.hosts)
    network = ipaddress.ip_network(new.conditions["sourceIp"][0])
    for exc in existing:
        if not is_trusted(exc):
            continue
        hosts = exc.conditions.get("hostName")
        if DEFAULT_HOST in exc.hosts:
            if wanted & set(left_out.get(exc.name, [])):
                continue
        elif not set(new.hosts) <= set(exc.hosts):
            continue
        if hosts and not set(new.conditions.get("hostName", [""])) <= set(hosts):
            continue
        for value in exc.conditions["sourceIp"]:
            try:
                if _within(network, ipaddress.ip_network(value.strip(), strict=False)):
                    return exc
            except ValueError:  # written by hand; the agent decides what it makes of it
                continue
    return None
