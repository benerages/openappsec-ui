"""Trusted addresses: what comes from them is let through and logged, and not examined.

There is no list of its own. An entry is an Allow exception with nothing but a source address and, for a
site without a rule of its own, a host. So the policy file stays the only place that decides, and an
exception of that form written by hand is an entry too."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Collection, Iterable
from dataclasses import replace
from datetime import datetime

from .exception_builder import every_spelling, exception_name, has_netmask
from .exception_limits import END, end_of, has_ended
from .policy import DEFAULT_HOST, PolicyException, rules_left_out

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
_MAPPED = ipaddress.IPv6Network("::ffff:0:0/96")

ALL_SITES = ""
MAX_AT_ONCE = 50
# how large a network may be; wider ones are taken only inside the ranges for private use
MIN_PREFIX = {4: 16, 6: 32}
PRIVATE = [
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
        raise ValueError(f"{text} is not an address or network") from None
    if isinstance(network, ipaddress.IPv6Network) and network.prefixlen >= 96:
        if mapped := network.network_address.ipv4_mapped:  # the agent takes both forms for the same address
            network = ipaddress.ip_network((mapped, network.prefixlen - 96))
    holds_ipv4 = _within(_MAPPED, network)  # every IPv4 address in the form of IPv6
    if holds_ipv4 or network.prefixlen < MIN_PREFIX[network.version] and not any(_within(network, p) for p in PRIVATE):
        raise ValueError(
            f"{network} is too large to trust: at least /{MIN_PREFIX[4]} for IPv4 and /{MIN_PREFIX[6]} for IPv6, "
            "unless it is a private network"
        )
    return network


def read_networks(text: str) -> list[Network]:
    """The addresses and networks as entered, one per line or separated by commas or spaces. One that
    another of them contains is left out. Raises ValueError with every one that read_network refuses, and for
    too many."""
    parts = [(n, part) for n, line in enumerate(text.splitlines(), 1) for part in re.split(r"[\s,;]+", line) if part]
    found: list[Network] = []
    wrong: list[str] = []
    for number, part in parts:
        try:
            found.append(read_network(part))
        except ValueError as exc:
            wrong.append(f"line {number}: {exc}" if len(parts) > 1 else str(exc))
    if wrong:
        raise ValueError("; ".join(wrong))
    found = list(dict.fromkeys(found))
    if not found:
        raise ValueError("Enter an address or a network.")
    if len(found) > MAX_AT_ONCE:
        raise ValueError(f"{len(found)} addresses are too many at once; enter at most {MAX_AT_ONCE}")
    return [n for n in found if not any(n != other and _within(n, other) for other in found)]


def written(network: Network) -> str:
    """The network as the policy holds it: one address without a prefix length."""
    return str(network.network_address if network.prefixlen == network.max_prefixlen else network)


def trusts(exceptions: Iterable[PolicyException], address: str) -> bool:
    """Whether an entry of the list that counts now has this address, for whichever site."""
    try:
        one = ipaddress.ip_network(address)
    except ValueError:
        return False
    for exc in exceptions:
        for value in exc.conditions.get("sourceIp", []) if is_trusted(exc) and not has_ended(exc) else []:
            try:
                if _within(one, ipaddress.ip_network(value.strip(), strict=False)):
                    return True
            except ValueError:
                continue
    return False


def is_trusted(exc: PolicyException) -> bool:
    """Whether the exception is an entry of the list: nothing but addresses and hosts, and maybe an end."""
    values = [value for found in exc.conditions.values() for value in found]
    return (
        exc.action == "accept"
        and all(exc.conditions.values())
        and all(value.strip() for value in values)
        and not any(has_netmask(value) for value in exc.conditions.get("sourceIp", []))  # the agent cannot read it
        and bool(exc.hosts)
        and bool(exc.conditions.get("sourceIp"))
        and set(exc.conditions) <= {"sourceIp", "hostName", END}
    )


def _own_rule(site: str, rule_names: Iterable[str]) -> str | None:
    wanted = site.strip().lower().rstrip(".")
    return next((n for n in rule_names if n != DEFAULT_HOST and n.strip().lower().rstrip(".") == wanted), None)


def build_trusted(
    network: Network,
    site: str,
    comment: str,
    rule_names: Collection[str],
    now: datetime,
    taken: Collection[str] = (),
    end: str = "",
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
            conditions = {"hostName": [every_spelling(site)], **conditions}
    if end:
        conditions[END] = [end]
    return PolicyException(
        name=exception_name(f"trusted {address}", now, taken),
        action="accept",
        comment=" ".join(comment.split()) or "Trusted address",
        conditions=conditions,
        hosts=[host],
    )


def _ends_before(exc: PolicyException, new: PolicyException) -> bool:
    end, wanted = end_of(exc), end_of(new)
    return end is not None and (wanted is None or end < wanted)


def covered_by(new: PolicyException, existing: Collection[PolicyException]) -> PolicyException | None:
    """The entry that already trusts everything the new one would. `existing`: all exceptions of the policy."""
    left_out = rules_left_out(existing)
    if DEFAULT_HOST in new.hosts:  # the rules it would be attached to as well
        wanted = set(rules_left_out([*existing, replace(new, name="")]).get("", []))
    else:
        wanted = set(new.hosts)
    network = ipaddress.ip_network(new.conditions["sourceIp"][0])
    for exc in existing:
        if not is_trusted(exc) or _ends_before(exc, new):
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
