"""A small writer for MaxMind DB files (format 2.0), enough for test databases.

Only what the tests need: an IPv4 or IPv6 tree with 24-bit records, and data made of maps,
strings, arrays and unsigned integers. See https://maxmind.github.io/MaxMind-DB/."""

from __future__ import annotations

import ipaddress

METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"


def _control(type_: int, size: int) -> bytes:
    if size >= 29:
        raise ValueError("test data too large")
    if type_ <= 7:
        return bytes([(type_ << 5) | size])
    return bytes([size, type_ - 7])  # extended type


def encode(value) -> bytes:
    if isinstance(value, dict):
        out = _control(7, len(value))
        for key, item in value.items():
            out += encode(str(key)) + encode(item)
        return out
    if isinstance(value, str):
        raw = value.encode()
        return _control(2, len(raw)) + raw
    if isinstance(value, list):
        return _control(11, len(value)) + b"".join(encode(item) for item in value)
    if isinstance(value, int):
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big") if value else b""
        return _control(6 if value < 2**32 else 9, len(raw)) + raw
    raise TypeError(type(value))


def write(
    path,
    networks: dict[str, dict],
    ip_version: int = 4,
    database_type: str = "Test-Country",
    build_epoch: int = 1765000000,
) -> None:
    """Write `networks` (CIDR to record) to `path`."""
    bits = 32 if ip_version == 4 else 128
    nodes: list[list] = [[None, None]]
    for cidr, record in networks.items():
        net = ipaddress.ip_network(cidr)
        if ip_version == 6 and net.version == 4:
            net = ipaddress.ip_network(f"::{net.network_address}/{96 + net.prefixlen}")
        value = int(net.network_address)
        node = 0
        for i in range(net.prefixlen):
            bit = (value >> (bits - 1 - i)) & 1
            if i == net.prefixlen - 1:
                nodes[node][bit] = ("data", record)
            else:
                if not isinstance(nodes[node][bit], int):
                    nodes.append([None, None])
                    nodes[node][bit] = len(nodes) - 1
                node = nodes[node][bit]
    count = len(nodes)
    data, offsets = b"", {}

    def record_value(slot) -> int:
        nonlocal data
        if slot is None:
            return count
        if isinstance(slot, int):
            return slot
        key = repr(slot[1])
        if key not in offsets:
            offsets[key] = len(data)
            data += encode(slot[1])
        return offsets[key] + count + 16

    tree = b"".join(
        record_value(left).to_bytes(3, "big") + record_value(right).to_bytes(3, "big") for left, right in nodes
    )
    metadata = {
        "binary_format_major_version": 2,
        "binary_format_minor_version": 0,
        "build_epoch": build_epoch,
        "database_type": database_type,
        "description": {"en": "test"},
        "ip_version": ip_version,
        "languages": ["en"],
        "node_count": count,
        "record_size": 24,
    }
    with open(path, "wb") as f:
        f.write(tree + b"\x00" * 16 + data + METADATA_MARKER + encode(metadata))


def country(code: str, name: str, key: str = "country") -> dict:
    return {key: {"iso_code": code, "names": {"en": name, "de": name + " (de)"}}}
