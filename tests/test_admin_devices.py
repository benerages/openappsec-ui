"""The admin list as devices: a name with its addresses."""

import ipaddress

import pytest

from oas_waf_control.access import SEED_LABEL
from oas_waf_control.admin_devices import Changed, changed, devices, entered, own_device, without

LAPTOP = [("192.0.2.50", "Laptop"), ("2001:db8:10::50", "Laptop")]
OFFICE = [("198.51.100.0/24", "Office"), ("2001:db8:20::/48", "Office")]
SEEDED = [("203.0.113.7", SEED_LABEL), ("203.0.113.8", "from OLDER_NAME_ADMIN_ALLOW"), ("203.0.113.9", "")]


def said(items):
    return [(d.name, d.four, d.six) for d in devices(items)]


def test_entries_with_the_same_name_are_one_device_and_the_others_have_no_name():
    mixed = [LAPTOP[0], OFFICE[0], LAPTOP[1], *SEEDED, OFFICE[1]]
    assert said(mixed) == [
        ("Laptop", ["192.0.2.50"], ["2001:db8:10::50"]),
        ("Office", ["198.51.100.0/24"], ["2001:db8:20::/48"]),
        ("", ["203.0.113.7"], []),
        ("", ["203.0.113.8"], []),
        ("", ["203.0.113.9"], []),
    ]


def test_a_change_of_a_device_leaves_the_others_and_the_order():
    items = [*OFFICE, LAPTOP[0], SEEDED[0], LAPTOP[1]]
    was = ["192.0.2.50", "2001:db8:10::50"]
    assert changed(items, was, ["192.0.2.51", "2001:db8:10::50"], "Laptop") == [
        *OFFICE,
        ("192.0.2.51", "Laptop"),
        ("2001:db8:10::50", "Laptop"),
        SEEDED[0],
    ]
    # one of the two addresses goes
    assert changed(items, was, ["192.0.2.50"], "Laptop") == [*OFFICE, LAPTOP[0], SEEDED[0]]
    # the same name joins them
    joined = changed(items, ["203.0.113.7"], ["203.0.113.7"], "Laptop")
    assert ("Laptop", ["192.0.2.50", "203.0.113.7"], ["2001:db8:10::50"]) in said(joined)
    assert without(items, was) == [*OFFICE, SEEDED[0]]


def test_a_device_that_is_not_there_any_more_is_not_changed():
    for was in (["192.0.2.99"], ["192.0.2.50", "192.0.2.99"], []):
        with pytest.raises(Changed):
            changed(LAPTOP, was, ["192.0.2.51"], "Laptop")
        with pytest.raises(Changed):
            without(LAPTOP, was)


def test_what_is_entered_in_the_two_fields():
    assert entered(["192.0.2.50", " 2001:DB8:10:0::50 "]) == ["192.0.2.50", "2001:db8:10::50"]
    assert entered(["192.0.2.50, 192.0.2.60  192.0.2.50", ""]) == ["192.0.2.50", "192.0.2.60"]
    with pytest.raises(ValueError, match="nonsense"):
        entered(["192.0.2.50 nonsense"])


def test_the_own_device_is_the_closest_one():
    items = [("0.0.0.0/0", "Everybody"), ("192.0.2.0/24", "Home"), *LAPTOP]
    own = lambda ip, of=items: own_device(devices(of), ipaddress.ip_address(ip))  # noqa: E731
    assert own("192.0.2.50").name == "Laptop" and own("2001:db8:10::50").name == "Laptop"
    assert own("192.0.2.9").name == "Home" and own("198.51.100.1").name == "Everybody"
    assert own("2001:db8:99::1") is None


def test_a_device_that_got_another_address_since_is_not_changed():
    """Another window added the second one: a removal must not leave it behind and say that the device is gone."""
    with pytest.raises(Changed):
        without(LAPTOP, ["192.0.2.50"])
    with pytest.raises(Changed):
        changed(LAPTOP, ["192.0.2.50"], ["192.0.2.51"], "Laptop")


def test_an_address_stored_in_the_ipv6_form_is_the_own_device_too():
    items = [("0.0.0.0/0", "Everybody"), ("::ffff:192.0.2.50", "Laptop")]
    assert own_device(devices(items), ipaddress.ip_address("192.0.2.50")).name == "Laptop"
