import asyncio
import ipaddress
import os
from dataclasses import replace
from pathlib import Path

import pytest

from oas_waf_control import access_lists
from oas_waf_control.access_changes import LockoutRisk, apply_access_change, follow_admins, includes, list_items
from oas_waf_control.access_lists import AccessList, Entry, allows, combine, from_rows, parse, render
from oas_waf_control.config import Settings
from oas_waf_control.errors import ChangeRefused
from oas_waf_control.proxy_hosts import (
    FileChange,
    ProxyHost,
    ProxyHostChanged,
    ProxyHostFiles,
    access_choices,
    file_version,
    parse_host_file,
)
from oas_waf_control.proxy_hosts import render as render_host
from support import FakeReloader

LAN = """# Internal networks only
allow 192.0.2.0/24;
allow 2001:db8::/64; # office
# the old printer
deny 192.0.2.9;
deny all;
"""
IP = ipaddress.ip_address


def test_parse_keeps_addresses_notes_and_comments():
    lan = parse("lan", LAN)
    assert lan == AccessList(
        "lan",
        [
            Entry("allow", "192.0.2.0/24"),
            Entry("allow", "2001:db8::/64", "office"),
            Entry("deny", "192.0.2.9", "the old printer"),
        ],
        "deny",
        "Internal networks only",
    )
    assert parse("lan", render(lan)) == lan
    assert parse("lan", LAN.replace("\n", "\r\n")) == lan


def test_a_list_without_a_last_rule_allows_everyone_else():
    access = parse("x", "deny 192.0.2.1;\n")
    assert access.default == "" and render(access) == "deny 192.0.2.1;\n"
    assert allows(access, IP("192.0.2.2")) and not allows(access, IP("192.0.2.1"))


@pytest.mark.parametrize(
    "text",
    [
        "",
        "# only a comment\n",
        "allow all; add_header X 1;\n",
        "satisfy any;\nallow all;\n",
        "allow 192.0.2.1\n",
        "location / { allow all; }\n",
        "allow '192.0.2.1';\n",
    ],
)
def test_other_files_are_not_access_lists(text):
    assert parse("x", text) is None


def test_the_first_matching_entry_counts():
    lan = parse("lan", "allow 192.0.2.9;\ndeny 192.0.2.0/24;\nallow 192.0.2.8;\nallow 2001:db8::/32;\ndeny all;\n")
    assert [allows(lan, IP(a)) for a in ("192.0.2.9", "192.0.2.8", "2001:db8::1", "198.51.100.1")] == [
        True,
        False,
        True,
        False,
    ]


def test_rows_are_checked():
    rows = [("allow", " 192.0.2.7/24 ", "a\nb"), ("allow", "", ""), ("deny", "2001:DB8::1", "")]
    access, errors = from_rows("x", rows, "deny", "one\r\ntwo; allow all;")
    assert errors == []
    assert render(access) == "# one\n# two; allow all;\nallow 192.0.2.0/24; # a b\ndeny 2001:db8::1;\ndeny all;\n"
    for row in (
        ("allow", "192.0.2.300", ""),
        ("allow", "x; allow all", ""),
        ("run", "192.0.2.1", ""),
        ("allow", "", "note only"),
        ("allow", "fe80::1%eth0", ""),
        ("allow", "192.0.2.1", "x" * 201),
    ):
        assert from_rows("x", [row], "deny", "")[1], row
    assert from_rows("x", [("allow", "192.0.2.1", "")] * 2, "deny", "")[1]
    assert from_rows("x", [], "maybe", "")[1]


@pytest.fixture
def files(tmp_path):
    for name in ("own", "conf.d", "snippets"):
        (tmp_path / name).mkdir()
    (tmp_path / "snippets" / "lan.conf").write_text(LAN)
    (tmp_path / "snippets" / "spare.conf").write_text("deny all;\n")
    (tmp_path / "snippets" / "proxy.conf").write_text("proxy_http_version 1.1;\n")
    (tmp_path / "conf.d" / "ui.conf").write_text(
        "server { server_name ui.example.com; location / { include /etc/nginx/snippets/lan.conf; } }\n"
    )
    return ProxyHostFiles(
        Settings(
            base_url="https://ui.example.com",
            data_dir=str(tmp_path),
            proxy_conf_dir=str(tmp_path / "own"),
            proxy_extra_conf_dir=str(tmp_path / "conf.d"),
            proxy_access_dir=str(tmp_path / "snippets"),
        )
    )


def change(files, name, access, reloader=None, **kw):
    return asyncio.run(
        apply_access_change(files, reloader or FakeReloader(), name, access, ui_host="ui.example.com", **kw)
    )


def test_lists_show_where_they_are_used(files):
    items = {i.access.name: i for i in list_items(files, "ui.example.com")}
    assert list(items) == ["lan", "spare"]  # proxy.conf is something else
    assert items["lan"].usage.files == ["ui"] and items["lan"].usage.by_ui
    assert items["spare"].usage.files == []


@pytest.mark.parametrize(
    "include, found",
    [
        ("./snippets/lan.conf", True),
        ("/etc/nginx/snippets//lan.conf", True),
        ("/etc/nginx/./conf.d/../snippets/lan.conf", True),
        ("../nginx/snippets/lan.conf", True),
        ("/etc/nginx/snippets/lan.conf", True),
        ("snippets/lan.conf", True),
        ("/etc/nginx/snippets/*.conf", True),
        ("/etc/nginx/*/lan.conf", True),
        ("/etc/nginx/*.conf", False),
        ("/etc/nginx/*/*/lan.conf", False),
        ("/*.conf", False),
        ("'snippets/lan.conf'", True),
        ("/etc/nginx/snippets/wlan.conf", False),
        ("other/lan.conf", False),
    ],
)
def test_includes(include, found):
    assert includes(f"location / {{ include {include}; }}", "/etc/nginx/snippets/lan.conf") is found
    assert not includes(f"# include {include};\n", "/etc/nginx/snippets/lan.conf")


def test_lists_are_choices_for_hosts(files):
    s = files.settings
    assert {c.label: c.lines for c in access_choices(s)}["lan"] == "include /etc/nginx/snippets/lan.conf;"
    s = replace(s, proxy_access="LAN only=/etc/nginx/snippets/lan.conf")  # known by this name already
    assert [c.label for c in access_choices(s)] == ["LAN only", "spare", "Public"]


def test_change_create_and_remove(files):
    path = Path(files.access_dir, "lan.conf")
    access = replace(parse("lan", LAN), entries=[Entry("allow", "198.51.100.0/24")])
    reloader = FakeReloader()
    assert change(files, "lan", access, reloader, expected=file_version(LAN), client=IP("198.51.100.1"))[0]
    assert path.read_text() == render(access) and reloader.checked[0].need == "loaded"
    with pytest.raises(ProxyHostChanged):
        change(files, "lan", access, expected=file_version(LAN))
    with pytest.raises(ValueError, match="still used by ui"):
        change(files, "lan", None)
    reloader = FakeReloader()
    assert change(files, "spare", None, reloader)[0] and reloader.checked[0].need == "unused"
    assert not Path(files.access_dir, "spare.conf").exists()
    with pytest.raises(ValueError, match="already exists"):
        change(files, "proxy", access, new=True)
    reloader = FakeReloader()
    assert change(files, "new", access, reloader, new=True)[0]
    assert Path(files.access_dir, "new.conf").exists() and reloader.checked[0].need == "any"


def test_a_list_nginx_refuses_is_put_back(files):
    assert change(files, "lan", replace(parse("lan", LAN), entries=[]), FakeReloader(False))[0] is False
    assert Path(files.access_dir, "lan.conf").read_text() == LAN


def test_nobody_locks_themselves_out(files):
    access = replace(parse("lan", LAN), entries=[])
    with pytest.raises(ValueError, match="lock you out"):
        change(files, "lan", access, client=IP("192.0.2.1"), confirmed=True)
    assert change(files, "spare", access, client=IP("192.0.2.1"))[0]  # not the list of the UI's site
    Path(files.extra_dir, "ui.conf").unlink()  # now the UI cannot tell
    with pytest.raises(LockoutRisk):
        change(files, "lan", access, client=IP("192.0.2.1"))
    Path(files.extra_dir, "wild.conf").write_text("server { server_name *.example.com; }\n")  # not the site itself
    with pytest.raises(LockoutRisk):
        change(files, "lan", access, client=IP("192.0.2.1"))
    assert change(files, "lan", access, client=IP("192.0.2.1"), confirmed=True)[0]


@pytest.mark.parametrize(
    "text, by_ui",
    [
        ("server { server_name ui.example.com; } server { server_name b.example.com; include LIST; }", False),
        ("server { server_name ui.example.com; include LIST; } server { server_name b.example.com; }", True),
        ("http { server { server_name ui.example.com; location / { include LIST; } } }", True),
        ("http { server { server_name ui.example.com; } server { server_name b.example.com; include LIST; } }", False),
        ("include LIST; server { server_name ui.example.com; }", True),
        ("http { include LIST; server { server_name ui.example.com; } }", True),
        ("server { server_name ui.example.com; } server { include LIST; }", True),  # whose name may be in an include
        (
            "server { server_name ui.example.com; } server { server_name b.example.com; include LIST; } }",
            True,
        ),  # broken
        ("server { server_name b.example.com; include LIST; }", False),
    ],
)
def test_whether_the_ui_uses_a_list_is_decided_per_server_block(files, text, by_ui):
    Path(files.extra_dir, "ui.conf").write_text(text.replace("LIST", "/etc/nginx/snippets/lan.conf") + "\n")
    used = {i.access.name: i for i in list_items(files, "ui.example.com")}["lan"].usage
    assert used.files == ["ui"] and used.by_ui is by_ui


def test_links_are_neither_listed_nor_replaced(files, tmp_path):
    (tmp_path / "target").write_text(LAN)
    os.symlink(tmp_path / "target", Path(files.access_dir, "linked.conf"))
    assert "linked" not in [a.name for a, _t in access_lists.read_lists(files.access_dir)]
    with pytest.raises(ValueError):
        change(files, "linked", parse("linked", LAN), new=True)
    assert (tmp_path / "target").read_text() == LAN


def test_a_list_follows_the_admins(files):
    path = Path(files.access_dir, "lan.conf")
    path.write_text(render(replace(parse("lan", LAN), follows_admins=True)))
    admins = [("192.0.2.5", "laptop"), ("2001:db8::/64", "")]
    assert "empty" in asyncio.run(follow_admins(files, FakeReloader(), lambda: []))["lan"]
    assert "192.0.2.0/24" in path.read_text()  # an empty admin list is not taken over
    assert "lan" in asyncio.run(follow_admins(files, FakeReloader(False), lambda: admins))
    files.finish()
    assert asyncio.run(follow_admins(files, FakeReloader(), lambda: admins)) == {}
    followed = parse("lan", path.read_text())
    assert followed.follows_admins and followed.description == "Internal networks only"
    assert followed.entries == [Entry("allow", "192.0.2.5", "laptop"), Entry("allow", "2001:db8::/64")]
    before = path.stat().st_mtime_ns
    assert asyncio.run(follow_admins(files, FakeReloader(False), lambda: admins)) == {}  # nothing to do
    assert path.stat().st_mtime_ns == before
    assert Path(files.access_dir, "spare.conf").read_text() == "deny all;\n"


def test_a_list_used_by_another_snippet(files):
    Path(files.access_dir, "common").write_text("include /etc/nginx/snippets/spare.conf;\n")
    items = {i.access.name: i for i in list_items(files, "ui.example.com")}
    assert items["spare"].usage.files == ["common"]


def test_the_site_of_the_ui_uses_a_list_through_snippets(files):
    Path(files.access_dir, "inner.conf").write_text("include snippets/lan.conf;\ngzip off;\n")
    Path(files.access_dir, "outer.conf").write_text("include snippets/inner.conf;\ninclude snippets/outer.conf;\n")
    site = Path(files.extra_dir, "ui.conf")
    site.write_text(site.read_text().replace("lan.conf", "outer.conf"))
    used = {i.access.name: i for i in list_items(files, "ui.example.com")}["lan"].usage
    assert used.files == ["inner", "outer", "ui"] and used.by_ui
    with pytest.raises(ValueError, match="lock you out"):
        change(files, "lan", replace(parse("lan", LAN), entries=[]), client=IP("192.0.2.1"), confirmed=True)


def test_usage_when_the_lists_are_in_the_directory_of_the_hosts(files):
    s = replace(files.settings, proxy_access_dir=files.dir, proxy_access_path="/etc/nginx/own")
    files = ProxyHostFiles(s)
    Path(files.dir, "lan.conf").write_text(LAN)
    Path(files.extra_dir, "x.conf").write_text("server { include /etc/nginx/own/lan.conf; }\n")
    assert list_items(files, "")[0].usage.files == ["x"]


def test_all_belongs_to_everyone_else():
    access, errors = from_rows("x", [("allow", "ALL", "")], "deny", "")
    assert errors and access.entries
    shadowed = parse("x", "allow 192.0.2.1;\nallow all;\ndeny 192.0.2.2;\ndeny all;\n")
    assert shadowed.everyone_else == "allow" and allows(shadowed, IP("192.0.2.2"))
    assert parse("lan", LAN).everyone_else == "deny"


def test_netmasks_become_prefixes():
    rows = [("allow", "192.0.2.0/255.255.255.0", ""), ("allow", "192.0.2.4/32", ""), ("deny", "2001:db8::/032", "")]
    access, errors = from_rows("x", rows, "deny", "")
    assert not errors and [e.address for e in access.entries] == ["192.0.2.0/24", "192.0.2.4/32", "2001:db8::/32"]


def test_a_description_cannot_make_a_list_follow_the_admins():
    text = access_lists.FOLLOWS_ADMINS[2:]
    access, _errors = from_rows("x", [("allow", "192.0.2.1", "")], "deny", f"one\n {text} ")
    assert access.description == "one" and not parse("x", render(access)).follows_admins


def test_the_name_of_the_map_is_taken(files):
    with pytest.raises(ValueError, match="uses itself"):
        change(files, "00-oas-waf-control", parse("x", LAN), new=True)
    # and the undo tells the map from a file of that name elsewhere
    target = FileChange(files.access_dir, "00-oas-waf-control.conf", None, LAN)
    files.begin("x", [target])
    files.put(target)
    files.restore()
    assert not Path(files.access_dir, "00-oas-waf-control.conf").exists()


def test_an_address_removed_during_the_test_is_not_let_in(files):
    path = Path(files.access_dir, "lan.conf")
    path.write_text(render(replace(parse("lan", LAN), follows_admins=True)))
    before, admins = path.read_text(), [("192.0.2.5", ""), ("192.0.2.6", "")]

    class Removes(FakeReloader):
        async def check(self, files, changes, names=()):
            admins.pop()
            return await super().check(files, changes, names)

    assert "changed meanwhile" in asyncio.run(follow_admins(files, Removes(), lambda: tuple(admins)))["lan"]
    assert path.read_text() == before and files.unsettled() is None
    assert asyncio.run(follow_admins(files, FakeReloader(), lambda: admins)) == {}
    assert "192.0.2.6" not in path.read_text()


def test_combine_allowlists_and_blocklists():
    a = AccessList("admin", [Entry("allow", "192.0.2.5", "laptop")], "deny")
    b = AccessList("mon", [Entry("allow", "192.0.2.5", "dup"), Entry("allow", "198.51.100.10", "prom")], "deny")
    merged = combine([a, b])
    assert merged.default == "deny"
    assert [(e.action, e.address) for e in merged.entries] == [("allow", "192.0.2.5"), ("allow", "198.51.100.10")]
    assert render(merged).count("deny all;") == 1
    assert (
        allows(merged, IP("192.0.2.5")) and allows(merged, IP("198.51.100.10")) and not allows(merged, IP("192.0.2.6"))
    )

    # blocklist + allowlist: denies come before allows, trailing deny all
    block = AccessList("blocked", [Entry("deny", "192.0.2.9", "bad")], "allow")
    lan = AccessList("lan", [Entry("allow", "192.0.2.0/24")], "deny")
    mixed = combine([lan, block])
    assert mixed.default == "deny"
    assert [(e.action, e.address) for e in mixed.entries] == [("deny", "192.0.2.9"), ("allow", "192.0.2.0/24")]
    assert (
        not allows(mixed, IP("192.0.2.9")) and allows(mixed, IP("192.0.2.8")) and not allows(mixed, IP("198.51.100.1"))
    )

    # blocklist + blocklist: everyone else is allowed, without a line that says so
    block2 = AccessList("blocked2", [Entry("deny", "198.51.100.9")], "allow")
    both_blocks = combine([block, block2])
    assert both_blocks.default == "allow" and "allow all;" not in render(both_blocks)
    assert not allows(both_blocks, IP("192.0.2.9")) and not allows(both_blocks, IP("198.51.100.9"))
    assert allows(both_blocks, IP("203.0.113.1"))

    # blocklist with allow entries cannot be combined with allowlists OR other blocklists
    ambiguous = AccessList("amb", [Entry("allow", "203.0.113.5"), Entry("deny", "203.0.113.0/24")], "allow")
    with pytest.raises(ChangeRefused, match="cannot be combined"):
        combine([lan, ambiguous])
    with pytest.raises(ChangeRefused, match="cannot be combined"):
        combine([ambiguous, block])

    # allowlists with explicit denies: deny wins regardless of list order
    x = AccessList("x", [Entry("deny", "10.0.0.5"), Entry("allow", "10.0.0.0/8")], "deny")
    y = AccessList("y", [Entry("allow", "10.0.0.5")], "deny")
    xy, yx = combine([x, y]), combine([y, x])
    for merged_xy in (xy, yx):
        assert [(e.action, e.address) for e in merged_xy.entries] == [("deny", "10.0.0.5"), ("allow", "10.0.0.0/8")]
        assert not allows(merged_xy, IP("10.0.0.5")) and allows(merged_xy, IP("10.0.0.6"))

    # combined entries capped at MAX_ENTRIES
    big1 = AccessList("b1", [Entry("allow", f"10.0.{i // 256}.{i % 256}") for i in range(1500)], "deny")
    big2 = AccessList("b2", [Entry("allow", f"10.1.{i // 256}.{i % 256}") for i in range(600)], "deny")
    with pytest.raises(ChangeRefused, match="exceed"):
        combine([big1, big2])


def test_multi_list_site_usage_sync_and_delete_guard(files):
    Path(files.extra_dir, "ui.conf").unlink()
    Path(files.access_dir, "spare.conf").write_text("allow 198.51.100.1;\ndeny all;\n", newline="\n")
    Path(files.access_dir, "other.conf").write_text("allow 203.0.113.1;\ndeny all;\n", newline="\n")
    site = ProxyHost(
        host="app.example.com",
        upstream="http://127.0.0.1:3000",
        cert="wild",
        access="file:lan",
        extra_access=["file:spare"],
    )
    single_site = ProxyHost(
        host="single.example.com", upstream="http://127.0.0.1:3001", cert="wild", access="file:spare"
    )
    unrelated_site = ProxyHost(
        host="other.example.com",
        upstream="http://127.0.0.1:3002",
        cert="wild",
        access="file:lan",
        extra_access=["file:other"],
    )
    site_path = Path(files.dir, "app.example.com.conf")
    single_path = Path(files.dir, "single.example.com.conf")
    unrelated_path = Path(files.dir, "other.example.com.conf")
    site_path.write_text(render_host(site, files.settings), newline="\n")
    single_path.write_text(render_host(single_site, files.settings), newline="\n")
    unrelated_path.write_text(render_host(unrelated_site, files.settings), newline="\n")
    assert "include /etc/nginx/snippets/" not in site_path.read_text()
    assert site_path.read_text().count("deny all;") == 1

    items = {i.access.name: i for i in list_items(files, "ui.example.com")}
    assert items["lan"].usage.files == ["app.example.com", "other.example.com"] and not items["lan"].usage.included
    assert items["spare"].usage.files == ["app.example.com", "single.example.com"] and items["spare"].usage.included

    with pytest.raises(ChangeRefused, match="still used by app.example.com, single.example.com; remove it there first"):
        change(files, "spare", None)

    # editing spare updates spare.conf and app.example.com.conf, leaving single-list and unaffected sites untouched
    before_single, before_unrelated = single_path.read_text(), unrelated_path.read_text()
    reloader = FakeReloader()
    updated_spare = AccessList("spare", [Entry("allow", "198.51.100.1"), Entry("allow", "198.51.100.2")], "deny")
    assert change(files, "spare", updated_spare, reloader)[0]
    assert [c.filename for c in reloader.checked] == ["spare.conf", "app.example.com.conf"]
    assert [c.need for c in reloader.checked] == ["loaded", "loaded"]
    assert "allow 198.51.100.2;" in site_path.read_text()
    assert single_path.read_text() == before_single and unrelated_path.read_text() == before_unrelated

    # removing single_site makes spare un-included, so spare.conf uses need=any
    single_path.unlink()
    reloader2 = FakeReloader()
    assert change(files, "spare", AccessList("spare", [Entry("allow", "198.51.100.3")], "deny"), reloader2)[0]
    assert [c.need for c in reloader2.checked] == ["any", "loaded"]

    # refused change rolls back both files
    before_site = site_path.read_text()
    before_spare = Path(files.access_dir, "spare.conf").read_text()
    assert (
        change(files, "spare", AccessList("spare", [Entry("allow", "203.0.113.1")], "deny"), FakeReloader(False))[0]
        is False
    )
    assert site_path.read_text() == before_site
    assert Path(files.access_dir, "spare.conf").read_text() == before_spare

    # follow_admins also syncs multi-list sites
    Path(files.access_dir, "lan.conf").write_text(render(replace(parse("lan", LAN), follows_admins=True)), newline="\n")
    assert asyncio.run(follow_admins(files, FakeReloader(), lambda: [("203.0.113.42", "admin")])) == {}
    assert "allow 203.0.113.42;" in site_path.read_text()

    # a broken multi-list site reports which site blocked the edit
    Path(files.access_dir, "other.conf").unlink()
    with pytest.raises(ChangeRefused, match="other.example.com combines lan with other lists and cannot be updated"):
        change(files, "lan", AccessList("lan", [Entry("allow", "192.0.2.1")], "deny"))


def test_multi_list_ui_site_lockout_protection(files):
    Path(files.extra_dir, "ui.conf").unlink()
    Path(files.access_dir, "spare.conf").write_text("allow 198.51.100.1;\ndeny all;\n", newline="\n")
    Path(files.access_dir, "blocked.conf").write_text("deny 203.0.113.9;\nallow all;\n", newline="\n")
    ui_site = ProxyHost(
        host="ui.example.com",
        upstream="http://127.0.0.1:8090",
        cert="wild",
        access="file:lan",
        extra_access=["file:spare", "file:blocked"],
    )
    Path(files.dir, "ui.example.com.conf").write_text(render_host(ui_site, files.settings), newline="\n")

    # editing spare (which does not include 192.0.2.1) is allowed because lan still allows 192.0.2.1
    assert change(
        files,
        "spare",
        AccessList("spare", [Entry("allow", "198.51.100.2")], "deny"),
        client=IP("192.0.2.1"),
    )[0]

    # editing lan to drop 192.0.2.1 would lock client out -> refused (even with trailing dot on ui_host)
    with pytest.raises(ChangeRefused, match="lock you out"):
        asyncio.run(
            apply_access_change(
                files,
                FakeReloader(),
                "lan",
                AccessList("lan", [Entry("allow", "198.51.100.9")], "deny"),
                ui_host="UI.EXAMPLE.COM.",
                client=IP("192.0.2.1"),
                confirmed=True,
            )
        )

    # adding client IP to combined blocklist would lock client out -> refused
    with pytest.raises(ChangeRefused, match="lock you out"):
        change(
            files,
            "blocked",
            AccessList("blocked", [Entry("deny", "192.0.2.1")], "allow"),
            client=IP("192.0.2.1"),
            confirmed=True,
        )

    # if another list in the UI's combination is unreadable, raise LockoutRisk instead of a false hard lockout
    Path(files.access_dir, "spare.conf").unlink()
    with pytest.raises(LockoutRisk, match="cannot read"):
        change(
            files,
            "lan",
            AccessList("lan", [Entry("allow", "192.0.2.1")], "deny"),
            client=IP("192.0.2.1"),
            confirmed=False,
        )
    with pytest.raises(ChangeRefused, match="ui.example.com combines lan with other lists and cannot be updated"):
        change(
            files,
            "lan",
            AccessList("lan", [Entry("allow", "192.0.2.1")], "deny"),
            client=IP("192.0.2.1"),
            confirmed=True,
        )


def test_a_blocklist_leaves_the_rest_to_the_other_rules_of_the_site():
    """nginx allows whoever no rule names. An "allow all" would switch off the rules after it, and
    with "satisfy any" the sign-in as well."""
    block, errors = from_rows("block", [("deny", "203.0.113.9", "scanner")], "allow", "")
    assert not errors and render(block) == "deny 203.0.113.9; # scanner\n"
    assert allows(block, IP("203.0.113.10")) and not allows(block, IP("203.0.113.9"))
    written_before = parse("block", "deny 203.0.113.9;\nallow all;\n")
    assert render(written_before) == "deny 203.0.113.9;\n"
    # a list of nothing else says it on purpose, for example against the rules of the server block
    assert render(AccessList("open", [], "allow")) == "allow all;\n"


ACCESS_TEMPLATE = "server { server_name {{ host }}; location / {\n{{ access }}\nproxy_pass {{ upstream }}; } }\n"


def combined_site(files, *keys, host="app.example.com", **kw):
    site = ProxyHost(host, "http://127.0.0.1:3000", "wild", keys[0], extra_access=list(keys[1:]), **kw)
    path = Path(files.dir, f"{host}.conf")
    path.write_text(render_host(site, files.settings), newline="\n")
    return path


def with_settings(files, **kw):
    return ProxyHostFiles(replace(files.settings, **kw))


def test_a_renamed_choice_stays_connected_to_its_list(files):
    Path(files.access_dir, "spare.conf").write_text("allow 198.51.100.1;\ndeny all;\n")
    before = with_settings(files, proxy_access="LAN=/etc/nginx/snippets/lan.conf")
    path = combined_site(before, "lan", "file:spare")
    # another label for the same file, and the old one now stands for another file
    after = with_settings(
        files, proxy_access="Office=/etc/nginx/snippets/lan.conf; LAN=/etc/nginx/snippets/proxy-access.conf"
    )
    used = {i.access.name: i.usage.files for i in list_items(after, "")}
    assert "app.example.com" in used["lan"] and "app.example.com" in used["spare"]
    with pytest.raises(ChangeRefused, match="still used by"):
        change(after, "lan", None)
    assert change(after, "lan", AccessList("lan", [Entry("allow", "192.0.2.77")], "deny"))[0]
    assert "allow 192.0.2.77;" in path.read_text() and "192.0.2.0/24" not in path.read_text()
    assert parse_host_file(path.read_text()).accesses == ["office", "file:spare"]


def test_a_template_without_the_access_rules_opens_no_site(files, tmp_path):
    Path(files.access_dir, "spare.conf").write_text("allow 198.51.100.1;\ndeny all;\n")
    template = tmp_path / "site.j2"
    template.write_text(ACCESS_TEMPLATE)
    files = with_settings(files, proxy_template=str(template))
    path = combined_site(files, "file:lan", "file:spare")
    before = path.read_text()
    template.write_text(ACCESS_TEMPLATE.replace("{{ access }}", ""))
    with pytest.raises(ChangeRefused, match="does not include {{ access }}"):
        change(files, "lan", AccessList("lan", [Entry("allow", "192.0.2.7")], "deny"))
    assert path.read_text() == before
    one = ProxyHost("one.example.com", "http://127.0.0.1:3000", "wild", "file:lan")
    with pytest.raises(ChangeRefused, match="does not include {{ access }}"):
        render_host(one, files.settings)
    render_host(replace(one, access="public"), files.settings)  # has no rules to lose
    # a template of one's own may turn the choice into rules itself
    template.write_text(ACCESS_TEMPLATE.replace("{{ access }}", "include /etc/nginx/{{ access_key }};"))
    render_host(one, files.settings)


def test_a_site_that_cannot_be_updated_does_not_hold_up_the_list_that_follows_the_admins(files):
    Path(files.access_dir, "spare.conf").write_text("allow 198.51.100.1;\ndeny all;\n")
    Path(files.access_dir, "vpn.conf").write_text("allow 198.51.100.2;\ndeny all;\n")
    lan = Path(files.access_dir, "lan.conf")
    lan.write_text(render(replace(parse("lan", LAN), follows_admins=True)))
    broken = combined_site(files, "file:lan", "file:vpn")
    fine = combined_site(files, "file:lan", "file:spare", host="fine.example.com")
    Path(files.access_dir, "vpn.conf").rename(tmp := Path(files.access_dir, "vpn.off"))

    def follow():
        return asyncio.run(follow_admins(files, FakeReloader(), lambda: [("203.0.113.42", "admin")]))

    for _again in range(2):  # it is still reported when only that site is left
        failed = follow()
        assert list(failed) == ["lan"] and "app.example.com combines lan" in failed["lan"]
        assert "allow 203.0.113.42;" in lan.read_text() and "allow 203.0.113.42;" in fine.read_text()
        assert "203.0.113.42" not in broken.read_text()
    tmp.rename(Path(files.access_dir, "vpn.conf"))
    reloader = FakeReloader()
    assert asyncio.run(follow_admins(files, reloader, lambda: [("203.0.113.42", "admin")])) == {}
    assert "allow 203.0.113.42;" in broken.read_text() and reloader.calls == 1
    assert asyncio.run(follow_admins(files, reloader, lambda: [("203.0.113.42", "admin")])) == {}
    assert reloader.calls == 1


def test_a_lost_list_of_a_combined_site_can_be_added_again(files):
    Path(files.access_dir, "vpn.conf").write_text("allow 198.51.100.2;\ndeny all;\n")
    path = combined_site(files, "file:lan", "file:vpn")
    Path(files.access_dir, "vpn.conf").unlink()
    assert change(files, "vpn", AccessList("vpn", [Entry("allow", "198.51.100.3")], "deny"), new=True)[0]
    assert "allow 198.51.100.3;" in path.read_text()


BLOCK = "deny 203.0.113.9;\n"


def test_another_choice_of_the_same_name_does_not_replace_the_private_networks(files):
    """OAS_CONTROL_PROXY_ACCESS set up later may have a choice "Private" of its own."""
    Path(files.access_dir, "block.conf").write_text(BLOCK)
    Path(files.access_dir, "other.conf").write_text("deny 198.51.100.1;\n")
    path = combined_site(files, "private", "file:block")
    before = path.read_text()
    assert "allow 10.0.0.0/8;" in before and "deny all;" in before
    for target in ("other", "block"):
        after = with_settings(files, proxy_access=f"Private=/etc/nginx/snippets/{target}.conf")
        host, _version = after.entry("app.example.com")
        assert len(host.accesses) == 2 and "private" not in host.accesses[:1]
        with pytest.raises(ChangeRefused, match="built-in private networks.* is not offered"):
            change(after, "block", AccessList("block", [Entry("deny", "203.0.113.10")], "allow"))
        assert path.read_text() == before


def test_a_site_whose_two_choices_became_one_still_follows_its_list(files):
    path = "/etc/nginx/snippets/lan.conf"
    site = combined_site(with_settings(files, proxy_access=f"LAN={path}; Office={path}"), "lan", "office")
    assert "allow 192.0.2.0/24;" in site.read_text()
    after = with_settings(files, proxy_access=f"LAN={path}")
    wanted = AccessList("lan", [Entry("allow", "192.0.2.77")], "deny")
    ui = dict(ui_host="app.example.com", client=IP("192.0.2.1"))
    with pytest.raises(ChangeRefused, match="lock you out"):
        asyncio.run(apply_access_change(after, FakeReloader(), "lan", wanted, **ui))
    assert change(after, "lan", wanted)[0]
    assert "192.0.2.0/24" not in site.read_text() and f"include {path};" in site.read_text()


def test_the_last_entry_of_a_blocklist_cannot_go_while_a_sign_in_relies_on_it(files):
    """An empty list says "allow all", which is enough for a site with "satisfy any"."""
    files = with_settings(files, proxy_sign_in="Login=authelia http://authelia:9091")
    for name in ("block", "block2"):
        Path(files.access_dir, f"{name}.conf").write_text(BLOCK)
    kw = dict(sign_in="login", custom_location="satisfy any;")
    empty = AccessList("block", [], "allow")
    one = combined_site(files, "file:block", host="one.example.com", **kw)
    with pytest.raises(ChangeRefused, match="one.example.com.*without signing in"):
        change(files, "block", empty)
    assert Path(files.access_dir, "block.conf").read_text() == BLOCK
    one.unlink()

    two = combined_site(files, "file:block", "file:block2", host="two.example.com", **kw)
    assert change(files, "block", empty)[0]  # the other list still has an entry
    assert "allow all;" not in two.read_text()
    with pytest.raises(ChangeRefused, match="two.example.com.*without signing in"):
        change(files, "block2", replace(empty, name="block2"))
    assert "allow all;" not in two.read_text()
    two.unlink()

    combined_site(files, "file:block2", host="three.example.com", sign_in="login")  # asks for both
    assert change(files, "block2", replace(empty, name="block2"))[0]


def test_a_list_only_an_unused_snippet_includes_can_be_changed(files):
    """nginx does not load it, so nothing may wait for nginx to do so."""
    Path(files.access_dir, "both.conf").write_text("include /etc/nginx/snippets/spare.conf;\nproxy_buffering off;\n")
    reloader = FakeReloader()
    spare = AccessList("spare", [Entry("allow", "192.0.2.1", "")], "deny")
    assert change(files, "spare", spare, reloader)[0] and reloader.checked[0].need == "any"
    Path(files.extra_dir, "app.conf").write_text("server { include snippets/both.conf; }\n")
    spare = AccessList("spare", [Entry("allow", "192.0.2.2", "")], "deny")
    assert change(files, "spare", spare, reloader)[0] and reloader.checked[0].need == "loaded"


def test_each_file_is_split_into_directives_once_for_all_lists(files, monkeypatch):
    from oas_waf_control import access_changes

    for i in range(10):
        Path(files.access_dir, f"l{i}.conf").write_text(f"allow 192.0.2.{i};\ndeny all;\n")
    seen = []
    real = access_changes.directives
    monkeypatch.setattr(access_changes, "directives", lambda text: seen.append(text) or real(text))
    access_changes.include_arguments.cache_clear()
    assert len(list_items(files, "ui.example.com")) == 12
    assert len(seen) == len(set(seen))
