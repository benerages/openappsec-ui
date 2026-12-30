"""Where to look for a visitor that nginx itself refuses: OAS WAF has no event for that."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from urllib.parse import urlencode

from fastapi import Request

from ..access_changes import list_items
from ..proxy_hosts import ProxyHost
from .common import ui_host
from .nginx_changes import proxy_files
from .site_rows import nginx_sites
from .site_states import find

Link = tuple[str, str]  # address and words


@dataclass
class Refused:
    """`site`, `lists`: of the one site that was asked for, if nginx has it here; else the pages with all of them."""

    site: Link = ("/sites", "Sites")
    lists: list[Link] = field(default_factory=list)


def refused_by_nginx(request: Request, sites: Sequence[str] = ()) -> Refused:
    files = proxy_files(request)
    if files is None:
        return Refused()
    row = find(nginx_sites(files), sites[0]) if len(sites) == 1 else None
    everything = [("/nginx/access", "Access lists")] if files.access_dir else []
    if row is None or row.entry is None:
        return Refused(lists=everything)
    if isinstance(row.entry, ProxyHost):
        filename, link = row.entry.host, "/nginx/edit?" + urlencode({"host": row.entry.host})
    else:
        filename, link = (
            row.entry.filename.removesuffix(".conf"),
            "/nginx/files/edit?" + urlencode({"name": row.entry.filename}),
        )
    used = (
        [i.access.name for i in list_items(files, ui_host(request)) if filename in i.usage.files] if everything else []
    )
    return Refused((link, sites[0]), [("/nginx/access/edit?" + urlencode({"name": name}), name) for name in used])
