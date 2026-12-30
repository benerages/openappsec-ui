"""Removing settings of the policy whose site is gone from nginx."""

from __future__ import annotations

from urllib.parse import urlencode

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from ..audit import did
from ..csrf import verify_csrf
from ..policy import DEFAULT_HOST, PolicyInvalid, RulePlace
from ..threads import in_thread
from .begin_again import site_removed
from .common import policy_file
from .learning_texts import MAY_STILL_COUNT, removed_but
from .nginx_changes import required_files
from .site_removal import Going, ask, forget_names, forget_programs, only_of, policy_refused
from .site_rows import nginx_sites
from .sites_view import sites_page
from .unused_rules import fits

router = APIRouter()

UNUSED = "/rules/unused/remove"


def _unused(request: Request, hosts: list[str]) -> Going:
    """PolicyInvalid if one of them is no rule, or has a site."""
    sites = nginx_sites(required_files(request))
    snapshot = policy_file(request).read()
    rules = [rule for rule in snapshot.rules if rule.host in hosts and not rule.own]
    if not hosts or len(rules) != len(set(hosts)):
        raise PolicyInvalid("There are no such protection settings any more.")
    for rule in rules:
        if rule.host == DEFAULT_HOST or fits(rule.host, sites):
            raise PolicyInvalid(f"{rule.host} has a site in nginx. Remove the site, or use the default for it.")
    names = {RulePlace.of(rule.host).name for rule in rules}
    return Going(rules, only_of(snapshot, rules), names, snapshot.sha256)


@router.post(UNUSED)
async def remove_unused(
    request: Request,
    host: list[str] = Form([]),
    confirmed: str = Form(""),
    sha256: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    required_files(request)
    try:
        going = await in_thread(_unused, request, host)
    except PolicyInvalid as exc:
        return await sites_page(request, 400, message=str(exc))
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001 - whatever is wrong with the file
        return await sites_page(request, 500, message=f"The protection settings could not be read: {exc}")
    if not confirmed or going.sha256 != sha256:
        what = host[0] if len(host) == 1 else f"{len(host)} names"
        return await ask(request, what, UNUSED, [("host", one) for one in host], going, bool(confirmed), kind="")
    status, reason = await policy_refused(request, going)
    if status:
        return await sites_page(request, status, message=reason)
    await in_thread(forget_names, request, going.names)
    if reason := await in_thread(site_removed, request, going.rules):
        did(request, [MAY_STILL_COUNT])
        return await sites_page(request, 500, message=removed_but(", ".join(going.hosts), reason))
    await in_thread(forget_programs, request, going.names)
    named = {"host": host[0]} if len(host) == 1 else {}
    return RedirectResponse("/sites?" + urlencode({"done": "settings-removed", **named}), status_code=303)
