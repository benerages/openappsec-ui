"""Typed access to what create_app keeps on app.state.

Starlette's app.state takes any attribute, so a typo or a changed type shows only at run time.
Routes and background jobs read it through AppState instead. It is a view, not a copy: tests and
create_app still set the attributes on app.state, and AppState reads them from there."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from fastapi import FastAPI
from starlette.requests import Request

if TYPE_CHECKING:
    from fastapi.templating import Jinja2Templates

    from .agent_status import AgentMonitor
    from .app_containers import ContainerWatch
    from .auth import Authenticator
    from .config import Settings
    from .crowdsec import CrowdSecClient
    from .db import Store
    from .geoip import GeoIP
    from .nginx_version import UpdateCheck
    from .notify.service import Notifier
    from .oidc import OidcClient
    from .proxy_hosts import ProxyHostFiles, Watcher
    from .site_asker import SiteAsker
    from .traffic import AccessLogFollower
    from .tuning import TuningClient
    from .ui_version import UiUpdateCheck
    from .users import UserFile


@dataclass
class AppState:
    app: FastAPI

    @property
    def _raw(self) -> Any:
        return self.app.state

    @property
    def settings(self) -> Settings:
        return self._raw.settings

    @property
    def store(self) -> Store:
        """Set when the app starts (lifespan)."""
        return self._raw.store

    @property
    def notifier(self) -> Notifier:
        """Set when the app starts (lifespan)."""
        return self._raw.notifier

    @property
    def auth(self) -> Authenticator:
        return self._raw.auth

    @property
    def oidc(self) -> OidcClient | None:
        """None without OAS_CONTROL_OIDC_ISSUER."""
        return self._raw.oidc

    @property
    def users(self) -> UserFile | None:
        """None with OAS_CONTROL_AUTH_FILE: the users are kept elsewhere."""
        return self._raw.users

    @property
    def templates(self) -> Jinja2Templates:
        return self._raw.templates

    @property
    def tuning(self) -> TuningClient:
        return self._raw.tuning

    @property
    def crowdsec(self) -> CrowdSecClient:
        return self._raw.crowdsec

    @property
    def agent_monitor(self) -> AgentMonitor:
        return self._raw.agent_monitor

    @property
    def geoip(self) -> GeoIP:
        """Country lookups; off (every lookup None) without OAS_CONTROL_GEOIP_DB."""
        return self._raw.geoip

    @property
    def proxy_files(self) -> ProxyHostFiles | None:
        """None without OAS_CONTROL_PROXY_CONF_DIR."""
        return getattr(self._raw, "proxy_files", None)

    @property
    def reloader(self) -> Watcher | None:
        """None without OAS_CONTROL_PROXY_CONF_DIR."""
        return self._raw.reloader

    @property
    def nginx_updates(self) -> UpdateCheck:
        return self._raw.nginx_updates

    @property
    def ui_updates(self) -> UiUpdateCheck:
        return self._raw.ui_updates

    @property
    def access_log_follower(self) -> AccessLogFollower | None:
        return getattr(self._raw, "access_log_follower", None)

    @property
    def site_asker(self) -> SiteAsker:
        """Set when the app starts (lifespan)."""
        return self._raw.site_asker

    @property
    def container_watch(self) -> ContainerWatch:
        """Set when the app starts (lifespan)."""
        return self._raw.container_watch

    @property
    def follow_lock(self) -> asyncio.Lock:
        """Access lists follow the admin list one change after the other."""
        return self._raw.follow_lock

    @property
    def follow_failed(self) -> dict[str, str]:
        """Access lists that could not follow the admin list, and why."""
        return self._raw.follow_failed

    @follow_failed.setter
    def follow_failed(self, value: dict[str, str]) -> None:
        self._raw.follow_failed = value

    @property
    def own_site_error(self) -> str:
        """Why the rule for this interface could not be written, "" if it was."""
        return self._raw.own_site_error

    @own_site_error.setter
    def own_site_error(self, value: str) -> None:
        self._raw.own_site_error = value

    @property
    def ended_error(self) -> str:
        """Why the ended exceptions could not be deleted, "" if they were."""
        return self._raw.ended_error

    @ended_error.setter
    def ended_error(self, value: str) -> None:
        self._raw.ended_error = value

    @property
    def backup_error(self) -> str:
        """Why the last daily copy of the database failed, "" if it did not."""
        return self._raw.backup_error

    @backup_error.setter
    def backup_error(self, value: str) -> None:
        self._raw.backup_error = value


def app_state(app: FastAPI) -> AppState:
    return AppState(app)


def state(request: Request) -> AppState:
    return AppState(request.app)
