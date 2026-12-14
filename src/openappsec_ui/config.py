"""Runtime configuration from environment variables."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass


def _split(value: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in value.split(",") if item.strip())


@dataclass(frozen=True)
class Settings:
    base_url: str
    policy_path: str = "/ext/appsec/local_policy.yaml"
    agent_container: str = "openappsec-agent"
    docker_host: str = "tcp://socket-proxy:2375"
    tuning_url: str = "http://appsec-tuning-svc"
    tuning_tenant: str = ""
    data_dir: str = "/data"
    retention_days: int = 90
    admin_allow: tuple[str, ...] = ()
    admin_allow_override: tuple[str, ...] = ()
    trusted_proxies: tuple[str, ...] = ()
    crowdsec_lapi_url: str = ""
    crowdsec_bouncer_key: str = ""
    tz: str = "Europe/Zurich"

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Settings:
        base_url = env.get("BASE_URL", "").strip().rstrip("/")
        if not base_url:
            raise ValueError("BASE_URL is required")
        defaults = cls(base_url=base_url)

        def get(name: str, default: str) -> str:
            return env.get(name, "").strip() or default

        try:
            retention = int(get("RETENTION_DAYS", str(defaults.retention_days)))
        except ValueError as exc:
            raise ValueError("RETENTION_DAYS must be an integer") from exc
        if retention < 1:
            raise ValueError("RETENTION_DAYS must be at least 1")

        return cls(
            base_url=base_url,
            policy_path=get("POLICY_PATH", defaults.policy_path),
            agent_container=get("AGENT_CONTAINER", defaults.agent_container),
            docker_host=get("DOCKER_HOST", defaults.docker_host),
            tuning_url=get("TUNING_URL", defaults.tuning_url).rstrip("/"),
            tuning_tenant=get("TUNING_TENANT", ""),
            data_dir=get("DATA_DIR", defaults.data_dir),
            retention_days=retention,
            admin_allow=_split(env.get("ADMIN_ALLOW", "")),
            admin_allow_override=_split(env.get("ADMIN_ALLOW_OVERRIDE", "")),
            trusted_proxies=_split(env.get("TRUSTED_PROXIES", "")),
            crowdsec_lapi_url=get("CROWDSEC_LAPI_URL", "").rstrip("/"),
            crowdsec_bouncer_key=get("CROWDSEC_BOUNCER_KEY", ""),
            tz=get("TZ", defaults.tz),
        )
