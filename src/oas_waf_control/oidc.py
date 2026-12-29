"""Sign-in through an OpenID Connect provider such as Authelia, authentik or Keycloak: the
authorization code flow with PKCE, state and nonce.

The provider says who somebody is. Whether that person may use this UI is decided here, by
OAS_CONTROL_OIDC_USERS and OAS_CONTROL_OIDC_GROUPS: the UI has no roles, so everybody let in is an administrator."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

import httpx
import jwt

from .config import Settings, secure_url

log = logging.getLogger(__name__)

START_PATH = "/login/oidc"
CALLBACK_PATH = "/login/oidc/callback"
FLOW_SECONDS = 600  # to sign in at the provider
TIMEOUT_SECONDS = 10.0
MAX_ANSWER = 1024 * 1024
CACHE_SECONDS = 3600  # the provider's addresses and keys
NEW_KEYS_SECONDS = 60  # a signature that does not fit asks for the keys again, but not more often
MAX_USED = 10_000
LEEWAY_SECONDS = 60  # between the clocks
MAX_NAME = 100
EVERYBODY = "*"
# only signatures that need the provider's private key: with HS256 or "none" others could make tokens
ALGORITHMS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA")


class OidcError(Exception):
    """The sign-in failed; the text is for the log, not for the browser."""


class NotAllowed(OidcError):
    """The provider knows the account, but neither OAS_CONTROL_OIDC_USERS nor OAS_CONTROL_OIDC_GROUPS lets it in."""


@dataclass(frozen=True)
class Flow:
    """What one sign-in has to come back with. The browser keeps it, signed, until then."""

    state: str
    nonce: str
    verifier: str

    @classmethod
    def new(cls) -> Flow:
        return cls(secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(64))

    @property
    def challenge(self) -> str:
        digest = hashlib.sha256(self.verifier.encode()).digest()
        return base64.urlsafe_b64encode(digest).decode().rstrip("=")


def fingerprint(settings: Settings) -> str:
    """Changes with every setting that decides who gets in, so that a change ends the sessions."""
    parts = (
        settings.oidc_issuer,
        settings.oidc_client_id,
        settings.oidc_username_claim,
        settings.oidc_groups_claim,
        sorted(settings.oidc_users),
        sorted(settings.oidc_groups),
    )
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()[:16]


def _fits(key: dict[str, Any], header: Mapping[str, Any]) -> bool:
    """Whether a key of the provider may have signed a token with this header."""
    return (
        key.get("use", "sig") == "sig"
        and key.get("alg", header["alg"]) == header["alg"]
        and ("kid" not in header or key.get("kid") == header["kid"])
    )


class OidcClient:
    """One HTTP client for all requests; aclose() ends it."""

    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._settings = settings
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        self._provider: tuple[float, dict[str, Any]] | None = None
        self._keys: tuple[float, list[dict[str, Any]]] | None = None  # when they were fetched, the keys
        self._lock = asyncio.Lock()  # one request for the addresses or keys, not one for each sign-in
        self._used: dict[str, float] = {}  # the states that came back, until their cookie has expired

    @property
    def redirect_uri(self) -> str:
        return self._settings.base_url + CALLBACK_PATH

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def _json(self, method: str, url: str, **kwargs: Any) -> dict[str, Any]:
        """The JSON object at a URL of the provider."""
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(transport=self._transport, timeout=TIMEOUT_SECONDS)
        body = b""
        try:
            async with self._client.stream(method, url, **kwargs) as response:
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) > MAX_ANSWER:
                        raise OidcError(f"{url} sent more than {MAX_ANSWER} bytes")
        except httpx.HTTPError as exc:
            raise OidcError(f"{url} cannot be reached: {exc.__class__.__name__} {exc}") from exc
        try:
            value = json.loads(body)
        except ValueError:
            value = None
        if response.status_code != 200:
            reason = ""
            if isinstance(value, dict):
                reason = " ".join(str(value.get(k, "")) for k in ("error", "error_description")).strip()
            raise OidcError(f"{url} answered with HTTP {response.status_code} {reason[:300]!r}")
        if not isinstance(value, dict):
            raise OidcError(f"{url} did not send a JSON object")
        return value

    async def _discover(self) -> dict[str, Any]:
        """The provider's own description. Its addresses are used only if the browser and this UI
        reach them over HTTPS, as the client secret and the tokens go there."""
        async with self._lock:
            if self._provider is None or self._provider[0] <= time.monotonic():
                self._provider = (time.monotonic() + CACHE_SECONDS, await self._description())
            return self._provider[1]

    async def _description(self) -> dict[str, Any]:
        issuer = self._settings.oidc_issuer
        found = await self._json("GET", issuer.rstrip("/") + "/.well-known/openid-configuration")
        if str(found.get("issuer", "")).rstrip("/") != issuer.rstrip("/"):
            raise OidcError(
                f"the provider calls itself {found.get('issuer')!r}; set OAS_CONTROL_OIDC_ISSUER to that if it is right"
            )
        for name in ("authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint"):
            if name == "userinfo_endpoint" and name not in found:
                continue
            if not secure_url(found.get(name), loopback=issuer.startswith("http://")):
                raise OidcError(f"the provider's {name} is not an https:// address: {found.get(name)!r}")
        return found

    async def _key(self, header: Mapping[str, Any], max_age: float = CACHE_SECONDS) -> jwt.PyJWK:
        """The provider's key that a token names. Keys older than `max_age` are fetched again, and
        also newer ones, once in NEW_KEYS_SECONDS, if the key is not among them."""
        provider = await self._discover()
        async with self._lock:
            for age in (max_age, NEW_KEYS_SECONDS):
                if self._keys is None or self._keys[0] + age <= time.monotonic():
                    answer = await self._json("GET", provider["jwks_uri"])
                    found = answer.get("keys")
                    keys = [k for k in found if isinstance(k, dict)] if isinstance(found, list) else []
                    self._keys = (time.monotonic(), keys)
                fitting = [k for k in self._keys[1] if _fits(k, header)]
                if len(fitting) == 1:
                    return jwt.PyJWK(fitting[0], algorithm=header["alg"])
        raise OidcError(f"the provider has no single key {header.get('kid')!r}")

    async def begin(self, flow: Flow) -> str:
        """Where to send the browser."""
        provider = await self._discover()
        scopes = self._settings.oidc_scopes
        if not scopes:
            known = provider.get("scopes_supported") or []
            # a provider may refuse a scope it does not know, and some have the groups in "profile"
            wanted = ["openid", "profile", *(["groups"] if "groups" in known else [])]
            if self._settings.oidc_username_claim == "email":
                wanted.append("email")
            scopes = " ".join(wanted)
        query = {
            "response_type": "code",
            "client_id": self._settings.oidc_client_id,
            "redirect_uri": self.redirect_uri,
            "scope": scopes,
            "state": flow.state,
            "nonce": flow.nonce,
            "code_challenge": flow.challenge,
            "code_challenge_method": "S256",
        }
        address = provider["authorization_endpoint"]
        return address + ("&" if urlsplit(address).query else "?") + urlencode(query)

    async def finish(self, flow: Flow, code: str, iss: str = "") -> str:
        """The name of who signed in, from the code the browser came back with. Raises OidcError,
        and NotAllowed for an account that may not use this UI. Each flow works once."""
        self._use_up(flow)
        provider = await self._discover()
        if iss and iss != provider["issuer"]:
            raise OidcError(f"the answer came from another provider: {iss[:200]!r}")
        tokens = await self._redeem(provider, flow, code)
        claims = await self._identity(provider, flow, tokens.get("id_token"))
        wanted = {self._settings.oidc_username_claim}
        if "email" in wanted:
            wanted.add("email_verified")
        if self._settings.oidc_groups:
            wanted.add(self._settings.oidc_groups_claim)
        if wanted - set(claims) and "userinfo_endpoint" in provider and isinstance(tokens.get("access_token"), str):
            more = await self._json(
                "GET", provider["userinfo_endpoint"], headers={"Authorization": f"Bearer {tokens['access_token']}"}
            )
            if more.get("sub") != claims["sub"]:
                raise OidcError("the user information is about another account than the token")
            claims = {**more, **claims}
        return self._admit(claims)

    def _use_up(self, flow: Flow) -> None:
        now = time.monotonic()
        if len(self._used) >= MAX_USED:
            self._used = {state: until for state, until in self._used.items() if until > now}
        if flow.state in self._used or len(self._used) >= MAX_USED:
            raise OidcError("this sign-in was already used, or there are too many at once")
        self._used[flow.state] = now + FLOW_SECONDS

    async def _redeem(self, provider: dict[str, Any], flow: Flow, code: str) -> dict[str, Any]:
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect_uri,
            "code_verifier": flow.verifier,
        }
        client, secret = self._settings.oidc_client_id, self._settings.oidc_client_secret
        # without a statement of the provider client_secret_basic applies (OpenID Connect Discovery)
        methods = provider.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
        headers = {"Accept": "application/json"}
        if "client_secret_basic" in methods:
            pair = f"{quote(client, safe='')}:{quote(secret, safe='')}"
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
        else:
            data |= {"client_id": client, "client_secret": secret}
        return await self._json("POST", provider["token_endpoint"], data=data, headers=headers)

    def _decode(self, provider: dict[str, Any], token: str, key: jwt.PyJWK, algorithm: str) -> dict[str, Any]:
        return jwt.decode(
            token,
            key,
            algorithms=[algorithm],
            audience=self._settings.oidc_client_id,
            issuer=provider["issuer"],
            leeway=LEEWAY_SECONDS,
            options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce"]},
        )

    async def _identity(self, provider: dict[str, Any], flow: Flow, token: object) -> dict[str, Any]:
        """The checked claims of the ID token."""
        if not isinstance(token, str):
            raise OidcError("the provider sent no ID token")
        client = self._settings.oidc_client_id
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") not in ALGORITHMS:
                raise OidcError(
                    f"the ID token is signed with {header.get('alg')!r}; choose a signing key for this "
                    "application at the provider, so that it uses RS256 or ES256"
                )
            try:
                claims = self._decode(provider, token, await self._key(header), header["alg"])
            except jwt.InvalidSignatureError:  # perhaps a new key under the old name
                claims = self._decode(provider, token, await self._key(header, NEW_KEYS_SECONDS), header["alg"])
        except (jwt.PyJWTError, ValueError, TypeError) as exc:  # the last two for a broken key
            raise OidcError(f"the ID token is not valid: {exc}") from exc
        if not secrets.compare_digest(str(claims["nonce"]).encode(), flow.nonce.encode()):
            raise OidcError("the ID token belongs to another sign-in")
        several = isinstance(claims["aud"], list) and len(claims["aud"]) > 1
        if claims.get("azp", None if several else client) != client:
            raise OidcError("the ID token was issued for another application")
        return claims

    def _admit(self, claims: dict[str, Any]) -> str:
        settings = self._settings
        claim = settings.oidc_username_claim
        name = claims.get(claim)
        if not isinstance(name, str) or not 0 < len(name) <= MAX_NAME or not name.isprintable() or name != name.strip():
            raise OidcError(
                f"the provider sent no usable {claim!r}; see OAS_CONTROL_OIDC_USERNAME_CLAIM and OAS_CONTROL_OIDC_SCOPES"
            )
        if claim == "email" and claims.get("email_verified") is not True:
            raise NotAllowed(f"the provider has not verified the address {name!r}")
        groups = claims.get(settings.oidc_groups_claim)
        groups = [groups] if isinstance(groups, str) else groups if isinstance(groups, list) else []
        if (
            EVERYBODY in settings.oidc_users
            or name in settings.oidc_users
            or any(isinstance(group, str) and group in settings.oidc_groups for group in groups)
        ):
            return name
        raise NotAllowed(
            f"{name!r} is not in OAS_CONTROL_OIDC_USERS and in no group of OAS_CONTROL_OIDC_GROUPS (groups: {groups!r:.300})"
        )
