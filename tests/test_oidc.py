"""Sign-in through an OpenID Connect provider: the settings, the checks of the token, and the pages."""

import json
import re
import time
from base64 import b64decode
from html import unescape
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from conftest import BASE_URL, TEST_PASSWORD, TEST_USER, csrf_post
from oas_waf_control.auth import SESSION_COOKIE
from oas_waf_control.config import Settings
from oas_waf_control.oidc import OidcClient
from support import login

ISSUER = "https://auth.example.com/application/o/ui/"
CLIENT, SECRET = "appsec-ui", "s3cret:/+"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def jwk(key, kid="k1", alg=jwt.algorithms.RSAAlgorithm):
    return {**json.loads(alg.to_jwk(key.public_key())), "kid": kid, "use": "sig"}


class Provider:
    """Stands in for the provider; each test changes what it answers."""

    def __init__(self):
        self.about = {
            "issuer": ISSUER,
            "authorization_endpoint": "https://auth.example.com/authorize",
            "token_endpoint": "https://auth.example.com/token",
            "jwks_uri": "https://auth.example.com/jwks",
            "userinfo_endpoint": "https://auth.example.com/userinfo",
            "scopes_supported": ["openid", "profile", "groups"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        }
        self.keys = [jwk(KEY)]
        self.claims, self.userinfo = {}, {"sub": "u1", "preferred_username": "anna", "groups": ["admins"]}
        self.sign = {"key": KEY, "algorithm": "RS256", "headers": {"kid": "k1"}}
        self.token_status, self.nonce, self.requests = 200, "", []

    def id_token(self):
        now = int(time.time())
        base = {"iss": ISSUER, "aud": CLIENT, "sub": "u1", "iat": now, "exp": now + 300, "nonce": self.nonce}
        return jwt.encode({k: v for k, v in {**base, **self.claims}.items() if v is not None}, **self.sign)

    def __call__(self, request):
        self.requests.append(request)
        path = request.url.path
        if path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json=self.about)
        if path == "/jwks":
            return httpx.Response(200, json={"keys": self.keys})
        if path == "/token":
            if self.token_status != 200:
                return httpx.Response(self.token_status, json={"error": "invalid_client"})
            return httpx.Response(200, json={"id_token": self.id_token(), "access_token": "at", "token_type": "Bearer"})
        assert path == "/userinfo" and request.headers["authorization"] == "Bearer at"
        return httpx.Response(200, json=self.userinfo)

    def asked(self, path):
        return [r for r in self.requests if r.url.path == path]


@pytest.fixture
def provider():
    return Provider()


@pytest.fixture
def start(make_client, provider):
    def make(**settings):
        base = {
            "oidc_issuer": ISSUER,
            "oidc_client_id": CLIENT,
            "oidc_client_secret": SECRET,
            "oidc_label": "Authelia",
            "oidc_groups": ("admins",),
            "auth_file": "",
        }
        client = make_client(signed_in=False, **{**base, **settings})
        client.app.state.oidc = OidcClient(client.app.state.settings, transport=httpx.MockTransport(provider))
        return client

    return make


def begin(client, provider, next_url="/events?open=1"):
    """Go to the provider; the parameters it was sent."""
    r = client.get("/login/oidc", params={"next": next_url}, follow_redirects=False)
    assert r.status_code == 303
    query = {k: v[0] for k, v in parse_qs(urlsplit(r.headers["location"]).query).items()}
    provider.nonce = query["nonce"]
    return query


def come_back(client, query, **kw):
    params = {"code": "c0de", "state": query["state"], **kw}
    headers = {"sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate"}
    return client.get("/login/oidc/callback", params=params, headers=headers, follow_redirects=False)


def leads_to(response):
    assert response.status_code == 200
    return unescape(re.search(r'content="0; url=([^"]*)"', response.text)[1])


def attempt(client, provider, **kw):
    """Sign in; where it ends."""
    return leads_to(come_back(client, begin(client, provider), **kw))


# signing in


def test_sign_in(start, provider):
    client = start()
    page = client.get("/login?next=/sites").text
    assert "Sign in with Authelia" in page and "/login/oidc?next=/sites" in page and 'type="password"' in page
    query = begin(client, provider)
    assert query["redirect_uri"] == f"{BASE_URL}/login/oidc/callback" and query["scope"] == "openid profile groups"
    assert query["code_challenge_method"] == "S256" and query["response_type"] == "code"
    r = come_back(client, query)
    assert leads_to(r) == "/events?open=1"
    cookies = r.headers.get_list("set-cookie")
    assert any(c.startswith(SESSION_COOKIE) and "samesite=strict" in c.lower() for c in cookies)
    (token,) = provider.asked("/token")
    sent = {k: v[0] for k, v in parse_qs(token.content.decode()).items()}
    assert sent["code"] == "c0de" and sent["redirect_uri"] == query["redirect_uri"] and "client_secret" not in sent
    assert b64decode(token.headers["authorization"].removeprefix("Basic ")) == b"appsec-ui:s3cret%3A%2F%2B"
    page = client.get("/account").text
    assert "<strong>anna</strong> through Authelia" in page and "/account/password" not in page
    # the code and the state work only once
    assert "problem=expired" in leads_to(come_back(client, query))


def test_the_flow_cookie_comes_back_from_another_site(start):
    cookie = start().get("/login/oidc", follow_redirects=False).headers["set-cookie"].lower()
    assert (
        cookie.startswith("__host-oidc=") and "samesite=lax" in cookie and "httponly" in cookie and "secure" in cookie
    )


def test_the_secret_in_the_body_if_the_provider_wants_that(start, provider):
    provider.about["token_endpoint_auth_methods_supported"] = ["client_secret_post"]
    assert attempt(start(), provider) == "/events?open=1"
    sent = parse_qs(provider.asked("/token")[0].content.decode())
    assert sent["client_secret"] == [SECRET] and "authorization" not in provider.asked("/token")[0].headers


def test_scopes(start, provider):
    provider.about["scopes_supported"] = ["openid", "profile", "email"]  # authentik: the groups are in profile
    assert begin(start(), provider)["scope"] == "openid profile"
    assert begin(start(oidc_scopes="openid roles"), provider)["scope"] == "openid roles"


def test_claims_of_the_token_count_before_the_user_information(start, provider):
    provider.claims = {"preferred_username": "berta", "groups": ["admins"]}
    assert attempt(start(), provider) == "/events?open=1" and not provider.asked("/userinfo")


def test_a_new_key_of_the_provider_is_fetched(start, provider):
    client = start()
    assert attempt(client, provider) == "/events?open=1"
    oidc = client.app.state.oidc
    oidc._keys = (oidc._keys[0] - 61, oidc._keys[1])
    new = ec.generate_private_key(ec.SECP256R1())
    provider.keys = [jwk(KEY), jwk(new, "k2", jwt.algorithms.ECAlgorithm)]
    provider.sign = {"key": new, "algorithm": "ES256", "headers": {"kid": "k2"}}
    assert attempt(client, provider) == "/events?open=1" and len(provider.asked("/jwks")) == 2


# who may come in


@pytest.mark.parametrize(
    "options, userinfo, enters",
    [
        ({}, {}, True),
        ({}, {"groups": ["users"]}, False),
        ({}, {"groups": "admins"}, True),
        ({}, {"groups": None}, False),
        ({"oidc_groups": (), "oidc_users": ("anna",)}, {}, True),
        ({"oidc_groups": (), "oidc_users": ("Anna", "bob")}, {}, False),
        ({"oidc_groups": (), "oidc_users": ("*",)}, {"groups": []}, True),
        ({"oidc_groups_claim": "roles"}, {"roles": ["admins"], "groups": []}, True),
        ({"oidc_groups": (), "oidc_users": ("a@x.ch",), "oidc_username_claim": "email"}, {"email": "a@x.ch"}, False),
        (
            {"oidc_groups": (), "oidc_users": ("a@x.ch",), "oidc_username_claim": "email"},
            {"email": "a@x.ch", "email_verified": True},
            True,
        ),
    ],
)
def test_who_may_use_the_ui(start, provider, options, userinfo, enters):
    provider.userinfo |= userinfo
    client = start(**options)
    where = attempt(client, provider)
    assert ("problem=denied" in where) is not enters
    assert client.get("/settings/users", follow_redirects=False).status_code == (200 if enters else 303)
    if not enters:
        assert "may not use this UI" in client.get(where).text


@pytest.mark.parametrize("name", ["", " anna", "a\nb", "x" * 101, None, 7])
def test_unusable_names(start, provider, name):
    provider.userinfo["preferred_username"] = name
    assert "problem=failed" in attempt(start(), provider)


# what must not be accepted


@pytest.mark.parametrize(
    "claims",
    [
        {"nonce": "other"},
        {"nonce": None},
        {"aud": "another-app"},
        {"aud": [CLIENT, "another-app"]},
        {"azp": "another-app"},
        {"iss": "https://evil.example/"},
        {"exp": int(time.time()) - 3600},
        {"exp": None},
        {"sub": "u2"},  # not the account of the user information
        {"sub": None},
    ],
)
def test_wrong_tokens(start, provider, claims):
    client = start()
    query = begin(client, provider)
    provider.claims = claims
    assert "problem=failed" in leads_to(come_back(client, query))
    assert client.get("/account", follow_redirects=False).status_code == 303


@pytest.mark.parametrize(
    "sign",
    [
        {"key": OTHER_KEY, "algorithm": "RS256", "headers": {"kid": "k1"}},
        {"key": KEY, "algorithm": "RS256", "headers": {"kid": "unknown"}},
        {"key": SECRET * 5, "algorithm": "HS256", "headers": {"kid": "k1"}},
        {"key": None, "algorithm": "none"},
    ],
)
def test_wrong_signatures(start, provider, sign, caplog):
    provider.sign = sign
    assert "problem=failed" in attempt(start(), provider)
    if sign["algorithm"] == "HS256":
        assert "choose a signing key" in caplog.text


def test_several_audiences_with_this_application_as_the_party(start, provider):
    provider.claims = {"aud": [CLIENT, "api"], "azp": CLIENT}
    assert attempt(start(), provider) == "/events?open=1"


def test_answers_that_do_not_belong_to_this_browser(start, provider):
    client = start()
    query = begin(client, provider)
    assert "problem=expired" in leads_to(come_back(client, {"state": "x" * 43}))
    assert "problem=expired" in leads_to(come_back(client, {"state": ""}))
    assert "problem=expired" in leads_to(come_back(start(), query))  # another browser
    assert not provider.asked("/token")
    assert "problem=failed" in leads_to(come_back(client, query, iss="https://evil.example"))
    client = start()
    client.cookies.set("__Host-oidc", "e30.99999999999.AAAA", domain=urlsplit(BASE_URL).hostname)
    assert "problem=expired" in leads_to(come_back(client, {"state": ""}))


def test_refusals_and_failures_of_the_provider(start, provider, caplog):
    assert "problem=refused" in attempt(start(), provider, code="", error="access_denied")
    assert "problem=failed" in attempt(start(), provider, code="", error="<script>")
    provider.token_status = 401
    assert "problem=failed" in attempt(start(), provider)
    assert "invalid_client" in caplog.text and SECRET not in caplog.text
    provider.about["token_endpoint"] = "http://auth.example.com/token"
    assert "problem=failed" in leads_to(start().get("/login/oidc", follow_redirects=False))
    provider.about = {**Provider().about, "issuer": "https://evil.example"}
    assert "problem=failed" in leads_to(start().get("/login/oidc", follow_redirects=False))


@pytest.mark.parametrize(
    "target", ["//evil.example", "/\\evil.example", "/\t/evil.example", "https://evil.example", ""]
)
def test_the_way_back_stays_in_this_ui(start, provider, target):
    client = start()
    assert leads_to(come_back(client, begin(client, provider, target))) == "/"


def test_the_way_back_is_escaped(start, provider):
    client = start()
    r = come_back(client, begin(client, provider, '/events?a="><script>x</script>'))
    assert "<script>" not in r.text


def test_the_admin_list_comes_first(start, make_client, provider):
    client = make_client(ip="203.0.113.5", signed_in=False, oidc_issuer=ISSUER, oidc_users=("*",))
    for path in ("/login", "/login/oidc", "/login/oidc/callback"):
        assert client.get(path, follow_redirects=False).status_code == 403


# sessions


def test_a_local_user_of_the_same_name_is_another_account(start, provider):
    client = start()
    provider.userinfo["preferred_username"] = TEST_USER
    attempt(client, provider)
    r = csrf_post(client, "/account/password", {"current": TEST_PASSWORD, "as_user": TEST_USER})
    assert r.status_code == 409 and "through the provider" in r.text
    auth = client.app.state.auth
    before = auth.sessions.current(TEST_USER)
    token = client.cookies.get(SESSION_COOKIE)
    assert auth.session(token).sso
    assert csrf_post(client, "/logout").status_code == 303
    assert auth.session(token) is None and auth.sessions.current(TEST_USER) == before


def test_another_rule_for_who_may_come_in_ends_the_sessions(start, provider):
    client = start()
    attempt(client, provider)
    token = client.cookies.get(SESSION_COOKIE)
    assert start().app.state.auth.session(token)
    assert start(oidc_groups=("others",)).app.state.auth.session(token) is None
    assert start(oidc_issuer="").app.state.auth.session(token) is None


def test_without_passwords(start, make_client, provider):
    token = make_client().cookies.get(SESSION_COOKIE)
    client = start(password_login=False)
    assert 'type="password"' not in client.get("/login").text
    assert login(client, password=TEST_PASSWORD, user=TEST_USER).status_code == 403
    assert client.app.state.auth.session(token) is None
    assert attempt(client, provider) == "/events?open=1"
    assert "<code>OAS_CONTROL_PASSWORD_LOGIN</code> is off" in client.get("/account").text


def test_without_a_provider(make_client):
    client = make_client(signed_in=False)
    assert "Sign in with" not in client.get("/login").text
    assert client.get("/login/oidc").status_code == 404 and client.get("/login/oidc/callback").status_code == 404


# settings

ENV = {
    "OAS_CONTROL_BASE_URL": BASE_URL,
    "OAS_CONTROL_OIDC_ISSUER": ISSUER,
    "OAS_CONTROL_OIDC_CLIENT_ID": CLIENT,
    "OAS_CONTROL_OIDC_CLIENT_SECRET": SECRET,
    "OAS_CONTROL_OIDC_GROUPS": "admins, ops",
}


def test_settings(tmp_path):
    s = Settings.from_env(ENV)
    assert s.oidc_groups == ("admins", "ops") and s.password_login and SECRET not in repr(s)
    (tmp_path / "secret").write_text("from-file\n")
    env = {**ENV, "OAS_CONTROL_OIDC_CLIENT_SECRET": "", "OAS_CONTROL_OIDC_CLIENT_SECRET_FILE": str(tmp_path / "secret")}
    assert Settings.from_env(env).oidc_client_secret == "from-file"


@pytest.mark.parametrize(
    "change, says",
    [
        ({"OAS_CONTROL_OIDC_ISSUER": "http://auth.example.com"}, "https"),
        ({"OAS_CONTROL_OIDC_ISSUER": "https://auth.example.com?x"}, "https"),
        ({"OAS_CONTROL_OIDC_ISSUER": "", "OAS_CONTROL_PASSWORD_LOGIN": "0"}, "OAS_CONTROL_PASSWORD_LOGIN"),
        ({"OAS_CONTROL_OIDC_CLIENT_ID": ""}, "OAS_CONTROL_OIDC_CLIENT_ID"),
        ({"OAS_CONTROL_OIDC_CLIENT_SECRET": ""}, "OAS_CONTROL_OIDC_CLIENT_SECRET"),
        ({"OAS_CONTROL_OIDC_CLIENT_SECRET": "", "OAS_CONTROL_OIDC_CLIENT_SECRET_FILE": "/nowhere"}, "cannot be read"),
        ({"OAS_CONTROL_OIDC_GROUPS": ""}, "OAS_CONTROL_OIDC_USERS"),
        ({"OAS_CONTROL_OIDC_SCOPES": "profile"}, "openid"),
    ],
)
def test_half_a_setup_stops_the_start(change, says):
    with pytest.raises(ValueError, match=says):
        Settings.from_env({**ENV, **change})


# after the review


def test_a_flow_works_once_even_with_a_copy_of_the_cookie(start, provider):
    client = start()
    query = begin(client, provider)
    cookie = client.cookies.get("__Host-oidc")
    assert leads_to(come_back(client, query)) == "/events?open=1"
    client.cookies.set("__Host-oidc", cookie, domain=urlsplit(BASE_URL).hostname)
    assert "problem=failed" in leads_to(come_back(client, query)) and len(provider.asked("/token")) == 1


def test_another_site_cannot_start_a_sign_in(start, provider):
    r = start().get("/login/oidc?next=/sites", headers={"sec-fetch-site": "cross-site"}, follow_redirects=False)
    assert leads_to(r) == "/login?next=%2Fsites" and "set-cookie" not in r.headers and not provider.requests


def test_a_long_way_back_does_not_break_the_cookie(start, provider):
    client = start()
    assert attempt_to(client, provider, "/events?q=" + "a" * 1500).endswith("a" * 1500)
    assert attempt_to(client, provider, "/events?q=" + "\u00e4" * 900) == "/"


def attempt_to(client, provider, target):
    return leads_to(come_back(client, begin(client, provider, target)))


def test_the_address_as_name_asks_for_its_scope(start, provider):
    assert begin(start(oidc_username_claim="email"), provider)["scope"] == "openid profile groups email"


def test_a_new_key_under_the_old_name(start, provider):
    client = start()
    assert attempt(client, provider) == "/events?open=1"
    provider.keys, provider.sign = [jwk(OTHER_KEY)], {**provider.sign, "key": OTHER_KEY}
    assert "problem=failed" in attempt(client, provider)  # the keys were fetched a moment ago
    oidc = client.app.state.oidc
    oidc._keys = (oidc._keys[0] - 61, oidc._keys[1])
    assert attempt(client, provider) == "/events?open=1" and len(provider.asked("/jwks")) == 2


def test_the_key_for_the_algorithm(start, provider):
    ec_key = ec.generate_private_key(ec.SECP256R1())
    provider.keys = [{**jwk(KEY), "alg": "RS256"}, {**jwk(ec_key, "k2", jwt.algorithms.ECAlgorithm), "alg": "ES256"}]
    provider.sign = {"key": KEY, "algorithm": "RS256"}  # names no key
    assert attempt(start(), provider) == "/events?open=1" and len(provider.asked("/jwks")) == 1


def test_an_https_provider_cannot_send_us_to_plain_http_here(start, provider):
    provider.about["token_endpoint"] = "http://127.0.0.1/token"
    assert "problem=failed" in leads_to(start().get("/login/oidc", follow_redirects=False))


def test_the_audit_log_says_who_came_in_and_how_it_ended(start, provider):
    def last(client):
        return [(x.user, x.action, x.result) for x in client.app.state.store.audit(1)]

    client = start()
    come_back(client, {"state": "x" * 43})  # nobody began this one
    assert last(client) == []
    attempt(client, provider)
    ((user, *rest),) = last(client)
    assert user.startswith("oidc:") and rest == ["Sign-in", "done"]
    csrf_post(client, "/settings/asking", {"on": "1"})
    assert last(client) == [(user, "Finding outages switched", "done")]
    for client, more, result in ((start(), {"code": "", "error": "access_denied"}, "refused"), (start(), {}, "failed")):
        provider.token_status = 401
        attempt(client, provider, **more)
        assert last(client) == [("unknown name", "Sign-in", result)]
