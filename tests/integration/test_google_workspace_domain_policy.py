"""Integration regression tests for Google Workspace hosted-domain policy enforcement.

Exercises the real GoogleAdapter, GoogleIDTokenVerifier, and OAuthPipeline
through the HTTP routes (`/auth/oauth/init`, `/auth/oauth/start`,
`/auth/oauth/google/link/start`, `/auth/oauth/google/reauth/start`, and
`/auth/oauth/callback`) using an ephemeral RSA key pair and signed ID tokens
without external network calls.
"""

from __future__ import annotations

import json
import time
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException

from src.Util.oauth.adapters.google import GoogleAdapter
from src.Util.oauth.connections import OAuthConnectionUnavailable, ProjectBinding, ResolvedConnection
from src.Util.oauth.provider import ConnectionConfig, ConnectionSecrets, TokenResponse
from src.Util.oauth_state import OAuthStateStore


pytestmark = pytest.mark.usefixtures("integration_env")

CLIENT_ID = "workspace-policy-client.apps.googleusercontent.com"
PROJECT_HASH = "project-hash-workspace-policy"
API_KEY = "sk_workspace_policy.secret"
RETURN_ORIGIN = "https://app.acme.example"
REDIRECT_URI = "https://bff.acme.example/auth/oauth/callback"
LINK_USER_ID = "usr-workspace-link-1"
LINK_USER_HASH = "uh-workspace-link-1"


@pytest.fixture(scope="module")
def google_rsa():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk.update({"kid": "google-test-kid", "alg": "RS256", "use": "sig"})
    return private_key, {"keys": [jwk]}


def _sign_google_id_token(private_key, *, nonce: str, **claim_overrides) -> tuple[str, dict]:
    now = int(time.time())
    claims = {
        "iss": "https://accounts.google.com",
        "aud": CLIENT_ID,
        "azp": CLIENT_ID,
        "sub": "google-sub-workspace-001",
        "email": "member@acme.example",
        "email_verified": True,
        "nonce": nonce,
        "iat": now - 10,
        "exp": now + 300,
    }
    claims.update(claim_overrides)
    token = jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "google-test-kid"})
    return token, claims


class _SignedGoogleAdapter(GoogleAdapter):
    """Real GoogleAdapter with only the outbound token-exchange HTTP call replaced."""

    def __init__(self, private_key, claim_factory):
        self._private_key = private_key
        self._claim_factory = claim_factory
        self.last_claims: dict = {}

    async def exchange_code(self, connection, secrets, tx, callback):
        token, claims = _sign_google_id_token(self._private_key, nonce=tx.nonce, **self._claim_factory())
        self.last_claims = claims
        return TokenResponse({"id_token": token, "access_token": "ephemeral-google-access-token"})


class _SingleGoogleSource:
    name = "db"

    def __init__(self, adapter: GoogleAdapter, *, restrictions: dict | None):
        self.resolved = ResolvedConnection(
            config=ConnectionConfig(
                connection_id="oac-google-workspace",
                provider_type="google",
                client_id=CLIENT_ID,
                scopes="openid email",
                identity_namespace="google",
                display_name="Google",
                restrictions=restrictions or {},
            ),
            binding=ProjectBinding(
                binding_id="pob-google-workspace",
                connection_key="google",
                project_id="prj-workspace",
                project_hash=PROJECT_HASH,
                enabled=True,
                login_enabled=True,
                link_enabled=True,
                provisioning_mode="both",
                default_user_group_id="grp-workspace",
                default_user_group_hash="ugh-workspace",
                redirect_uris=(REDIRECT_URI,),
                return_origins=(RETURN_ORIGIN,),
            ),
            adapter=adapter,
        )

    def get_binding(self, *, project_hash: str | None, connection_key: str) -> ResolvedConnection:
        if project_hash != PROJECT_HASH or connection_key != "google":
            raise OAuthConnectionUnavailable("not_configured", "binding_not_found")
        return self.resolved

    def get_by_ids(self, *, connection_id: str, binding_id: str) -> ResolvedConnection:
        if connection_id != self.resolved.config.connection_id or binding_id != self.resolved.binding.binding_id:
            raise OAuthConnectionUnavailable("not_configured", "binding_not_found")
        return self.resolved

    def load_secrets(self, resolved: ResolvedConnection) -> ConnectionSecrets:
        return ConnectionSecrets(client_secret="test-google-client-secret")

    def list_project_bindings(self, *, project_hash: str) -> list[ResolvedConnection]:
        return [self.resolved] if project_hash == PROJECT_HASH else []


async def _fake_api_key_context(api_key: str):
    if api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")
    return {"project_hash": PROJECT_HASH, "user_id": "svc-workspace", "auth_method": "api_key"}


def _project():
    return SimpleNamespace(
        id="prj-workspace",
        project_hash=PROJECT_HASH,
        project_name="Workspace Project",
        project_description=None,
        is_active=True,
        archived=False,
    )


def _user(user_id: str = "usr-workspace-1", email: str = "member@acme.example"):
    return SimpleNamespace(
        id=user_id,
        user_hash=f"uh-{user_id}",
        username=user_id,
        email=email,
        auth_generation=1,
        user_type="consumer",
        is_active=True,
    )


@contextmanager
def _wired_google(
    monkeypatch,
    google_rsa,
    *,
    restrictions: dict | None,
    claims: dict,
    cross_check_transform=None,
):
    private_key, jwks = google_rsa
    adapter = _SignedGoogleAdapter(private_key, lambda: dict(claims))
    source = _SingleGoogleSource(adapter, restrictions=restrictions)
    monkeypatch.setenv("OAUTH_ENABLED", "true")

    def _fake_cross_check(id_token_value: str, *, audience: str, clock_skew_in_seconds: int):
        base = dict(adapter.last_claims)
        return cross_check_transform(base) if cross_check_transform is not None else base

    with ExitStack() as stack:
        stack.enter_context(patch("src.routes.auth_oauth.get_connection_source", lambda **_: source))
        stack.enter_context(patch("src.middleware.authentication.validate_api_key_context", _fake_api_key_context))
        stack.enter_context(patch("src.Util.oauth.http.CachedJWKSFetcher.fetch_jwks", return_value=jwks))
        stack.enter_context(patch("src.Util.google_id_token_verifier._default_google_auth_verify", side_effect=_fake_cross_check))
        yield source, adapter


async def _run_login_callback(client):
    init = await client.post(
        "/auth/oauth/init",
        headers={"X-API-Key": API_KEY},
        json={"connection": "google", "return_origin": RETURN_ORIGIN},
    )
    assert init.status_code == 200, init.text
    start = await client.post(
        "/auth/oauth/start",
        json={"init_token": init.json()["init_token"], "redirect_uri": REDIRECT_URI},
        follow_redirects=False,
    )
    assert start.status_code == 303, start.text
    state = parse_qs(urlparse(start.headers["location"]).query)["state"][0]
    return await client.get("/auth/oauth/callback", params={"code": "fake-google-code", "state": state})


@contextmanager
def _authenticated_session(db):
    from src.Util import auth_lifecycle

    user = SimpleNamespace(
        id=LINK_USER_ID, user_hash=LINK_USER_HASH, username="link-user", auth_generation=1, user_type="consumer", is_active=True
    )
    project = _project()
    group = SimpleNamespace(id="grp-workspace", group_name="Workspace Members")
    db["get_user_by_hash"].return_value = user
    db["get_project_by_hash"].return_value = project
    db["get_user_groups_in_project_by_hash"].return_value = [group]
    db["get_user_accessible_projects"].return_value = [project]
    db["get_user_permissions"].return_value = []
    with ExitStack() as stack:
        with patch.object(auth_lifecycle, "_utc_now", return_value=datetime.now(timezone.utc)):
            pair = auth_lifecycle.issue_project_token_pair(
                user=vars(user), project=vars(project), groups=[group.group_name]
            )
        hooks = {
            name + "_fn": db[name]
            for name in (
                "get_user_by_hash",
                "get_project_by_hash",
                "get_user_groups_in_project_by_hash",
                "get_user_permissions",
                "get_user_accessible_projects",
            )
        }
        stack.enter_context(
            patch(
                "src.routes.auth_oauth.validate_access_session",
                side_effect=lambda token: auth_lifecycle.validate_access_session(token, **hooks),
            )
        )
        stack.enter_context(patch("src.Util.session_plan.resolve_session_plan", return_value=None))
        yield {"Authorization": "Bearer " + pair.access_token}, pair.access_claims["session_id"]


# ─────────────────────────────────────────────────────────────── login flows

@pytest.mark.asyncio
@pytest.mark.parametrize("hd_claim", ["acme.example", "ACME.EXAMPLE"])
async def test_restricted_google_login_grants_access_for_verified_allowed_workspace_domain(
    client, monkeypatch, google_rsa, db_patcher, hd_claim
):
    with _wired_google(
        monkeypatch,
        google_rsa,
        restrictions={"hosted_domains": ["acme.example"]},
        claims={"email": "member@acme.example", "hd": hd_claim},
    ), db_patcher() as db:
        db["get_user_by_external_account"].return_value = None
        db["check_username_email_available"].return_value = True
        db["create_consumer_user_from_external_account"].return_value = _user()
        db["get_user_accessible_projects"].return_value = [_project()]
        db["get_project_by_hash"].return_value = _project()
        db["get_user_groups_for_user"].return_value = []

        callback = await _run_login_callback(client)

    assert callback.status_code == 200, callback.text
    assert callback.json()["project"]["project_hash"] == PROJECT_HASH
    assert "access_token" in callback.cookies
    assert db["create_consumer_user_from_external_account"].called


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "claims",
    [
        {"email": "personal@gmail.com"},                                # personal account: no hd claim
        {"email": "unmanaged@acme.example"},                            # consumer Google account with corp email, no hd
        {"email": "member@acme.example", "hd": ""},                     # empty hd claim
        {"email": "outsider@other.example", "hd": "other.example"},     # disallowed Workspace domain
        {"email": "sub@sub.acme.example", "hd": "sub.acme.example"},    # unlisted subdomain
    ],
)
async def test_restricted_google_login_denies_identities_failing_workspace_policy(
    client, monkeypatch, google_rsa, db_patcher, claims
):
    with _wired_google(
        monkeypatch,
        google_rsa,
        restrictions={"hosted_domains": ["acme.example"]},
        claims=claims,
    ), db_patcher() as db:
        db["get_user_by_external_account"].return_value = _user()
        callback = await _run_login_callback(client)

    assert callback.status_code == 401, callback.text
    assert callback.json()["error"]["code"] == "EXT_8023"
    assert "access_token" not in callback.cookies
    assert not db["get_user_by_external_account"].called
    assert not db["create_consumer_user_from_external_account"].called
    assert "acme.example" not in callback.text
    assert "other.example" not in callback.text


@pytest.mark.asyncio
async def test_restricted_google_login_denies_when_google_auth_cross_check_disagrees_on_hd(
    client, monkeypatch, google_rsa, db_patcher
):
    with _wired_google(
        monkeypatch,
        google_rsa,
        restrictions={"hosted_domains": ["acme.example"]},
        claims={"email": "member@acme.example", "hd": "acme.example"},
        # Match every critical claim except hd (omitted by cross-check).
        cross_check_transform=lambda claims: {k: v for k, v in claims.items() if k != "hd"},
    ), db_patcher() as db:
        callback = await _run_login_callback(client)

    assert callback.status_code == 401, callback.text
    assert callback.json()["error"]["code"] == "EXT_8019"
    assert "access_token" not in callback.cookies
    assert not db["create_consumer_user_from_external_account"].called


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_restrictions", [{"hosted_domains": ["acme.example", "*"]}, {"hosted_domains": 123}])
async def test_malformed_hosted_domains_fails_closed_at_runtime(
    client, monkeypatch, google_rsa, db_patcher, bad_restrictions
):
    with _wired_google(
        monkeypatch,
        google_rsa,
        restrictions=bad_restrictions,
        claims={"email": "member@acme.example", "hd": "acme.example"},
    ), db_patcher() as db:
        callback = await _run_login_callback(client)

    assert callback.status_code == 503, callback.text
    assert callback.json()["error"]["code"] == "EXT_8010"
    assert "access_token" not in callback.cookies
    assert not db["create_consumer_user_from_external_account"].called


@pytest.mark.asyncio
@pytest.mark.parametrize("restrictions", [None, {}, {"hosted_domains": []}, {"hosted_domains": ["*"]}])
@pytest.mark.parametrize(
    "claims",
    [
        {"email": "public@gmail.com"},
        {"email": "member@any-workspace.example", "hd": "any-workspace.example"},
    ],
)
async def test_public_google_connections_allow_consumer_and_workspace_accounts(
    client, monkeypatch, google_rsa, db_patcher, restrictions, claims
):
    with _wired_google(
        monkeypatch,
        google_rsa,
        restrictions=restrictions,
        claims=claims,
    ), db_patcher() as db:
        db["get_user_by_external_account"].return_value = _user(email=claims["email"])
        db["get_user_accessible_projects"].return_value = [_project()]
        db["get_project_by_hash"].return_value = _project()
        db["get_user_groups_for_user"].return_value = []

        callback = await _run_login_callback(client)

    assert callback.status_code == 200, callback.text
    assert "access_token" in callback.cookies


# ───────────────────────────────────────────────────────── link & reauth flows

@pytest.mark.asyncio
async def test_restricted_google_link_and_reauth_enforce_workspace_domain_policy(
    client, fake_redis, monkeypatch, google_rsa, db_patcher
):
    # 1. Consumer account without hd is denied on link and does not write a link.
    with _wired_google(
        monkeypatch,
        google_rsa,
        restrictions={"hosted_domains": ["acme.example"]},
        claims={"email": "personal@gmail.com"},
    ), db_patcher() as db:
        with _authenticated_session(db) as (auth_headers, _):
            start = await client.post(
                "/auth/oauth/google/link/start",
                headers=auth_headers,
                json={"return_origin": RETURN_ORIGIN},
                follow_redirects=False,
            )
            state = parse_qs(urlparse(start.headers["location"]).query)["state"][0]
            denied_link = await client.get("/auth/oauth/callback", params={"code": "c", "state": state})

    assert denied_link.status_code == 401
    assert denied_link.json()["error"]["code"] == "EXT_8023"
    assert not db["link_external_account"].called

    # 2. Consumer account without hd is denied on reauth and never records recent reauth.
    store = OAuthStateStore(redis_client=fake_redis)
    with _wired_google(
        monkeypatch,
        google_rsa,
        restrictions={"hosted_domains": ["acme.example"]},
        claims={"email": "personal@gmail.com"},
    ), db_patcher() as db:
        with _authenticated_session(db) as (auth_headers, session_id):
            start = await client.post(
                "/auth/oauth/google/reauth/start",
                headers=auth_headers,
                json={"return_origin": RETURN_ORIGIN},
                follow_redirects=False,
            )
            state = parse_qs(urlparse(start.headers["location"]).query)["state"][0]
            denied_reauth = await client.get("/auth/oauth/callback", params={"code": "c", "state": state})

    assert denied_reauth.status_code == 401
    assert denied_reauth.json()["error"]["code"] == "EXT_8023"
    assert not store.has_recent_reauth(user_id=LINK_USER_ID, session_id=session_id)

    # 3. Eligible Workspace account succeeds for both link and reauth.
    with _wired_google(
        monkeypatch,
        google_rsa,
        restrictions={"hosted_domains": ["acme.example"]},
        claims={"email": "member@acme.example", "hd": "acme.example"},
    ), db_patcher() as db:
        db["get_user_by_external_account"].return_value = None
        db["link_external_account"].return_value = {"status": "linked"}
        with _authenticated_session(db) as (auth_headers, _):
            start = await client.post(
                "/auth/oauth/google/link/start",
                headers=auth_headers,
                json={"return_origin": RETURN_ORIGIN},
                follow_redirects=False,
            )
            state = parse_qs(urlparse(start.headers["location"]).query)["state"][0]
            ok_link = await client.get("/auth/oauth/callback", params={"code": "c", "state": state})

    assert ok_link.status_code == 200, ok_link.text
    assert db["link_external_account"].called

    with _wired_google(
        monkeypatch,
        google_rsa,
        restrictions={"hosted_domains": ["acme.example"]},
        claims={"email": "member@acme.example", "hd": "acme.example"},
    ), db_patcher() as db:
        db["get_user_by_external_account"].return_value = SimpleNamespace(
            id=LINK_USER_ID, user_type="consumer", is_active=True
        )
        with _authenticated_session(db) as (auth_headers, session_id):
            start = await client.post(
                "/auth/oauth/google/reauth/start",
                headers=auth_headers,
                json={"return_origin": RETURN_ORIGIN},
                follow_redirects=False,
            )
            state = parse_qs(urlparse(start.headers["location"]).query)["state"][0]
            ok_reauth = await client.get("/auth/oauth/callback", params={"code": "c", "state": state})

    assert ok_reauth.status_code == 200, ok_reauth.text
    assert store.has_recent_reauth(user_id=LINK_USER_ID, session_id=session_id)
