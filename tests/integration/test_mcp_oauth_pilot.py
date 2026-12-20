"""One real ASGI issuer, the SDK transport, real session JWTs and isolated Redis/DB boundaries."""

import asyncio
import base64
import hashlib
import json
import logging
import re
import secrets
import time
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import fakeredis
import httpx
import pytest

from tests.integration.mcp_catalog import temporary_bindings
from fastapi import FastAPI, Form, HTTPException, Request
from redis.exceptions import ConnectionError as RedisConnectionError

from src.mcp_auth import admin, federation, protocol_access_log_filter
from src.mcp_auth.bindings import Binding
from src.mcp_auth.catalog import Catalog, Resource
from src.mcp_auth.config import (
    ACCESS_SCOPE,
    INTERNAL_RESOURCE,
    OFFLINE_SCOPE,
    PROJECT_SCOPE,
    TOOLS_READ,
    TOOLS_WRITE,
    OAuthClient,
    Settings,
    digest,
)
from src.mcp_auth.endpoints import BROWSER_COOKIE
from src.mcp_auth.installation import install
from src.mcp_auth.issuer import REFRESH_TTL
from src.mcp_auth.resource import PRM_PATH
from src.middleware.log_privacy import ReferrerPolicy
from src.Util import auth_lifecycle
from src.Util.cache_manager import cache_manager

ORIGIN = "https://issuer.example"
RESOURCE = ORIGIN + "/mcp"
CALLBACK = "http://127.0.0.1:32100/callback"


@pytest.fixture
async def pilot(monkeypatch):
    store = fakeredis.FakeRedis()
    members = ["readers"]
    user = SimpleNamespace(
        id="1", user_hash="user-a", username="reader", auth_generation=1, user_type="consumer", is_active=True
    )
    project = SimpleNamespace(id="2", project_hash="project-a", project_name="Project A", is_active=True)
    monkeypatch.setattr(auth_lifecycle, "redis_client", store)
    monkeypatch.setattr(cache_manager, "redis", store)
    monkeypatch.setattr(auth_lifecycle, "_default_get_user_by_hash", lambda *a, **kw: user)
    monkeypatch.setattr(auth_lifecycle, "_default_get_project_by_hash", lambda _: project)
    monkeypatch.setattr(auth_lifecycle, "_default_get_user_groups_in_project_by_hash", lambda *_: members)
    monkeypatch.setattr(auth_lifecycle, "_default_get_user_permissions", lambda _: [])
    monkeypatch.setattr(auth_lifecycle, "_default_get_user_accessible_projects", lambda _: [project])
    monkeypatch.setattr("src.Util.session_plan.resolve_session_plan", lambda *a, **kw: None)
    clients = {
        name: OAuthClient(name, ("http://127.0.0.1/callback",), resource_ids=(INTERNAL_RESOURCE, "external"),
                          bindings=(Binding(name + "-internal", INTERNAL_RESOURCE), Binding(name + "-ext", "external")))
        for name in ("codex-cli", "other")
    }
    settings = Settings(ORIGIN)
    local = Resource(
        INTERNAL_RESOURCE, RESOURCE, "api.auth", ("project-a",), True, 1, digest("fixture-introspection")
    )
    external = Resource(
        "external",
        "https://external.example/mcp",
        "Reports",
        ("project-a",),
        True,
        1,
        digest("external-secret"),
    )
    resources = {r.resource_id: r for r in (local, external)}
    catalog = Mock(spec=Catalog)
    catalog.client.side_effect = clients.get
    catalog.resource_for.side_effect = lambda aud: next(
        (r for r in resources.values() if r.audience == aud), None
    )
    catalog.resource_by_id.side_effect = resources.get
    catalog.login_projects.side_effect = lambda _, kind, resource: {
        k: n
        for k, n in (("project-a", "Project A"), ("project-b", "Project B"))
        if (kind == "root" or k == "project-a") and resource.accepts_project(k)
    }
    catalog.settings.return_value = {
        "client_ids": ["codex-cli"],
        "enabled_skills": ["users"],
        "mutations_enabled": False,
        "revision": 1,
    }
    catalog.policies.return_value = (
        catalog.settings.return_value,
        {
            name: {"tool_name": name, "enabled": True, "required_permissions": [], "revision": 1}
            for name in ("get_current_project", "users__list_all_users", "users__reset_user_password")
        },
    )
    monkeypatch.setenv("OAUTH_ENABLED", "false")

    app = FastAPI()
    # As in src.main: the app-wide no-referrer default must not replace the
    # consent page's strict-origin, or browsers send `Origin: null` on consent.
    app.add_middleware(ReferrerPolicy)
    app.state.calls = []

    async def read_users(request: Request, limit: int = 10):
        from src.Util.auth_flow import access_token_session_id
        from src.Util.db.db_enhanced import validate_session

        token = request.headers["authorization"].split()[1]
        current = validate_session(token)
        app.state.calls.append((current.user_id, token, access_token_session_id(token)))
        return {"password": "must-be-redacted", "limit": limit, "user": current.user_hash}

    async def change_user(user_hash: str, new_password: str = Form(...)):
        app.state.calls.append(("write", user_hash))
        return {"changed": True, "password": new_password}

    read_users.__module__ = change_user.__module__ = "src.routes.users"
    read_users.__name__ = "list_all_users"
    change_user.__name__ = "reset_user_password"
    app.add_api_route("/users/list", read_users, methods=["GET"])
    app.add_api_route("/users/{user_hash}/reset-password", change_user, methods=["POST"])
    monkeypatch.setattr("src.Util.db.db_users.get_user_type", lambda _: user.user_type)
    app.include_router(admin.router)
    app.include_router(admin.connections_router)
    install(app, settings, store, catalog)
    pair = auth_lifecycle.issue_project_token_pair(user=user, project=project)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as http:
        http.cookies.set("access_token", pair.access_token)
        yield SimpleNamespace(
            http=http,
            pair=pair,
            members=members,
            store=store,
            user=user,
            clients=clients,
            resources=resources,
            catalog=catalog,
            issuer=app.state.mcp_issuer,
            app=app,
        )


def authorization(**overrides):
    verifier = secrets.token_urlsafe(40)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    params = {
        "response_type": "code",
        "redirect_uri": CALLBACK,
        "resource": RESOURCE,
        "client_id": "codex-cli",
        "scope": PROJECT_SCOPE,
        "state": "test-state",
        "code_challenge_method": "S256",
        "code_challenge": challenge,
    }
    return params | overrides, verifier


async def ticket(http, params):
    page = await http.get("/oauth/authorize", params=params)
    assert page.status_code == 200 and "Project A" in page.text
    assert page.headers["referrer-policy"] == "strict-origin"
    return re.search(r'name="ticket" type="hidden" value="([^"]+)"', page.text)[1]


async def approved(http, *, consent=None, **kwargs):
    params, verifier = authorization(**kwargs)
    response = await http.post(
        "/oauth/consent", data={"ticket": await ticket(http, params), "decision": "allow", **(consent or {})}
    )
    assert response.status_code == 302
    location = urlsplit(response.headers["location"])
    assert location._replace(query="").geturl() == params["redirect_uri"]
    query = parse_qs(location.query)
    assert query["iss"] == [ORIGIN] and query["state"] == [params["state"]]
    return {
        "grant_type": "authorization_code",
        "code": query["code"][0],
        "client_id": params["client_id"],
        "resource": params["resource"],
        "code_verifier": verifier,
    }


async def call_tool(http, token, *, list_tools=False, name="get_current_project", arguments=None):
    meta = {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {},
    }
    method = "tools/list" if list_tools else "tools/call"
    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "application/json, text/event-stream",
        "Mcp-Method": method,
        "MCP-Protocol-Version": "2026-07-28",
    }
    params = {"_meta": meta}
    if not list_tools:
        params.update(name=name, arguments=arguments or {})
        headers["Mcp-Name"] = name
    return await http.post(
        "/mcp", headers=headers, json={"jsonrpc": "2.0", "method": method, "id": 1, "params": params}
    )


async def test_discovery_and_browser_identity_boundary(pilot):
    http = pilot.http
    challenge = await http.post("/mcp")
    assert challenge.status_code == 401 and ORIGIN + PRM_PATH in challenge.headers["www-authenticate"]
    assert (await http.get(PRM_PATH)).json()["authorization_servers"] == [ORIGIN]
    metadata = (await http.get("/.well-known/oauth-authorization-server")).json()
    assert metadata["issuer"] == ORIGIN and metadata["grant_types_supported"] == [
        "authorization_code",
        "refresh_token",
    ]
    assert (await call_tool(http, pilot.pair.access_token)).status_code == 401
    assert (await call_tool(http, pilot.pair.refresh_token)).status_code == 401
    http.cookies.clear()
    page = await http.get("/oauth/authorize", params=authorization()[0])
    assert 'action="/auth/login"' in page.text and 'name="ticket"' not in page.text


@pytest.mark.parametrize(
    ("override", "expected"),
    [
        ({"resource": ORIGIN + "/different"}, "invalid_target"),
        ({"code_challenge_method": "plain"}, "invalid_request"),
        ({"scope": "project.admin"}, "invalid_scope"),
    ],
)
async def test_authorization_rejections_preserve_issuer_and_state(pilot, override, expected):
    response = await pilot.http.get("/oauth/authorize", params=authorization(**override)[0])
    result = parse_qs(urlsplit(response.headers["location"]).query)
    assert result["error"] == [expected] and result["iss"] == [ORIGIN] and result["state"] == ["test-state"]


async def test_callback_and_consent_binding(pilot, caplog):
    http = pilot.http
    bad = await http.get(
        "/oauth/authorize", params=authorization(redirect_uri="https://other.example/callback")[0]
    )
    assert bad.status_code == 400 and "location" not in bad.headers
    data = {"ticket": await ticket(http, authorization()[0]), "decision": "deny"}
    assert (
        await http.post("/oauth/consent", data=data, headers={"Origin": "https://other.example"})
    ).status_code == 400
    with caplog.at_level(logging.WARNING, logger="src.mcp_auth.endpoints"):
        assert (await http.post("/oauth/consent", data=data, headers={"Origin": "null"})).status_code == 400
    assert "MCP consent refused: origin null (HTTP 400)" in caplog.text
    assert data["ticket"] not in caplog.text
    cookie = http.cookies.get(BROWSER_COOKIE)
    http.cookies.delete(BROWSER_COOKIE)
    assert (await http.post("/oauth/consent", data=data)).status_code == 403
    http.cookies.set(BROWSER_COOKIE, cookie)
    denial = await http.post("/oauth/consent", data=data)
    assert parse_qs(urlsplit(denial.headers["location"]).query)["error"] == ["access_denied"]
    assert (await http.post("/oauth/consent", data=data)).status_code == 403


async def test_repeated_resource_is_one_audience(pilot):
    params, _ = authorization()
    pairs = list(params.items())
    assert await ticket(pilot.http, pairs + [("resource", RESOURCE)])
    different = await pilot.http.get("/oauth/authorize", params=pairs + [("resource", ORIGIN + "/other")])
    assert different.json()["error"] == "invalid_target"
    duplicate_client = await pilot.http.get("/oauth/authorize", params=pairs + [("client_id", "other")])
    assert duplicate_client.json()["error"] == "invalid_request"


async def test_exchange_single_use_and_rechecks_membership(pilot):
    http = pilot.http
    form = await approved(http)
    for change, expected in [
        ({"resource": ORIGIN}, "invalid_target"),
        ({"client_id": "other"}, "invalid_grant"),
        ({"redirect_uri": CALLBACK + "2"}, "invalid_grant"),
        ({"code_verifier": secrets.token_urlsafe(40)}, "invalid_grant"),
    ]:
        assert (await http.post("/oauth/token", data=form | change)).json()["error"] == expected
    missing = {key: val for key, val in form.items() if key != "resource"}
    assert (await http.post("/oauth/token", data=missing)).json()["error"] == "invalid_target"
    replies = await asyncio.gather(http.post("/oauth/token", data=form), http.post("/oauth/token", data=form))
    assert sorted(reply.status_code for reply in replies) == [200, 400]
    issued = next(reply for reply in replies if reply.status_code == 200)
    assert issued.headers["cache-control"] == "no-store" and "refresh_token" not in issued.json()
    token = issued.json()["access_token"]
    assert (await call_tool(http, token)).json()["result"]["structuredContent"] == {
        "project_hash": "project-a",
        "project_name": "Project A",
    }
    assert (await http.post("/oauth/introspect", data={"token": token})).status_code == 401
    auth = ("api-auth-mcp", "fixture-introspection")
    data = (await http.post("/oauth/introspect", data={"token": token}, auth=auth)).json()
    assert data["active"] and data["aud"] == RESOURCE and data["scope"] == PROJECT_SCOPE
    pilot.members.clear()
    assert (await call_tool(http, token)).status_code == 401
    assert (await http.post("/oauth/introspect", data={"token": token}, auth=auth)).json() == {
        "active": False
    }


async def test_logout_and_origin_close_access(pilot):
    http = pilot.http
    token = (await http.post("/oauth/token", data=await approved(http) | {"redirect_uri": CALLBACK})).json()[
        "access_token"
    ]
    assert (await http.post("/mcp", headers={"Origin": "https://different.example"})).status_code == 403
    auth_lifecycle.revoke_refresh_family(pilot.pair.access_claims["family_id"], reason="test_logout")
    assert (await call_tool(http, token)).status_code == 401


async def test_redis_outage_fails_closed(pilot, monkeypatch):
    http = pilot.http
    issued = await http.post("/oauth/token", data=await approved(http))

    def offline(*args):
        raise RedisConnectionError("test backend unavailable")

    monkeypatch.setattr(pilot.store, "get", offline)
    read = await call_tool(http, issued.json()["access_token"])
    assert read.status_code == 503 and read.json()["error"] == "temporarily_unavailable"


async def test_unsupported_grants_and_malformed_parameters(pilot):
    http = pilot.http
    for grant_type in ("client_credentials", "password"):
        reply = await http.post("/oauth/token", data={"grant_type": grant_type, "client_id": "codex-cli"})
        assert reply.status_code == 400 and reply.json()["error"] == "unsupported_grant_type"
    invalid = await http.get("/oauth/authorize", params=authorization(response_type='"')[0])
    assert invalid.status_code == 400 and "location" not in invalid.headers


async def test_consent_cannot_follow_browser_into_another_family(pilot):
    http = pilot.http
    first_ticket = await ticket(http, authorization()[0])
    project = SimpleNamespace(id="2", project_hash="project-a", project_name="Project A")
    next_family = auth_lifecycle.issue_project_token_pair(user=pilot.user, project=project)
    http.cookies.set("access_token", next_family.access_token)
    denied = await http.post("/oauth/consent", data={"ticket": first_ticket, "decision": "allow"})
    assert denied.status_code == 403 and "location" not in denied.headers


async def test_credentials_expire_in_redis(pilot):
    http = pilot.http
    pending = await ticket(http, authorization()[0])
    (consent_key,) = pilot.store.scan_iter(match="mcp_oauth:*:consent:*")
    assert 0 < pilot.store.ttl(consent_key) <= 300
    pilot.store.expire(consent_key, 0)
    assert (
        await http.post("/oauth/consent", data={"ticket": pending, "decision": "allow"})
    ).status_code == 403
    form = await approved(http)
    (code_key,) = pilot.store.scan_iter(match="mcp_oauth:*:code:*")
    assert 0 < pilot.store.ttl(code_key) <= 90
    pilot.store.expire(code_key, 0)
    assert (await http.post("/oauth/token", data=form)).json()["error"] == "invalid_grant"
    token = (await http.post("/oauth/token", data=await approved(http))).json()["access_token"]
    (token_key,) = pilot.store.scan_iter(match="mcp_oauth:*:access:*")
    assert 0 < pilot.store.ttl(token_key) <= 600
    pilot.store.expire(token_key, 0)
    assert (await call_tool(http, token)).status_code == 401


def test_public_api_origin_is_the_only_issuer_configuration(monkeypatch):
    monkeypatch.delenv("PUBLIC_API_BASE_URL", raising=False)
    assert Settings.from_env() is None
    monkeypatch.setenv("PUBLIC_API_BASE_URL", " ")
    assert Settings.from_env() is None
    for origin in (ORIGIN, ORIGIN + "/", ORIGIN + ":443", "  https://ISSUER.example/  "):
        monkeypatch.setenv("PUBLIC_API_BASE_URL", origin)
        settings = Settings.from_env()
        assert settings == Settings(ORIGIN)
        assert settings.resource == RESOURCE
        assert settings.allowed_hosts == ("issuer.example", "issuer.example:443")
    monkeypatch.setenv("PUBLIC_API_BASE_URL", "https://localhost:8443/")
    assert Settings.from_env().allowed_hosts == ("localhost:8443",)
    for issuer in (
        "http://example.org",
        ORIGIN + "/path",
        ORIGIN + "?q=1",
        ORIGIN + "#frag",
        "https://user@issuer.example",
        ORIGIN + ":0",
        ORIGIN + ":65536",
        ORIGIN + "//",
    ):
        monkeypatch.setenv("PUBLIC_API_BASE_URL", issuer)
        with pytest.raises(ValueError):
            Settings.from_env()


def test_dashboard_loopback_clients_and_access_log_redaction():
    codex = OAuthClient("codex-cli", ("http://127.0.0.1/callback",))
    claude = OAuthClient("claude-code", ("http://localhost:8411/callback",))
    assert codex.check_redirect_uri(CALLBACK)
    assert not codex.check_redirect_uri(CALLBACK + "/other")
    assert not claude.check_redirect_uri("http://localhost:8412/callback")
    args = ("127.0.0.1", "GET", "/oauth/authorize?state=private", "1.1", 200)
    record = logging.makeLogRecord({"args": args})
    assert protocol_access_log_filter.filter(record) and record.args[2] == "/oauth/authorize"


async def issue(pilot, **kwargs):
    form = await approved(pilot.http, **kwargs)
    reply = await pilot.http.post("/oauth/token", data=form)
    assert reply.status_code == 200
    return reply.json()


async def introspect(pilot, token, resource_id="external", secret="external-secret"):
    response = await pilot.http.post("/oauth/introspect", data={"token": token}, auth=(resource_id, secret))
    assert response.status_code == 200
    return response.json()


PUBLISHED_ID = "https://tools.example/identity/client.json"
PUBLISHED_CALLBACK = "https://tools.example/oauth/return"


def document_request(resource_ids, *, client_id=PUBLISHED_ID, callbacks=None):
    return {
        "client_metadata_url": client_id,
        "document": {
            "client_id": client_id,
            "client_name": "Test client",
            "redirect_uris": callbacks or [PUBLISHED_CALLBACK],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        },
        "resource_ids": resource_ids,
        "enabled": True,
    }


@pytest.mark.parametrize("registered,callback", [
    (PUBLISHED_CALLBACK, PUBLISHED_CALLBACK),
    ("http://localhost/return", "http://localhost:51988/return"),
    ("http://127.0.0.1/return", "http://127.0.0.1:50998/return"),
])
async def test_registered_document_login_without_client_credentials(pilot, registered, callback):
    client_id = "https://native.example/app/metadata.json"
    pilot.clients[client_id] = OAuthClient(client_id, (registered,), "Published", ("external",),
                                              bindings=(Binding("external-doc", "external"),))
    metadata = (await pilot.http.get("/.well-known/oauth-authorization-server")).json()
    assert metadata["client_id_metadata_document_supported"] is True
    resource = pilot.resources["external"].audience
    params = dict(client_id=client_id, resource=resource, scope=f"{ACCESS_SCOPE} {OFFLINE_SCOPE}",
                  redirect_uri=callback)
    token = await issue(pilot, **params)
    identity = await introspect(pilot, token["access_token"])
    assert identity["active"] and identity["client_id"] == client_id and identity["aud"] == resource
    renewed = await pilot.http.post("/oauth/token", data=dict(grant_type="refresh_token",
        refresh_token=token["refresh_token"], client_id=client_id, resource=resource))
    assert renewed.status_code == 200
    assert (await pilot.http.post("/oauth/revoke", data=dict(
        token=renewed.json()["access_token"], client_id=client_id))).status_code == 200
    assert not (await introspect(pilot, renewed.json()["access_token"]))["active"]


async def test_document_identity_requires_current_explicit_binding(pilot):
    client = OAuthClient(PUBLISHED_ID, (PUBLISHED_CALLBACK,), "Published", ("external",),
                         bindings=(Binding("external-doc", "external"),))
    params, _ = authorization(resource=pilot.resources["external"].audience, client_id=PUBLISHED_ID,
                              redirect_uri=PUBLISHED_CALLBACK, scope=ACCESS_SCOPE)
    http = pilot.http
    unknown = await http.get("/oauth/authorize", params=params)
    assert unknown.json()["error"] == "invalid_client"
    pilot.clients[PUBLISHED_ID] = replace(client, enabled=False)
    assert (await http.get("/oauth/authorize", params=params)).json()["error"] == "invalid_client"
    pilot.clients[PUBLISHED_ID] = client
    for override in ({"client_id": PUBLISHED_ID + "?other"}, {"redirect_uri": PUBLISHED_CALLBACK + "/other"},
                     {"resource": RESOURCE, "scope": PROJECT_SCOPE}):
        page = await http.get("/oauth/authorize", params=params | override)
        assert page.status_code in (302, 400, 401) and "ticket" not in page.text
    pending = await ticket(http, params)
    pilot.clients[PUBLISHED_ID] = replace(client, revision=2)
    stale = await http.post("/oauth/consent", data={"ticket": pending, "decision": "allow"})
    assert stale.status_code == 403


async def test_import_validates_identity_and_public_flow_before_writing(pilot):
    pilot.app.dependency_overrides[admin.require_oauth_root] = lambda: pilot.user
    data = document_request(["external"])
    for change in (
        {"client_id": PUBLISHED_ID + "/other"},
        {"token_endpoint_auth_method": "client_secret_basic"},
        {"token_endpoint_auth_methods_supported": ["none", "client_secret_post"]},
        {"client_secret": "invalid-fixture"},
        {"redirect_uris": ["https://tools.example/return#bad"]},
        {"grant_types": ["client_credentials"]},
    ):
        reply = await pilot.http.post("/admin/mcp/clients", json=data | {"document": data["document"] | change})
        assert reply.status_code == 422
    for url in ("http://client.example/document", "https://client.example/", "https://client.example/a/../b",
                "https://client.example/%2e/client", "https://user@client.example/doc", ORIGIN):
        reply = await pilot.http.post("/admin/mcp/clients", json=document_request(["external"], client_id=url))
        assert reply.status_code == 422
    pilot.catalog.save_published_client.assert_not_called()


@pytest.mark.parametrize("size", [100, 101, 117, 255, 256])
async def test_published_client_url_is_never_truncated(pilot, size):
    pilot.app.dependency_overrides[admin.require_oauth_root] = lambda: pilot.user
    identifier = "https://client.example/".ljust(size, "x")
    data = document_request(["external"], client_id=identifier)
    pilot.catalog.save_published_client.return_value = {"id": identifier}
    response = await pilot.http.post("/admin/mcp/clients", json=data)
    if size > 255:
        assert response.status_code == 422
        pilot.catalog.save_published_client.assert_not_called()
    else:
        assert response.status_code == 201
        saved = pilot.catalog.save_published_client.call_args.args[0]
        assert saved.document.client_id == saved.client_metadata_url == identifier


@pytest.mark.real_db
async def test_one_published_client_across_public_and_private_resources(pilot, real_db_conn, monkeypatch):
    from urllib.parse import quote

    # Isolate the registration tables for this connection, keeping the real SQL
    # and the application endpoints, project checks and token issuer in the path.
    with real_db_conn.cursor() as cur:
        for table in ("mcp_oauth_resources", "mcp_oauth_clients", "mcp_internal_settings"):
            cur.execute(f"SHOW CREATE TABLE {table}")
            cur.execute(cur.fetchone()["Create Table"].replace("CREATE TABLE", "CREATE TEMPORARY TABLE", 1))
        temporary_bindings(cur)
    db = Mock(wraps=real_db_conn)
    db.close = Mock()
    monkeypatch.setattr("src.mcp_auth.catalog.get_connection", lambda: db)
    store = Catalog()
    store.bootstrap(Settings(ORIGIN))
    for method in ("client", "resource_for", "resource_by_id", "save_published_client", "save_client", "save_resource"):
        setattr(pilot.catalog, method, getattr(store, method))
    http = pilot.http
    pilot.app.dependency_overrides[admin.require_oauth_root] = lambda: pilot.user
    project_b = "project-b"
    # The issuer fixture's ordinary project session is bound to project-a.
    with real_db_conn.cursor() as cur:
        cur.execute("CREATE TEMPORARY TABLE projects (project_hash VARCHAR(255) PRIMARY KEY)")
        cur.executemany("INSERT INTO projects (project_hash) VALUES (%s)", [("project-a",), (project_b,)])
    public = "https://public.example/mcp"
    private = "https://team.example/services/assistant"
    third = "https://independent.example/mcp"

    async def register(name, audience, projects):
        body = dict(display_name=name, audience=audience, project_hashes=projects, enabled=True)
        response = await http.post("/admin/mcp/resources", json=body)
        assert response.status_code == 201
        return response.json()

    a = await register("Public catalog", public, None)
    b = await register("Team & <drafts>", private, ["project-a"])
    c = await register("Other project", third, [project_b])
    body = document_request([a["id"], b["id"]])
    created = await http.post("/admin/mcp/clients", json=body)
    assert created.status_code == 201 and created.json() == {"id": PUBLISHED_ID}
    assert (await http.post("/admin/mcp/clients", json=body)).status_code == 409
    assert store.client(PUBLISHED_ID + " ") is None
    assert not store.client(PUBLISHED_ID).secret_digest
    params = dict(client_id=PUBLISHED_ID, redirect_uri=PUBLISHED_CALLBACK, scope=f"{ACCESS_SCOPE} {OFFLINE_SCOPE}")
    public_token = await issue(pilot, resource=public, **params)
    private_token = await issue(pilot, resource=private, **params)
    assert (await introspect(pilot, public_token["access_token"], a["id"], a["secret"]))["aud"] == public
    assert (await introspect(pilot, private_token["access_token"], b["id"], b["secret"]))["aud"] == private
    assert not (await introspect(pilot, public_token["access_token"], b["id"], b["secret"]))["active"]
    unauthorized = await http.get("/oauth/authorize", params=authorization(resource=third, **params)[0])
    assert parse_qs(urlsplit(unauthorized.headers["location"]).query)["error"] == ["invalid_target"]
    page = await http.get("/oauth/authorize", params=authorization(resource=private, **params)[0])
    assert "Team &amp; &lt;drafts&gt;" in page.text and "Public catalog" not in page.text
    blocked = await http.get("/oauth/authorize", params=authorization(
        resource=private, login_project=project_b, **params)[0])
    assert blocked.status_code == 403

    path = "/admin/mcp/clients/" + quote(PUBLISHED_ID, safe="")
    settings = dict(display_name="Test client", enabled=True, resource_ids=[a["id"], c["id"]],
                    redirect_uris=[PUBLISHED_CALLBACK], revision=1)
    assert (await http.put(path, json=settings | {"redirect_uris": ["https://other.example/cb"]})).status_code == 422
    assert (await http.put(path, json=settings)).status_code == 200
    assert (await http.put(path, json=settings)).status_code == 409
    assert (await introspect(pilot, public_token["access_token"], a["id"], a["secret"]))["active"]
    assert not (await introspect(pilot, private_token["access_token"], b["id"], b["secret"]))["active"]
    stale = await http.post("/oauth/token", data=dict(grant_type="refresh_token", client_id=PUBLISHED_ID,
        refresh_token=private_token["refresh_token"], resource=private))
    assert stale.json()["error"] == "invalid_grant"
    assert (await http.get("/oauth/authorize", params=authorization(resource=third, **params)[0])).status_code == 403
    denied = await http.get("/oauth/authorize", params=authorization(resource=private, **params)[0])
    assert parse_qs(urlsplit(denied.headers["location"]).query)["error"] == ["invalid_target"]
    current = await issue(pilot, resource=public, **params)
    assert (await http.put(path, json=settings | {"enabled": False, "revision": 2})).status_code == 200
    assert not (await introspect(pilot, current["access_token"], a["id"], a["secret"]))["active"]
    new_callback = "https://tools.example/auth/complete"
    changed = document_request([a["id"]], callbacks=[new_callback]) | {"revision": 3}
    assert (await http.put("/admin/mcp/clients/other", json=changed)).status_code == 422
    assert (await http.put(path, json=changed)).status_code == 200
    old = await http.get("/oauth/authorize", params=authorization(resource=public, **params)[0])
    assert old.status_code == 400 and "location" not in old.headers
    token = await issue(pilot, resource=public, **(params | {"redirect_uri": new_callback}))
    assert (await introspect(pilot, token["access_token"], a["id"], a["secret"]))["active"]


async def test_independent_services_receive_identity_and_enforce_their_own_policy(pilot, monkeypatch):
    ext = pilot.resources["external"]
    external = (await issue(pilot, resource=ext.audience, scope=ACCESS_SCOPE))["access_token"]
    internal = (await issue(pilot))["access_token"]
    identity = await introspect(pilot, external)
    assert set(identity) == {"active", "iss", "sub", "aud", "client_id", "scope", "exp", "project_hash"}
    assert (identity["active"], identity["sub"], identity["aud"], identity["scope"]) == (
        True,
        "user-a",
        ext.audience,
        ACCESS_SCOPE,
    )
    assert await introspect(pilot, internal) == {"active": False}
    assert await introspect(pilot, external, INTERNAL_RESOURCE, "fixture-introspection") == {"active": False}
    assert (await call_tool(pilot.http, external)).status_code == 401

    async def exposed():
        result = await call_tool(pilot.http, internal, list_tools=True)
        assert result.status_code == 200
        return [tool["name"] for tool in result.json()["result"]["tools"]]

    assert await exposed() == ["get_current_project"]
    rule = pilot.catalog.policies.return_value[1]["get_current_project"]
    rule["required_permissions"] = ["view_reports"]
    assert await exposed() == []
    denied = (await call_tool(pilot.http, internal)).json()["result"]
    assert denied["isError"] and "structuredContent" not in denied
    monkeypatch.setattr(auth_lifecycle, "_default_get_user_permissions", lambda _: ["view_reports"])
    assert await exposed() == ["get_current_project"]
    assert (await call_tool(pilot.http, internal)).json()["result"]["structuredContent"][
        "project_hash"
    ] == "project-a"
    rule["enabled"] = False
    assert await exposed() == []
    assert (await call_tool(pilot.http, internal)).json()["result"]["isError"]
    pilot.resources[INTERNAL_RESOURCE] = replace(
        pilot.resources[INTERNAL_RESOURCE], enabled=False, revision=2
    )
    assert (await call_tool(pilot.http, internal)).status_code == 404
    assert (await pilot.http.get(PRM_PATH)).status_code == 404
    assert await introspect(pilot, external) == identity


async def test_internal_resource_accepts_rotated_access_not_browser_or_refresh_tokens(pilot):
    http = pilot.http
    pair = await issue(pilot, scope=f"{PROJECT_SCOPE} {OFFLINE_SCOPE}")
    initial = await call_tool(http, pair["access_token"])
    assert initial.json()["result"]["structuredContent"]["project_hash"] == "project-a"
    assert pilot.store.expire(pilot.issuer.key("access", pair["access_token"]), 0)

    stale = await call_tool(http, pair["access_token"])
    assert stale.status_code == 401
    assert 'error="invalid_token"' in stale.headers["www-authenticate"]
    assert ORIGIN + PRM_PATH in stale.headers["www-authenticate"]
    request = {"grant_type": "refresh_token", "client_id": "codex-cli",
               "refresh_token": pair["refresh_token"], "resource": RESOURCE}
    endpoint = (await http.get("/.well-known/oauth-authorization-server")).json()["token_endpoint"]
    response = await http.post(endpoint, data=request)
    assert response.status_code == 200
    renewed = response.json()
    assert renewed["refresh_token"] != pair["refresh_token"]
    for forbidden in (pair["access_token"], renewed["refresh_token"], pilot.pair.access_token):
        assert (await call_tool(http, forbidden)).status_code == 401
    reply = await call_tool(http, renewed["access_token"])
    assert reply.json()["result"]["structuredContent"] == initial.json()["result"]["structuredContent"]


async def test_refresh_rotation_replay_revocation_and_client_isolation(pilot):
    ext = pilot.resources["external"].audience

    async def authorize_external():
        return await issue(pilot, resource=ext, scope=f"{ACCESS_SCOPE} {OFFLINE_SCOPE}")

    initial = await authorize_external()
    independent = await authorize_external()
    data = {
        "grant_type": "refresh_token",
        "refresh_token": initial["refresh_token"],
        "client_id": "codex-cli",
        "resource": ext,
    }
    http = pilot.http
    assert (await http.post("/oauth/token", data=data | {"resource": RESOURCE})).json()[
        "error"
    ] == "invalid_target"
    assert (await http.post("/oauth/token", data=data | {"client_id": "other"})).json()[
        "error"
    ] == "invalid_grant"
    assert (await http.post("/oauth/token", data=data | {"scope": PROJECT_SCOPE})).json()[
        "error"
    ] == "invalid_scope"
    new = await http.post("/oauth/token", data=data)
    assert new.status_code == 200 and new.json()["refresh_token"] != initial["refresh_token"]
    assert (await introspect(pilot, new.json()["access_token"]))["active"]
    assert (await http.post("/oauth/token", data=data)).json()["error"] == "invalid_grant"
    assert await introspect(pilot, new.json()["access_token"]) == {"active": False}
    assert await introspect(pilot, initial["access_token"]) == {"active": False}
    assert (
        await http.post("/oauth/revoke", data={"client_id": "other", "token": independent["access_token"]})
    ).status_code == 200
    assert (await introspect(pilot, independent["access_token"]))["active"]
    revoke = {"client_id": "codex-cli", "token": independent["refresh_token"]}
    assert (await http.post("/oauth/revoke", data=revoke)).status_code == 200
    assert (await http.post("/oauth/revoke", data=revoke)).status_code == 200
    assert await introspect(pilot, independent["access_token"]) == {"active": False}


OFFLINE_ACCESS = f"{ACCESS_SCOPE} {OFFLINE_SCOPE}"


def advance(monkeypatch, seconds):
    """Move the issuer's clock only. Redis keeps real time, so its keys stay as written."""
    start = time.time()
    monkeypatch.setattr("src.mcp_auth.issuer.time", SimpleNamespace(time=lambda: start + seconds))


def sign_in_again(pilot):
    project = SimpleNamespace(id="2", project_hash="project-a", project_name="Project A")
    pair = auth_lifecycle.issue_project_token_pair(user=pilot.user, project=project)
    pilot.http.cookies.set("access_token", pair.access_token)


async def renew(pilot, refresh_token):
    ext = pilot.resources["external"].audience
    data = {"grant_type": "refresh_token", "client_id": "codex-cli", "resource": ext}
    return await pilot.http.post("/oauth/token", data=data | {"refresh_token": refresh_token})


async def test_external_connection_renews_while_used_and_outlives_its_browser_session(pilot, monkeypatch):
    ext = pilot.resources["external"].audience
    connection = await issue(pilot, resource=ext, scope=OFFLINE_ACCESS)
    own_tools = await issue(pilot, scope=f"{PROJECT_SCOPE} {OFFLINE_SCOPE}")

    async def lifetimes():
        items = (await pilot.http.get("/auth/mcp/connections")).json()["items"]
        return {item["resource"]: item["expires_at"] - item["created_at"] for item in items}

    # The browser session lasts 72 hours. Only api.auth's own tools inherit what is left of it.
    spans = await lifetimes()
    assert spans[ext] == REFRESH_TTL and 0 < spans[RESOURCE] <= 72 * 3600

    auth_lifecycle.revoke_refresh_family(pilot.pair.access_claims["family_id"], reason="logout")
    assert (await introspect(pilot, connection["access_token"]))["active"]
    assert (await call_tool(pilot.http, own_tools["access_token"])).status_code == 401

    # A renewal restarts the idle limit, as a refresh restarts the login's.
    advance(monkeypatch, 20 * 86400)
    renewed = await renew(pilot, connection["refresh_token"])
    assert renewed.status_code == 200
    assert (await introspect(pilot, renewed.json()["access_token"]))["active"]
    sign_in_again(pilot)
    span = (await lifetimes())[ext]
    assert 20 * 86400 + REFRESH_TTL <= span < 20 * 86400 + REFRESH_TTL + 60

    # Without a renewal it ends when the limit runs out.
    advance(monkeypatch, 20 * 86400 + REFRESH_TTL + 60)
    late = await renew(pilot, renewed.json()["refresh_token"])
    assert late.status_code == 400 and late.json()["error"] == "invalid_grant"


@pytest.mark.parametrize("event", ["password_changed", "signed_out_everywhere", "deactivated", "left_project"])
async def test_account_changes_end_an_external_connection(pilot, event):
    connection = await issue(pilot, resource=pilot.resources["external"].audience, scope=OFFLINE_ACCESS)
    assert (await introspect(pilot, connection["access_token"]))["active"]
    if event == "password_changed":
        pilot.user.auth_generation = 2
    elif event == "signed_out_everywhere":
        auth_lifecycle.revoke_user_auth_state(pilot.user.id, reason="user_type_changed")
    elif event == "deactivated":
        pilot.user.is_active = False
    else:
        pilot.members.clear()
    assert await introspect(pilot, connection["access_token"]) == {"active": False}
    refused = await renew(pilot, connection["refresh_token"])
    assert refused.status_code == 400 and refused.json()["error"] == "invalid_grant"


async def test_signing_out_everywhere_spares_connections_authorized_later(pilot, monkeypatch):
    auth_lifecycle.revoke_user_auth_state(pilot.user.id, reason="user_type_changed")
    sign_in_again(pilot)
    advance(monkeypatch, 5)
    later = await issue(pilot, resource=pilot.resources["external"].audience, scope=OFFLINE_ACCESS)
    assert (await introspect(pilot, later["access_token"]))["active"]
    assert (await renew(pilot, later["refresh_token"])).status_code == 200


async def test_connection_issued_before_sliding_renewal_adopts_it_on_its_next_renewal(pilot):
    connection = await issue(pilot, resource=pilot.resources["external"].audience, scope=OFFLINE_ACCESS)
    # As stored by the previous release: no account row, and the session's remaining life.
    (key,) = pilot.store.scan_iter(match="mcp_oauth:*:grant:*")
    stored = json.loads(pilot.store.get(key))
    del stored["user_id"]
    stored["expires_at"] = stored["created_at"] + 3600
    pilot.store.set(key, json.dumps(stored), ex=3600)
    auth_lifecycle.revoke_refresh_family(pilot.pair.access_claims["family_id"], reason="logout")

    assert (await introspect(pilot, connection["access_token"]))["active"]
    assert (await renew(pilot, connection["refresh_token"])).status_code == 200
    stored = json.loads(pilot.store.get(key))
    assert stored["user_id"] == "1" and pilot.store.ttl(key) > 72 * 3600


async def test_refused_renewals_reach_the_log_without_caller_values(pilot, caplog):
    connection = await issue(pilot, resource=pilot.resources["external"].audience, scope=OFFLINE_ACCESS)
    with caplog.at_level(logging.WARNING, logger="src.mcp_auth"):
        unknown = await renew(pilot, "not-a-refresh-token")
        assert (await renew(pilot, connection["refresh_token"])).status_code == 200
        replayed = await renew(pilot, connection["refresh_token"])
    assert unknown.status_code == replayed.status_code == 400
    refusal = f"MCP renewal refused: invalid_grant client_hash={digest('codex-cli')[:12]} (HTTP 400)"
    assert caplog.text.count(refusal) == 2
    assert "MCP refresh token reused, connection closed" in caplog.text
    assert "not-a-refresh-token" not in caplog.text and connection["refresh_token"] not in caplog.text


async def test_confidential_application_and_registration_versions(pilot):
    http = pilot.http
    client = replace(
        pilot.clients["other"], secret_digest=digest("fixture-confidential"), resource_ids=("external",)
    )
    pilot.clients["other"] = client
    denied = await http.get("/oauth/authorize", params=authorization(client_id="other")[0])
    assert parse_qs(urlsplit(denied.headers["location"]).query)["error"] == ["invalid_target"]
    ext = pilot.resources["external"].audience
    form = await approved(http, client_id="other", resource=ext, scope=ACCESS_SCOPE)
    assert (await http.post("/oauth/token", data=form)).json()["error"] == "invalid_client"
    assert (await http.post("/oauth/token", data=form, auth=("other", "wrong"))).json()[
        "error"
    ] == "invalid_client"
    assert (
        await http.post(
            "/oauth/token",
            data=form | {"client_secret": "fixture-confidential"},
            auth=("other", "fixture-confidential"),
        )
    ).json()["error"] == "invalid_client"
    result = await http.post("/oauth/token", data=form, auth=("other", "fixture-confidential"))
    assert result.status_code == 200
    token = result.json()["access_token"]
    pending = await approved(http, client_id="other", resource=ext, scope=ACCESS_SCOPE)
    pilot.clients["other"] = replace(client, revision=2)
    assert await introspect(pilot, token) == {"active": False}
    stale = await http.post("/oauth/token", data=pending | {"client_secret": "fixture-confidential"})
    assert stale.json()["error"] == "invalid_grant"
    result = await http.post(
        "/oauth/token",
        data=(await approved(http, client_id="other", resource=ext, scope=ACCESS_SCOPE))
        | {"client_secret": "fixture-confidential"},
    )
    assert result.status_code == 200
    pilot.resources["external"] = replace(pilot.resources["external"], revision=2)
    assert await introspect(pilot, result.json()["access_token"]) == {"active": False}


async def test_connections_are_owned_by_the_signed_in_user_and_project(pilot):
    http = pilot.http
    token = (await issue(pilot))["access_token"]
    own = (await http.get("/auth/mcp/connections")).json()
    assert own["total"] == 1 and own["items"][0]["user_hash"] == "user-a"
    grant_id = own["items"][0]["grant_id"]
    assert (
        pilot.issuer.grants(
            0, 10, SimpleNamespace(scope="project", user_hash="user-a", project_hash="other")
        )["total"]
        == 0
    )
    assert not pilot.issuer.revoke_grant(grant_id, SimpleNamespace(scope="platform", user_hash="other"))
    http.cookies.clear()
    assert (await http.get("/admin/mcp")).status_code == 401
    assert (await http.get("/auth/mcp/connections")).status_code == 401
    http.cookies.set("access_token", pilot.pair.access_token)
    assert (await http.delete("/auth/mcp/connections/" + grant_id)).status_code == 204
    assert (await http.get("/auth/mcp/connections")).json() == {"items": [], "total": 0}
    assert (await call_tool(http, token)).status_code == 401


@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_federated_login_resumes_original_consent_only_in_the_bound_browser(pilot, monkeypatch, method):
    from unittest.mock import AsyncMock

    from starlette.responses import RedirectResponse

    from src.Util.Models import LoginResponse, ProjectInfo

    http = pilot.http
    http.cookies.clear()
    params, _ = authorization()
    binding = SimpleNamespace(config=SimpleNamespace(display_name="Test provider"))
    monkeypatch.setattr(federation, "login_bindings", lambda project, origin: {"work": binding})
    monkeypatch.setattr(federation, "load_oauth_settings", lambda: SimpleNamespace(enabled=True))
    pipeline = SimpleNamespace(deps=SimpleNamespace(), _limit=AsyncMock())
    state = "fixture-upstream-state"
    pipeline.begin_authorization = AsyncMock(
        return_value=RedirectResponse("https://idp.example/start?state=" + state, status_code=303)
    )

    async def complete(request, response, **received):
        assert received["code"] == "provider-code" and received["state"] == state
        response.set_cookie("access_token", pilot.pair.access_token, secure=True, httponly=True)
        return LoginResponse(
            success=True, project=ProjectInfo(project_hash="project-a", project_name="Project A")
        )

    pipeline.handle_callback = AsyncMock(side_effect=complete)
    monkeypatch.setattr(federation, "build_pipeline", lambda: pipeline)
    page = await http.get("/oauth/authorize", params=params)
    assert "Test provider" in page.text
    ticket_value = re.search(r'name="ticket" value="([^"]+)"', page.text)[1]
    form = {"ticket": ticket_value, "connection": "work"}
    started = await http.post("/oauth/federation/start", data=form, headers={"Origin": ORIGIN})
    assert started.status_code == 303
    initiation = pipeline.begin_authorization.await_args.args[1]
    assert initiation.project_hash == "project-a" and initiation.redirect_uri == ORIGIN + federation.CALLBACK
    assert (
        await http.post("/oauth/federation/start", data=form, headers={"Origin": ORIGIN})
    ).status_code == 403
    upstream = {"code": "provider-code", "state": state}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=pilot.app), base_url=ORIGIN) as second:
        assert (await second.get(federation.CALLBACK, params=upstream)).status_code == 403
    returned = await (
        http.get(federation.CALLBACK, params=upstream)
        if method == "GET"
        else http.post(federation.CALLBACK, data=upstream)
    )
    assert returned.status_code == 303 and "provider-code" not in returned.headers["location"]
    screen = await http.get(returned.headers["location"])
    assert "Autorizar conexión" in screen.text and "Project A" in screen.text
    assert (await http.get(federation.CALLBACK, params=upstream)).status_code == 403


@pytest.mark.real_db
def test_catalog_persists_write_only_credentials_and_optimistic_versions(
    app, real_db_conn, real_factory, monkeypatch
):
    from src.assistant.catalog import build_catalog
    from src.mcp_auth.catalog import CatalogConflict

    # Shadow only the registry on this connection so bootstrap can run from scratch
    # without modifying the shared fixtures or an existing issuer registration.
    with real_db_conn.cursor() as cur:
        for table in (
            "mcp_oauth_resources",
            "mcp_oauth_clients",
            "mcp_internal_settings",
            "mcp_internal_tool_policies",
        ):
            cur.execute(f"SHOW CREATE TABLE {table}")
            cur.execute(cur.fetchone()["Create Table"].replace("CREATE TABLE", "CREATE TEMPORARY TABLE", 1))
        temporary_bindings(cur)
    db = Mock(wraps=real_db_conn)
    db.close = Mock()
    monkeypatch.setattr("src.mcp_auth.catalog.get_connection", lambda: db)
    catalog = Catalog(build_catalog(app))
    settings = Settings(ORIGIN)
    catalog.bootstrap(settings)
    initial = catalog.overview()
    assert len(initial["tools"]) == len(build_catalog(app)) + 1
    assert initial["clients"] == []
    assert len(initial["resources"]) == 1
    assert not initial["resources"][0]["enabled"] and not initial["resources"][0]["has_secret"]
    assert not initial["internal"]["client_ids"]
    with pytest.raises(ValueError, match="PUBLIC_API_BASE_URL"):
        catalog.bootstrap(Settings("https://unrelated.example"))
    assert catalog.resource_by_id(INTERNAL_RESOURCE).audience == RESOURCE
    registered = catalog.save_client(
        admin.ClientCreate(
            display_name="Local CLI",
            redirect_uris=["http://127.0.0.1/callback"],
            resource_ids=[INTERNAL_RESOURCE],
            enabled=True,
        )
    )
    cli_id = registered["id"]
    assert catalog.client(cli_id).check_redirect_uri(CALLBACK)
    state = catalog.settings()
    assert state["client_ids"] == [] and not state["mutations_enabled"]
    saved = admin.InternalSettingsUpdate(**(state | {"enabled_skills": ["users"], "client_ids": [cli_id]}))
    catalog.save_settings(saved)
    password = catalog.rotate("resource", INTERNAL_RESOURCE, 1)["secret"]
    catalog.bootstrap(settings)
    assert catalog.resource_by_id(INTERNAL_RESOURCE).secret_digest == digest(password)
    assert catalog.settings()["client_ids"] == [cli_id]
    assert catalog.settings()["enabled_skills"] == ["users"]
    with pytest.raises(CatalogConflict):
        catalog.save_settings(saved)
    project = real_factory.create_project()
    fields = {"display_name": "Reports", "project_hashes": [project["project_hash"]], "enabled": True}
    audience = "https://reports.example/mcp/" + secrets.token_hex(12)
    created = catalog.save_resource(admin.ResourceCreate(**fields, audience=audience))
    client = None
    try:
        rs = catalog.resource_for(audience)
        assert rs.resource_id == created["id"] and rs.secret_digest == digest(created["secret"])
        assert catalog.resource_for(audience.upper()) is None
        app_fields = {
            "display_name": "Reports app",
            "enabled": True,
            "resource_ids": [rs.resource_id],
            "redirect_uris": [CALLBACK],
        }
        client = catalog.save_client(admin.ClientCreate(**app_fields, confidential=True))
        assert catalog.client(client["id"]).check_client_secret(client["secret"])
        with pytest.raises(ValueError):
            catalog.save_settings(
                admin.InternalSettingsUpdate(**(catalog.settings() | {"client_ids": [client["id"]]}))
            )
        original = catalog.settings()
        catalog.save_client(admin.ClientUpdate(**app_fields, revision=1), cli_id)
        assert catalog.settings()["client_ids"] == []
        assert catalog.settings()["revision"] == original["revision"] + 1
        catalog.save_client(
            admin.ClientUpdate(**(app_fields | {"resource_ids": [INTERNAL_RESOURCE]}), revision=2),
            cli_id,
        )
        catalog.bootstrap(settings)
        assert catalog.settings()["client_ids"] == []
        snapshot = catalog.overview()
        assert any(r["resource_id"] == rs.resource_id and r["has_secret"] for r in snapshot["resources"])
        assert all(
            value not in str(snapshot) for value in (created["secret"], client["secret"], rs.secret_digest)
        )
        catalog.save_resource(
            admin.ResourceUpdate(**(fields | {"enabled": False}), revision=1), rs.resource_id
        )
        with pytest.raises(CatalogConflict):
            catalog.save_resource(admin.ResourceUpdate(**fields, revision=1), rs.resource_id)
        rotated = catalog.rotate("client", client["id"], 1)
        assert not catalog.client(client["id"]).check_client_secret(client["secret"])
        assert catalog.client(client["id"]).check_client_secret(rotated["secret"])
        assert not catalog.resource_by_id(rs.resource_id).enabled
        any_login = admin.ResourceUpdate(**(fields | {"project_hashes": None}), revision=2)
        catalog.save_resource(any_login, rs.resource_id)
        assert catalog.resource_for(audience).project_hashes is None
        assert Resource(INTERNAL_RESOURCE, RESOURCE, "api.auth", None, True, 2).accepts_project(
            project["project_hash"]
        )

    finally:
        with catalog.cursor() as cur:
            if client:
                cur.execute("DELETE FROM mcp_oauth_clients WHERE client_id=%s", (client["id"],))
            cur.execute("DELETE FROM mcp_oauth_resources WHERE resource_id=%s", (created["id"],))


async def test_registered_federated_adapter_establishes_a_canonical_session(pilot, monkeypatch):
    from unittest.mock import AsyncMock

    from src.Util.oauth.pipeline import OAuthPipeline, PipelineDeps
    from src.Util.oauth_rate_limit import OAuthRateLimiter
    from src.Util.oauth_state import OAuthStateStore
    from tests.integration.test_oauth_generic_multitenant import (
        FakeIdPAdapter,
        FakeSource,
    )

    monkeypatch.setenv("OAUTH_ENABLED", "true")
    adapter = FakeIdPAdapter()
    source = FakeSource(adapter)
    project = SimpleNamespace(
        id="2", project_hash="project-a", project_name="Project A", is_active=True, archived=False
    )
    source.bindings = {
        "project-a": source._binding(
            "a", "project-a", ORIGIN + federation.CALLBACK, ORIGIN, group="readers", mode="both"
        )
    }
    monkeypatch.setattr(federation, "get_connection_source", lambda: source)
    db = Mock()
    db.get_user_by_external_account.return_value = pilot.user
    db.get_user_accessible_projects.return_value = [project]
    db.get_project_by_hash.return_value = project
    db.get_user_groups_for_user.return_value = []
    db.handle_db_operation.side_effect = lambda fn, **_: fn()
    store = OAuthStateStore(redis_client=pilot.store)
    deps = PipelineDeps(
        db=db,
        connection_source=lambda: source,
        state_store=lambda: store,
        rate_limiter=lambda: OAuthRateLimiter(redis=pilot.store),
        record_activity=AsyncMock(),
    )
    monkeypatch.setattr(federation, "build_pipeline", lambda: OAuthPipeline(deps))
    http = pilot.http
    http.cookies.clear()
    params, verifier = authorization()
    page = await http.get("/oauth/authorize", params=params)
    assert "Fake IdP A" in page.text
    pending = re.search(r'name="ticket" value="([^"]+)"', page.text)[1]
    start = await http.post(
        "/oauth/federation/start",
        data={"ticket": pending, "connection": "fakeidp"},
        headers={"Origin": ORIGIN},
    )
    assert start.status_code == 303
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    # An independent login in another tab must not replace the first transaction's binding.
    second_page = await http.get("/oauth/authorize", params=params | {"state": "second-tab"})
    second_ticket = re.search(r'name="ticket" value="([^"]+)"', second_page.text)[1]
    second_start = await http.post(
        "/oauth/federation/start",
        data={"ticket": second_ticket, "connection": "fakeidp"},
        headers={"Origin": ORIGIN},
    )
    assert second_start.status_code == 303
    returned = await http.get(federation.CALLBACK, params={"code": "reader", "state": state})
    assert returned.status_code == 303 and returned.cookies.get("access_token")
    assert adapter.exchanged == [("oac-a", "reader")]
    returned_params = parse_qs(urlsplit(returned.headers["location"]).query)
    assert returned_params["state"] == [params["state"]]
    screen = await http.get(returned.headers["location"])
    consent = re.search(r'name="ticket" type="hidden" value="([^"]+)"', screen.text)[1]
    callback = await http.post("/oauth/consent", data={"ticket": consent, "decision": "allow"})
    code = parse_qs(urlsplit(callback.headers["location"]).query)["code"][0]
    result = await http.post(
        "/oauth/token",
        data={
            "code": code,
            "code_verifier": verifier,
            "client_id": "codex-cli",
            "resource": RESOURCE,
            "grant_type": "authorization_code",
        },
    )
    assert result.status_code == 200
    assert (await call_tool(http, result.json()["access_token"])).json()["result"]["structuredContent"][
        "project_hash"
    ] == "project-a"


async def test_refresh_concurrency_closes_the_shared_grant_on_reuse(pilot):
    initial = await issue(pilot, scope=PROJECT_SCOPE + " " + OFFLINE_SCOPE)
    data = {
        "client_id": "codex-cli",
        "grant_type": "refresh_token",
        "resource": RESOURCE,
        "refresh_token": initial["refresh_token"],
    }
    replies = await asyncio.gather(
        pilot.http.post("/oauth/token", data=data), pilot.http.post("/oauth/token", data=data)
    )
    assert sorted(r.status_code for r in replies) == [200, 400]
    renewed = next(r for r in replies if r.status_code == 200)
    assert (await call_tool(pilot.http, renewed.json()["access_token"])).status_code == 401


async def test_hosted_exchanges_share_only_the_verified_user_and_client_budget(pilot):
    http = pilot.http
    limit = pilot.issuer.limiter.policy.start_limit
    token = await issue(pilot, scope=f"{PROJECT_SCOPE} {OFFLINE_SCOPE}")
    data = {"client_id": "codex-cli", "grant_type": "refresh_token", "resource": RESOURCE}
    for _ in range(limit - 1):
        response = await http.post("/oauth/token", data=data | {"refresh_token": token["refresh_token"]})
        assert response.status_code == 200
        token = response.json()
    over = await http.post("/oauth/token", data=data | {"refresh_token": token["refresh_token"]})
    assert over.status_code == 429 and int(over.headers["retry-after"]) > 0
    assert over.json()["error"] == "temporarily_unavailable"
    # A fresh code for another resource cannot reset this client's counter.
    code = await approved(http, resource=pilot.resources["external"].audience, scope=ACCESS_SCOPE)
    assert (await http.post("/oauth/token", data=code)).status_code == 429
    assert pilot.issuer.read("code", code["code"]) is not None
    # Same proxy, different application. Revocation also has its own budget.
    assert (await issue(pilot, client_id="other"))["access_token"]
    revoked = await http.post("/oauth/revoke", data={"client_id": "codex-cli", "token": token["access_token"]})
    assert revoked.status_code == 200
    pilot.user.user_hash = "user-b"
    pilot.user.id = "3"
    project = SimpleNamespace(id="2", project_hash="project-a", project_name="Project A")
    session = auth_lifecycle.issue_project_token_pair(user=pilot.user, project=project)
    http.cookies.set("access_token", session.access_token)
    assert (await issue(pilot))["access_token"]


@pytest.mark.parametrize("action", ["token", "revoke"])
async def test_failed_oauth_credentials_block_before_lookup_and_are_isolated_by_peer(pilot, action):
    path = "/oauth/" + action
    data = {"client_id": "codex-cli", "token": "invalid", "grant_type": "refresh_token",
            "refresh_token": "invalid", "resource": RESOURCE}
    expected = 400 if action == "token" else 200
    for _ in range(pilot.issuer.limiter.policy.start_limit):
        assert (await pilot.http.post(path, data=data)).status_code == expected
    pilot.catalog.client.reset_mock()
    blocked = await pilot.http.post(path, data=data, headers={"X-Forwarded-For": "203.0.113.5"})
    assert blocked.status_code == 429 and int(blocked.headers["retry-after"]) > 0
    pilot.catalog.client.assert_not_called()
    transport = httpx.ASGITransport(app=pilot.app, client=("203.0.113.5", 51001))
    async with httpx.AsyncClient(transport=transport, base_url=ORIGIN) as other:
        assert (await other.post(path, data=data)).status_code == expected


async def test_default_scope_and_multiple_project_login_boundaries(pilot):
    http = pilot.http
    ext = pilot.resources["external"]
    pilot.resources["external"] = replace(ext, project_hashes=("project-b", "project-a"))
    params, _ = authorization(resource=ext.audience)
    del params["scope"]
    assert "mcp.access" in (await http.get("/oauth/authorize", params=params)).text
    other = await http.get("/oauth/authorize", params=params | {"login_project": "project-b"})
    assert other.status_code == 403 and "Project B" not in other.text
    assert (
        await http.get("/oauth/authorize", params=params | {"login_project": "outside"})
    ).status_code == 403
    platform_user = SimpleNamespace(
        id="root", user_hash="platform-root", username="operator", auth_generation=1, user_type="root", is_active=True
    )
    original = auth_lifecycle._default_get_user_by_hash
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            auth_lifecycle,
            "_default_get_user_by_hash",
            lambda value, *args, **kw: platform_user if value == "platform-root" else original(value),
        )
        pair = auth_lifecycle.issue_platform_token_pair(user=platform_user)
        http.cookies.set("access_token", pair.access_token)
        token = (await issue(pilot, resource=ext.audience, scope=ACCESS_SCOPE, login_project="project-a"))[
            "access_token"
        ]
        identity = await introspect(pilot, token)
        assert identity["sub"] == "platform-root" and identity["project_hash"] == "project-a"


def test_registered_callback_query_is_fixed():
    from src.mcp_auth.config import check_callback

    callback = check_callback("https://client.example/oauth/callback?tenant=one")
    client = OAuthClient("client", (callback,))
    assert client.check_redirect_uri(callback)
    assert not client.check_redirect_uri(callback.replace("one", "two"))
    with pytest.raises(ValueError):
        check_callback("https://client.example/oauth/callback?code=test")


async def test_reference_mcp_enforces_its_local_acl_after_http_introspection(pilot, monkeypatch):
    import json

    from docs.oauth.ejemplo_mcp import create_app

    service = replace(pilot.resources["external"], profiles=("reader.v1",))
    pilot.resources["external"] = service
    pilot.clients["codex-cli"] = replace(pilot.clients["codex-cli"], bindings=(
        Binding("report", "external", profile="reader.v1"),
    ))
    for name, value in {
        "AUTH_ISSUER": ORIGIN,
        "REPORTS_RESOURCE": service.audience,
        "REPORTS_PROJECT": "project-a",
        "REPORTS_ID": service.resource_id,
        "REPORTS_SECRET": "external-secret",
    }.items():
        monkeypatch.setenv(name, value)
    page = await pilot.http.get("/oauth/authorize", params=authorization(
        resource=service.audience, scope=ACCESS_SCOPE)[0])
    assert "reader.v1" in page.text
    token = (await issue(pilot, resource=service.audience, scope=ACCESS_SCOPE))["access_token"]

    async def attempt(transport, readers):
        monkeypatch.setenv("REPORTS_READERS", json.dumps(readers))
        pool = httpx.AsyncClient(transport=transport)
        app = create_app(http=pool)
        async with (
            pool,
            app.router.lifespan_context(app),
            httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=service.audience) as http,
        ):
            meta = {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"},
                "io.modelcontextprotocol/clientCapabilities": {},
            }
            headers = {
                "Authorization": "Bearer " + token,
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2026-07-28",
                "Mcp-Method": "tools/call",
                "Mcp-Name": "leer_informe",
            }
            return await http.post(
                service.audience,
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "leer_informe", "arguments": {}, "_meta": meta},
                },
            )

    denied = await attempt(httpx.ASGITransport(app=pilot.app), {})
    assert denied.status_code == 200 and denied.json()["result"]["isError"]
    readers = {"project-a": ["user-a"]}
    allowed = await attempt(httpx.ASGITransport(app=pilot.app), readers)
    assert allowed.json()["result"]["structuredContent"] == {
        "proyecto": "project-a",
        "informe": "Informe de prueba",
    }
    unavailable = await attempt(httpx.MockTransport(lambda _: httpx.Response(503)), readers)
    assert unavailable.status_code == 503


async def test_external_service_can_accept_any_authenticated_project(pilot):
    ext = replace(pilot.resources["external"], project_hashes=None)
    pilot.resources["external"] = ext
    token = (await issue(pilot, resource=ext.audience, scope=ACCESS_SCOPE))["access_token"]
    assert (await introspect(pilot, token))["project_hash"] == "project-a"
    pilot.members.clear()
    assert await introspect(pilot, token) == {"active": False}
    http = pilot.http
    http.cookies.clear()
    params, _ = authorization(resource=ext.audience, scope=ACCESS_SCOPE)
    prompt = await http.get("/oauth/authorize", params=params)
    assert "Identificador de tu proyecto" in prompt.text and 'name="code_challenge"' in prompt.text
    sign_in = await http.get("/oauth/authorize", params=params | {"login_project": "another-realm"})
    assert 'action="/auth/login"' in sign_in.text and "another-realm" in sign_in.text


@pytest.mark.parametrize("allowed", [None, ("project-a", "project-b")])
async def test_project_picker_requires_bound_browser_and_valid_credentials(pilot, monkeypatch, allowed):
    from unittest.mock import AsyncMock

    from src.Util.error_handler import AuthenticationError, ErrorCode

    pilot.resources[INTERNAL_RESOURCE] = replace(pilot.resources[INTERNAL_RESOURCE], project_hashes=allowed)
    http = pilot.http
    http.cookies.clear()
    page = await http.get("/oauth/authorize", params=authorization()[0])
    assert (
        "Consultar mis proyectos" in page.text
        and "Project A" not in page.text
        and "Project B" not in page.text
        and "project-a" not in page.text
        and "project-b" not in page.text
    )
    ticket_value = re.search(r'name="ticket" value="([^"]+)"', page.text)[1]
    form = {"ticket": ticket_value, "username": "reader", "password": "fixture-password"}
    check = AsyncMock(return_value=pilot.user)
    monkeypatch.setattr("src.mcp_auth.endpoints.verify_login_password", check)
    url = "/oauth/login/projects"
    assert (await http.post(url, data=form, headers={"Origin": "https://other.example"})).status_code == 403
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=pilot.app), base_url=ORIGIN) as other:
        assert (await other.post(url, data=form, headers={"Origin": ORIGIN})).status_code == 403
    check.assert_not_called()
    check.side_effect = AuthenticationError(
        message="Invalid credentials", error_code=ErrorCode.INVALID_CREDENTIALS
    )
    assert (await http.post(url, data=form, headers={"Origin": ORIGIN})).status_code == 401
    check.side_effect = None
    listing = await http.post(url, data=form, headers={"Origin": ORIGIN})
    assert listing.json() == {"projects": [{"id": "project-a", "name": "Project A"}]}
    assert (
        listing.headers["Cache-Control"] == "no-store"
        and not listing.cookies
        and "access_token" not in http.cookies
    )
    check.return_value = SimpleNamespace(id="1", user_type="root")
    root_listing = await http.post(url, data=form, headers={"Origin": ORIGIN})
    assert [p["id"] for p in root_listing.json()["projects"]] == ["project-a", "project-b"]
    pilot.resources[INTERNAL_RESOURCE] = replace(pilot.resources[INTERNAL_RESOURCE], revision=2)
    assert (await http.post(url, data=form, headers={"Origin": ORIGIN})).status_code == 403


def test_login_project_directory_uses_existing_role_and_membership_queries(monkeypatch):
    projects = [
        SimpleNamespace(project_hash="a", project_name="A"),
        SimpleNamespace(project_hash="b", project_name="B"),
    ]
    consumer = Mock(side_effect=lambda uid: projects if uid == "root-id" else projects[1:])
    admin_lookup = Mock(return_value=[{"project_hash": "a", "project_name": "A"}])
    monkeypatch.setattr("src.mcp_auth.catalog.get_user_accessible_projects", consumer)
    monkeypatch.setattr("src.mcp_auth.catalog.get_admin_project_assignments_with_details", admin_lookup)
    resource = Resource(INTERNAL_RESOURCE, RESOURCE, "Local", None, True, 1)
    catalog = Catalog()
    assert catalog.login_projects("root-id", "root", resource) == {"a": "A", "b": "B"}
    assert catalog.login_projects("admin-id", "admin", resource) == {"a": "A"}
    assert catalog.login_projects("user-id", "consumer", resource) == {"b": "B"}
    assert catalog.login_projects("user-id", "consumer", replace(resource, project_hashes=("a",))) == {}
    admin_lookup.assert_called_once_with("admin-id")


async def test_project_session_can_choose_another_membership_before_consent(pilot):
    pilot.resources[INTERNAL_RESOURCE] = replace(pilot.resources[INTERNAL_RESOURCE], project_hashes=None)
    pilot.catalog.login_projects.side_effect = lambda *_: {"project-a": "Project A", "project-b": "Project B"}
    query, _ = authorization()
    consent = await pilot.http.get("/oauth/authorize", params=query)
    assert "Project B" in consent.text and "Autorizar conexión" in consent.text
    chosen = await pilot.http.get("/oauth/authorize", params=query | {"login_project": "project-b"})
    assert 'data-project="project-b"' in chosen.text and 'name="decision"' not in chosen.text
    assert (
        await pilot.http.get("/oauth/authorize", params=query | {"login_project": "project-c"})
    ).status_code == 403


async def test_root_platform_session_selects_among_all_current_projects(pilot, monkeypatch):
    pilot.resources[INTERNAL_RESOURCE] = replace(pilot.resources[INTERNAL_RESOURCE], project_hashes=None)
    root = SimpleNamespace(
        id="r", user_hash="root-hash", username="operator", auth_generation=1, user_type="root", is_active=True
    )
    monkeypatch.setattr(auth_lifecycle, "_default_get_user_by_hash", lambda *a, **k: root)
    pair = auth_lifecycle.issue_platform_token_pair(user=root)
    pilot.http.cookies.set("access_token", pair.access_token)
    query, _ = authorization()
    selected = await pilot.http.get("/oauth/authorize", params=query)
    assert selected.status_code == 200 and "Elige tu proyecto" in selected.text
    assert (
        "Project A" in selected.text
        and "Project B" in selected.text
        and 'name="decision"' not in selected.text
    )
    consent = await pilot.http.get("/oauth/authorize", params=query | {"login_project": "project-a"})
    assert "Autorizar conexión" in consent.text


async def test_login_views_escape_names_and_keep_local_assets_under_csp(pilot):
    pilot.resources[INTERNAL_RESOURCE] = replace(
        pilot.resources[INTERNAL_RESOURCE], project_hashes=None, display_name="A & B"
    )
    pilot.clients["codex-cli"] = replace(
        pilot.clients["codex-cli"], display_name='<script>alert("client")</script>'
    )
    sign_in_as_root(pilot)
    pilot.catalog.login_projects.side_effect = lambda *_: {
        "project-a": "<img src=x>",
        "project-b": "Second project",
    }
    query, _ = authorization()
    reply = await pilot.http.get("/oauth/authorize", params=query)
    assert reply.status_code == 200 and 'aria-current="step"' in reply.text
    assert "&lt;script&gt;" in reply.text and "<script>alert" not in reply.text
    assert "&lt;img src=x&gt;" in reply.text and "<img src=x>" not in reply.text
    assert "A &amp; B" in reply.text and "Magic Auth" in reply.text
    assert "googleapis.com" not in reply.text and "fonts.gstatic.com" not in reply.text
    assert reply.headers["cache-control"] == "no-store" and reply.headers["x-frame-options"] == "DENY"
    policy = reply.headers["content-security-policy"]
    nonce = re.search(r"script-src 'nonce-([^']+)'", policy)[1]
    assert "font-src 'self'" in policy and "frame-ancestors 'none'" in policy
    assert f'<style nonce="{nonce}">' in reply.text and f'<script nonce="{nonce}">' in reply.text
    assert nonce not in (await pilot.http.get("/oauth/authorize", params=query)).text
    font = await pilot.http.get("/oauth/assets/geist-latin.woff2")
    assert font.status_code == 200 and font.headers["content-type"] == "font/woff2"
    assert font.content.startswith(b"wOF2")


async def test_expired_consent_shows_recovery_for_browser_only(pilot):
    form = {"ticket": "expired-test-ticket", "decision": "allow"}
    reply = await pilot.http.post("/oauth/consent", data=form, headers={"Accept": "text/html"})
    assert reply.status_code == 403 and reply.headers["content-type"].startswith("text/html")
    assert "Conexión no disponible" in reply.text and form["ticket"] not in reply.text
    assert reply.headers["Cache-Control"] == "no-store"
    json_reply = await pilot.http.post("/oauth/consent", data=form, headers={"Accept": "application/json"})
    assert json_reply.status_code == 403 and json_reply.json() == {"error": "access_denied"}
    token = await pilot.http.post(
        "/oauth/token", data={"grant_type": "invalid"}, headers={"Accept": "text/html"}
    )
    assert token.headers["content-type"].startswith("application/json")


async def test_consent_explains_project_and_optional_root_scopes(pilot):
    sign_in_as_root(pilot)
    pilot.catalog.settings.return_value["mutations_enabled"] = True
    params, _ = authorization(scope=f"{PROJECT_SCOPE} {TOOLS_READ} {TOOLS_WRITE} {OFFLINE_SCOPE}")
    reply = await pilot.http.get("/oauth/authorize", params=params)
    assert reply.status_code == 200
    assert "Mantener la conexión" in reply.text and "todos los proyectos" in reply.text
    assert "Permisos opcionales" in reply.text and "Detalles de la conexión" in reply.text
    assert CALLBACK in reply.text and RESOURCE in reply.text
    for name in ("allow_reads", "allow_changes"):
        field = re.search(rf'<input[^>]*name="{name}"[^>]*>', reply.text)[0]
        assert 'type="checkbox"' in field and "checked" not in field


def sign_in_as_root(pilot):
    pilot.user.user_type = "root"
    pair = auth_lifecycle.issue_platform_token_pair(user=pilot.user)
    pilot.http.cookies.set("access_token", pair.access_token)
    return pair


async def listed(http, token):
    reply = await call_tool(http, token, list_tools=True)
    assert reply.status_code == 200
    return {tool["name"]: tool for tool in reply.json()["result"]["tools"]}


async def test_assistant_tools_require_root_allowed_client_and_distinct_consent(pilot, monkeypatch):
    scope = f"{PROJECT_SCOPE} {TOOLS_READ} {TOOLS_WRITE}"
    consent = {"allow_reads": "yes", "allow_changes": "yes"}
    token = await issue(pilot, scope=scope, consent=consent)
    assert token["scope"] == PROJECT_SCOPE
    assert set(await listed(pilot.http, token["access_token"])) == {"get_current_project"}
    pair = sign_in_as_root(pilot)
    name = "users__list_all_users"
    for config in (
        {"scope": PROJECT_SCOPE, "consent": consent},
        {"scope": scope},
        {"scope": scope, "client_id": "other", "consent": consent},
    ):
        restricted = await issue(pilot, **config)
        assert restricted["scope"] == PROJECT_SCOPE
        assert (await call_tool(pilot.http, restricted["access_token"], name=name)).json()["result"][
            "isError"
        ]
    assert pilot.app.state.calls == []
    granted = await issue(pilot, scope=scope, consent=consent)
    assert set(granted["scope"].split()) == {PROJECT_SCOPE, TOOLS_READ}
    access = granted["access_token"]
    tools = await listed(pilot.http, access)
    assert set(tools) == {"get_current_project", name}
    assert tools[name]["annotations"]["readOnlyHint"] and "query" in tools[name]["inputSchema"]["properties"]
    response = await call_tool(pilot.http, access, name=name, arguments={"query": {"limit": 2}})
    body = response.json()["result"]
    assert not body.get("isError") and body["structuredContent"]["data"] == {
        "user": "user-a",
        "limit": 2,
        "password": "[REDACTED]",
    }
    assert "must-be-redacted" not in response.text and access not in response.text
    uid, handle, session_id = pilot.app.state.calls[0]
    assert uid == "1" and session_id == pair.access_claims["session_id"]
    assert handle not in {access, pair.access_token} and handle not in response.text
    with pytest.raises(HTTPException):
        auth_lifecycle.validate_access_session(handle)
    # Every gate applies on tools/list and direct calls against an existing grant.
    settings, rules = pilot.catalog.policies.return_value
    role_permissions = ["inspect_accounts"]
    monkeypatch.setattr("src.mcp_auth.resource.get_user_permissions", lambda _: role_permissions)
    rules[name]["required_permissions"] = ["inspect_accounts"]
    assert name in await listed(pilot.http, access)
    role_permissions.clear()
    assert name not in await listed(pilot.http, access)
    rules[name]["required_permissions"] = []
    for record, key, disabled in (
        (settings, "client_ids", []),
        (settings, "enabled_skills", []),
        (rules[name], "enabled", False),
        (rules[name], "required_permissions", ["unmet"]),
    ):
        old = record[key]
        record[key] = disabled
        assert name not in await listed(pilot.http, access)
        assert (await call_tool(pilot.http, access, name=name)).json()["result"]["isError"]
        record[key] = old
    assert len(pilot.app.state.calls) == 1
    monkeypatch.setattr(auth_lifecycle, "_default_check_admin_project_access", lambda *_: True)
    pilot.user.user_type = "admin"
    assert name not in await listed(pilot.http, access)
    assert (await call_tool(pilot.http, access, name=name)).json()["result"]["isError"]


async def test_root_operation_cannot_refresh_reauthentication_or_survive_its_request(pilot):
    from src.Util.auth_flow import access_token_has_recent_auth, access_token_session_id
    from src.Util.operation_session import current_operation, root_operation

    sign_in_as_root(pilot)
    token = await issue(pilot, scope=f"{PROJECT_SCOPE} {TOOLS_READ}", consent={"allow_reads": "yes"})
    identity, context = pilot.issuer.resolve_access(token["access_token"], RESOURCE, local_permissions=True)
    identity["auth_time"] = 1
    gate = asyncio.Event()

    async def inherited():
        await gate.wait()
        return current_operation(handle)

    with root_operation(context, identity) as handle:
        assert access_token_session_id(handle) == identity["session_id"]
        assert not access_token_has_recent_auth(handle)
        assert current_operation(handle + "invalid") is None
        task = asyncio.create_task(inherited())
    gate.set()
    assert await task is None and current_operation(handle) is None
    with pytest.raises(PermissionError), root_operation(context, identity | {"sub": "other"}):
        pytest.fail("An unrelated account cannot use this identity")


async def test_approval_preview_includes_targets_beyond_normal_model_output_limits(pilot):
    from src.mcp_auth.approvals import ApprovalQueue

    queue = ApprovalQueue(pilot.issuer, "user-a")
    identity = {"grant_id": "grant", "client_id": "codex-cli", "project_hash": "project-a"}
    arguments = {"targets": list(range(150)), "description": "x" * 5000, "password": "secret-fixture"}
    assert queue.check(identity, "change", arguments, 1, 1) == "pending"
    assert queue.pending()[0]["arguments"] == arguments | {"password": "[REDACTED]"}
    nested = {}
    for _ in range(14):
        nested = {"items": nested}
    with pytest.raises(ValueError):
        queue.check(identity, "change", nested, 1, 1)
    assert len(queue.pending()) == 1


async def test_approval_preview_shows_every_setting_and_stores_no_credential(pilot):
    from src.mcp_auth.approvals import ApprovalQueue

    queue = ApprovalQueue(pilot.issuer, "user-a")
    identity = {"grant_id": "grant", "client_id": "codex-cli", "project_hash": "project-a"}
    settings = {
        "token_endpoint": "https://idp.example/token",
        "provider_params": {"token_endpoint_auth_method": "none"},
        "display_name": "Bearer idp.example/x https://password:@idp.example/",
    }
    credentials = {"client_secret": "secret-fixture-A", "signing_key": "secret-fixture-B"}
    arguments = {"path": {"connection_hash": "c-1"}, "body": settings | credentials}
    assert queue.check(identity, "admin_oauth__update_connection", arguments, 1, 1) == "pending"
    assert queue.pending()[0]["arguments"] == {
        "path": {"connection_hash": "c-1"},
        "body": settings | dict.fromkeys(credentials, "[REDACTED]"),
    }
    store = pilot.issuer.redis
    stored = [store.get(key) for key in store.keys() if store.type(key) == b"string"]
    assert stored and not any(b"secret-fixture" in value for value in stored)


async def test_approval_owned_by_root_and_bound_to_arguments_revision_and_grant(pilot):
    from src.mcp_auth.approvals import ApprovalQueue
    from src.routes.admin_oauth import require_oauth_root

    sign_in_as_root(pilot)
    name = "users__reset_user_password"
    settings, rules = pilot.catalog.policies.return_value
    settings["mutations_enabled"] = True
    params = {"scope": f"{PROJECT_SCOPE} {TOOLS_WRITE}", "consent": {"allow_changes": "yes"}}
    token = (await issue(pilot, **params))["access_token"]
    other = (await issue(pilot, **params))["access_token"]
    assert not (await listed(pilot.http, token))[name]["annotations"]["readOnlyHint"]

    async def change(access=token, value="secret-fixture-A"):
        return (
            await call_tool(
                pilot.http,
                access,
                name=name,
                arguments={"path": {"user_hash": "u-1"}, "body": {"new_password": value}},
            )
        ).json()["result"]

    assert (await change())["structuredContent"]["error"] == "approval_pending"
    assert (await change())["isError"]
    assert not pilot.app.state.calls
    pilot.app.dependency_overrides[require_oauth_root] = lambda: SimpleNamespace(
        user_hash="user-a", user_id="1"
    )
    path = "/admin/mcp/internal/approvals"
    items = (await pilot.http.get(path)).json()
    assert len(items) == 1 and "secret-fixture" not in json.dumps(items)
    assert not ApprovalQueue(pilot.issuer, "different-root").decide(items[0]["id"], True)
    decision = path + "/" + items[0]["id"]
    assert (await pilot.http.post(decision, json={"approve": True})).status_code == 200
    assert (await pilot.http.post(decision, json={"approve": True})).status_code == 409
    assert (await change(other))["isError"]
    assert (await change(value="secret-fixture-B"))["isError"]
    settings["mutations_enabled"] = False
    assert name not in await listed(pilot.http, token) and (await change())["isError"]
    assert not pilot.app.state.calls
    settings["mutations_enabled"] = True
    responses = await asyncio.gather(change(), change())
    assert sum(not r.get("isError") for r in responses) == 1
    assert pilot.app.state.calls == [("write", "u-1")] and "secret-fixture" not in json.dumps(responses)
    queue = ApprovalQueue(pilot.issuer, "user-a")
    for item in queue.pending():
        assert queue.decide(item["id"], False)
    assert (await change())["structuredContent"]["error"] == "approval_rejected"
    rules[name]["revision"] += 1
    assert (await change())["structuredContent"]["error"] == "approval_pending"
    assert queue.decide(queue.pending()[0]["id"], True)
    rules[name]["revision"] += 1
    assert (await change())["structuredContent"]["error"] == "approval_pending"
    assert len(pilot.app.state.calls) == 1


async def test_external_services_cannot_request_application_tool_scopes(pilot):
    sign_in_as_root(pilot)
    pilot.catalog.settings.reset_mock()
    response = await pilot.http.get(
        "/oauth/authorize",
        params=authorization(
            resource=pilot.resources["external"].audience, scope=ACCESS_SCOPE + " " + TOOLS_READ
        )[0],
    )
    assert parse_qs(urlsplit(response.headers["location"]).query)["error"] == ["invalid_scope"]
    token = await issue(
        pilot,
        resource=pilot.resources["external"].audience,
        scope=ACCESS_SCOPE,
        consent={"allow_reads": "yes"},
    )
    assert token["scope"] == ACCESS_SCOPE
    pilot.catalog.settings.assert_not_called()
    assert (
        await call_tool(pilot.http, token["access_token"], name="users__list_all_users")
    ).status_code == 401


def test_mcp_uses_the_entire_reviewed_assistant_catalog(app):
    import fakeredis
    from jsonschema import Draft202012Validator

    from src.assistant.catalog import build_catalog
    from src.mcp_auth.issuer import Issuer
    from src.mcp_auth.resource import ProjectResource

    operations = build_catalog(app)
    issuer = Issuer(Settings(ORIGIN), fakeredis.FakeRedis(), Catalog(operations))
    server = ProjectResource(app, issuer, operations)
    assert set(server.tools) == set(operations) | {"get_current_project"}
    for name, tool in operations.items():
        assert server.tools[name].input_schema == tool.input_schema
        assert server.tools[name].annotations.read_only_hint is (not tool.mutates)
        Draft202012Validator.check_schema(server.tools[name].input_schema)

    settings = {
        "client_ids": ["codex-cli"],
        "mutations_enabled": True,
        "enabled_skills": list({tool.skill for tool in operations.values()}),
    }
    rules = {name: {"enabled": True, "required_permissions": []} for name in server.tools}
    issuer.catalog.policies = Mock(return_value=(settings, rules))
    state = SimpleNamespace(
        mcp_identity={
            "client_id": "codex-cli",
            "session_id": "session",
            "grant_id": "grant",
            "scope": f"{PROJECT_SCOPE} {TOOLS_READ} {TOOLS_WRITE}",
            "exp": 2**40,
        },
        mcp_context=SimpleNamespace(user=SimpleNamespace(user_type="root"), permissions=[]),
    )
    assert set(server.permitted(state)[1]) == set(server.tools)
    settings["mutations_enabled"] = False
    assert set(server.permitted(state)[1]) == {"get_current_project"} | {
        name for name, spec in operations.items() if not spec.mutates
    }


def test_every_sensitive_argument_name_has_a_reviewed_approval_visibility(app):
    """A new argument that looks sensitive needs an explicit decision: hidden or shown to the reviewer."""
    from src.assistant.catalog import build_catalog
    from src.assistant.tools import _secret_key

    def names(schema):
        if isinstance(schema, dict):
            for key, value in schema.items():
                if key == "properties" and isinstance(value, dict):
                    yield from value
                yield from names(value)
        elif isinstance(schema, list):
            for item in schema:
                yield from names(item)

    seen = {name for tool in build_catalog(app).values() if tool.mutates for name in names(tool.input_schema)}
    hidden = {name for name in seen if _secret_key(name, review=True)}
    assert hidden == {"client_secret", "password", "secret_key", "signing_key", "webhook_secret"}
    assert {name for name in seen if _secret_key(name)} - hidden == {"force_password_reset", "token_endpoint"}


@pytest.mark.parametrize("role", ["root", "admin"])
async def test_external_admin_consent_binds_role_project_and_audience(pilot, monkeypatch, role):
    resource = replace(pilot.resources["external"], admin_only=True)
    pilot.resources["external"] = resource
    args = {"resource": resource.audience, "scope": f"{ACCESS_SCOPE} {OFFLINE_SCOPE}"}
    params, _ = authorization(**args)
    assert (await pilot.http.get("/oauth/authorize", params=params)).status_code == 403
    assigned = [True]
    monkeypatch.setattr(auth_lifecycle, "_default_check_admin_project_access", lambda *_: assigned[0])
    pilot.user.user_type = role
    pair = auth_lifecycle.issue_platform_token_pair(user=pilot.user)
    pilot.http.cookies.set("access_token", pair.access_token)
    page = await pilot.http.get("/oauth/authorize", params=params)
    assert "Administrar el servicio seleccionado" in page.text
    grant = await issue(pilot, **args)
    identity = await introspect(pilot, grant["access_token"])
    assert identity["user_type"] == role and identity["project_hash"] == "project-a"
    assert set(identity) == {"active", "iss", "sub", "aud", "client_id", "scope", "exp", "project_hash", "user_type"}
    assert await introspect(pilot, grant["access_token"], INTERNAL_RESOURCE, "fixture-introspection") == {"active": False}
    code = await approved(pilot.http, **args)
    if role == "admin":
        assigned[0] = False
    else:
        pilot.user.user_type = "admin"
    assert await introspect(pilot, grant["access_token"]) == {"active": False}
    assert (await pilot.http.post("/oauth/token", data=code)).status_code == 400
    refresh = dict(grant_type="refresh_token", refresh_token=grant["refresh_token"],
                   client_id="codex-cli", resource=resource.audience)
    assert (await pilot.http.post("/oauth/token", data=refresh)).status_code == 400


def test_admin_resource_requires_one_project():
    for projects in (None, [], ["one", "two"]):
        with pytest.raises(ValueError):
            admin.ResourceCreate(display_name="Operations", enabled=True, audience="https://ops.example/mcp",
                                 project_hashes=projects, admin_only=True)


async def test_generation_change_ends_derived_grants_without_redis_cleanup(pilot):
    http = pilot.http
    issued = await http.post("/oauth/token", data=await approved(http))
    assert issued.status_code == 200
    token = issued.json()["access_token"]
    pending = await approved(http)
    pilot.user.auth_generation = 2
    assert (await http.post("/oauth/token", data=pending)).status_code == 400
    assert (await call_tool(http, token)).status_code == 401
    inspected = await http.post("/oauth/introspect", data={"token": token},
                                auth=("api-auth-mcp", "fixture-introspection"))
    assert inspected.json() == {"active": False}
