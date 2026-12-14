"""Authorization invariants across independently versioned resource links."""
from dataclasses import replace
import json
from unittest.mock import Mock

import httpx
import pytest

from tests.integration.mcp_catalog import temporary_bindings
from fastapi import FastAPI
from magic_auth_client import MagicAuthClient, MCPPolicy, MCPResource, ResourceMetadata

from src.mcp_auth import admin
from src.mcp_auth.bindings import Binding, backfill, check_history
from src.mcp_auth.catalog import Catalog, CatalogConflict
from src.mcp_auth.config import Settings
from src.mcp_auth.installation import install
from tests.integration.test_mcp_oauth_pilot import (
    ACCESS_SCOPE, OFFLINE_SCOPE, ORIGIN, PUBLISHED_CALLBACK, PUBLISHED_ID,
    approved, authorization, document_request, introspect, issue, pilot, ticket,
)

PROFILE = "reader.v1"
SCOPE = f"{ACCESS_SCOPE} {OFFLINE_SCOPE}"


def test_historical_restrictions_belong_to_the_original_unmodified_link():
    original = Binding("bnd_original", "reports", initial_client_revision=7, initial_resource_revision=2)
    incoming = admin.BindingSelection(resource_id="reports", profile=PROFILE, legacy_key="previous")
    check_history(original, incoming)
    migrated = replace(original, revision=2, profile=PROFILE, legacy_key=incoming.legacy_key)
    check_history(migrated, incoming)
    for invalid in (None, replace(original, revision=3), replace(original, profile=PROFILE),
                    replace(original, initial_client_revision=None), replace(original, initial_resource_revision=None)):
        with pytest.raises(ValueError, match="original, unmodified"):
            check_history(invalid, incoming)
    with pytest.raises(ValueError, match="reassigned"):
        check_history(migrated, incoming.model_copy(update={"legacy_shared": True}))
    with pytest.raises(ValueError, match="reassigned"):
        check_history(migrated, incoming.model_copy(update={"legacy_key": "other"}))


async def test_stale_link_rejects_consent_code_access_and_refresh(pilot):
    client = pilot.clients["codex-cli"]
    resource = replace(pilot.resources["external"], profiles=(PROFILE,))
    pilot.resources["external"] = resource
    link = Binding("bnd_one", "external", profile=PROFILE)
    pilot.clients[client.client_id] = replace(client, bindings=(link,))
    settings = {"scope": SCOPE, "resource": resource.audience}
    original = await issue(pilot, **settings)
    code = await approved(pilot.http, **settings)
    pending = await ticket(pilot.http, authorization(**settings)[0])
    active = await introspect(pilot, original["access_token"])
    assert active["binding"] == link.projection()
    pilot.clients[client.client_id] = replace(client, bindings=(replace(link, revision=2),))
    consent = await pilot.http.post("/oauth/consent", data={"ticket": pending, "decision": "allow"})
    assert consent.status_code >= 400 or "code=" not in consent.headers["location"]
    assert (await pilot.http.post("/oauth/token", data=code)).status_code == 400
    assert await introspect(pilot, original["access_token"]) == {"active": False}
    refresh = await pilot.http.post("/oauth/token", data={
        "client_id": client.client_id, "resource": resource.audience,
        "grant_type": "refresh_token", "refresh_token": original["refresh_token"],
    })
    assert refresh.json()["error"] == "invalid_grant"


async def test_issuer_without_internal_tools_supports_external_flow(pilot):
    app = FastAPI()
    app.include_router(admin.router)
    app.dependency_overrides[admin.require_oauth_root] = lambda: pilot.user
    pilot.catalog.overview.return_value = {"resources": [], "clients": []}
    install(app, Settings(ORIGIN, internal_enabled=False), pilot.store, pilot.catalog)
    service = pilot.resources["external"]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as http:
        http.cookies.set("access_token", pilot.pair.access_token)
        assert (await http.get("/.well-known/oauth-authorization-server")).status_code == 200
        assert (await http.get("/.well-known/oauth-protected-resource/mcp")).status_code == 404
        assert (await http.post("/mcp")).status_code == 404
        assert not hasattr(app.state, "mcp_resource")
        overview = (await http.get("/admin/mcp")).json()
        assert overview["configured"] is True and overview["internal_mounted"] is False
        code = await approved(http, resource=service.audience, scope=ACCESS_SCOPE)
        token = (await http.post("/oauth/token", data=code)).json()["access_token"]
        assert (await http.post("/oauth/introspect", data={"token": token},
                                auth=("external", "external-secret"))).json()["active"]
        assert (await http.post("/oauth/revoke", data={"client_id": "codex-cli", "token": token})).status_code == 200
        assert not (await http.post("/oauth/introspect", data={"token": token},
                                    auth=("external", "external-secret"))).json()["active"]


async def test_resource_listing_requires_basic_and_never_accepts_a_selector(pilot):
    http = pilot.http
    path = "/oauth/resource-bindings"
    assert (await http.post(path)).status_code == 401
    assert (await http.post(path, auth=("external", "wrong"))).status_code == 401
    assert (await http.post(path, auth=("external", "external-secret"), data={"resource_id": "other"})).status_code == 400
    assert (await http.post(path + "?resource_id=other", auth=("external", "external-secret"))).status_code == 400
    pilot.catalog.resource_bindings.return_value = [{"client_id": "cli", "id": "b", "revision": 1, "profile": PROFILE}]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=pilot.app)) as pool:
        client = MagicAuthClient(http_client=pool)
        links = await client.list_mcp_bindings(resource=MCPResource(issuer=ORIGIN, resource_id="external",
                                                                   secret="external-secret"))
        assert len(links) == 1 and links[0].client_id == "cli"
    pilot.catalog.resource_bindings.assert_called_once_with(pilot.resources["external"])


@pytest.fixture
def catalog_db(real_db_conn, monkeypatch):
    db = Mock(wraps=real_db_conn)
    db.close = Mock()
    monkeypatch.setattr("src.mcp_auth.catalog.get_connection", lambda: db)
    with real_db_conn.cursor() as cur:
        for table in ("mcp_oauth_resources", "mcp_oauth_clients", "mcp_internal_settings", "mcp_internal_tool_policies"):
            cur.execute(f"SHOW CREATE TABLE {table}")
            cur.execute(cur.fetchone()["Create Table"].replace("CREATE TABLE", "CREATE TEMPORARY TABLE", 1))
        temporary_bindings(cur)
        cur.execute("CREATE TEMPORARY TABLE projects (project_hash VARCHAR(255) PRIMARY KEY)")
        cur.execute("INSERT INTO projects VALUES ('project-a')")
    catalog = Catalog()
    catalog.bootstrap(Settings(ORIGIN))
    return catalog


@pytest.mark.real_db
def test_backfill_is_repeatable_and_never_resurrects_a_removed_link(catalog_db):
    db = catalog_db
    with db.cursor() as cur:
        cur.execute("""INSERT INTO mcp_oauth_clients
            (client_id,display_name,redirect_uris,resource_ids,revision) VALUES
            ('legacy','Legacy',JSON_ARRAY('http://127.0.0.1/cb'),JSON_ARRAY('api-auth-mcp'),7)""")
        assert backfill(cur) == 1
        assert backfill(cur) == 0
    previous = db.client("legacy")
    assert previous.security_revision == 7
    assert previous.bindings[0].accepts({"client_revision": 7})
    assert not replace(previous.bindings[0], revision=2).accepts({"client_revision": 7})
    assert not replace(previous.bindings[0], initial_client_revision=None).accepts({"client_revision": 7})
    assert not previous.bindings[0].accepts({"client_revision": 6})
    assert not previous.bindings[0].accepts({"client_revision": 8})
    db.save_client(admin.ClientUpdate(display_name="Label", resource_ids=["api-auth-mcp"],
                                      enabled=True, redirect_uris=["http://127.0.0.1/cb"], revision=7), "legacy")
    assert db.client("legacy").security_revision == 7
    with db.cursor() as cur:
        # An old replica only knows about the optimistic revision.
        cur.execute("UPDATE mcp_oauth_clients SET revision=revision+1 WHERE client_id='legacy'")
    assert db.client("legacy").security_revision == 8
    assert not db.client("legacy").bindings[0].accepts({"client_revision": 8})


@pytest.mark.real_db
async def test_two_audiences_keep_independent_grants_and_revisions(pilot, catalog_db):
    db = catalog_db
    for method in ("client", "resource_for", "resource_by_id", "resource_bindings"):
        setattr(pilot.catalog, method, getattr(db, method))

    def create(name):
        return db.save_resource(admin.ResourceCreate(
            display_name=name, enabled=True, audience=f"https://{name}.example/mcp",
            profiles=[PROFILE, "editor.v1"], project_hashes=["project-a"],
        ))

    first, second = create("first"), create("second")
    a, b = first["id"], second["id"]
    callbacks = [PUBLISHED_CALLBACK]

    def document(links, revision=None):
        body = document_request(list(links), callbacks=callbacks)
        body["bindings"] = [{"resource_id": key, "profile": value} for key, value in links.items()]
        if revision is None:
            return admin.PublishedClientCreate(**body)
        return admin.PublishedClientUpdate(**body, revision=revision)

    def save(links, revision):
        return db.save_published_client(document(links, revision), PUBLISHED_ID)

    def registered():
        return db.client(PUBLISHED_ID)

    async def login(which):
        return await issue(pilot, resource=db.resource_by_id(which).audience, client_id=PUBLISHED_ID,
                           scope=SCOPE, redirect_uri=PUBLISHED_CALLBACK)

    async def valid(pair, target):
        return (await introspect(pilot, pair["access_token"], target["id"], target["secret"]))["active"]

    db.save_published_client(document({a: PROFILE}))
    old = await login(a)
    assert registered().revision == 1
    save({a: PROFILE}, 1)
    assert registered().revision == 1 and await valid(old, first)
    save({a: PROFILE, b: PROFILE}, 1)
    assert registered().revision == 2 and await valid(old, first)
    with pytest.raises(CatalogConflict):
        save({a: PROFILE, b: PROFILE}, 1)
    new = await login(b)
    original_link = registered().binding(b)
    save({a: PROFILE}, 2)
    assert await valid(old, first) and not await valid(new, second)
    with pytest.raises(ValueError, match="Explicitly select"):
        db.save_client(admin.ClientUpdate(display_name="Test client", enabled=True, revision=3,
                                          resource_ids=[a, b], redirect_uris=callbacks), PUBLISHED_ID)
    save({a: PROFILE, b: PROFILE}, 3)
    assert registered().binding(b).id == original_link.id
    assert registered().binding(b).revision == original_link.revision + 2
    assert not await valid(new, second)
    current = await login(b)
    save({b: "editor.v1", a: PROFILE}, 4)
    assert not await valid(current, second) and await valid(old, first)
    renamed = admin.ResourceUpdate(display_name="Renamed", project_hashes=["project-a"], enabled=True, revision=1)
    db.save_resource(renamed, a)
    assert await valid(old, first) and db.resource_by_id(a).revision == 2
    db.save_resource(renamed.model_copy(update={"revision": 2}), a)
    assert db.resource_by_id(a).revision == 2
    with pytest.raises(ValueError):
        save({a: "unknown", b: "editor.v1"}, 5)
    assert registered().revision == 5
    renewed = await pilot.http.post("/oauth/token", data=dict(
        grant_type="refresh_token", client_id=PUBLISHED_ID, resource=db.resource_by_id(a).audience,
        refresh_token=old["refresh_token"],
    ))
    assert renewed.status_code == 200
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=pilot.app)) as pool:
        service = MCPResource(issuer=ORIGIN, resource_id=a, secret=first["secret"])
        client = MagicAuthClient(http_client=pool)
        policy = MCPPolicy(ResourceMetadata(ORIGIN, db.resource_by_id(a).audience), "project-a", frozenset({PROFILE}))
        identity = await client.verify_mcp_token(renewed.json()["access_token"], resource=service, policy=policy)
        links = await client.list_mcp_bindings(resource=service)
        assert len(links) == 1 and links[0].id == identity.binding.id
        assert first["secret"] not in json.dumps(links[0].model_dump())
    current = await login(b)
    callbacks.append("https://tools.example/extra")
    save({a: PROFILE, b: "editor.v1"}, 5)
    assert not await valid(renewed.json(), first) and not await valid(current, second)


async def test_resource_ids_projection_never_authorizes_a_missing_pair(pilot):
    previous = pilot.clients["codex-cli"]
    pilot.clients["codex-cli"] = replace(previous, bindings=())
    params, _ = authorization(resource=pilot.resources["external"].audience, scope=ACCESS_SCOPE)
    response = await pilot.http.get("/oauth/authorize", params=params)
    assert response.status_code == 302 and "invalid_target" in response.headers["location"]


@pytest.mark.parametrize(("identifier", "registered", "callback"), [
    ("https://claude.ai/oauth/mcp-oauth-client-metadata", ["https://claude.ai/api/mcp/auth_callback"],
     "https://claude.ai/api/mcp/auth_callback"),
    ("https://chatgpt.com/oauth/codex/client.json", ["http://127.0.0.1/callback", "http://localhost/callback"],
     "http://127.0.0.1:51099/callback"),
])
@pytest.mark.real_db
async def test_published_hosts_two_resources_login_renew_revoke(pilot, catalog_db, identifier, registered, callback):
    """Exercise the registered return conventions without following a redirect or contacting a host."""
    db = catalog_db
    for method in ("client", "resource_for", "resource_by_id", "resource_bindings", "save_published_client"):
        setattr(pilot.catalog, method, getattr(db, method))
    pilot.app.dependency_overrides[admin.require_oauth_root] = lambda: pilot.user
    resources = [db.save_resource(admin.ResourceCreate(
        display_name=name, enabled=True, audience=f"https://{name}.example/mcp",
        profiles=[PROFILE], project_hashes=["project-a"],
    )) for name in ("invoices", "reports")]
    ids = [item["id"] for item in resources]
    form = document_request(ids, client_id=identifier, callbacks=registered)
    form["bindings"] = [{"resource_id": key, "profile": PROFILE} for key in ids]
    response = await pilot.http.post("/admin/mcp/clients", json=form)
    assert response.status_code == 201 and response.json() == {"id": identifier}
    pairs = []
    for service in resources:
        audience = db.resource_by_id(service["id"]).audience
        pair = await issue(pilot, client_id=identifier, redirect_uri=callback, resource=audience, scope=SCOPE)
        renewed = await pilot.http.post("/oauth/token", data={
            "grant_type": "refresh_token", "client_id": identifier,
            "refresh_token": pair["refresh_token"], "resource": audience,
        })
        assert renewed.status_code == 200
        token = renewed.json()["access_token"]
        identity = await introspect(pilot, token, service["id"], service["secret"])
        assert identity["client_id"] == identifier and identity["aud"] == audience
        assert identity["binding"]["profile"] == PROFILE
        pairs.append((token, service["id"], service["secret"]))
    assert (await pilot.http.post("/oauth/revoke", data={"client_id": identifier, "token": pairs[0][0]})).status_code == 200
    assert not (await introspect(pilot, *pairs[0]))["active"]
    assert (await introspect(pilot, *pairs[1]))["active"]
