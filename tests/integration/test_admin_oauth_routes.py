"""Admin OAuth API: guards, write-only secrets, validation and readiness."""

from __future__ import annotations

import json
import os
from contextlib import ExitStack, contextmanager
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from cryptography.fernet import Fernet

from src.Util.admin_scope import AdminScope
from src.Util.oauth.admin_models import OAUTH_DTO_FORBIDDEN_FIELD_NAMES
from src.Util.oauth import admin_models


pytestmark = pytest.mark.usefixtures("integration_env")

AUTH = {"Authorization": "Bearer admin-session-not-real"}
SECRET = "client-secret-SENTINEL-value"
PROJECT = SimpleNamespace(id="prj-1", project_hash="ph-1", project_name="Project One", is_active=True, archived=False)
GROUP = SimpleNamespace(id="ug-1", group_hash="ugh-1", group_name="Consumers")


class FakeOAuthDB:
    """In-memory double of ``db_oauth_connections`` that records what it was given."""

    def __init__(self):
        self.connections: dict[str, dict] = {}
        self.bindings: dict[tuple[str, str], dict] = {}
        self.urls: dict[str, list[dict]] = {}
        self.credential_calls: list[dict] = []
        self.connection_list_calls: list[dict] = []
        self.url_reads: list[list[str]] = []
        self.catalog = {
            "google": {"provider_type": "google", "display_name": "Google", "protocol": "oidc", "status": "enabled",
                       "login_enabled": True, "link_enabled": True, "tenant_endpoints_allowed": False,
                       "default_scopes": "openid email", "connection_count": 0},
            "patreon": {"provider_type": "patreon", "display_name": "Patreon", "protocol": "custom", "status": "enabled",
                        "login_enabled": False, "link_enabled": True, "tenant_endpoints_allowed": False,
                        "default_scopes": None, "connection_count": 0},
        }

    # catalog
    def list_provider_catalog(self):
        return list(self.catalog.values())

    def get_provider_catalog_entry(self, *, provider_type):
        return self.catalog.get(provider_type)

    def set_provider_catalog_status(self, *, provider_type, status, login_enabled, link_enabled, capability_metadata=None):
        row = self.catalog[provider_type]
        for key, value in (("status", status), ("login_enabled", login_enabled), ("link_enabled", link_enabled)):
            if value is not None:
                row[key] = value
        return row

    # connections
    def _row(self, connection_id):
        return next(row for row in self.connections.values() if row["id"] == connection_id)

    def create_connection(self, **kwargs):
        row = {**kwargs, "status": "draft", "credential_status": "absent", "has_client_secret": False,
               "has_signing_key": False, "binding_count": 0, "linked_identity_count": 0, "catalog_status": "enabled",
               "tenant_endpoints_allowed": False}
        self.connections[kwargs["connection_hash"]] = row
        return row

    def get_connection_by_hash(self, *, connection_hash):
        return self.connections.get(connection_hash)

    def update_connection(self, **kwargs):
        row = self._row(kwargs["id"])
        row.update({key: value for key, value in kwargs.items() if key != "id"})
        return row

    def set_connection_status(self, *, id, status, updated_by):
        row = self._row(id)
        row["status"] = status
        return row

    def set_connection_credentials(self, **kwargs):
        self.credential_calls.append(kwargs)
        row = self._row(kwargs["id"])
        row.update(credential_status="active", has_client_secret=kwargs["client_secret_ciphertext"] is not None,
                   has_signing_key=kwargs["signing_key_ciphertext"] is not None,
                   client_secret_fingerprint=kwargs["client_secret_fingerprint"],
                   signing_key_fingerprint=kwargs["signing_key_fingerprint"], credential_key_id=kwargs["credential_key_id"])
        row["_operational"] = {key: value for key, value in kwargs.items() if key not in {"id", "set_by"}}
        return row

    def get_connection_operational_credentials(self, *, id):
        row = self._row(id)
        return {"id": id, "credential_status": row["credential_status"], **row.get("_operational", {})}

    def list_connections(self, *, provider_type=None, status=None, search=None, limit=50, offset=0,
                         owner_project_ids=None):
        """A page and the total; with ``owner_project_ids``, shared connections and those owned by one of them."""
        self.connection_list_calls.append({"limit": limit, "offset": offset, "owner_project_ids": owner_project_ids})
        rows = list(self.connections.values())
        if owner_project_ids is not None:
            rows = [row for row in rows if not row.get("owner_project_id") or row["owner_project_id"] in owner_project_ids]
        return rows[offset:offset + limit], len(rows)

    def delete_connection(self, *, id, deleted_by):
        return {"outcome": "deleted"}

    # bindings
    def get_binding(self, *, project_hash, connection_key):
        return self.bindings.get((project_hash, connection_key))

    def upsert_binding(self, **kwargs):
        connection = self._row(kwargs["connection_id"])
        key = ("ph-1", kwargs["connection_key"])
        row = self.bindings.get(key) or {
            "binding_id": kwargs["id"], "project_id": kwargs["project_id"], "project_hash": "ph-1", "project_name": "Project One",
            "project_is_active": True, "project_archived": False, "connection_key": kwargs["connection_key"],
            "enabled": False, "login_enabled": True, "link_enabled": True, "provisioning_mode": "disabled",
            "existing_user_policy": "deny", "delivery_mode": "bff", "redirect_uris": [], "return_origins": [],
        }
        for name in ("enabled", "login_enabled", "link_enabled", "provisioning_mode", "existing_user_policy"):
            if kwargs.get(name) is not None:
                row[name] = kwargs[name]
        row.update(
            connection_id=connection["id"], connection_hash=connection["connection_hash"], provider_type=connection["provider_type"],
            display_name=connection["display_name"], connection_status=connection["status"],
            credential_status=connection["credential_status"], catalog_status="enabled", catalog_login_enabled=True,
            catalog_link_enabled=True, default_user_group_id=kwargs["default_user_group_id"],
            default_user_group_hash="ugh-1" if kwargs["default_user_group_id"] else None,
            default_user_group_is_active=bool(kwargs["default_user_group_id"]),
            default_user_group_reaches_project=bool(kwargs["default_user_group_id"]),
        )
        self.bindings[key] = row
        return row

    def list_bindings_for_project(self, *, project_hash):
        return [row for (ph, _), row in self.bindings.items() if ph == project_hash]

    def list_bindings_for_connection(self, *, connection_id):
        return [row for row in self.bindings.values() if row["connection_id"] == connection_id]

    def delete_binding(self, *, binding_id):
        return {"removed": 1}

    def add_binding_url(self, *, id, binding_id, kind, url, url_hash, created_by):
        assert len(url_hash) == 32
        entry = {"id": id, "binding_id": binding_id, "kind": kind, "url": url, "created_at": None}
        self.urls.setdefault(binding_id, []).append(entry)
        for row in self.bindings.values():
            if row["binding_id"] == binding_id:
                row["redirect_uris" if kind == "redirect_uri" else "return_origins"].append(url)
        return entry

    def remove_binding_url(self, *, binding_id, url_id):
        before = len(self.urls.get(binding_id, []))
        self.urls[binding_id] = [item for item in self.urls.get(binding_id, []) if item["id"] != url_id]
        return {"removed": before - len(self.urls[binding_id])}

    def list_binding_urls(self, *, binding_id):
        return list(self.urls.get(binding_id, []))

    def list_binding_urls_for_bindings(self, *, binding_ids):
        ids = sorted({str(binding_id) for binding_id in binding_ids})
        self.url_reads.append(ids)
        return {binding_id: list(self.urls.get(binding_id, [])) for binding_id in ids}

@pytest.fixture
def oauth_db():
    return FakeOAuthDB()


@pytest.fixture(autouse=True)
def _keys(monkeypatch):
    monkeypatch.setenv("OAUTH_ENABLED", "true")
    monkeypatch.setenv("OAUTH_SECRET_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("OAUTH_SECRET_ENCRYPTION_KEY_ID", "oauth-key-1")
    monkeypatch.setenv("OAUTH_SECRET_HMAC_KEY", "admin-test-hmac-key-not-real-at-least-32-bytes")


@contextmanager
def _as(oauth_db, *, root: bool, permissions=("admin",), project_access=True):
    session = SimpleNamespace(user_id="usr-admin", permissions=list(permissions))
    with ExitStack() as stack:
        target = "src.routes.admin_oauth"
        stack.enter_context(patch(f"{target}.validate_session", return_value=session))
        stack.enter_context(patch(f"{target}.is_root_user", return_value=root))
        # A non-root caller here is an admin user; consumers are covered in test_admin_scope_oauth.py.
        stack.enter_context(patch(f"{target}.is_admin_user", return_value=not root))
        stack.enter_context(patch(f"{target}.check_admin_multi_project_access", return_value=project_access))
        stack.enter_context(patch(f"{target}.resolve_admin_scope", return_value=AdminScope(
            "usr-admin", "root" if root else "admin", frozenset({PROJECT.id} if project_access and not root else ()),
        )))
        stack.enter_context(patch(f"{target}.get_project_by_hash", lambda project_hash: PROJECT if project_hash == "ph-1" else None))
        stack.enter_context(patch(f"{target}.get_user_group_by_hash", lambda group_hash: GROUP if group_hash == "ugh-1" else None))
        stack.enter_context(patch(f"{target}.db_oauth_connections", oauth_db))
        yield


async def _create(client, **overrides):
    body = {"provider_type": "google", "display_name": "Google main", "client_id": "cid.apps.googleusercontent.com", **overrides}
    return await client.post("/admin/oauth/connections", headers=AUTH, json=body)


# ─────────────────────────────────────────────────────────────────────── guards

@pytest.mark.asyncio
async def test_non_admin_is_refused_everywhere(client, oauth_db):
    with _as(oauth_db, root=False, permissions=()):
        assert (await client.get("/admin/oauth/connections", headers=AUTH)).status_code == 403
        assert (await client.get("/admin/oauth/providers", headers=AUTH)).status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method, path, body",
    [
        ("post", "/admin/oauth/connections", {"provider_type": "google", "display_name": "x", "client_id": "c"}),
        ("put", "/admin/oauth/connections/HASH/credentials", {"client_secret": SECRET}),
        ("post", "/admin/oauth/connections/HASH/credentials/test", {"client_secret": SECRET}),
        ("post", "/admin/oauth/connections/HASH/activate", None),
        ("put", "/admin/oauth/providers/google", {"status": "disabled"}),
    ],
)
async def test_every_secret_accepting_or_structural_route_is_root_only(client, oauth_db, method, path, body):
    with _as(oauth_db, root=False):
        response = await getattr(client, method)(path, headers=AUTH, **({"json": body} if body is not None else {}))
    assert response.status_code == 403, f"{method.upper()} {path} must be root-only"


@pytest.mark.asyncio
async def test_project_admin_cannot_touch_bindings_of_a_project_they_do_not_administer(client, oauth_db):
    with _as(oauth_db, root=False, project_access=False):
        assert (await client.get("/admin/oauth/projects/ph-1/bindings", headers=AUTH)).status_code == 403
        assert (await client.get("/admin/oauth/projects/ph-1/readiness", headers=AUTH)).status_code == 403


# ────────────────────────────────────────────────────────── connections + secrets

@pytest.mark.asyncio
async def test_connection_lifecycle_and_the_secret_never_comes_back(client, oauth_db):
    with _as(oauth_db, root=True):
        created = await _create(client)
        assert created.status_code == 200, created.text
        connection = created.json()["connection"]
        assert connection["status"] == "draft" and connection["identity_namespace"] == "google"
        assert connection["scopes"] == "openid email", "default scopes come from the catalog"
        connection_hash = connection["connection_hash"]

        early = await client.post(f"/admin/oauth/connections/{connection_hash}/activate", headers=AUTH)
        assert early.status_code == 400, "a connection without credentials cannot be activated"

        saved = await client.put(f"/admin/oauth/connections/{connection_hash}/credentials", headers=AUTH, json={"client_secret": SECRET})
        assert saved.status_code == 200
        status = saved.json()["credentials"]
        assert status["credential_status"] == "active" and status["has_client_secret"] is True
        assert len(status["client_secret_fingerprint"]) == 12

        activated = await client.post(f"/admin/oauth/connections/{connection_hash}/activate", headers=AUTH)
        fetched = await client.get(f"/admin/oauth/connections/{connection_hash}", headers=AUTH)
        listed = await client.get("/admin/oauth/connections", headers=AUTH)

    stored = oauth_db.credential_calls[0]
    assert SECRET.encode() not in stored["client_secret_ciphertext"], "only ciphertext reaches the database layer"
    assert len(stored["client_secret_hmac"]) == 32 and stored["credential_key_id"] == "oauth-key-1"
    for response in (created, saved, activated, fetched, listed):
        assert SECRET not in response.text
        assert "ciphertext" not in response.text and "_hmac" not in response.text


@pytest.mark.asyncio
async def test_test_credentials_reports_the_fingerprint_without_persisting(client, oauth_db):
    with _as(oauth_db, root=True):
        connection_hash = (await _create(client)).json()["connection"]["connection_hash"]
        probe = await client.post(f"/admin/oauth/connections/{connection_hash}/credentials/test", headers=AUTH, json={"client_secret": SECRET})
        saved = await client.put(f"/admin/oauth/connections/{connection_hash}/credentials", headers=AUTH, json={"client_secret": SECRET})
    assert probe.status_code == 200 and probe.json()["result"]["valid"] is True
    assert SECRET not in probe.text
    assert probe.json()["result"]["client_secret_fingerprint"] == saved.json()["credentials"]["client_secret_fingerprint"]
    assert len(oauth_db.credential_calls) == 1, "the probe must not store anything"


@pytest.mark.asyncio
async def test_credentials_are_refused_when_the_server_has_no_encryption_key(client, oauth_db, monkeypatch):
    with _as(oauth_db, root=True):
        connection_hash = (await _create(client)).json()["connection"]["connection_hash"]
        monkeypatch.delenv("OAUTH_SECRET_ENCRYPTION_KEY")
        response = await client.put(f"/admin/oauth/connections/{connection_hash}/credentials", headers=AUTH, json={"client_secret": SECRET})
    assert response.status_code == 400 and SECRET not in response.text
    assert oauth_db.credential_calls == []


SIGNING_KEY = "-----BEGIN PRIVATE KEY-----SIGNING-SENTINEL-----END PRIVATE KEY-----"


def _stored_secret(oauth_db, connection_hash: str, kind: str) -> str | None:
    from src.Util.oauth.secrets import decrypt_secret

    row = oauth_db.connections[connection_hash]
    stored = row["_operational"]
    if stored[f"{kind}_ciphertext"] is None:
        return None
    return decrypt_secret(
        owner_id=row["id"], kind=kind, ciphertext=stored[f"{kind}_ciphertext"],
        key_id=stored["credential_key_id"], expected_digest=stored[f"{kind}_hmac"],
    )


@pytest.mark.asyncio
async def test_saving_one_secret_keeps_the_other_reencrypted_under_the_active_key(client, oauth_db, monkeypatch):
    with _as(oauth_db, root=True):
        connection_hash = (await _create(client)).json()["connection"]["connection_hash"]
        first = await client.put(
            f"/admin/oauth/connections/{connection_hash}/credentials", headers=AUTH,
            json={"client_secret": SECRET, "signing_key": SIGNING_KEY},
        )
        # rotate the encryption key; the previous one stays available for decryption only
        old_key = os.environ["OAUTH_SECRET_ENCRYPTION_KEY"]
        monkeypatch.setenv("OAUTH_SECRET_DECRYPTION_KEYS_JSON", json.dumps({"oauth-key-1": old_key}))
        monkeypatch.setenv("OAUTH_SECRET_ENCRYPTION_KEY", Fernet.generate_key().decode())
        monkeypatch.setenv("OAUTH_SECRET_ENCRYPTION_KEY_ID", "oauth-key-2")
        second = await client.put(
            f"/admin/oauth/connections/{connection_hash}/credentials", headers=AUTH, json={"client_secret": "rotated-client-secret"}
        )

    assert first.status_code == 200 and second.status_code == 200, second.text
    status = second.json()["credentials"]
    assert status["has_client_secret"] is True and status["has_signing_key"] is True
    assert status["signing_key_fingerprint"] == first.json()["credentials"]["signing_key_fingerprint"]
    assert oauth_db.credential_calls[-1]["credential_key_id"] == "oauth-key-2"
    assert _stored_secret(oauth_db, connection_hash, "client_secret") == "rotated-client-secret"
    assert _stored_secret(oauth_db, connection_hash, "signing_key") == SIGNING_KEY
    assert SIGNING_KEY not in second.text and "rotated-client-secret" not in second.text


@pytest.mark.asyncio
async def test_an_empty_string_clears_one_secret_but_never_the_last(client, oauth_db):
    with _as(oauth_db, root=True):
        connection_hash = (await _create(client)).json()["connection"]["connection_hash"]
        path = f"/admin/oauth/connections/{connection_hash}/credentials"
        await client.put(path, headers=AUTH, json={"client_secret": SECRET, "signing_key": SIGNING_KEY})
        cleared = await client.put(path, headers=AUTH, json={"signing_key": ""})
        last = await client.put(path, headers=AUTH, json={"client_secret": ""})
        empty = await client.put(path, headers=AUTH, json={})

    assert cleared.status_code == 200, cleared.text
    assert cleared.json()["credentials"]["has_signing_key"] is False
    assert _stored_secret(oauth_db, connection_hash, "signing_key") is None
    assert _stored_secret(oauth_db, connection_hash, "client_secret") == SECRET
    assert last.status_code == 400, "clearing the only remaining secret is refused"
    assert empty.status_code == 400
    assert len(oauth_db.credential_calls) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "overrides",
    [
        {"token_endpoint": "https://evil.example/token"},   # built-in type: endpoints are compiled in
        {"issuer": "https://evil.example"},
        {"scopes": "openid email profile"},                 # google is exactly "openid email"
        {"restrictions": {"hosted_domains": ["acme.test", "*"]}},
        {"restrictions": {"hosted_domains": ["*.acme.test"]}},
        {"restrictions": {"hosted_domains": [""]}},
        {"restrictions": {"hosted_domains": 123}},
        {"provider_type": "patreon"},                       # not an OAuth connection type
        {"provider_type": "facebook"},                      # no such type
        {"client_secret": SECRET},                          # secrets never travel in the create body
    ],
)
async def test_invalid_connections_are_rejected(client, oauth_db, overrides):
    with _as(oauth_db, root=True):
        response = await _create(client, **overrides)
    assert response.status_code in {400, 422}
    assert oauth_db.connections == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("hosted_domains", [["acme.test"], ["acme.test", "sub.acme.test"], ["*"], []])
async def test_valid_google_hosted_domains_restrictions_are_accepted(client, oauth_db, hosted_domains):
    with _as(oauth_db, root=True):
        response = await _create(client, restrictions={"hosted_domains": hosted_domains})
    assert response.status_code == 200, response.text
    assert response.json()["connection"]["restrictions"] == {"hosted_domains": hosted_domains}


@pytest.mark.asyncio
async def test_namespace_is_frozen_once_identities_are_linked(client, oauth_db):
    with _as(oauth_db, root=True):
        connection_hash = (await _create(client)).json()["connection"]["connection_hash"]
        oauth_db.connections[connection_hash].update(linked_identity_count=3, identity_namespace="something-else")
        response = await client.put(f"/admin/oauth/connections/{connection_hash}", headers=AUTH, json={"display_name": "Renamed"})
        info = (await client.get(f"/admin/oauth/connections/{connection_hash}", headers=AUTH)).json()["connection"]
    assert response.status_code == 409
    assert info["namespace_locked"] is True


@pytest.mark.asyncio
async def test_patreon_can_never_be_enabled_for_login(client, oauth_db):
    with _as(oauth_db, root=True):
        response = await client.put("/admin/oauth/providers/patreon", headers=AUTH, json={"login_enabled": True})
    assert response.status_code == 400
    assert oauth_db.catalog["patreon"]["login_enabled"] is False


# ─────────────────────────────────────────────────────────── bindings + readiness

async def _active_connection(client) -> str:
    connection_hash = (await _create(client)).json()["connection"]["connection_hash"]
    await client.put(f"/admin/oauth/connections/{connection_hash}/credentials", headers=AUTH, json={"client_secret": SECRET})
    await client.post(f"/admin/oauth/connections/{connection_hash}/activate", headers=AUTH)
    return connection_hash


@pytest.mark.asyncio
async def test_assigning_a_project_creates_a_disabled_binding_and_readiness_names_each_missing_layer(client, oauth_db):
    with _as(oauth_db, root=True):
        connection_hash = await _active_connection(client)
        created = await client.put("/admin/oauth/projects/ph-1/bindings/google", headers=AUTH, json={"connection_hash": connection_hash})
    assert created.status_code == 200, created.text
    binding = created.json()["binding"]
    assert binding["enabled"] is False and binding["provisioning_mode"] == "disabled" and binding["ready"] is False
    failing = {check["check"] for check in binding["readiness"] if not check["ok"]}
    assert failing == {"binding_disabled", "no_redirect_uri", "no_return_origin"}
    assert all(check["message"] for check in binding["readiness"] if not check["ok"])


@pytest.mark.asyncio
async def test_auto_create_requires_a_default_group(client, oauth_db):
    with _as(oauth_db, root=True):
        connection_hash = await _active_connection(client)
        rejected = await client.put(
            "/admin/oauth/projects/ph-1/bindings/google", headers=AUTH,
            json={"connection_hash": connection_hash, "provisioning_mode": "both"},
        )
        accepted = await client.put(
            "/admin/oauth/projects/ph-1/bindings/google", headers=AUTH,
            json={"connection_hash": connection_hash, "provisioning_mode": "both", "default_user_group_hash": "ugh-1"},
        )
    assert rejected.status_code == 400
    assert accepted.status_code == 200 and accepted.json()["binding"]["default_user_group_hash"] == "ugh-1"


@pytest.mark.asyncio
async def test_binding_becomes_ready_once_urls_are_added_and_it_is_enabled(client, oauth_db):
    with _as(oauth_db, root=True):
        connection_hash = await _active_connection(client)
        base = "/admin/oauth/projects/ph-1/bindings/google"
        await client.put(base, headers=AUTH, json={"connection_hash": connection_hash, "enabled": True})
        assert (await client.post(f"{base}/urls", headers=AUTH, json={"kind": "redirect_uri", "url": "https://bff.example/cb"})).status_code == 200
        assert (await client.post(f"{base}/urls", headers=AUTH, json={"kind": "return_origin", "url": "https://app.example"})).status_code == 200
        readiness = await client.get("/admin/oauth/projects/ph-1/readiness", headers=AUTH)
    provider = readiness.json()["providers"][0]
    assert provider["ready"] is True and all(check["ok"] for check in provider["checks"])


@pytest.mark.asyncio
async def test_binding_lists_read_urls_and_settings_once_per_request(client, oauth_db):
    from src.routes import admin_oauth

    with _as(oauth_db, root=True):
        connection_hash = await _active_connection(client)
        base = "/admin/oauth/projects/ph-1/bindings"
        for key in ("google", "google-2", "google-3"):
            await client.put(f"{base}/{key}", headers=AUTH, json={"connection_hash": connection_hash, "enabled": True})
        await client.post(f"{base}/google/urls", headers=AUTH, json={"kind": "redirect_uri", "url": "https://bff.example/cb"})
        oauth_db.url_reads.clear()
        with patch.object(admin_oauth, "load_oauth_settings", wraps=admin_oauth.load_oauth_settings) as settings:
            by_project = await client.get(base, headers=AUTH)
            loads_by_project = settings.call_count
            by_connection = await client.get(f"/admin/oauth/connections/{connection_hash}/bindings", headers=AUTH)
            loads_by_connection = settings.call_count - loads_by_project
            readiness = await client.get("/admin/oauth/projects/ph-1/readiness", headers=AUTH)
            loads_by_readiness = settings.call_count - loads_by_project - loads_by_connection

    assert by_project.status_code == by_connection.status_code == readiness.status_code == 200
    ids = sorted(row["binding_id"] for row in oauth_db.bindings.values())
    assert len(ids) == 3
    assert oauth_db.url_reads == [ids, ids], "one URL query per list, not one per binding"
    assert (loads_by_project, loads_by_connection, loads_by_readiness) == (1, 1, 1)
    urls = {binding["connection_key"]: binding["urls"] for binding in by_project.json()["bindings"]}
    assert [url["url"] for url in urls["google"]] == ["https://bff.example/cb"] and urls["google-3"] == []
    assert by_connection.json()["bindings"] == by_project.json()["bindings"]
    assert len(readiness.json()["providers"]) == 3 and readiness.json()["oauth_enabled"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kind, url",
    [
        ("redirect_uri", "https://*.example/cb"),
        ("redirect_uri", "https://app.example/cb#fragment"),
        ("redirect_uri", "http://evil.example/cb"),
        ("return_origin", "https://app.example/path"),
        ("return_origin", "https://app.example/"),
        ("return_to", "https://app.example"),
    ],
)
async def test_allow_list_rows_are_validated_on_entry(client, oauth_db, kind, url):
    with _as(oauth_db, root=True):
        connection_hash = await _active_connection(client)
        await client.put("/admin/oauth/projects/ph-1/bindings/google", headers=AUTH, json={"connection_hash": connection_hash})
        response = await client.post("/admin/oauth/projects/ph-1/bindings/google/urls", headers=AUTH, json={"kind": kind, "url": url})
    assert response.status_code in {400, 422}
    assert oauth_db.urls == {}


@pytest.mark.asyncio
async def test_a_project_owned_connection_cannot_be_bound_elsewhere_by_a_project_admin(client, oauth_db):
    with _as(oauth_db, root=True):
        connection_hash = await _active_connection(client)
    oauth_db.connections[connection_hash]["owner_project_id"] = "prj-someone-else"
    with _as(oauth_db, root=False):
        response = await client.put("/admin/oauth/projects/ph-1/bindings/google", headers=AUTH, json={"connection_hash": connection_hash})
    assert response.status_code == 403


# ─────────────────────────────────────────────────────────────── DTO contract

def test_no_response_model_can_carry_a_secret():
    response_models = [
        admin_models.ProviderCatalogEntry, admin_models.CredentialsStatus, admin_models.ConnectionInfo,
        admin_models.AllowedUrl, admin_models.ReadinessCheck, admin_models.BindingInfo, admin_models.CredentialProbeResult,
    ]
    for model in response_models:
        leaked = OAUTH_DTO_FORBIDDEN_FIELD_NAMES & set(model.model_fields)
        assert not leaked, f"{model.__name__} exposes {sorted(leaked)}"
    assert "client_secret" in admin_models.ConnectionCredentialsUpdate.model_fields, "secrets are write-only request fields"
    assert SECRET not in repr(admin_models.ConnectionCredentialsUpdate(client_secret=SECRET))
    assert json.dumps(admin_models.CredentialsStatus().model_dump(mode="json"))
