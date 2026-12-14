"""
Slice 4 — Auth Flow: Validate, Logout, Refresh

Tests: GET /auth/validate (valid session → 200, expired → 401, missing token → 401),
POST /auth/logout (200 + cookie cleared), POST /auth/refresh (200 + new token).

All tests run through the REAL app with ALL middleware active (CORS, RequestValidation,
APIAudit, AuthContext). No workaround app is used.
"""

import json
from contextlib import contextmanager
from datetime import datetime, timezone
from unittest.mock import patch, MagicMock

import httpx
import pymysql
import pytest

from tests.support import make_db_connection_mock, make_db_cursor_mock


def _make_user(user_type="consumer", user_id="1", user_hash="usr-test-001",
               username="testuser", email="test@example.com"):
    u = MagicMock()
    u.id = user_id
    u.user_hash = user_hash
    u.username = username
    u.email = email
    u.user_type = user_type
    u.is_active = True
    return u


def _make_project(project_id="1", project_hash="prj-test-001",
                  project_name="Test Project"):
    p = MagicMock()
    p.id = project_id
    p.project_hash = project_hash
    p.project_name = project_name
    p.project_description = "A test project"
    return p


def _make_group(group_id="1", group_hash="grp-test-001", group_name="Test Group"):
    g = MagicMock()
    g.id = group_id
    g.group_hash = group_hash
    g.group_name = group_name
    g.group_description = "A test group"
    return g


def _make_session_data(user_hash="usr-test-001", user_id="1", user_type="consumer",
                       project_hash="prj-test-001", project_name="Test Project",
                       project_id="1", access_token="test-token",
                       permissions=None, groups=None):
    s = MagicMock()
    s.user_hash = user_hash
    s.user_id = user_id
    s.user_type = user_type
    s.project_hash = project_hash
    s.project_name = project_name
    s.project_id = project_id
    s.access_token = access_token
    s.permissions = permissions or []
    s.groups = groups or []
    s.session_length = 259200
    s.username = "testuser"
    return s


SESSION_TOKEN = "test-session-token-validate"


@contextmanager
def _patch_canonical_validation(user, project=None, groups=None, permissions=None, projects=None):
    with patch("src.Util.db.db_enhanced.get_user_by_hash", return_value=user), \
         patch("src.Util.db.db_enhanced.get_project_by_hash", return_value=project), \
         patch("src.Util.db.db_enhanced.get_user_groups_in_project_by_hash", return_value=groups or []), \
         patch("src.Util.db.db_global_roles.get_user_permissions", return_value=permissions or []), \
         patch("src.Util.db.db_enhanced.get_user_accessible_projects", return_value=projects or []):
        yield


def _issue_project_access_token(user=None, project=None, permissions=None, groups=None):
    from src.Util import auth_lifecycle as lifecycle

    user = user or _make_user()
    project = project or _make_project()
    pair = lifecycle.issue_project_token_pair(
        user={
            "id": user.id,
            "user_hash": user.user_hash,
            "username": user.username,
            "user_type": user.user_type,
        },
        project={
            "id": project.id,
            "project_hash": project.project_hash,
            "project_name": project.project_name,
        },
        permissions=permissions or [],
        groups=groups or [],
    )
    return pair


def _issue_platform_access_token(user=None, permissions=None, groups=None):
    from src.Util import auth_lifecycle as lifecycle

    user = user or _make_user(user_type="admin", user_id="2", user_hash="usr-admin-001")
    pair = lifecycle.issue_platform_token_pair(
        user={
            "id": user.id,
            "user_hash": user.user_hash,
            "username": user.username,
            "user_type": user.user_type,
        },
        permissions=permissions or [],
        groups=groups or [],
    )
    return pair


def _store_session_in_redis(fake_redis, token, payload):
    fake_redis.set(f"session:{token}", json.dumps(payload), ex=259200)


def _decode_redis_json(fake_redis, key):
    raw = fake_redis.get(key)
    if isinstance(raw, bytes):
        raw = raw.decode()
    return json.loads(raw) if raw else None


def _error_code(response):
    return response.json()["error"]["code"]


def _write_refresh_anchor_from_existing_state(fake_redis, pair):
    family_id = pair.refresh_claims["family_id"]
    access_jti = pair.access_claims["jti"]
    refresh_jti = pair.refresh_claims["jti"]
    session = _decode_redis_json(fake_redis, f"session:{access_jti}")
    family = _decode_redis_json(fake_redis, f"refresh_family:{family_id}")
    assert session is not None
    assert family is not None

    anchor = {
        "anchor_version": 1,
        "family_id": family_id,
        "session_id": session["session_id"],
        "status": "active",
        "user_id": session.get("user_id"),
        "user_hash": session.get("user_hash"),
        "username": session.get("username"),
        "user_type": session.get("user_type"),
        "scope": session.get("scope"),
        "collection": session.get("collection"),
        "project_id": session.get("project_id"),
        "project_hash": session.get("project_hash"),
        "project_name": session.get("project_name"),
        "current_access_jti": access_jti,
        "current_refresh_jti": refresh_jti,
        "created_at": family.get("created_at"),
        "updated_at": family.get("updated_at"),
        "expires_at": family.get("expires_at"),
    }
    fake_redis.set(f"refresh_anchor:{family_id}", json.dumps(anchor), ex=259200)
    return anchor


def _make_redis_session_payload(user_hash="usr-test-001", user_id="1",
                                 user_type="consumer", project_hash="prj-test-001",
                                 project_name="Test Project", project_id="1", scope=None,
                                 permissions=None, groups=None):
    payload = {
        "session_id": 12345,
        "user_id": user_id,
        "user_hash": user_hash,
        "user_type": user_type,
        "project_id": project_id,
        "project_hash": project_hash,
        "project_name": project_name,
        "user_group_ids": [],
        "user_group_names": [],
        "permissions": permissions or [],
        "groups": groups or [],
    }
    if scope is not None:
        payload["scope"] = scope
    return payload


@pytest.mark.asyncio
async def test_validate_valid_session(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """Valid lifecycle access token returns 200 + user info through REAL middleware stack."""
    user = _make_user()
    project = _make_project()
    group = _make_group(group_name="Test Group")
    pair = _issue_project_access_token(user=user, project=project, permissions=["read"], groups=["Test Group"])

    with _patch_canonical_validation(user, project=project, groups=[group], permissions=["read"]):
        response = await client.get(
            "/auth/validate",
            headers={"Authorization": f"Bearer {pair.access_token}", "User-Agent": "test"},
        )

    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    assert data["valid"] is True
    assert data["user"]["user_hash"] == "usr-test-001"
    assert data["project"]["project_hash"] == "prj-test-001"


@pytest.mark.asyncio
async def test_validate_reports_recent_auth_only_on_request(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection, patched_db_error_logger,
):
    user, project, group = _make_user(), _make_project(), _make_group()
    pair = _issue_project_access_token(user=user, project=project, permissions=["read"], groups=["Test Group"])
    headers = {"Authorization": f"Bearer {pair.access_token}"}
    with _patch_canonical_validation(user, project=project, groups=[group], permissions=["read"]):
        ordinary = await client.get("/auth/validate", headers=headers)
        assert "recent_auth" not in ordinary.json()["session"]
        path = "/auth/validate?include_recent_auth=true"
        assert (await client.get(path, headers=headers)).json()["session"]["recent_auth"] is True
        with patch("src.Util.auth_flow.access_token_has_recent_auth", return_value=False), \
             patch("src.Util.auth_flow._has_recent_reauth_marker", return_value=False):
            stale = (await client.get(path, headers=headers)).json()
        assert stale["valid"] and stale["session"]["recent_auth"] is False


@pytest.mark.asyncio
async def test_validate_expired_session(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """Expired session returns 401 through REAL middleware stack."""
    response = await client.get(
        "/auth/validate",
        headers={"Authorization": "Bearer nonexistent-token", "User-Agent": "test"},
    )

    assert response.status_code == 401
    data = response.json()
    assert data["status"] == "error"


@pytest.mark.asyncio
async def test_validate_missing_token(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """Missing token returns 401 through REAL middleware stack."""
    response = await client.get(
        "/auth/validate",
        headers={"User-Agent": "test"},
    )

    assert response.status_code == 401


@pytest.mark.asyncio
async def test_validate_remains_session_only_with_x_api_key(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """GET /auth/validate must not accept X-API-Key as a session credential."""
    response = await client.get(
        "/auth/validate",
        headers={"X-API-Key": "sk_public.secret", "User-Agent": "test"},
    )

    assert response.status_code == 401
    assert "sk_public.secret" not in response.text


@pytest.mark.asyncio
async def test_validate_rejects_sk_api_key_sent_as_bearer(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """GET /auth/validate rejects sk_* values in Bearer and stays session-only."""
    raw_secret = "sk_public.secret"
    response = await client.get(
        "/auth/validate",
        headers={"Authorization": f"Bearer {raw_secret}", "User-Agent": "test"},
    )

    assert response.status_code == 401
    assert raw_secret not in response.text


@pytest.mark.asyncio
async def test_validate_root_project_bound_session(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """Root user project-bound lifecycle access token validates correctly."""
    user = _make_user(user_type="root", user_id="0", user_hash="usr-root-001")
    project = _make_project()
    pair = _issue_project_access_token(user=user, project=project, permissions=["admin"], groups=["root_users"])

    with _patch_canonical_validation(user, project=project, permissions=["admin"]):
        response = await client.get(
            "/auth/validate",
            headers={"Authorization": f"Bearer {pair.access_token}", "User-Agent": "test"},
        )

    assert response.status_code == 200
    data = response.json()
    assert data["valid"] is True
    assert data["user"]["user_type"] == "root"
    assert data["project"]["project_hash"] == "prj-test-001"


@pytest.mark.asyncio
async def test_validate_root_legacy_global_session_rejected(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """Legacy root global session (project_hash='') is no longer accepted."""
    _store_session_in_redis(fake_redis, SESSION_TOKEN, _make_redis_session_payload(
        user_hash="usr-root-001", user_id="0", user_type="root",
        project_hash="", project_name="Global Root Access", project_id=None,
    ))

    response = await client.get(
        "/auth/validate",
        headers={"Authorization": f"Bearer {SESSION_TOKEN}", "User-Agent": "test"},
    )

    assert response.status_code == 401
    data = response.json()
    assert data["status"] == "error"


@pytest.mark.asyncio
async def test_validate_platform_session_returns_scope_and_no_project(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """Platform lifecycle access token validates successfully and stays projectless."""
    user = _make_user(user_type="admin", user_id="2", user_hash="usr-admin-001")
    pair = _issue_platform_access_token(
        user=user,
        permissions=["admin", "manage_users", "manage_roles"],
        groups=["platform_admins"],
    )

    with _patch_canonical_validation(user, permissions=["admin", "manage_users", "manage_roles"]):
        response = await client.get(
            "/auth/validate",
            headers={"Authorization": f"Bearer {pair.access_token}", "User-Agent": "test"},
        )

    assert response.status_code == 200
    data = response.json()
    assert data["valid"] is True
    assert data["user"]["user_type"] == "admin"
    assert data["project"] is None
    assert data["session"]["scope"] == "platform"


@pytest.mark.asyncio
async def test_logout_valid_session(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """Logout returns 200 and clears lifecycle access session through REAL middleware stack."""
    user = _make_user()
    project = _make_project()
    group = _make_group()
    pair = _issue_project_access_token(user=user, project=project, permissions=["read"], groups=[group.group_name])

    with _patch_canonical_validation(user, project=project, groups=[group], permissions=["read"]):
        response = await client.post(
            "/auth/logout",
            headers={"Authorization": f"Bearer {pair.access_token}", "User-Agent": "test"},
        )

    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    assert fake_redis.get(f"session:{pair.access_claims['jti']}") is None


@pytest.mark.asyncio
async def test_logout_cookie_attributes(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """Logout Set-Cookie deletion uses same security attributes as login set_cookie."""
    user = _make_user()
    project = _make_project()
    group = _make_group()
    pair = _issue_project_access_token(user=user, project=project, permissions=["read"], groups=[group.group_name])

    with _patch_canonical_validation(user, project=project, groups=[group], permissions=["read"]):
        response = await client.post(
            "/auth/logout",
            headers={"Authorization": f"Bearer {pair.access_token}", "User-Agent": "test"},
        )

    assert response.status_code == 200
    cookies = [v for k, v in response.headers.raw if k.lower() == b"set-cookie"]
    assert len(cookies) == 2, f"Expected access+refresh cookie clears, got {len(cookies)}"
    cookie_headers = [cookie.decode().lower() for cookie in cookies]

    for expected_name in ("access_token", "refresh_token"):
        cookie = next((value for value in cookie_headers if f"{expected_name}=" in value), None)
        assert cookie is not None, f"Missing {expected_name} clear cookie in: {cookie_headers}"
        assert "httponly" in cookie, f"Missing httponly in: {cookie}"
        assert "secure" in cookie, f"Missing secure in: {cookie}"
        assert "samesite=strict" in cookie.replace(" ", "").replace(";", "; "), (
            f"Missing samesite=strict in: {cookie}"
        )
        assert "max-age=0" in cookie, f"Missing max-age=0 in: {cookie}"


@pytest.mark.asyncio
async def test_logout_invalidates_session_immediately(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """After logout, the same token is immediately rejected by validate."""
    user = _make_user()
    project = _make_project()
    group = _make_group()
    pair = _issue_project_access_token(user=user, project=project, permissions=["read"], groups=[group.group_name])

    # Confirm session is valid before logout
    with _patch_canonical_validation(user, project=project, groups=[group], permissions=["read"]):
        pre = await client.get(
            "/auth/validate",
            headers={"Authorization": f"Bearer {pair.access_token}", "User-Agent": "test"},
        )
    assert pre.status_code == 200

    # Logout
    with _patch_canonical_validation(user, project=project, groups=[group], permissions=["read"]):
        logout_resp = await client.post(
            "/auth/logout",
            headers={"Authorization": f"Bearer {pair.access_token}", "User-Agent": "test"},
        )
    assert logout_resp.status_code == 200

    # Validate same token — must be rejected
    with _patch_canonical_validation(user, project=project, groups=[group], permissions=["read"]):
        post = await client.get(
            "/auth/validate",
            headers={"Authorization": f"Bearer {pair.access_token}", "User-Agent": "test"},
        )
    assert post.status_code == 401
    assert fake_redis.get(f"session:{pair.access_claims['jti']}") is None
    assert fake_redis.get(f"session_full:{pair.access_claims['jti']}") is None


@pytest.mark.asyncio
async def test_refresh_rejects_legacy_access_session_token(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """/auth/refresh must reject the legacy access/session token contract."""
    _store_session_in_redis(fake_redis, SESSION_TOKEN, _make_redis_session_payload())

    user = _make_user()
    project = _make_project()
    group = _make_group()

    with patch("src.routes.auth.get_user_by_hash", return_value=user), \
         patch("src.routes.auth.get_project_by_hash", return_value=project), \
         patch("src.routes.auth.get_user_accessible_projects", return_value=[project]), \
         patch("src.routes.auth.get_user_groups_for_user", return_value=[group]):
        response = await client.post(
            "/auth/refresh",
            headers={"Authorization": f"Bearer {SESSION_TOKEN}", "User-Agent": "test"},
        )

    assert response.status_code == 401
    data = response.json()
    assert data["status"] == "error"
    assert "refresh" in data["error"]["message"].lower()
    assert "access_token" not in data
    assert "refresh_token" not in data
    assert fake_redis.get(f"session:{SESSION_TOKEN}") is not None


@pytest.mark.asyncio
async def test_refresh_response_rotates_refresh_token_and_old_access_session(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """Valid refresh transport returns a new access+refresh pair and deletes old access jti."""
    from src.Util.auth_lifecycle import issue_project_token_pair

    user = _make_user()
    project = _make_project()
    group = _make_group()
    with patch("src.Util.auth_lifecycle.redis_client", fake_redis):
        pair = issue_project_token_pair(
            user={"id": user.id, "user_hash": user.user_hash, "username": user.username, "user_type": user.user_type},
            project={"id": project.id, "project_hash": project.project_hash, "project_name": project.project_name},
            groups=[group.group_name],
            permissions=[],
        )
    old_access_jti = pair.access_claims["jti"]

    with patch("src.routes.auth.get_user_by_hash", return_value=user), \
         patch("src.routes.auth.get_project_by_hash", return_value=project), \
         patch("src.routes.auth.get_user_accessible_projects", return_value=[project]), \
         patch("src.routes.auth.get_user_groups_for_user", return_value=[group]):
        response = await client.post(
            "/auth/refresh",
            data={"refresh_token": pair.refresh_token},
            cookies={"refresh_token": pair.refresh_token},
            headers={"User-Agent": "test"},
        )

    assert response.status_code == 200
    data = response.json()
    assert data["access_token"]
    assert data["refresh_token"]
    assert data["access_token"] == data["access_token"]
    assert data["refresh_token"] != pair.refresh_token
    assert fake_redis.get(f"session:{old_access_jti}") is None


@pytest.mark.asyncio
@pytest.mark.parametrize("live", [True, False])
async def test_refresh_when_mysql_recycle_fails_after_request_audit(
    client, fake_redis, patched_db_error_logger, monkeypatch, caplog, live,
):
    from src.Util import db_config

    user = _make_user(user_type="admin")
    pair = _issue_platform_access_token(user)
    token_key = f"refresh_token:{pair.refresh_claims['jti']}"
    original = fake_redis.get(token_key)
    cursor = make_db_cursor_mock(fetchone=(
        user.id, user.user_hash, user.username, user.email, "hash", user.user_type,
        None, datetime.now(timezone.utc), None, None, 1,
    ))
    session = make_db_connection_mock(cursor)
    session.ping.side_effect = [None, None if live else pymysql.OperationalError(2006, "gone")]
    failure = pymysql.OperationalError(1040, "private connection details")
    recovered = make_db_connection_mock()
    monkeypatch.setattr(db_config, "_pool", None)
    monkeypatch.setattr(db_config, "DB_POOL_MAXUSAGE", 1)
    monkeypatch.setattr(db_config, "DB_POOL_PING", 1)
    with patch.object(pymysql, "connect", side_effect=[session, failure, recovered]):
        response = await client.post(
            "/auth/refresh", data={"refresh_token": pair.refresh_token}, headers={"User-Agent": "test"},
        )

    assert cursor.callproc.call_args_list[0].args[0] == "sp_log_api_request"
    assert recovered.cursor.return_value.callproc.call_args.args[0] == "sp_update_api_response"
    assert "1040" in caplog.text
    assert "private connection details" not in response.text + caplog.text
    if live:
        assert response.status_code == 200
        cursor.callproc.assert_called_with("sp_get_user_by_hash", [user.user_hash, 1])
        assert _decode_redis_json(fake_redis, token_key)["status"] == "used"
        assert response.json()["refresh_token"] != pair.refresh_token
    else:
        assert response.status_code == 500
        assert _error_code(response) == "DB_6002"
        assert cursor.callproc.call_count == 1
        assert fake_redis.get(token_key) == original
        assert "set-cookie" not in response.headers


@pytest.mark.asyncio
async def test_refresh_succeeds_after_old_access_session_eviction(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """Valid refresh survives natural eviction of the old access-session key."""
    from src.Util.auth_lifecycle import issue_project_token_pair

    user = _make_user()
    project = _make_project()
    group = _make_group()
    with patch("src.Util.auth_lifecycle.redis_client", fake_redis):
        pair = issue_project_token_pair(
            user={"id": user.id, "user_hash": user.user_hash, "username": user.username, "user_type": user.user_type},
            project={"id": project.id, "project_hash": project.project_hash, "project_name": project.project_name},
            groups=[group.group_name],
            permissions=["read"],
        )
    old_access_jti = pair.access_claims["jti"]
    old_refresh_jti = pair.refresh_claims["jti"]
    family_id = pair.refresh_claims["family_id"]
    _write_refresh_anchor_from_existing_state(fake_redis, pair)

    assert fake_redis.get(f"refresh_family:{family_id}") is not None
    assert fake_redis.get(f"refresh_token:{old_refresh_jti}") is not None
    assert fake_redis.get(f"refresh_anchor:{family_id}") is not None
    fake_redis.delete(f"session:{old_access_jti}", f"session_full:{old_access_jti}")

    with patch("src.routes.auth.get_user_by_hash", return_value=user), \
         patch("src.routes.auth.get_project_by_hash", return_value=project), \
         patch("src.routes.auth.get_user_accessible_projects", return_value=[project]), \
         patch("src.routes.auth.get_user_groups_for_user", return_value=[group]):
        old_access_response = await client.get(
            "/auth/validate",
            headers={"Authorization": f"Bearer {pair.access_token}", "User-Agent": "test"},
        )
        response = await client.post(
            "/auth/refresh",
            data={"refresh_token": pair.refresh_token},
            cookies={"refresh_token": pair.refresh_token},
            headers={"User-Agent": "test"},
        )

    assert old_access_response.status_code == 401
    assert response.status_code == 200
    data = response.json()
    assert data["access_token"]
    assert data["refresh_token"]
    assert data["refresh_token"] != pair.refresh_token
    assert data["access_token"] == data["access_token"]
    assert fake_redis.get(f"session:{old_access_jti}") is None

    old_record = _decode_redis_json(fake_redis, f"refresh_token:{old_refresh_jti}")
    family = _decode_redis_json(fake_redis, f"refresh_family:{family_id}")
    anchor = _decode_redis_json(fake_redis, f"refresh_anchor:{family_id}")
    assert old_record["status"] == "used"
    assert family["current_refresh_jti"] != old_refresh_jti
    assert anchor["current_access_jti"] == family["current_access_jti"]
    assert anchor["current_refresh_jti"] == family["current_refresh_jti"]


@pytest.mark.asyncio
async def test_refresh_mismatched_cookie_and_body_rejected(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """Cookie/body refresh-token mismatch must reject without rotation."""
    response = await client.post(
        "/auth/refresh",
        data={"refresh_token": "body-refresh-token"},
        cookies={"refresh_token": "cookie-refresh-token"},
        headers={"User-Agent": "test"},
    )

    assert response.status_code == 401
    data = response.json()
    assert data["status"] == "error"
    assert "mismatch" in data["error"]["message"].lower() or "match" in data["error"]["message"].lower()


@pytest.mark.asyncio
async def test_refresh_rejects_bearer_access_token_transport(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """/auth/refresh ignores Bearer access tokens; use refresh cookie/body transport instead."""
    pair = _issue_project_access_token()

    response = await client.post(
        "/auth/refresh",
        headers={"Authorization": f"Bearer {pair.access_token}", "User-Agent": "test"},
    )

    assert response.status_code == 401
    assert _error_code(response) == "AUTH_1014"
    assert pair.access_token not in response.text


@pytest.mark.asyncio
async def test_refresh_missing_family_uses_refresh_invalid_classification(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    from src.Util.auth_lifecycle import issue_project_token_pair

    user = _make_user()
    project = _make_project()
    group = _make_group()
    pair = issue_project_token_pair(
        user={"id": user.id, "user_hash": user.user_hash, "username": user.username, "user_type": user.user_type},
        project={"id": project.id, "project_hash": project.project_hash, "project_name": project.project_name},
        groups=[group.group_name],
        permissions=["read"],
    )
    fake_redis.delete(f"session:{pair.access_claims['jti']}")
    fake_redis.delete(f"refresh_family:{pair.refresh_claims['family_id']}")

    with patch("src.routes.auth.get_user_by_hash", return_value=user), \
         patch("src.routes.auth.get_project_by_hash", return_value=project), \
         patch("src.routes.auth.get_user_accessible_projects", return_value=[project]), \
         patch("src.routes.auth.get_user_groups_for_user", return_value=[group]):
        response = await client.post(
            "/auth/refresh",
            data={"refresh_token": pair.refresh_token},
            cookies={"refresh_token": pair.refresh_token},
            headers={"User-Agent": "test"},
        )

    assert response.status_code == 401
    assert _error_code(response) == "AUTH_1013"
    assert _error_code(response) != "AUTH_1002"
    assert pair.refresh_token not in response.text


@pytest.mark.asyncio
async def test_refresh_reuse_uses_refresh_reused_classification(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    from src.Util.auth_lifecycle import issue_project_token_pair

    user = _make_user()
    project = _make_project()
    group = _make_group()
    pair = issue_project_token_pair(
        user={"id": user.id, "user_hash": user.user_hash, "username": user.username, "user_type": user.user_type},
        project={"id": project.id, "project_hash": project.project_hash, "project_name": project.project_name},
        groups=[group.group_name],
        permissions=["read"],
    )

    with patch("src.routes.auth.get_user_by_hash", return_value=user), \
         patch("src.routes.auth.get_project_by_hash", return_value=project), \
         patch("src.routes.auth.get_user_accessible_projects", return_value=[project]), \
         patch("src.routes.auth.get_user_groups_for_user", return_value=[group]):
        first = await client.post(
            "/auth/refresh",
            data={"refresh_token": pair.refresh_token},
            cookies={"refresh_token": pair.refresh_token},
            headers={"User-Agent": "test"},
        )
        reused = await client.post(
            "/auth/refresh",
            data={"refresh_token": pair.refresh_token},
            cookies={"refresh_token": pair.refresh_token},
            headers={"User-Agent": "test"},
        )

    assert first.status_code == 200
    # An immediate duplicate of the token that was just rotated is a lost
    # response or a second tab, not a stolen-token replay: it is refused, but
    # the family survives so the client that *did* get the new pair keeps
    # working.
    assert reused.status_code == 401
    assert _error_code(reused) == "AUTH_1022"
    assert _error_code(reused) != "AUTH_1002"
    assert fake_redis.get(f"refresh_anchor:{pair.refresh_claims['family_id']}") is not None


@pytest.mark.asyncio
async def test_refresh_reuse_outside_grace_window_revokes_family(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """A consumed refresh token replayed after the grace window kills the family."""
    from datetime import datetime, timedelta, timezone

    from src.Util.auth_constants import REFRESH_REPLAY_GRACE_SECONDS
    from src.Util.auth_lifecycle import issue_project_token_pair

    user = _make_user()
    project = _make_project()
    group = _make_group()
    pair = issue_project_token_pair(
        user={"id": user.id, "user_hash": user.user_hash, "username": user.username, "user_type": user.user_type},
        project={"id": project.id, "project_hash": project.project_hash, "project_name": project.project_name},
        groups=[group.group_name],
        permissions=["read"],
    )
    family_id = pair.refresh_claims["family_id"]
    stale_refresh_jti = pair.refresh_claims["jti"]

    with patch("src.routes.auth.get_user_by_hash", return_value=user), \
         patch("src.routes.auth.get_project_by_hash", return_value=project), \
         patch("src.routes.auth.get_user_accessible_projects", return_value=[project]), \
         patch("src.routes.auth.get_user_groups_for_user", return_value=[group]):
        first = await client.post(
            "/auth/refresh",
            data={"refresh_token": pair.refresh_token},
            cookies={"refresh_token": pair.refresh_token},
            headers={"User-Agent": "test"},
        )
        assert first.status_code == 200
        child_refresh_token = first.json()["refresh_token"]

        # Age the consumed token past the grace window instead of sleeping.
        stale_key = f"refresh_token:{stale_refresh_jti}"
        stale_record = _decode_redis_json(fake_redis, stale_key)
        stale_record["used_at"] = (
            datetime.now(timezone.utc) - timedelta(seconds=REFRESH_REPLAY_GRACE_SECONDS + 60)
        ).isoformat()
        fake_redis.set(stale_key, json.dumps(stale_record))

        reused = await client.post(
            "/auth/refresh",
            data={"refresh_token": pair.refresh_token},
            cookies={"refresh_token": pair.refresh_token},
            headers={"User-Agent": "test"},
        )
        assert reused.status_code == 401
        assert _error_code(reused) == "AUTH_1015"
        assert fake_redis.get(f"refresh_anchor:{family_id}") is None

        # Reuse detection takes the whole family with it, including the token
        # the honest client is currently holding.
        orphaned = await client.post(
            "/auth/refresh",
            data={"refresh_token": child_refresh_token},
            cookies={"refresh_token": child_refresh_token},
            headers={"User-Agent": "test"},
        )
        assert orphaned.status_code == 401


@pytest.mark.asyncio
async def test_refresh_revoked_family_uses_family_revoked_classification(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    from src.Util.auth_lifecycle import issue_project_token_pair, revoke_refresh_family

    user = _make_user()
    project = _make_project()
    group = _make_group()
    pair = issue_project_token_pair(
        user={"id": user.id, "user_hash": user.user_hash, "username": user.username, "user_type": user.user_type},
        project={"id": project.id, "project_hash": project.project_hash, "project_name": project.project_name},
        groups=[group.group_name],
        permissions=["read"],
    )
    family_id = pair.refresh_claims["family_id"]
    revoke_refresh_family(family_id, reason="logout")
    fake_redis.delete(f"session:{pair.access_claims['jti']}")

    with patch("src.routes.auth.get_user_by_hash", return_value=user), \
         patch("src.routes.auth.get_project_by_hash", return_value=project), \
         patch("src.routes.auth.get_user_accessible_projects", return_value=[project]), \
         patch("src.routes.auth.get_user_groups_for_user", return_value=[group]):
        response = await client.post(
            "/auth/refresh",
            data={"refresh_token": pair.refresh_token},
            cookies={"refresh_token": pair.refresh_token},
            headers={"User-Agent": "test"},
        )

    assert response.status_code == 401
    assert _error_code(response) == "AUTH_1017"
    assert _error_code(response) != "AUTH_1002"
    assert fake_redis.get(f"refresh_anchor:{family_id}") is None


@pytest.mark.asyncio
async def test_refresh_hash_mismatch_uses_refresh_invalid_classification(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    from src.Util.auth_lifecycle import issue_project_token_pair

    user = _make_user()
    project = _make_project()
    group = _make_group()
    pair = issue_project_token_pair(
        user={"id": user.id, "user_hash": user.user_hash, "username": user.username, "user_type": user.user_type},
        project={"id": project.id, "project_hash": project.project_hash, "project_name": project.project_name},
        groups=[group.group_name],
        permissions=["read"],
    )
    token_key = f"refresh_token:{pair.refresh_claims['jti']}"
    token_record = _decode_redis_json(fake_redis, token_key)
    token_record["token_hash"] = "tampered"
    fake_redis.set(token_key, json.dumps(token_record), ex=259200)

    with patch("src.routes.auth.get_user_by_hash", return_value=user), \
         patch("src.routes.auth.get_project_by_hash", return_value=project), \
         patch("src.routes.auth.get_user_accessible_projects", return_value=[project]), \
         patch("src.routes.auth.get_user_groups_for_user", return_value=[group]):
        response = await client.post(
            "/auth/refresh",
            data={"refresh_token": pair.refresh_token},
            cookies={"refresh_token": pair.refresh_token},
            headers={"User-Agent": "test"},
        )

    assert response.status_code == 401
    assert _error_code(response) == "AUTH_1013"
    assert _error_code(response) != "AUTH_1002"


@pytest.mark.asyncio
async def test_logout_succeeds_with_an_expired_access_token(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """An idle tab must still be able to log itself out.

    Access tokens live 15 minutes while the refresh family lives 72 hours, so
    requiring an unexpired access token to log out left the family alive for
    the rest of its TTL every time a user came back to a stale tab.
    """
    from datetime import timedelta
    from fastapi import HTTPException

    from src.Util.JWT_Security import JWTTokenHandler

    user = _make_user()
    project = _make_project()
    group = _make_group()
    pair = _issue_project_access_token(user=user, project=project, permissions=["read"], groups=[group.group_name])
    other = _issue_project_access_token(user=user, project=project)
    claims = pair.access_claims
    family_id = claims["family_id"]

    expired_access_token = JWTTokenHandler.create_access_token(
        session_id=claims["session_id"],
        user_hash=claims["user_hash"],
        collection=claims["collection"],
        scope=claims["scope"],
        jti=claims["jti"],
        family_id=family_id,
        expires_delta=timedelta(seconds=-5),
    )

    # fake_redis normally stubs this wrapper to accept every token. Override
    # that stub so it cannot hide an expiry check ahead of the logout handler.
    with patch("src.Util.decorators.validate_session",
               side_effect=HTTPException(status_code=401, detail="Token expired")) as normal_validation:
        response = await client.post(
            "/auth/logout",
            headers={"Authorization": f"Bearer {expired_access_token}", "User-Agent": "test"},
        )

    normal_validation.assert_not_called()
    assert response.status_code == 200
    assert response.json()["success"] is True

    family = _decode_redis_json(fake_redis, f"refresh_family:{family_id}")
    assert family["status"] == "revoked"
    assert family["revocation_reason"] == "logout"
    assert fake_redis.get(f"session:{claims['jti']}") is None
    assert _decode_redis_json(fake_redis, f"refresh_family:{other.access_claims['family_id']}")["status"] == "active"
    repeated = await client.post("/auth/logout", headers={"Authorization": f"Bearer {expired_access_token}"})
    assert repeated.status_code == 200
    with _patch_canonical_validation(user, project=project, groups=[group], permissions=["read"]):
        protected = await client.get("/auth/validate", headers={"Authorization": f"Bearer {expired_access_token}"})
    assert protected.status_code == 401

    # The refresh token the tab was still holding must be dead too.
    reuse_after_logout = await client.post(
        "/auth/refresh",
        data={"refresh_token": pair.refresh_token},
        headers={"User-Agent": "test"},
    )
    assert reuse_after_logout.status_code == 401


@pytest.mark.asyncio
async def test_logout_still_rejects_a_forged_access_token(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """Tolerating expiry must not mean tolerating a bad signature."""
    import jwt as pyjwt

    from src.Util.JWT_Security import JWT_ALGORITHM

    forged = pyjwt.encode(
        {
            "session_id": "s", "user_hash": "usr-test-001", "collection": "prj-test-001",
            "exp": 9999999999, "iat": 1, "type": "access_token",
            "jti": "forged-jti", "family_id": "forged-family", "scope": "project",
        },
        "not-the-server-signing-key",
        algorithm=JWT_ALGORITHM,
    )

    response = await client.post(
        "/auth/logout",
        headers={"Authorization": f"Bearer {forged}", "User-Agent": "test"},
    )

    assert response.status_code == 401


@pytest.mark.asyncio
async def test_refresh_response_carries_real_group_hashes_and_plan(
    client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection,
    patched_db_error_logger,
):
    """Refresh must not echo group names into `group_hash`, or drop plan/email."""
    from src.Util.auth_lifecycle import issue_project_token_pair

    user = _make_user()
    project = _make_project()
    group = _make_group(group_hash="grp-real-hash-001", group_name="Test Group")
    pair = issue_project_token_pair(
        user={"id": user.id, "user_hash": user.user_hash, "username": user.username, "user_type": user.user_type},
        project={"id": project.id, "project_hash": project.project_hash, "project_name": project.project_name},
        groups=[group.group_name],
        permissions=["read"],
    )

    with patch("src.routes.auth.get_user_by_hash", return_value=user), \
         patch("src.routes.auth.get_project_by_hash", return_value=project), \
         patch("src.routes.auth.get_user_accessible_projects", return_value=[project]), \
         patch("src.routes.auth.get_user_groups_in_project_by_hash", return_value=[group]), \
         patch("src.routes.auth.get_user_groups_for_user", return_value=[group]):
        response = await client.post(
            "/auth/refresh",
            data={"refresh_token": pair.refresh_token},
            headers={"User-Agent": "test"},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["user_groups"] == [{
        "group_hash": "grp-real-hash-001",
        "group_name": "Test Group",
        "description": "A test group",
        "member_count": None,
        "created_at": None,
        "updated_at": None,
    }]
    assert body["user"]["email"] == "test@example.com"
    assert "plan" in body


@pytest.mark.asyncio
@pytest.mark.parametrize("credential_kind", ["refresh", "forged"])
async def test_logout_invalid_credentials_cannot_revoke_another_family(
    credential_kind, client, fake_redis, patched_cache_manager, patched_activity_logger,
    patched_audit_logger, patched_audit_ids, patched_db_connection, patched_db_error_logger,
):
    import jwt
    from src.Util.JWT_Security import JWT_ALGORITHM

    pair = _issue_project_access_token()
    token = pair.refresh_token if credential_kind == "refresh" else jwt.encode(
        pair.access_claims, "not-the-provider-signing-key", algorithm=JWT_ALGORITHM,
    )
    response = await client.post("/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401
    assert _decode_redis_json(fake_redis, f"refresh_family:{pair.access_claims['family_id']}")["status"] == "active"
    assert fake_redis.get(f"session:{pair.access_claims['jti']}") is not None
