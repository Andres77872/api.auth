"""
User management through the real app with all middleware active: admin
GET /users/{hash}, root DELETE /users/{hash} and root
POST /users/{hash}/reset-password. Listing, search and the status route are
covered by test_user_management_regressions.py.

NOTE: users.py uses HTTPBearerOrCookie (Seccurity.validate_session) for auth
and @log_and_handle_errors (decorators.validate_session) for log context.
"""

from unittest.mock import patch, MagicMock

import pytest

from src.Util.db.db_user_access import UserAccess
from tests.integration.conftest import make_session_payload, create_test_session


def _make_session(user_type="admin", user_id="1", user_hash="usr-admin-001",
                  project_hash="prj-test-001", project_id="1", permissions=None,
                  access_token="test-token"):
    s = MagicMock()
    s.user_id = user_id
    s.user_hash = user_hash
    s.user_type = user_type
    s.project_hash = project_hash
    s.project_name = "Test Project"
    s.project_id = project_id
    s.permissions = permissions or ["admin"]
    s.groups = []
    s.access_token = access_token
    s.session_length = 259200
    s.username = "adminuser"
    return s


def _make_user(user_type="admin", user_id="1", user_hash="usr-admin-001",
               username="adminuser", email="admin@example.com"):
    u = MagicMock()
    u.id = user_id
    u.user_hash = user_hash
    u.username = username
    u.email = email
    u.user_type = user_type
    u.is_active = True
    u.assigned_project_id = "1"
    return u


@pytest.mark.asyncio
async def test_admin_get_user_details_returns_200(client, fake_redis, patched_db_connection,
                                                   patched_db_error_logger, patched_audit_logger,
                                                   patched_audit_ids, patched_cache_manager,
                                                   patched_activity_logger):
    """Admin can GET /users/{hash} for user details."""
    token = "test-admin-details-token"
    session = _make_session(access_token=token)
    create_test_session(fake_redis, token, make_session_payload(access_token=token))

    admin_user = _make_user()
    target_user = _make_user(user_id="2", user_hash="usr-target-001", username="targetuser")
    shared_project = MagicMock()
    shared_project.id = "1"
    shared_project.project_hash = "prj-test-001"
    shared_project.project_name = "Shared Project"
    access = MagicMock(return_value=UserAccess(
        type_info={"user_type": "admin", "capabilities": []},
        groups=[],
        projects=[{"id": "1", "project_hash": "prj-test-001", "project_name": "Shared Project",
                   "project_description": None}],
    ))

    with (
        patch("src.Util.decorators.validate_session", return_value=session),
        patch("src.Util.decorators.get_user_by_hash", side_effect=lambda h, **kw: admin_user if h == "usr-admin-001" else target_user),
        patch("src.routes.users.get_user_by_hash", side_effect=lambda h, **kw: admin_user if h == "usr-admin-001" else target_user),
        patch("src.routes.users.is_root_user", return_value=False),
        patch("src.Util.db.get_user_type", return_value="admin"),
        patch("src.Util.db.get_admin_assigned_projects", return_value=["1"]),
        patch("src.Util.db.get_user_accessible_projects", return_value=[shared_project]),
        patch("src.routes.users.read_user_access", access),
    ):
        response = await client.get(
            "/users/usr-target-001",
            headers={"Authorization": f"Bearer {token}", "User-Agent": "test"},
        )

    assert response.status_code == 200
    projects = response.json()["user"]["projects"]
    assert [p["project_hash"] for p in projects] == ["prj-test-001"]
    # An admin never receives the account's global permission list, so it is not even read.
    assert projects[0]["effective_permissions"] == []
    access.assert_called_once_with(target_user, permissions=False, group_projects=True, project_groups=True)


@pytest.mark.asyncio
async def test_root_reset_password_no_plaintext(client, fake_redis, patched_db_connection,
                                                  patched_db_error_logger, patched_audit_logger,
                                                  patched_audit_ids, patched_cache_manager,
                                                  patched_activity_logger):
    """Root POST /users/{hash}/reset-password queues a reset link and returns no secret."""
    import time
    from src.Util.JWT_Security import JWTTokenHandler
    token = JWTTokenHandler.create_access_token(session_id="operator", user_hash="usr-admin-001",
                                                collection="proj-1", auth_time=int(time.time()))
    session = _make_session(access_token=token, user_type="root")
    create_test_session(fake_redis, token, make_session_payload(access_token=token))

    admin_user = _make_user(user_type="root")
    target_user = _make_user(user_id="2", user_hash="usr-target-001")

    with (
        patch("src.Util.decorators.validate_session", return_value=session),
        patch("src.Util.decorators.get_user_by_hash", side_effect=lambda h, **kw: admin_user if h == "usr-admin-001" else target_user),
        patch("src.routes.users.get_user_by_hash", side_effect=lambda h, **kw: admin_user if h == "usr-admin-001" else target_user),
        patch("src.Util.db.get_user_type", return_value="root"),
        patch("src.routes.users.is_root_user", return_value=False),
        patch("src.Util.db.get_admin_assigned_projects", return_value=["proj-1"]),
        patch("src.Util.db.get_user_accessible_projects", return_value=[MagicMock(id="proj-1")]),
        patch("src.routes.users.db_email.enqueue_admin_password_reset_link", return_value={
            "request_status": "accepted", "target_user_id": target_user.id, "user_email_id": None,
            "email_message_id": None, "expires_at": None,
        }),
    ):
        response = await client.post(
            "/users/usr-target-001/reset-password",
            headers={"Authorization": f"Bearer {token}", "User-Agent": "test"},
        )

    assert response.status_code == 200
    data = response.json()
    # The reset is delivered as an emailed link: the response never carries a
    # password, token or link, only the delivery outcome.
    assert set(data["reset_data"]) == {"expires_at", "delivery_status", "has_delivery_target"}
    assert data["reset_data"] == {"delivery_status": "accepted", "has_delivery_target": False, "expires_at": None}
    body = response.text.lower()
    assert "temporary_password" not in body
    assert "token" not in body
    assert "http" not in body


@pytest.mark.asyncio
async def test_root_delete_user_succeeds_and_revokes_auth_state(client, fake_redis, patched_db_connection,
                                                          patched_db_error_logger, patched_audit_logger,
                                                          patched_audit_ids, patched_cache_manager,
                                                          patched_activity_logger):
    """Delete/soft-delete must revoke access sessions and refresh families centrally."""
    token = "test-admin-delete-revoke-token"
    session = _make_session(access_token=token, user_type="root")
    create_test_session(fake_redis, token, make_session_payload(access_token=token))

    admin_user = _make_user(user_type="root")
    target_user = _make_user(user_id="2", user_hash="usr-target-001")
    shared_project = MagicMock()
    shared_project.id = "1"
    shared_project.project_hash = "prj-test-001"
    shared_project.project_name = "Shared Project"

    with (
        patch("src.Util.decorators.validate_session", return_value=session),
        patch("src.Util.decorators.get_user_by_hash", side_effect=lambda h, **kw: admin_user if h == "usr-admin-001" else target_user),
        patch("src.routes.users.get_user_by_hash", side_effect=lambda h, **kw: admin_user if h == "usr-admin-001" else target_user),
        patch("src.routes.users.is_root_user", return_value=False),
        patch("src.Util.db.get_user_type", return_value="root"),
        patch("src.Util.db.delete_user", return_value={"success": True}),
        patch("src.routes.users.revoke_user_auth_state", create=True) as revoke_auth_state,
    ):
        response = await client.delete(
            "/users/usr-target-001",
            headers={"Authorization": f"Bearer {token}", "User-Agent": "test"},
        )

    assert response.status_code == 200
    assert response.json()["success"] is True
    revoke_auth_state.assert_called_once_with("2", reason="user_deleted")
