"""
User profile and access summary: GET /users/profile and GET /users/access-summary
return the caller's own identity, groups and projects. Uses the real app with all
middleware active. PUT /users/profile is covered by test_password_profile_compatibility.py.

NOTE: users.py uses HTTPBearerOrCookie (Seccurity.validate_session) for auth
and @log_and_handle_errors (decorators.validate_session) for log context.
"""

from unittest.mock import patch, MagicMock

import pytest

from tests.integration.conftest import make_session_payload, create_test_session


def _make_session(user_type="consumer", user_id="1", user_hash="usr-test-001",
                  project_hash="prj-test-001", project_id="1", permissions=None,
                  access_token="test-token"):
    s = MagicMock()
    s.user_id = user_id
    s.user_hash = user_hash
    s.user_type = user_type
    s.project_hash = project_hash
    s.project_name = "Test Project"
    s.project_id = project_id
    s.permissions = permissions or []
    s.groups = []
    s.access_token = access_token
    s.session_length = 259200
    s.username = "testuser"
    return s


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


@pytest.mark.asyncio
async def test_get_user_profile_returns_200(client, fake_redis, patched_db_connection,
                                             patched_db_error_logger, patched_audit_logger,
                                             patched_audit_ids, patched_cache_manager,
                                             patched_activity_logger):
    """GET /users/profile returns 200 with profile data for authenticated user."""
    token = "test-profile-token"
    session = _make_session(access_token=token)
    create_test_session(fake_redis, token, make_session_payload(access_token=token))

    user = _make_user()
    group = MagicMock()
    group.id = "1"
    group.group_hash = "grp-001"
    group.group_name = "Test Group"
    group.group_description = "A group"

    project = MagicMock()
    project.id = "1"
    project.project_hash = "prj-001"
    project.project_name = "Test Project"
    project.project_description = "A test project"

    membership = MagicMock()
    membership.joined_at = None
    membership.is_active = True
    membership.assigned_at = None
    membership.assigned_by = None

    type_info = {
        "role_name": None,
        "role_hash": None,
        "role_description": None,
        "permissions": [],
    }

    with (
        patch("src.Util.decorators.validate_session", return_value=session),
        patch("src.Util.decorators.get_user_by_hash", return_value=user),
        patch("src.routes.users.get_user_by_hash", return_value=user),
        patch("src.routes.users.get_user_type_info", return_value=type_info),
        patch("src.routes.users.get_user_groups_for_user", return_value=[group]),
        patch("src.routes.users.get_user_accessible_projects", return_value=[project]),
        patch("src.routes.users.get_user_group_membership", return_value=membership),
        patch("src.routes.users.get_user_permissions", return_value=[]),
    ):
        response = await client.get(
            "/users/profile",
            headers={"Authorization": f"Bearer {token}", "User-Agent": "test"},
        )

    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    assert data["user_hash"] == "usr-test-001"
    assert data["username"] == "testuser"
    assert data["user_type"] == "consumer"
    assert [g["group_hash"] for g in data["groups"]] == ["grp-001"]
    assert [p["project_hash"] for p in data["projects"]] == ["prj-001"]
    assert "password" not in response.text.lower()


@pytest.mark.asyncio
async def test_get_access_summary_returns_200(client, fake_redis, patched_db_connection,
                                               patched_db_error_logger, patched_audit_logger,
                                               patched_audit_ids, patched_cache_manager,
                                               patched_activity_logger):
    """GET /users/access-summary returns 200 with hierarchical access data."""
    token = "test-summary-token"
    session = _make_session(access_token=token)
    create_test_session(fake_redis, token, make_session_payload(access_token=token))

    user = _make_user()
    group = MagicMock()
    group.id = "1"
    group.group_hash = "grp-001"
    group.group_name = "Test Group"
    group.group_description = "A group"

    project = MagicMock()
    project.id = "1"
    project.project_hash = "prj-001"
    project.project_name = "Test Project"
    project.project_description = "A test project"

    membership = MagicMock()
    membership.joined_at = None
    membership.is_active = True
    membership.assigned_at = None
    membership.assigned_by = None

    type_info = {
        "role_name": None,
        "role_hash": None,
        "role_description": None,
        "permissions": [],
    }

    with (
        patch("src.Util.decorators.validate_session", return_value=session),
        patch("src.Util.decorators.get_user_by_hash", return_value=user),
        patch("src.routes.users.get_user_by_hash", return_value=user),
        patch("src.routes.users.get_user_type_info", return_value=type_info),
        patch("src.routes.users.get_user_groups_for_user", return_value=[group]),
        patch("src.routes.users.get_user_accessible_projects", return_value=[project]),
        patch("src.routes.users.get_user_group_membership", return_value=membership),
        patch("src.routes.users.get_user_permissions", return_value=[]),
        patch("src.routes.users.get_projects_for_user_group", return_value=[project]),
        patch("src.routes.users.get_user_groups_in_project_by_hash", return_value=[]),
    ):
        response = await client.get(
            "/users/access-summary",
            headers={"Authorization": f"Bearer {token}", "User-Agent": "test"},
        )

    assert response.status_code == 200
    data = response.json()
    summary = data["access_summary"]
    assert summary["user"]["user_hash"] == "usr-test-001"
    assert [g["group_hash"] for g in summary["user_groups"]] == ["grp-001"]
    assert summary["user_groups"][0]["projects_count"] == 1
    assert [p["project_hash"] for p in summary["accessible_projects"]] == ["prj-001"]
    assert summary["current_session"]["project_hash"] == "prj-test-001"
    assert summary["summary"] == {"total_groups": 1, "total_projects": 1, "is_admin": False}
