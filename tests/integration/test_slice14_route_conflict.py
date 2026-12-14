"""
Route shadowing guard for /permissions/users/me/permissions.

The permission_assignments router is the only handler of the caller's own
permissions; global_roles must not register a competing /users/me/permissions
route. The check/{name} variant is covered by test_route_500_regressions.py.
Uses the real app with all middleware active.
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
               username="testuser"):
    u = MagicMock()
    u.id = user_id
    u.user_hash = user_hash
    u.username = username
    u.email = "test@example.com"
    u.user_type = user_type
    u.is_active = True
    return u


@pytest.mark.asyncio
async def test_permissions_endpoint_resolves_correctly(client, fake_redis, patched_db_connection,
                                                        patched_db_error_logger, patched_audit_logger,
                                                        patched_audit_ids, patched_cache_manager,
                                                        patched_activity_logger):
    """GET /users/me/permissions should resolve to the permission_assignments handler.

    After removing duplicate routes from global_roles.py, only the
    permission_assignments.py version should handle this endpoint.
    This test verifies the endpoint works (not 404 or wrong handler).
    """
    token = "test-permissions-token"
    session = _make_session(access_token=token, permissions=["read", "write"])
    create_test_session(fake_redis, token, make_session_payload(
        access_token=token, permissions=["read", "write"]))

    user = _make_user()

    with (
        patch("src.Util.db.validate_session", return_value=session),
        patch("src.routes.permission_assignments.validate_session", return_value=session),
        patch("src.routes.permission_assignments.get_user_by_hash", return_value=user),
        patch("src.routes.permission_assignments.get_user_all_permissions", return_value={
             "permissions": ["read", "write"],
             "sources": []
         }),
    ):
        response = await client.get(
            "/permissions/users/me/permissions",
            headers={"Authorization": f"Bearer {token}", "User-Agent": "test"},
        )

    # The permission_assignments handler answers, with the caller and its permissions.
    assert response.status_code == 200
    data = response.json()
    assert data["user"]["hash"] == "usr-test-001"
    assert data["permissions"]["permissions"] == ["read", "write"]
    assert data["count"] == 2


@pytest.mark.asyncio
async def test_no_duplicate_routes_in_global_roles():
    """Verify that global_roles.py no longer has duplicate /users/me/permissions routes.

    This is a static verification that the fix was applied correctly.
    """
    import inspect
    from src.routes import global_roles

    # Get all route paths from global_roles router
    route_paths = []
    for route in global_roles.router.routes:
        route_paths.append(route.path)

    # The duplicate routes should NOT be present (they had prefix /users in global_roles)
    # Note: permission_assignments has prefix /permissions so its routes are /permissions/users/me/permissions
    has_user_permissions = any("/users/me/permissions" in p and not p.startswith("/permissions") for p in route_paths)
    assert not has_user_permissions, \
        "global_roles.py should not have /users/me/permissions routes (duplicate removed)"
