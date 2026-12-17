"""
Critical Auth Contract Fixes — Regression Tests (G1–G14)

Traceability: Spec §6, Design §Testing Strategy, Proposal §Regression-Avoidance
Coverage: Fix 1 (session schema), Fix 3 (authz checkers),
          Fix 4 (secondary permission swallows)
Type: Integration-level — mocks infrastructure at the boundary, NOT the function under test.
"""

import json
from unittest.mock import patch, MagicMock

import fakeredis
import pytest

from src.Util.error_handler import DatabaseError, InternalError


# =============================================================================
# Shared Fixtures
# =============================================================================

@pytest.fixture
def mock_fakeredis():
    """Provide a clean fakeredis instance."""
    fake = fakeredis.FakeStrictRedis(decode_responses=True)
    with patch("src.Util.db_config.redis_client", fake), \
         patch("src.Util.cache_manager.redis_client", fake), \
         patch("src.Util.auth_lifecycle.redis_client", fake), \
         patch("src.routes.auth.redis_client", fake), \
         patch("src.Util.db.db_users.client", fake):
        # Also patch the cache_manager's redis reference directly
        from src.Util.cache_manager import cache_manager
        original_redis = getattr(cache_manager, "redis", None)
        cache_manager.redis = fake
        yield fake
        if original_redis is not None:
            cache_manager.redis = original_redis
        fake.flushall()


# =============================================================================
# Current JWT sessions and authorization context
# =============================================================================


# =============================================================================
# G7 — Consumer user session: groups resolved fresh from DB (not hardcoded)
# =============================================================================


# =============================================================================
# G8 — User-type checkers return False on non-matching types (NOT exceptions)
# =============================================================================

@pytest.mark.parametrize("checker_name,user_type_return,expected", [
    ("is_root_user", "admin", False),
    ("is_admin_user", "root", False),
])
def test_user_type_checkers_return_false_on_mismatch(checker_name, user_type_return, expected):
    """
    G8: User-type checkers must return False (NOT raise) when the user type
    does not match. These are legitimate non-match paths, not exceptions.

    G8a: is_root_user(consumer_id) → False
    G8b: is_admin_user(root_id) → False

    Should PASS before AND after Fix 3.
    """
    from src.Util.db.db_enhanced import is_root_user, is_admin_user

    checker_map = {
        "is_root_user": is_root_user,
        "is_admin_user": is_admin_user,
    }
    checker = checker_map[checker_name]

    with patch("src.Util.db.db_enhanced.get_user_type", return_value=user_type_return):
        result = checker("some_user_id")
        assert result is expected, (
            f"G8 FAIL ({checker_name}): Expected {expected}, "
            f"got {result} for get_user_type()='{user_type_return}'"
        )


# =============================================================================
# G9 — check_admin_project_access returns False for no-access admin
# =============================================================================

def test_check_admin_project_access_returns_false_no_access():
    """
    G9: check_admin_project_access() must return False (NOT exception) when an
    admin user legitimately has no access to the requested project.

    Should PASS before AND after Fix 3.
    """
    from src.Util.db.db_enhanced import check_admin_project_access

    with patch("src.Util.db.db_enhanced.is_admin_user", return_value=True), \
         patch("src.Util.db.db_users.check_admin_multi_project_access",
               return_value=False):
        result = check_admin_project_access("admin_id", "project_999")
        assert result is False, (
            f"G9 FAIL: Expected False for admin without project access, "
            f"got {result}"
        )


# =============================================================================
# G10 — verify_admin_access returns 403 for consumer user (true auth denial)
# =============================================================================

@pytest.mark.asyncio
async def test_verify_admin_access_consumer_returns_403():
    """
    G10: Consumer user with valid session → verify_admin_access() must raise
    HTTPException(403) with 'Admin access required'.

    Should PASS before AND after Fix 3 — this is TRUE authorization denial,
    NOT a masked system failure.
    """
    from src.middleware.authentication import verify_admin_access
    from fastapi import HTTPException

    session_data = {
        "user_id": "99",
        "user_hash": "usr-consumer-099",
        "user_type": "consumer",
        "permissions": [],
        "project_id": "1",
        "project_hash": "prj-test-001",
    }

    # Patch is_root_user and is_admin_user at the authentication module's
    # namespace (imported via `from src.Util.db import is_root_user, is_admin_user`)
    with patch("src.middleware.authentication.is_root_user", return_value=False), \
         patch("src.middleware.authentication.is_admin_user", return_value=False):

        with pytest.raises(HTTPException) as exc_info:
            await verify_admin_access(session_data)

        # Verify it's 403 (true auth denial), NOT 500
        assert exc_info.value.status_code == 403, (
            f"G10 FAIL: Expected HTTPException(403) for consumer user, "
            f"got {exc_info.value.status_code}"
        )
        assert "Admin access required" in str(exc_info.value.detail), (
            f"G10 FAIL: Expected 'Admin access required' in detail, "
            f"got '{exc_info.value.detail}'"
        )


# =============================================================================
# G3 — DB failure propagates as 500 through verify_admin_access (NOT 403)
# =============================================================================

@pytest.mark.asyncio
async def test_db_failure_propagates_500_via_admin_checker():
    """
    G3 (RED → GREEN): When get_user_type() raises InternalError inside
    is_root_user(), verify_admin_access() MUST let the exception propagate
    (not catch it and convert to 403).

    Before Fix 3: except Exception in verify_admin_access() catches
    InternalError → HTTPException(403).
    After Fix 3: except (DatabaseError, InternalError): raise → propagates.
    """
    from src.middleware.authentication import verify_admin_access
    from src.Util.error_handler import DatabaseError, InternalError

    session_data = {
        "user_id": "42",
        "user_hash": "usr-test-042",
        "user_type": "consumer",  # Not root/admin — so verify_admin_access proceeds to is_root_user()
        "permissions": [],
        "project_id": "1",
        "project_hash": "prj-test-001",
    }

    # Patch get_user_type at db_enhanced's namespace — is_root_user()
    # calls `get_user_type(user_id)` which was imported from db_users
    # into db_enhanced's module namespace.
    with patch("src.Util.db.db_enhanced.get_user_type",
               side_effect=InternalError("DB connection failed")):
        with pytest.raises(InternalError) as exc_info:
            await verify_admin_access(session_data)

        # Before Fix 3: this would raise HTTPException(403) — test FAILS
        # After Fix 3: InternalError propagates through — test PASSES
        assert "DB connection failed" in str(exc_info.value), (
            f"G3 FAIL: Expected InternalError message to propagate, "
            f"got '{exc_info.value}'"
        )


# =============================================================================
# G4 — enhanced_login admin path DB failure returns 500 (NOT 401)
# =============================================================================


# =============================================================================
# G11 — auth_context.py logs on consumer permission failure (with exc_info=True)
# =============================================================================

def test_auth_context_logs_on_permission_failure():
    """
    G11 (RED → GREEN): When get_user_permissions() raises DatabaseError inside
    auth_context.py consumer permission resolution (_resolve_api_key_permissions),
    logger.warning MUST be called with exc_info=True AND permissions = []
    must be returned (graceful degradation preserved).

    Before fix: silent except Exception → permissions = [] (NO log).
    After fix: logger.warning(..., exc_info=True) → permissions = [].
    """
    from src.middleware.auth_context import AuthContextMiddleware

    # Instantiate middleware
    app = MagicMock()
    middleware = AuthContextMiddleware(app)

    # Mock owner as consumer user
    owner = MagicMock()
    owner.id = "99"
    owner.user_hash = "usr-consumer-099"
    owner.username = "consumer1"
    owner.user_type = "consumer"

    project = MagicMock()
    project.id = "1"
    project.project_hash = "prj-test-001"
    project.project_name = "Test Project"

    mock_group = MagicMock()
    mock_group.group_name = "developers"

    # Patch: groups resolve successfully (inline import → patch original module)
    # Permissions fail via get_user_permissions (inline import → patch original module)
    with patch("src.Util.db.db_user_groups.get_user_groups_in_project_by_hash",
               return_value=[mock_group]), \
         patch("src.Util.db.db_global_roles.get_user_permissions",
               side_effect=DatabaseError("Global roles DB connection failed")), \
         patch("src.middleware.auth_context.logger") as mock_logger:

        permissions, groups = middleware._resolve_api_key_permissions(
            owner, project, "99", "1"
        )

        # Graceful degradation: permissions = []
        assert permissions == [], (
            f"G11 FAIL: Expected permissions = [] on DB failure, "
            f"got {permissions}"
        )
        assert groups == ["developers"], (
            f"G11 FAIL: Expected groups to be resolved, got {groups}"
        )

        # Logger.warning MUST have been called with exc_info=True
        mock_logger.warning.assert_called_once()
        _, log_kwargs = mock_logger.warning.call_args
        assert log_kwargs.get("exc_info") is True, (
            "G11 FAIL: logger.warning must be called with exc_info=True, "
            f"got exc_info={log_kwargs.get('exc_info')}"
        )



# =============================================================================
# Consumer permission failures
# =============================================================================


@pytest.mark.parametrize("user_type", ["root", "admin", "consumer"])
def test_opaque_cached_sessions_cannot_authorize_any_user_type(mock_fakeredis, user_type):
    from fastapi import HTTPException
    from src.Util.db.db_enhanced import validate_session
    mock_fakeredis.set("session:opaque-token", json.dumps({
        "user_id": "42", "user_hash": "usr-42", "user_type": user_type,
        "project_hash": "prj-42", "permissions": ["admin"],
    }))
    with pytest.raises(HTTPException) as raised:
        validate_session("opaque-token")
    assert raised.value.status_code == 401


def test_consumer_permission_failure_cannot_restore_cached_permissions(mock_fakeredis):
    from src.Util.auth_lifecycle import issue_project_token_pair
    from src.Util.db.db_enhanced import validate_session
    from types import SimpleNamespace
    user = SimpleNamespace(id="42", user_hash="usr-42", username="consumer", auth_generation=1, user_type="consumer", is_active=True)
    project = SimpleNamespace(id="prj-42", project_hash="hash-42", project_name="Project", is_active=True, is_archived=False)
    pair = issue_project_token_pair(user=user, project=project, permissions=[], groups=["Consumers"])
    with (
        patch("src.Util.db.db_enhanced.get_user_by_hash", return_value=user),
        patch("src.Util.db.db_enhanced.get_project_by_hash", return_value=project),
        patch("src.Util.db.db_enhanced.get_user_groups_in_project_by_hash", return_value=[SimpleNamespace(group_name="Consumers")]),
        patch("src.Util.db.db_global_roles.get_user_permissions", side_effect=DatabaseError("permission database unavailable")),
        patch("src.Util.db.db_enhanced.get_user_accessible_projects", return_value=[]),
    ):
        result = validate_session(pair.access_token)
    assert result.permissions == []
