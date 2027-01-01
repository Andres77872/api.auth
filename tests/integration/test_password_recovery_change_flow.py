"""Password changes and recovery with isolated credentials and sessions."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.Util.auth_cleanup import _sweep_user
from src.Util.auth_lifecycle import session_binding


OLD_PASSWORD = "old-e2e-contract-candidate-2026"
NEW_PASSWORD = "new e2e contract passphrase"


def create_e2e_session(fake_redis, token: str, user_type="consumer",
                       permissions=None, project_hash="prj-e2e-001",
                       user_id="1", user_hash=None, family_id=None):
    """Create a session in fakeredis for E2E tests."""
    user_hash = user_hash or f"usr-e2e-{user_type}"
    family_id = family_id or f"family-{token}"
    payload = {
        "session_id": 99999,
        "auth_generation": 1,
        "access_jti": token,
        "jti": token,
        "family_id": family_id,
        "user_hash": user_hash,
        "user_id": user_id,
        "user_type": user_type,
        "scope": "project",
        "collection": project_hash,
        "project_hash": project_hash,
        "project_name": "E2E Test Project",
        "project_id": "1",
        "permissions": permissions or [],
        "groups": [],
        "access_token": token,
        "session_length": 259200,
    }
    fake_redis.set(f"session:{token}", json.dumps(payload), ex=259200)
    fake_redis.sadd(f"user_sessions:{user_id}", token)
    fake_redis.expire(f"user_sessions:{user_id}", 259200)
    fake_redis.sadd(f"user_refresh_families:{user_id}", family_id)
    fake_redis.expire(f"user_refresh_families:{user_id}", 259200)
    fake_redis.set(
        f"refresh_family:{family_id}",
        json.dumps({
            "family_id": family_id,
            "session_id": 99999,
            "auth_generation": 1,
            "user_id": user_id,
            "user_hash": user_hash,
            "status": "active",
            "current_access_jti": token,
            "refresh_ttl_seconds": 259200,
        }),
        ex=259200,
    )
    return token


def _user(username="e2e-change-user"):
    return SimpleNamespace(
        id="usr-e2e-change-001",
        user_hash="usr-e2e-change-hash",
        username=username,
        email="e2e.change@example.test",
        auth_generation=1,
        user_type="consumer",
        is_active=True,
    )


def _project():
    return SimpleNamespace(
        id="prj-e2e-change-001",
        project_hash="prj-e2e-change",
        project_name="E2E Change Project",
        project_description=None,
        is_active=True,
        archived=False,
    )


@pytest.mark.asyncio
async def test_change_password_chain_preserves_current_revokes_other_and_reset_flow_creates_no_session(
    client, e2e_env
):
    fake_redis = e2e_env["redis"]
    user = _user()
    project = _project()
    token_a = create_e2e_session(
        fake_redis,
        "access-session-a",
        project_hash=project.project_hash,
        user_id=user.id,
        user_hash=user.user_hash,
        family_id="family-a",
    )
    token_b = create_e2e_session(
        fake_redis,
        "access-session-b",
        project_hash=project.project_hash,
        user_id=user.id,
        user_hash=user.user_hash,
        family_id="family-b",
    )

    current_session = SimpleNamespace(
        user_id=user.id,
        user_hash=user.user_hash,
        user_type=user.user_type,
        project_hash=project.project_hash,
        project_id=project.id,
        permissions=[],
        groups=[],
        username=user.username,
        access_token=token_a,
    )

    login_calls: list[str] = []

    def login_by_password(identifier, candidate):
        login_calls.append(candidate)
        if candidate == OLD_PASSWORD and "change-complete" not in login_calls:
            return user
        if candidate == NEW_PASSWORD and "change-complete" in login_calls:
            return user
        return None

    claims = {"jti": token_a, "family_id": "family-a", "session_id": 99999, "auth_generation": 1}
    preserved = session_binding(user.id, claims)

    def after_commit(user_id, *, reason):
        return _sweep_user(user_id, 2 if reason == "password_change" else 3,
                           preserved if reason == "password_change" else None, reason)

    with (
        patch("src.Util.decorators.validate_session", return_value=current_session),
        patch("src.routes.auth.JWTTokenHandler.decode_access_token", return_value=claims),
        patch("src.routes.auth.change_user_password", create=True, return_value={"password_changed": True}),
        patch("src.routes.auth.cleanup_committed_auth", side_effect=after_commit) as cleanup,
        patch("src.routes.auth.get_user_by_credentials", side_effect=login_by_password),
        patch("src.routes.auth.get_user_accessible_projects", return_value=[project]),
        patch("src.routes.auth.get_project_by_hash", return_value=project),
        patch("src.routes.auth.get_user_groups_for_user", return_value=[]),
        patch("src.routes.auth.db_email.validate_password_reset_token", return_value={"token_valid": True, "purpose": "password_reset"}),
        patch("src.routes.auth.db_email.consume_password_reset_token", return_value={"password_changed": True, "user_id": user.id}),
        patch("src.routes.auth.db_email.get_email_idempotency", return_value=None),
        patch("src.Util.email.resend_provider.ResendProvider", create=True) as resend_provider,
    ):
        change_response = await client.post(
            "/auth/password/change",
            json={"current_password": OLD_PASSWORD, "new_password": NEW_PASSWORD},
            headers={"Authorization": f"Bearer {token_a}", "User-Agent": "pytest"},
        )
        assert change_response.status_code == 200, change_response.text
        cleanup.assert_called_once_with(user.id, reason="password_change")
        assert fake_redis.get(f"session:{token_a}") is not None
        assert fake_redis.get(f"session:{token_b}") is None
        login_calls.append("change-complete")

        old_login = await client.post(
            "/auth/login",
            data={"username": user.username, "password": OLD_PASSWORD, "project_hash": project.project_hash},
        )
        new_login = await client.post(
            "/auth/login",
            data={"username": user.username, "password": NEW_PASSWORD, "project_hash": project.project_hash},
        )
        reset_response = await client.post(
            "/auth/password/reset",
            json={"token": "lookup.secret-fragment", "new_password": NEW_PASSWORD},
            headers={"Idempotency-Key": "reset-chain-proof"},
        )

    assert old_login.status_code == 401
    assert new_login.status_code == 200
    assert reset_response.status_code == 202
    assert "access_token" not in reset_response.cookies
    assert "refresh_token" not in reset_response.cookies
    cleanup.assert_called_with(user.id, reason="password_reset")
    assert fake_redis.get(f"session:{token_a}") is None
    resend_provider.assert_not_called()
