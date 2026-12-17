"""RED API contract tests for optional email and activation endpoints.

Trace: `.dev/sdd/changes/email-activation/tasks.md` task 1.5.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest


GENERIC_ACCEPTED_BODY = {
    "success": True,
    "message": "If the request can be processed, it has been accepted.",
}


@pytest.fixture
def recent_sign_in():
    import time
    with patch("src.Util.JWT_Security.JWTTokenHandler.decode_access_token", return_value={
        "auth_generation": 1, "session_id": "current", "family_id": "family", "auth_time": int(time.time()),
    }):
        yield


@pytest.mark.asyncio
async def test_authenticated_email_add_returns_generic_202(client, integration_env, recent_sign_in):
    response = await client.post(
        "/users/me/emails",
        data={"email": " Person@Example.COM "},
        headers={"Authorization": "Bearer test-token", "Idempotency-Key": "idem-1"},
    )

    assert response.status_code == 202
    assert response.json() == GENERIC_ACCEPTED_BODY


@pytest.mark.asyncio
async def test_authenticated_email_list_exposes_only_owner_state(client, integration_env):
    response = await client.get(
        "/users/me/emails",
        headers={"Authorization": "Bearer test-token"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["success"] is True
    assert "emails" in body
    assert all("status" in item and "is_primary" in item for item in body["emails"])


@pytest.mark.asyncio
async def test_authenticated_email_resend_returns_generic_202(client, integration_env, recent_sign_in):
    response = await client.post(
        "/users/me/emails/ue-123/resend",
        headers={"Authorization": "Bearer test-token", "Idempotency-Key": "idem-resend-1"},
    )

    assert response.status_code == 202
    assert response.json() == GENERIC_ACCEPTED_BODY


@pytest.mark.asyncio
async def test_public_email_verify_is_generic_202_and_creates_no_session(client, integration_env):
    response = await client.post(
        "/auth/email/verify",
        json={"token": "lookup.secret"},
        headers={"Idempotency-Key": "idem-verify-1"},
    )

    assert response.status_code == 202
    assert response.json() == GENERIC_ACCEPTED_BODY
    assert "access_token" not in response.cookies
    assert "refresh_token" not in response.cookies


@pytest.mark.asyncio
async def test_public_forgot_password_known_and_unknown_are_byte_stable(client, integration_env):
    known = await client.post(
        "/auth/password/forgot",
        json={"email_or_username": "known@example.com"},
        headers={"Idempotency-Key": "idem-known"},
    )
    unknown = await client.post(
        "/auth/password/forgot",
        json={"email_or_username": "unknown@example.com"},
        headers={"Idempotency-Key": "idem-unknown"},
    )

    assert known.status_code == 202
    assert unknown.status_code == 202
    assert known.content == unknown.content


@pytest.mark.asyncio
async def test_rate_limited_public_email_flow_returns_429_retry_after(client, integration_env):
    from src.Util.email.rate_limit import RateLimitExceeded

    limiter = MagicMock()
    limiter.return_value.check_send_request.side_effect = RateLimitExceeded(bucket="send", retry_after=60, limit=1)
    with patch("src.routes.auth.EmailRateLimiter", limiter):
        response = await client.post(
            "/auth/password/forgot",
            json={"email_or_username": "person@example.com"},
        )

    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0
    body = response.json()
    assert body["error"]["code"] == "INT_7005"


@pytest.mark.asyncio
async def test_activated_email_login_uses_existing_login_contract(client, integration_env):
    user = MagicMock()
    user.id = "usr-1"
    user.user_hash = "usr-hash-1"
    user.username = "person"
    user.email = "person@example.com"
    user.user_type = "consumer"
    user.auth_generation = 1

    project = MagicMock()
    project.id = "proj-1"
    project.project_hash = "prj-test-001"
    project.project_name = "Project"
    project.project_description = None
    project.is_active = True
    project.archived = False

    with patch("src.routes.auth.get_user_by_credentials", return_value=user) as credentials_lookup, \
         patch("src.routes.auth.get_user_accessible_projects", return_value=[project]), \
         patch("src.routes.auth.get_project_by_hash", return_value=project), \
         patch("src.routes.auth.get_user_groups_for_user", return_value=[]):
        response = await client.post(
            "/auth/login",
            data={"username": "Person@Example.COM", "password": "SecureP@ss123", "project_hash": "prj-test-001"},
        )

    assert response.status_code == 200
    credentials_lookup.assert_called_once_with("Person@Example.COM", "SecureP@ss123")


@pytest.mark.asyncio
@pytest.mark.parametrize(("key", "status"), [("invalid key", 400), ("valid-key", 503)])
async def test_keyed_requests_cannot_fall_back_to_unprotected_enqueue(client, integration_env, key, status):
    with patch("src.Util.email.route_support.db_email.get_email_idempotency", side_effect=ConnectionError), \
         patch("src.routes.auth.db_email.enqueue_password_reset_link") as effect:
        response = await client.post("/auth/password/forgot", json={"email_or_username": "unknown@example.test"},
                                     headers={"Idempotency-Key": key})
    assert response.status_code == status
    effect.assert_not_called()
