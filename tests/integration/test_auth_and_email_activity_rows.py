"""Activity rows from sign-in, registration, logout and email activation, through the real app.

Regressions from the 17-12-2026 dashboard audit (AA-19):

* A project's activity feed (``GET /projects/{hash}/activity``) filters on
  ``affected_project_id``. Successful sign-ins stored neither that nor ``project_id``, so the
  feed of a project its users signed in to every day showed "0 events".
* ``/auth/register`` wrote a ``user_registration`` row next to the one ``trg_after_user_insert``
  writes for every new account.
* ``POST /auth/logout`` declared ``user_logout`` but runs with ``require_auth=False``, so the
  decorator never had a user and nothing was written.
* ``POST /users/me/emails``, its resend and the root resend
  (``POST /users/{user_hash}/emails/{email_id}/resend``) wrote a success row on a 429, on an
  idempotent replay, and when no activation link was queued.
"""

from __future__ import annotations

from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi.responses import JSONResponse

from src.Util.email.route_support import EmailIdempotencyPlan, generic_accepted_response

PROJECT_ID = "prj-activity-1"
PROJECT_HASH = "prj-activity-hash"


def _user(user_type: str = "consumer", user_id: str = "usr-activity-1") -> MagicMock:
    user = MagicMock()
    user.id = user_id
    user.user_hash = f"uh-{user_id}"
    user.username = f"{user_type}user"
    user.email = f"{user_type}@example.com"
    user.user_type = user_type
    user.auth_generation = 1
    user.is_active = True
    user.password_hash = "$argon2id$fake"
    return user


def _project() -> MagicMock:
    project = MagicMock()
    project.id = PROJECT_ID
    project.project_hash = PROJECT_HASH
    project.project_name = "Activity Project"
    project.project_description = "Project for activity rows"
    project.is_active = True
    project.archived = False
    return project


def _group() -> MagicMock:
    group = MagicMock()
    group.id = "grp-activity-1"
    group.group_hash = "grp-activity-hash"
    group.group_name = "Activity Group"
    group.group_description = "Group for activity rows"
    return group


def _rows(activity: MagicMock, activity_type: str) -> list[dict]:
    return [c.kwargs for c in activity.log_activity.call_args_list if c.kwargs.get("activity_type") == activity_type]


# ─────────────────────────────────────────────────────────────── sign-in

async def _sign_in(client, path: str, user: MagicMock, **form):
    project = _project()
    assignment = {
        "project_hash": project.project_hash,
        "project_name": project.project_name,
        "project_description": project.project_description,
    }
    with ExitStack() as stack:
        for target, value in (
            ("get_user_by_credentials", user),
            ("get_project_by_hash", project),
            ("get_user_accessible_projects", [project]),
            ("get_user_groups_for_user", [_group()] if user.user_type == "consumer" else []),
            ("check_admin_multi_project_access", True),
            ("get_admin_project_assignments_with_details", [assignment]),
        ):
            stack.enter_context(patch(f"src.routes.auth.{target}", return_value=value))
        stack.enter_context(patch("src.Util.db.update_last_login"))
        activity = stack.enter_context(patch("src.Util.decorators.ActivityLogger"))
        audit_response = stack.enter_context(patch("src.middleware.api_audit.APIAuditLogger.log_response"))
        response = await client.post(
            path,
            data={"username": user.username, "password": "secret", **form},
            headers={"User-Agent": "test"},
        )
    return response, activity, audit_response


@pytest.mark.asyncio
@pytest.mark.parametrize("user_type", ["consumer", "admin", "root"])
async def test_project_sign_in_row_belongs_to_the_project(client, integration_env, user_type):
    response, activity, audit_response = await _sign_in(
        client, "/auth/login", _user(user_type), project_hash=PROJECT_HASH,
    )

    assert response.status_code == 200, response.text
    [row] = _rows(activity, "user_login")
    assert row["user_id"] == "usr-activity-1"
    assert row["project_id"] == PROJECT_ID
    assert row["affected_project_id"] == PROJECT_ID
    # The API audit row of the same request joins the project's audit view too.
    assert audit_response.call_args.kwargs["affected_project_id"] == PROJECT_ID


@pytest.mark.asyncio
async def test_platform_sign_in_row_belongs_to_no_project(client, integration_env):
    response, activity, _ = await _sign_in(client, "/auth/platform/login", _user("admin"))

    assert response.status_code == 200, response.text
    [row] = _rows(activity, "user_login")
    assert row["project_id"] is None
    assert row["affected_project_id"] is None


# ─────────────────────────────────────────────────────────────── registration

@pytest.mark.asyncio
async def test_registration_leaves_the_single_row_to_the_users_trigger(client, integration_env):
    result = MagicMock()
    result.user_hash = "uh-new"
    result.username = "newuser"
    result.user_type = "consumer"
    result.project_hash = None
    result.project_name = None
    result.user_id = "usr-new"
    result.access_token = ""
    result.refresh_token = None

    with patch("src.routes.auth.check_username_email_available", return_value=True), \
         patch("src.routes.auth.get_user_group_by_hash", return_value=_group()), \
         patch("src.routes.auth.enhanced_register", return_value=result), \
         patch("src.Util.decorators.ActivityLogger") as activity:
        response = await client.post(
            "/auth/register",
            data={"username": "newuser", "password": "SecureP@ss123", "user_group_hash": "grp-activity-hash"},
            headers={"User-Agent": "test"},
        )

    assert response.status_code == 200, response.text
    # trg_after_user_insert writes the user_registration row in the database.
    activity.log_activity.assert_not_called()


# ─────────────────────────────────────────────────────────────── logout

def _project_session():
    from src.Util import auth_lifecycle

    user = _user()
    return auth_lifecycle.issue_project_token_pair(
        user={"auth_generation": 1, "id": user.id, "user_hash": user.user_hash, "username": user.username,
              "user_type": user.user_type},
        project={"id": PROJECT_ID, "project_hash": PROJECT_HASH, "project_name": "Activity Project"},
        permissions=[],
        groups=[],
    )


def _platform_session():
    from src.Util import auth_lifecycle

    user = _user("admin", "usr-activity-admin")
    return auth_lifecycle.issue_platform_token_pair(
        user={"auth_generation": 1, "id": user.id, "user_hash": user.user_hash, "username": user.username,
              "user_type": user.user_type},
        permissions=["admin"],
        groups=["platform_admins"],
    )


async def _logout(client, access_token: str):
    return await client.post("/auth/logout", headers={"Authorization": f"Bearer {access_token}", "User-Agent": "test"})


@pytest.mark.asyncio
async def test_logout_writes_one_user_logout_row(client, integration_env):
    activity = integration_env["activity"]
    pair = _project_session()

    first = await _logout(client, pair.access_token)
    repeated = await _logout(client, pair.access_token)

    assert first.status_code == 200 and repeated.status_code == 200
    # The repeated logout ended no session, so it writes nothing.
    [row] = _rows(activity, "user_logout")
    assert row["user_id"] == "usr-activity-1"
    assert row["project_id"] == PROJECT_ID
    assert row["affected_project_id"] == PROJECT_ID
    assert row["details"] == {"operation": "user_logout", "success": True}
    assert row["user_agent"] == "test"


@pytest.mark.asyncio
async def test_platform_logout_row_belongs_to_no_project(client, integration_env):
    activity = integration_env["activity"]
    pair = _platform_session()

    response = await _logout(client, pair.access_token)

    assert response.status_code == 200
    [row] = _rows(activity, "user_logout")
    assert row["user_id"] == "usr-activity-admin"
    assert row["project_id"] is None and row["affected_project_id"] is None


@pytest.mark.asyncio
async def test_a_forged_logout_writes_no_row(client, integration_env):
    import jwt
    from src.Util.JWT_Security import JWT_ALGORITHM

    activity = integration_env["activity"]
    pair = _project_session()
    forged = jwt.encode(pair.access_claims, "not-the-signing-key", algorithm=JWT_ALGORITHM)

    response = await _logout(client, forged)

    assert response.status_code == 401
    assert _rows(activity, "user_logout") == []


# ─────────────────────────────────────────────────────────────── email activation

@pytest.fixture
def recent_sign_in():
    import time

    with patch("src.Util.JWT_Security.JWTTokenHandler.decode_access_token", return_value={
        "auth_generation": 1, "session_id": "current", "family_id": "family", "auth_time": int(time.time()),
    }):
        yield


REPLAY = EmailIdempotencyPlan(scope="users.me.emails.add", replay_response=generic_accepted_response())
RATE_LIMITED = JSONResponse(status_code=429, headers={"Retry-After": "60"}, content={"status": "error"})
ENQUEUED = {"user_email_id": "uem-1", "token_id": "tok-1", "email_message_id": "em-1",
            "lifecycle_status": "activation_enqueued"}


async def _add_email(client, *, enqueue=None, rate_limited=False, replay=False):
    with ExitStack() as stack:
        activity = stack.enter_context(patch("src.Util.decorators.ActivityLogger"))
        enqueue_mock = stack.enter_context(patch("src.routes.users.db_email.add_user_email_and_enqueue"))
        if isinstance(enqueue, Exception):
            enqueue_mock.side_effect = enqueue
        else:
            enqueue_mock.return_value = enqueue
        if rate_limited:
            stack.enter_context(patch("src.routes.users._check_email_send_rate_limit", return_value=RATE_LIMITED))
        if replay:
            stack.enter_context(patch("src.routes.users.prepare_idempotency", return_value=REPLAY))
        response = await client.post(
            "/users/me/emails", data={"email": "person@example.com"}, headers={"Authorization": "Bearer test-token"},
        )
    return response, _rows(activity, "user_email_activation_requested"), enqueue_mock


@pytest.mark.asyncio
async def test_queued_activation_link_writes_its_row(client, integration_env, recent_sign_in):
    response, rows, enqueue = await _add_email(client, enqueue=ENQUEUED)

    assert response.status_code == 202
    enqueue.assert_called_once()
    assert len(rows) == 1 and rows[0]["details"]["success"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("case", "kwargs", "status"),
    [
        ("rate limited", {"rate_limited": True}, 429),
        ("idempotent replay", {"replay": True}, 202),
        ("enqueue failed", {"enqueue": RuntimeError("outbox unavailable")}, 202),
        ("already activated", {"enqueue": {"user_email_id": "uem-1", "email_message_id": None,
                                           "lifecycle_status": "already_activated"}}, 202),
        ("duplicate in flight", {"enqueue": {"lifecycle_status": "in_progress"}}, 202),
    ],
)
async def test_activation_request_that_queued_nothing_writes_no_row(
    client, integration_env, recent_sign_in, case, kwargs, status,
):
    response, rows, _ = await _add_email(client, **kwargs)

    assert response.status_code == status, case
    assert rows == [], case


async def _resend(client, *, outcome=None, replay=False):
    with ExitStack() as stack:
        activity = stack.enter_context(patch("src.Util.decorators.ActivityLogger"))
        resend = stack.enter_context(patch("src.routes.users.db_email.resend_user_email_activation"))
        if isinstance(outcome, Exception):
            resend.side_effect = outcome
        else:
            resend.return_value = outcome
        if replay:
            stack.enter_context(patch("src.routes.users.prepare_idempotency", return_value=REPLAY))
        response = await client.post("/users/me/emails/uem-1/resend", headers={"Authorization": "Bearer test-token"})
    return response, _rows(activity, "user_email_activation_resent")


@pytest.mark.asyncio
async def test_resent_activation_link_writes_its_row(client, integration_env, recent_sign_in):
    response, rows = await _resend(client, outcome=ENQUEUED)

    assert response.status_code == 202
    assert len(rows) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("case", "kwargs"),
    [
        ("idempotent replay", {"replay": True}),
        ("unknown or not pending", {"outcome": None}),
        ("enqueue failed", {"outcome": RuntimeError("outbox unavailable")}),
    ],
)
async def test_resend_that_queued_nothing_writes_no_row(client, integration_env, recent_sign_in, case, kwargs):
    response, rows = await _resend(client, **kwargs)

    assert response.status_code == 202, case
    assert rows == [], case


@pytest.mark.asyncio
async def test_resend_within_the_cooldown_writes_no_row(client, integration_env, recent_sign_in):
    first, first_rows = await _resend(client, outcome=ENQUEUED)
    second, second_rows = await _resend(client, outcome=ENQUEUED)

    assert first.status_code == 202 and len(first_rows) == 1
    assert second.status_code == 429
    assert second_rows == []


async def _admin_resend(monkeypatch, *, outcome=None, rate_limited=False):
    """Root resends a member's activation link (the identity lookups come from the directory)."""
    from tests.integration.admin_scope_support import AUTH, MEMBER_A, ROOT, directory, router_client, session_for

    monkeypatch.setenv("AUTH_EMAIL_PUBLIC_BASE_URL", "https://auth.example.test")
    activity = MagicMock()
    db_email = MagicMock()
    if isinstance(outcome, Exception):
        db_email.resend_user_email_activation.side_effect = outcome
    else:
        db_email.resend_user_email_activation.return_value = outcome
    generated = SimpleNamespace(lookup_id="lookup", token_hash=b"h" * 32, token_fingerprint="fp")
    users = "src.routes.users"
    extra = [
        ("src.Util.decorators.ActivityLogger", activity),
        (f"{users}.db_email", db_email),
        (f"{users}.load_route_email_config",
         MagicMock(return_value=SimpleNamespace(provider="mailpit", activation_token_ttl_seconds=3600))),
        (f"{users}.email_change_authority", MagicMock(return_value={"auth_generation": 1, "session_binding": bytes(32)})),
        (f"{users}.hash_route_value", MagicMock(return_value=b"\x01" * 32)),
        (f"{users}._check_email_send_rate_limit", MagicMock(return_value=RATE_LIMITED if rate_limited else None)),
        (f"{users}._check_resend_cooldown", MagicMock(return_value=None)),
        (f"{users}._mark_resend_sent", MagicMock()),
        (f"{users}.make_link_token_and_payload", MagicMock(return_value=(generated, b"payload"))),
    ]
    with directory(session_for(ROOT), extra=extra):
        async with router_client(users) as client:
            response = await client.post(f"/users/{MEMBER_A.user_hash}/emails/e-1/resend", headers=AUTH)
    return response, _rows(activity, "user_email_activation_resent"), db_email


@pytest.mark.asyncio
async def test_root_resend_that_queued_a_link_writes_its_row(monkeypatch):
    response, rows, db_email = await _admin_resend(monkeypatch, outcome=ENQUEUED)

    assert response.status_code == 202, response.text
    db_email.resend_user_email_activation.assert_called_once()
    assert len(rows) == 1 and rows[0]["user_id"] == "u-root"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("case", "kwargs", "status"),
    [
        ("unknown or not pending", {"outcome": None}, 202),
        ("enqueue failed", {"outcome": RuntimeError("outbox unavailable")}, 202),
        ("rate limited", {"rate_limited": True}, 429),
    ],
)
async def test_root_resend_that_queued_nothing_writes_no_row(monkeypatch, case, kwargs, status):
    response, rows, _ = await _admin_resend(monkeypatch, **kwargs)

    assert response.status_code == status, (case, response.text)
    assert rows == [], case
