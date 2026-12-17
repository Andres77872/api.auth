"""Password sign-ins stamp users.last_login once the session is issued.

A refused sign-in leaves the column alone, and the stamp is best effort: the session
already exists, so a failing write must not turn a good login into an error.
"""

from contextlib import ExitStack
from unittest.mock import MagicMock, patch

import pytest

PROJECT_HASH = "prj-test-001"


def _user(user_type: str, user_id: str) -> MagicMock:
    user = MagicMock()
    user.id = user_id
    user.user_hash = f"usr-{user_type}-001"
    user.username = f"{user_type}user"
    user.email = f"{user_type}@example.com"
    user.user_type = user_type
    user.auth_generation = 1
    user.is_active = True
    user.password_hash = "$argon2id$fake"
    return user


def _project() -> MagicMock:
    project = MagicMock()
    project.id = "1"
    project.project_hash = PROJECT_HASH
    project.project_name = "Test Project"
    project.project_description = "A test project"
    project.is_active = True
    project.archived = False
    return project


def _group() -> MagicMock:
    group = MagicMock()
    group.id = "1"
    group.group_hash = "grp-test-001"
    group.group_name = "Test Group"
    group.group_description = "A test group"
    return group


async def _sign_in(client, path, user, *, admin_has_access=True, stamp_error=None, **form):
    """Post a sign-in with every lookup faked; return the response and the stamp mock."""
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
            ("get_user_groups_for_user", [_group()] if user and user.user_type == "consumer" else []),
            ("check_admin_multi_project_access", admin_has_access),
            ("get_admin_project_assignments_with_details", [assignment]),
        ):
            stack.enter_context(patch(f"src.routes.auth.{target}", return_value=value))
        stamp = stack.enter_context(patch("src.Util.db.update_last_login", side_effect=stamp_error))
        response = await client.post(
            path,
            data={"username": getattr(user, "username", "nobody"), "password": "secret", **form},
            headers={"User-Agent": "test"},
        )
    return response, stamp


@pytest.mark.asyncio
@pytest.mark.parametrize("user_type, user_id", [("consumer", "1"), ("root", "0"), ("admin", "2")])
async def test_project_login_stamps_last_login(client, integration_env, user_type, user_id):
    response, stamp = await _sign_in(client, "/auth/login", _user(user_type, user_id), project_hash=PROJECT_HASH)

    assert response.status_code == 200, response.text
    stamp.assert_called_once_with(user_id)


@pytest.mark.asyncio
@pytest.mark.parametrize("user_type, user_id", [("root", "0"), ("admin", "2")])
async def test_platform_login_stamps_last_login(client, integration_env, user_type, user_id):
    response, stamp = await _sign_in(client, "/auth/platform/login", _user(user_type, user_id))

    assert response.status_code == 200, response.text
    stamp.assert_called_once_with(user_id)


@pytest.mark.asyncio
async def test_wrong_password_does_not_stamp_last_login(client, integration_env):
    response, stamp = await _sign_in(client, "/auth/login", None, project_hash=PROJECT_HASH)

    assert response.status_code == 401, response.text
    stamp.assert_not_called()


@pytest.mark.asyncio
async def test_a_correct_password_refused_for_the_project_does_not_stamp_last_login(client, integration_env):
    response, stamp = await _sign_in(
        client, "/auth/login", _user("admin", "2"), admin_has_access=False, project_hash=PROJECT_HASH
    )

    assert response.status_code == 403, response.text
    stamp.assert_not_called()


@pytest.mark.asyncio
async def test_a_consumer_refused_at_platform_login_does_not_stamp_last_login(client, integration_env):
    response, stamp = await _sign_in(client, "/auth/platform/login", _user("consumer", "1"))

    assert response.status_code == 403, response.text
    stamp.assert_not_called()


@pytest.mark.asyncio
async def test_a_failed_stamp_does_not_fail_the_sign_in(client, integration_env):
    response, stamp = await _sign_in(
        client,
        "/auth/login",
        _user("consumer", "1"),
        stamp_error=RuntimeError("database unavailable"),
        project_hash=PROJECT_HASH,
    )

    assert response.status_code == 200, response.text
    assert response.json()["access_token"]
    stamp.assert_called_once_with("1")
