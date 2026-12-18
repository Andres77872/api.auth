"""Success rows say what happened, and to which project.

Regressions (AA-19):

* A successful sign-in row had neither ``project_id`` nor ``affected_project_id``: the
  decorator looked for ``result.project.id`` and ``ProjectInfo`` has no ``id``. A project's
  activity feed filters on ``affected_project_id``, so it never listed a sign-in.
* ``log_and_handle_errors`` wrote a success row for every handler that returned, including
  one that answered 429 or replayed a request already logged.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from fastapi.responses import JSONResponse
from starlette.requests import Request

import src.Util.decorators as decorators
from src.Util.Models import EnhancedUserLogin, LoginResponse, ProjectInfo
from src.Util.activity_logger import ActivityType
from src.Util.decorators import log_and_handle_errors, log_unauthenticated_operation, mark_activity_not_performed


def _request(path: str = "/auth/login") -> Request:
    return Request({
        "type": "http", "method": "POST", "path": path, "headers": [(b"user-agent", b"unit")],
        "client": ("10.0.0.7", 5555), "query_string": b"",
    })


def _sign_in(project_id: str | None):
    @log_unauthenticated_operation(operation_name="user_login", activity_type=ActivityType.USER_LOGIN)
    async def login(request=None, log_context=None):
        if project_id:
            # What /auth/login does once access is checked and the session issued.
            request.state.audit_affected_project_id = project_id
        return LoginResponse(
            success=True, message="ok", user_id="usr-1",
            project=ProjectInfo(project_hash="hash-of-prj-1", project_name="One") if project_id else None,
        )

    return login


@pytest.mark.asyncio
async def test_sign_in_row_names_the_project_the_sign_in_checked():
    with patch.object(decorators, "ActivityLogger") as activity:
        await _sign_in("prj-1")(request=_request())

    logged = activity.log_activity.call_args.kwargs
    assert logged["activity_type"] == "user_login"
    assert logged["user_id"] == "usr-1"
    assert logged["project_id"] == "prj-1"
    assert logged["affected_project_id"] == "prj-1"


@pytest.mark.asyncio
async def test_platform_sign_in_row_has_no_project():
    with patch.object(decorators, "ActivityLogger") as activity:
        await _sign_in(None)(request=_request("/auth/platform/login"))

    logged = activity.log_activity.call_args.kwargs
    assert logged["project_id"] is None
    assert logged["affected_project_id"] is None


def _session_request() -> Request:
    request = _request("/users/me/emails")
    request.state.session_validation = EnhancedUserLogin(
        user_hash="uh-1", scope="project", project_hash="ph-1", project_name="One", user_project_hash="",
        access_token="tok", session_length=60, user_id="usr-1", username="one", project_id="prj-1",
        groups=[], permissions=[], available_projects=[], user_type="consumer",
    )
    return request


def _email_route(outcome):
    @log_and_handle_errors(
        operation_name="add_current_user_email",
        activity_type=ActivityType.USER_EMAIL_ACTIVATION_REQUESTED,
        log_success=True,
    )
    async def add_email(request=None, credentials=None, log_context=None):
        return outcome(request)

    return add_email


async def _rows(outcome) -> MagicMock:
    credentials = MagicMock(credentials="tok")
    with patch.object(decorators, "ActivityLogger") as activity, \
         patch.object(decorators, "REQUEST_STATE_PASSTHROUGH", True):
        await _email_route(outcome)(request=_session_request(), credentials=credentials)
    return activity.log_activity


@pytest.mark.asyncio
async def test_a_returned_refusal_writes_no_success_row():
    rows = await _rows(lambda request: JSONResponse(status_code=429, content={}, headers={"Retry-After": "60"}))

    rows.assert_not_called()


@pytest.mark.asyncio
async def test_a_request_marked_not_performed_writes_no_success_row():
    def replay(request):
        mark_activity_not_performed(request)
        return JSONResponse(status_code=202, content={"success": True})

    rows = await _rows(replay)

    rows.assert_not_called()


@pytest.mark.asyncio
async def test_a_performed_request_still_writes_its_success_row():
    rows = await _rows(lambda request: JSONResponse(status_code=202, content={"success": True}))

    rows.assert_called_once()
    assert rows.call_args.kwargs["activity_type"] == "user_email_activation_requested"
    assert rows.call_args.kwargs["details"]["success"] is True


@pytest.mark.asyncio
async def test_oauth_sign_in_row_names_the_project_it_checked():
    from src.Util.oauth import pipeline

    with patch("src.Util.activity_logger.ActivityLogger") as activity:
        await pipeline._default_record_activity(
            ActivityType.OAUTH_LOGIN_SUCCEEDED, details={"reason": "linked_consumer_login"},
            request=_request("/auth/oauth/callback"), user_id="usr-1", project_id="prj-1",
        )
        await pipeline._default_record_activity(
            ActivityType.OAUTH_LOGIN_DENIED, details={"reason": "project_access_denied"},
            request=_request("/auth/oauth/callback"), user_id="usr-1",
        )

    succeeded, denied = (c.kwargs for c in activity.log_activity.call_args_list)
    assert succeeded["project_id"] == succeeded["affected_project_id"] == "prj-1"
    # A refused sign-in proved no access, so it never enters a project's feed.
    assert denied["project_id"] is None and denied["affected_project_id"] is None
