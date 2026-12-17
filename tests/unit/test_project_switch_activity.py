"""Activity rows of an authenticated project switch.

A successful switch is `project_switched`; a refused one is `project_switch_failed`, so the
activity log never lists a refusal as a switch (or, as before, as a sign-in).
"""

from contextlib import nullcontext
from unittest.mock import MagicMock, patch

import pytest

import src.Util.decorators as decorators_mod
from src.Util.activity_logger import ActivityType
from src.Util.decorators import log_and_handle_errors
from src.Util.error_handler import AuthorizationError, ErrorCode, InternalError
from src.Util.Models import EnhancedUserLogin


def _request() -> MagicMock:
    request = MagicMock()
    request.state.session_validation = EnhancedUserLogin(
        user_hash="usr-switcher",
        scope="project",
        project_hash="prj-from",
        project_name="From Project",
        user_project_hash="",
        access_token="tok-switch",
        session_length=3600,
        user_id="usr-1",
        username="switcher",
        project_id="prj-id-from",
        groups=[],
        permissions=[],
        available_projects=[],
        user_type="consumer",
    )
    request.state.audit_affected_project_id = None
    request.client.host = "10.0.0.7"
    request.headers.get.return_value = "switch-agent"
    request.method = "POST"
    return request


async def _activity_row(activity_type: ActivityType, error: Exception | None = None,
                        raised: type[Exception] | None = None) -> dict:
    """Run one decorated call (raising `error` if given) and return its only activity row."""
    credentials = MagicMock()
    credentials.credentials = "tok-switch"

    with patch.object(decorators_mod, "ActivityLogger") as activity_logger, \
            patch.object(decorators_mod, "REQUEST_STATE_PASSTHROUGH", True):
        @log_and_handle_errors(operation_name="switch_project", activity_type=activity_type, log_success=True)
        async def endpoint(credentials=None, request=None, log_context=None):
            if error is not None:
                raise error
            return {"success": True}

        with pytest.raises(raised) if raised else nullcontext():
            await endpoint(credentials=credentials, request=_request())

    activity_logger.log_activity.assert_called_once()
    return activity_logger.log_activity.call_args.kwargs


@pytest.mark.asyncio
async def test_successful_switch_is_logged_as_project_switched():
    logged = await _activity_row(ActivityType.PROJECT_SWITCHED)

    assert logged["activity_type"] == "project_switched"
    assert logged["user_id"] == "usr-1"
    assert logged["details"]["operation"] == "switch_project"
    assert logged["details"]["success"] is True
    # The project the session left. The row has no owner project, so only root reads it.
    assert logged["project_id"] == "prj-id-from"
    assert logged["affected_project_id"] is None


@pytest.mark.asyncio
async def test_refused_switch_is_logged_as_project_switch_failed():
    refusal = AuthorizationError(
        message="Access denied to requested project",
        error_code=ErrorCode.PROJECT_ACCESS_DENIED,
    )

    logged = await _activity_row(ActivityType.PROJECT_SWITCHED, refusal, AuthorizationError)

    assert logged["activity_type"] == "project_switch_failed"
    assert logged["user_id"] == "usr-1"
    assert logged["details"]["success"] is False
    assert logged["details"]["error_code"] == ErrorCode.PROJECT_ACCESS_DENIED.value


@pytest.mark.asyncio
async def test_switch_that_crashes_is_logged_as_project_switch_failed():
    logged = await _activity_row(ActivityType.PROJECT_SWITCHED, RuntimeError("redis down"), InternalError)

    assert logged["activity_type"] == "project_switch_failed"
    assert logged["details"]["success"] is False
    assert logged["details"]["error"] == "Internal error"


@pytest.mark.asyncio
async def test_other_failures_keep_their_activity_type():
    """Only a type that names a completed action gets a separate failure type."""
    failure = AuthorizationError(message="Forbidden", error_code=ErrorCode.PROJECT_ACCESS_DENIED)

    logged = await _activity_row(ActivityType.USER_UPDATE, failure, AuthorizationError)

    assert logged["activity_type"] == "user_update"
    assert logged["details"]["success"] is False
