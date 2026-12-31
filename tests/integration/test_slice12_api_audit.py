"""
API audit middleware wiring.

Proves APIAuditMiddleware invokes the audit logger with the right parameters during
real ASGI request processing, through the full middleware stack.  Response logging
runs in a background task and is not awaited here; the synchronous request-logging
path is what these assert.

The pure-logic surface of APIAuditLogger — should_log_request path/method filtering,
filter_sensitive_data masking, generate_tags — is covered (more thoroughly) by
tests/unit/test_api_audit_logger.py and is deliberately not re-tested here.
"""

import pytest
from unittest.mock import patch, MagicMock


# ─── Request-Level: APIAuditMiddleware Runtime Proof ─────────────────────────


@pytest.mark.asyncio
async def test_audit_middleware_logs_protected_get_request(
    client, fake_redis, patched_db_connection, patched_db_error_logger,
    patched_cache_manager, patched_activity_logger, patched_audit_ids,
):
    """APIAuditMiddleware calls log_request for protected GET endpoints during real HTTP request."""
    mock_logger = MagicMock()
    mock_logger.should_log_request.return_value = True
    mock_logger.log_request = MagicMock()
    mock_logger.log_response = MagicMock()
    mock_logger.extract_resource_info.return_value = (None, None)
    mock_logger.is_security_event.return_value = False
    mock_logger.generate_tags.return_value = []
    mock_logger.filter_sensitive_data = lambda d: d

    with patch("src.Util.api_audit_logger.APIAuditLogger", mock_logger), \
         patch("src.middleware.api_audit.APIAuditLogger", mock_logger):
        # Unauthenticated request to protected endpoint → 401, but still logged
        await client.get(
            "/users/profile",
            headers={"User-Agent": "audit-test"},
        )

    # log_request MUST be called during the real HTTP request
    assert mock_logger.log_request.call_count == 1
    call_kwargs = mock_logger.log_request.call_args.kwargs
    assert call_kwargs["http_method"] == "GET"
    assert call_kwargs["endpoint_path"] == "/users/profile"


@pytest.mark.asyncio
async def test_forwarding_headers_do_not_change_the_recorded_address(
    client, fake_redis, patched_db_connection, patched_db_error_logger,
    patched_cache_manager, patched_activity_logger, patched_audit_ids,
):
    """Any caller can send these headers. Only the server turns a trusted proxy's into the client."""
    recorded = []
    with patch("src.middleware.api_audit.APIAuditLogger.log_request",
               side_effect=lambda **row: recorded.append(row["client_ip"])), \
         patch("src.middleware.api_audit.APIAuditLogger.log_response"), \
         patch("src.middleware.request_validation.set_request_context") as context:
        for headers in ({}, {"X-Forwarded-For": "203.0.113.99", "X-Real-IP": "203.0.113.88"}):
            await client.get("/users/profile", headers={"User-Agent": "audit-test", **headers})

    peer = recorded[0]
    assert peer not in {None, "203.0.113.99", "203.0.113.88"}
    assert recorded == [peer, peer]
    assert [call.kwargs["ip_address"] for call in context.call_args_list] == [peer, peer]


@pytest.mark.asyncio
async def test_audit_middleware_extracts_user_context(
    client, fake_redis, patched_db_connection, patched_db_error_logger,
    patched_cache_manager, patched_activity_logger, patched_audit_ids,
):
    """APIAuditMiddleware extracts user context from request.state during real request."""
    mock_logger = MagicMock()
    mock_logger.should_log_request.return_value = True
    mock_logger.log_request = MagicMock()
    mock_logger.log_response = MagicMock()
    mock_logger.extract_resource_info.return_value = (None, None)
    mock_logger.is_security_event.return_value = False
    mock_logger.generate_tags.return_value = []
    mock_logger.filter_sensitive_data = lambda d: d

    access_token = "header.payload.signature"
    session_data = MagicMock()
    session_data.user_id = "1"
    session_data.user_hash = "usr-audit-001"
    session_data.user_type = "consumer"
    session_data.username = "audit-user"
    session_data.project_id = "1"
    session_data.project_hash = "prj-audit-001"
    session_data.permissions = []
    session_data.groups = []

    with patch("src.Util.api_audit_logger.APIAuditLogger", mock_logger), \
         patch("src.middleware.api_audit.APIAuditLogger", mock_logger), \
         patch("src.Util.db.db_enhanced.validate_session", return_value=session_data):
        await client.get(
            "/users/profile",
            headers={
                "Authorization": f"Bearer {access_token}",
                "User-Agent": "audit-test",
            },
        )

    # log_request MUST be called
    assert mock_logger.log_request.call_count == 1
    call_kwargs = mock_logger.log_request.call_args.kwargs
    # User context should be extracted from request.state (set by AuthContextMiddleware)
    assert call_kwargs["user_id"] == "1"
    assert call_kwargs["session_id"] is not None
    # Never token bytes: undecodable tokens are reduced to a keyed hash
    assert call_kwargs["session_id"].startswith("tokhash:")
    assert "payload" not in call_kwargs["session_id"]
    assert call_kwargs["client_ip"] is not None
