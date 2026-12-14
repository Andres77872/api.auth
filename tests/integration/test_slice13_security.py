"""
Security properties of the public HTTP surface, through the real app.

CORS reflects only configured origins, and an empty or malformed bearer token
on /auth/validate returns 401.
"""

import pytest


@pytest.mark.asyncio
async def test_cors_headers_not_wildcard(client, fake_redis, patched_cache_manager, patched_activity_logger, patched_audit_logger, patched_audit_ids, patched_db_connection, patched_db_error_logger):
    """CORS should NOT use allow_origins=['*'] with credentials."""
    response = await client.get("/ping", headers={"Origin": "http://localhost:3000"})
    acao = response.headers.get("access-control-allow-origin")
    assert acao != "*", f"CORS should not use wildcard origin with credentials, got: {acao}"
    assert acao == "http://localhost:3000"


@pytest.mark.asyncio
async def test_cors_allows_vite_preview_origin(client, fake_redis, patched_cache_manager, patched_activity_logger, patched_audit_logger, patched_audit_ids, patched_db_connection, patched_db_error_logger):
    """CORS should allow the default local Vite preview origin."""
    response = await client.get("/ping", headers={"Origin": "http://localhost:4173"})
    acao = response.headers.get("access-control-allow-origin")
    assert acao == "http://localhost:4173"


@pytest.mark.asyncio
async def test_cors_allows_auth_ui_dashboard_origin(client, fake_redis, patched_cache_manager, patched_activity_logger, patched_audit_logger, patched_audit_ids, patched_db_connection, patched_db_error_logger):
    """CORS should allow the production auth dashboard origin."""
    response = await client.get("/ping", headers={"Origin": "https://auth-ui.arz.ai"})
    acao = response.headers.get("access-control-allow-origin")
    assert acao == "https://auth-ui.arz.ai"


@pytest.mark.asyncio
async def test_cors_rejects_unknown_origin(client, fake_redis, patched_cache_manager, patched_activity_logger, patched_audit_logger, patched_audit_ids, patched_db_connection, patched_db_error_logger):
    """CORS should not reflect unknown origins."""
    response = await client.get("/ping", headers={"Origin": "http://evil.com"})
    assert "access-control-allow-origin" not in response.headers


@pytest.mark.asyncio
async def test_empty_bearer_token_rejected(client, fake_redis, patched_cache_manager, patched_activity_logger, patched_audit_logger, patched_audit_ids, patched_db_connection, patched_db_error_logger):
    """Empty Bearer token ('Bearer ') should return 401, not 500."""
    response = await client.get(
        "/auth/validate",
        headers={"Authorization": "Bearer ", "User-Agent": "test"},
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_malformed_token_returns_401(client, fake_redis, patched_cache_manager, patched_activity_logger, patched_audit_logger, patched_audit_ids, patched_db_connection, patched_db_error_logger):
    """A three-segment string that is not a JWT returns 401."""
    response = await client.get(
        "/auth/validate",
        headers={"Authorization": "Bearer tampered.token.here", "User-Agent": "test"},
    )
    assert response.status_code == 401
