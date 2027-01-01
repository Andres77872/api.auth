"""Access-log outage during the in-process MCP lifecycle."""

import secrets

import httpx
import pytest
from starlette.datastructures import State

from src.mcp_auth.config import Settings
from src.mcp_auth.installation import install
from src.Util.db_config import CONNECTION_CONFIG, REDIS_CONFIG, redis_client
from src.Util.password_security import hash_password
from tests.e2e.journeys import ORIGIN as ISSUER
from tests.helpers.mcp_oauth import exercise_mcp
from tests.integration.conftest import RealDBFactory


@pytest.mark.real_db
async def test_remote_connector_lifecycle(app, real_db_conn, monkeypatch):
    # Bootstrap writes the issuer's singleton. Refuse any non-disposable target.
    if (CONNECTION_CONFIG["host"], REDIS_CONFIG["host"], real_db_conn.host) != (
        "mysql-test",
        "redis-test",
        "mysql-test",
    ):
        pytest.skip("Requires the isolated Docker E2E services")
    factory = RealDBFactory(real_db_conn)
    # Simulate an unavailable access-log sink, including for the in-process
    # request made by the assistant executor after MCP authorization.
    logged_paths = []

    async def unavailable(payload, realm, collection):
        logged_paths.append(payload["path"])
        raise ConnectionError("offline")

    monkeypatch.setattr("src.middleware.request_validation.logger", unavailable)
    try:
        password = secrets.token_urlsafe(26)
        root = factory.create_user(user_type="root", password_hash=hash_password(password))
        project = factory.create_project()
        monkeypatch.setattr(app, "state", State())
        monkeypatch.setattr(app.router, "routes", list(app.routes))
        monkeypatch.setenv("PUBLIC_API_BASE_URL", ISSUER + "/")
        install(app, Settings.from_env(), redis_client)

        def session(*, browser=False):
            return httpx.AsyncClient(
                base_url=ISSUER,
                transport=httpx.ASGITransport(app=app),
                headers={"Origin": ISSUER} if browser else None,
                follow_redirects=False,
            )

        async with (
            app.router.lifespan_context(app),
            session() as dashboard,
            session(browser=True) as browser,
            session() as connector,
        ):
            await exercise_mcp(
                dashboard, browser, connector, {"username": root["username"], "password": password},
                project["project_hash"], project["project_name"],
            )
        assert "/projects" in logged_paths
    finally:
        factory.cleanup()
