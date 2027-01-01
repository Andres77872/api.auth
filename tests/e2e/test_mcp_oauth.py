"""First-party discovery, consent, token exchange, MCP access and revocation."""

import os

import httpx

from tests.e2e.journeys import ORIGIN
from tests.helpers.mcp_oauth import exercise_mcp


async def test_remote_connector_lifecycle(https_api, project):
    async with (
        httpx.AsyncClient(**https_api) as dashboard,
        httpx.AsyncClient(**https_api, headers={"Origin": ORIGIN}) as browser,
        httpx.AsyncClient(**https_api) as connector,
    ):
        await exercise_mcp(
            dashboard, browser, connector,
            {"username": "root", "password": os.environ["E2E_ROOT_PASSWORD"]},
            project.hash, project.name,
        )
