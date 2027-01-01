"""Limits of the built-in MCP, over the real issuer, transport and Redis counters."""

import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest

from src.mcp_auth import limits
from src.mcp_auth.approvals import MAX_PENDING, ApprovalQueue
from src.mcp_auth.config import PROJECT_SCOPE, TOOLS_READ, TOOLS_WRITE
from src.Util import auth_lifecycle
from tests.integration.test_mcp_oauth_pilot import ORIGIN, call_tool, issue, pilot, sign_in_as_root

READ, WRITE = "users__list_all_users", "users__reset_user_password"
CONSENT = {"allow_reads": "yes", "allow_changes": "yes"}


@pytest.fixture
def lower(monkeypatch):
    return lambda **values: [monkeypatch.setitem(limits.BUDGETS, name, value) for name, value in values.items()]


def refused(response):
    assert response.status_code == 429
    assert response.json() == {"error": "rate_limited"}
    assert 0 < int(response.headers["retry-after"]) <= 60
    return True


def peer(pilot, address):
    transport = httpx.ASGITransport(app=pilot.app, client=(address, 51001))
    return httpx.AsyncClient(transport=transport, base_url=ORIGIN)


async def administrator(pilot):
    """Root with every scope; the fixture's policy allows one read and one write tool."""
    sign_in_as_root(pilot)
    pilot.catalog.policies.return_value[0]["mutations_enabled"] = True
    return (await issue(pilot, scope=f"{PROJECT_SCOPE} {TOOLS_READ} {TOOLS_WRITE}", consent=CONSENT))["access_token"]


async def change(pilot, token, target="u-1"):
    return await call_tool(pilot.http, token, name=WRITE,
                           arguments={"path": {"user_hash": target}, "body": {"new_password": "secret-fixture"}})


def approve_all(pilot):
    queue = ApprovalQueue(pilot.issuer, pilot.user.user_hash)
    assert all(queue.decide(item["id"], True) for item in queue.pending())


async def test_the_read_after_the_limit_is_refused_and_runs_nothing(pilot):
    token = await administrator(pilot)
    for _ in range(limits.MCP_READS_PER_MINUTE):
        assert (await call_tool(pilot.http, token, name=READ)).status_code == 200
    done = len(pilot.app.state.calls)
    assert refused(await call_tool(pilot.http, token, name=READ))
    assert refused(await call_tool(pilot.http, token, list_tools=True))
    assert len(pilot.app.state.calls) == done == limits.MCP_READS_PER_MINUTE
    # A caller out of reads can still request a change.
    assert (await change(pilot, token)).json()["result"]["structuredContent"]["error"] == "approval_pending"


async def test_users_and_applications_do_not_share_a_counter(pilot, lower):
    lower(read=1)
    first = (await issue(pilot))["access_token"]
    renewed = (await issue(pilot))["access_token"]
    other_client = (await issue(pilot, client_id="other"))["access_token"]
    assert (await call_tool(pilot.http, first)).status_code == 200
    # Another token of the same user and application is the same caller.
    assert refused(await call_tool(pilot.http, renewed))
    assert (await call_tool(pilot.http, other_client)).status_code == 200

    pilot.user.user_hash, pilot.user.id = "user-b", "3"
    project = SimpleNamespace(id="2", project_hash="project-a", project_name="Project A")
    session = auth_lifecycle.issue_project_token_pair(user=pilot.user, project=project)
    pilot.http.cookies.set("access_token", session.access_token)
    second_user = (await issue(pilot))["access_token"]
    assert (await call_tool(pilot.http, second_user)).status_code == 200


async def test_every_authenticated_request_counts_even_without_a_tool(pilot, lower):
    lower(request=2)
    token = (await issue(pilot))["access_token"]
    ping = {"jsonrpc": "2.0", "method": "ping", "id": 1}
    headers = {"Authorization": "Bearer " + token}
    assert [(await pilot.http.post("/mcp", headers=headers, json=ping)).status_code for _ in range(2)] == [200, 200]
    assert refused(await pilot.http.post("/mcp", headers=headers, json=ping))


async def test_a_network_out_of_failures_is_refused_before_any_lookup(pilot, monkeypatch):
    token = (await issue(pilot))["access_token"]
    async with peer(pilot, "2001:db8:1:2::1") as attacker, peer(pilot, "2001:db8:1:2:ffff::9") as neighbour, \
            peer(pilot, "2001:db8:1:3::1") as stranger:
        # A valid credential never counts, so hosted clients that share addresses are safe.
        for _ in range(limits.MCP_FAILURES_PER_MINUTE + 1):
            assert (await call_tool(attacker, token)).status_code == 200
        for attempt in range(limits.MCP_FAILURES_PER_MINUTE):
            failed = await (call_tool(attacker, "invalid") if attempt % 2 else attacker.post("/mcp", json={}))
            assert failed.status_code == 401
        resolve, lookup = Mock(), Mock()
        with monkeypatch.context() as patch:
            patch.setattr(pilot.issuer, "resolve_access", resolve)
            patch.setattr(pilot.catalog, "resource_by_id", lookup)
            forged = {"X-Forwarded-For": "203.0.113.5"}
            assert refused(await attacker.post("/mcp", json={}, headers=forged))
            # The same /64 is the same network.
            assert refused(await call_tool(neighbour, "invalid"))
        resolve.assert_not_called()
        lookup.assert_not_called()
        assert (await call_tool(stranger, token)).status_code == 200


async def test_requested_and_applied_changes_have_their_own_limits(pilot, lower):
    token = await administrator(pilot)
    lower(write=5, apply=1)
    for target in ("u-1", "u-2"):
        assert (await change(pilot, token, target)).json()["result"]["isError"]
    approve_all(pilot)
    assert not (await change(pilot, token, "u-1")).json()["result"].get("isError")
    # The refusal does not spend the approval: the same retry works in the next window.
    assert refused(await change(pilot, token, "u-2"))
    assert pilot.app.state.calls == [("write", "u-1")]
    for key in pilot.store.keys("*oauth_rate*"):
        pilot.store.delete(key)
    assert not (await change(pilot, token, "u-2")).json()["result"].get("isError")
    assert pilot.app.state.calls == [("write", "u-1"), ("write", "u-2")]
    for target in ("u-3", "u-4", "u-5", "u-6"):
        assert (await change(pilot, token, target)).status_code == 200
    assert refused(await change(pilot, token, "u-7"))
    assert (await call_tool(pilot.http, token, name=READ)).status_code == 200


async def test_one_application_cannot_fill_the_approval_list_of_another(pilot):
    queue = ApprovalQueue(pilot.issuer, "user-a")
    caller = {"grant_id": "grant", "client_id": "codex-cli", "project_hash": "project-a"}
    for target in range(MAX_PENDING):
        assert queue.check(caller, "change", {"target": target}, 1, 1) == "pending"
    assert queue.check(caller, "change", {"target": "one more"}, 1, 1) == "limit_reached"
    other = caller | {"client_id": "other"}
    assert queue.check(other, "change", {"target": 0}, 1, 1) == "pending"
    assert ApprovalQueue(pilot.issuer, "user-b").check(caller, "change", {"target": 0}, 1, 1) == "pending"
    # A decision frees the place of its own application.
    item = next(item for item in queue.pending() if item["client_id"] == "codex-cli")
    assert queue.decide(item["id"], False)
    assert queue.check(caller, "change", {"target": "one more"}, 1, 1) == "pending"


async def test_a_redis_outage_refuses_calls(pilot, monkeypatch):
    from redis.exceptions import ConnectionError as RedisConnectionError

    token = (await issue(pilot))["access_token"]
    monkeypatch.setattr(pilot.issuer.limiter, "check_mcp_failures", Mock(side_effect=RedisConnectionError))
    assert (await call_tool(pilot.http, token)).status_code == 503


def test_the_reference_publishes_the_same_numbers():
    reference = (Path(__file__).parents[2] / "docs/USAGE/oauth/reference.md").read_text(encoding="utf-8")
    section = reference.split("### Built-in MCP limits", 1)[1].split("\n## ", 1)[0]
    documented = dict(re.findall(r"^\| ([^|]+?) \| `(\d+)`", section, re.M))
    assert documented == {
        "Failed or missing credentials": str(limits.MCP_FAILURES_PER_MINUTE),
        "Authenticated requests": str(limits.MCP_REQUESTS_PER_MINUTE),
        "Tool listings and reads": str(limits.MCP_READS_PER_MINUTE),
        "Change requests": str(limits.MCP_WRITES_PER_MINUTE),
        "Approved changes": str(limits.MCP_APPLIES_PER_MINUTE),
        "Open approvals": str(MAX_PENDING),
    }
