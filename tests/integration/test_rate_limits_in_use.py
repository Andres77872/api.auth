"""GET /system/rate-limits, and the values that `.env.example` documents for each limit."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from src.Util import rate_limits
from src.Util.patreon.rate_limit import _PATREON_RATE_BUCKETS
from src.Util.stripe.rate_limit import _STRIPE_RATE_BUCKETS
from tests.integration.admin_scope_support import (
    ADMIN, AUTH, CONSUMER_ADMIN, MEMBER_B, ROOT, directory, router_client, session_for,
)

pytestmark = pytest.mark.usefixtures("patched_db_error_logger")

ROOT_DIR = Path(__file__).resolve().parents[2]
URL = "/system/rate-limits"
LIMIT_NAME = re.compile(
    r"(RATE_LIMIT|RATE_WINDOW_SECONDS|(HOURLY|DAILY|IP|GLOBAL|FAILURE|ALERT)_LIMIT"
    r"|(FAILURE|ALERT|WORK)_WINDOW_SECONDS|COOLDOWN_SECONDS)$"
)
# Marks Patreon health as degraded. It never refuses a call, so it is not in the list.
ALERT = {
    "PATREON_WEBHOOK_SIGNATURE_FAILURE_ALERT_LIMIT", "PATREON_WEBHOOK_SIGNATURE_FAILURE_ALERT_WINDOW_SECONDS",
}
CONCURRENCY = "AUTH_PASSWORD_WORK_CONCURRENCY"  # Jobs at once, not a rate: still active in the example.


def _example(prefix):
    text = (ROOT_DIR / ".env.example").read_text(encoding="utf-8")
    return {name: value for name, value in re.findall(rf"^{prefix}([A-Z0-9_]+)=(.*)$", text, re.MULTILINE)
            if LIMIT_NAME.search(name)}


def _report(**variables):
    """A new process: some limits are read once, when the application starts."""
    kept = {name: value for name, value in os.environ.items() if not LIMIT_NAME.search(name) and name != CONCURRENCY}
    result = subprocess.run(
        [sys.executable, "-c", "import json; from src.Util.rate_limits import rate_limits_in_use as report; "
                               "print(json.dumps(report()))"],
        # The marker keeps the developer's own .env out of the new process.
        env={**kept, "PYTEST_CURRENT_TEST": "rate limits", **variables},
        cwd=ROOT_DIR, capture_output=True, text=True, timeout=60, check=True,
    )
    return json.loads(result.stdout.splitlines()[-1])


def _by_variable(report):
    return {value["variable"]: value for entry in report["limits"]
            for value in (entry["limit"], entry["window_seconds"]) if value and value["variable"]}


def test_the_example_sets_no_limit_and_documents_the_value_of_the_code():
    documented = _example("# ")
    report = _report()
    in_use = _by_variable(report)

    assert _example("") == {}
    assert len(documented) == 63
    assert set(in_use) - {CONCURRENCY} == set(documented) - ALERT
    assert {name: str(in_use[name]["value"]) for name in set(documented) - ALERT} == {
        name: value for name, value in documented.items() if name not in ALERT}
    assert report["variables_in_use"] == report["variables_ignored"] == []
    assert {value["source"] for value in in_use.values()} == {"code"}


def test_each_variable_changes_the_limit_that_names_it():
    names = sorted({*_example("# "), CONCURRENCY} - ALERT)
    # Patreon's own quotas accept only a lower limit or a longer window.
    chosen = {name: (10_000 if name.endswith("SECONDS") else 1) + index for index, name in enumerate(names)}
    report = _report(**{name: str(value) for name, value in chosen.items()})

    assert {name: value["value"] for name, value in _by_variable(report).items()} == chosen
    assert report["variables_in_use"] == names
    assert report["variables_ignored"] == []


def test_a_copied_default_is_reported_and_an_unusable_value_is_ignored():
    report = _report(OAUTH_START_RATE_LIMIT="20", OAUTH_CALLBACK_RATE_LIMIT="many", BILLING_S2S_RATE_LIMIT="0",
                     PATREON_API_CLIENT_RATE_LIMIT="500", PATREON_STATUS_RATE_LIMIT="")
    values = _by_variable(report)

    assert report["variables_in_use"] == ["OAUTH_START_RATE_LIMIT"]
    assert report["variables_ignored"] == [
        "BILLING_S2S_RATE_LIMIT", "OAUTH_CALLBACK_RATE_LIMIT", "PATREON_API_CLIENT_RATE_LIMIT"]
    assert (values["OAUTH_START_RATE_LIMIT"]["value"], values["OAUTH_START_RATE_LIMIT"]["source"]) == (20, "env")
    assert (values["OAUTH_CALLBACK_RATE_LIMIT"]["value"], values["OAUTH_CALLBACK_RATE_LIMIT"]["source"]) == (30, "code")
    assert values["BILLING_S2S_RATE_LIMIT"]["value"] == 1
    assert values["PATREON_API_CLIENT_RATE_LIMIT"]["value"] == 100


def test_every_bucket_of_the_limiters_is_listed():
    names = [entry["name"] for entry in rate_limits.rate_limits_in_use()["limits"]]
    billing = {("stripe." if name.startswith("webhook") else "billing.") + name
               for name in _STRIPE_RATE_BUCKETS if name != "sync_retry"}  # No route checks it.

    assert len(names) == len(set(names))
    assert {f"patreon.{name}" for name in _PATREON_RATE_BUCKETS} | billing <= set(names)
    assert {f"mcp.{name}" for name in (*rate_limits.mcp.BUDGETS, "failures", "open_approvals")} <= set(names)


async def test_root_reads_the_limits_and_other_callers_are_refused():
    async with router_client("src.routes.system") as client:
        for caller in (ADMIN, CONSUMER_ADMIN, MEMBER_B):
            with directory(session_for(caller)):
                refused = await client.get(URL, headers=AUTH)
            assert refused.status_code == 403
            assert "limits" not in refused.json()
        assert (await client.get(URL)).status_code in (401, 403)
        with directory(session_for(ROOT)):
            answer = await client.get(URL, headers=AUTH)

    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert {key: body[key] for key in ("limits", "variables_in_use", "variables_ignored")} == (
        rate_limits.rate_limits_in_use())
    reads = next(entry for entry in body["limits"] if entry["name"] == "mcp.read")
    assert reads["limit"] == {"value": rate_limits.mcp.MCP_READS_PER_MINUTE, "source": "code", "variable": None}
