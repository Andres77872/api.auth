"""Opt-in verification against a deployed API, independent of ASGI fakes."""

import os

import pytest

from scripts.patreon_pilot import REQUIRED_LIVE_ENV, PilotError, live_resync

RUN_FLAG = "RUN_PATREON_E2E"


@pytest.mark.live_provider
@pytest.mark.asyncio
async def test_live_patreon_manual_resync_and_s2s_read_are_opt_in_only():
    if os.environ.get(RUN_FLAG, "").strip().lower() not in {"1", "true", "yes", "on"}:
        pytest.skip(f"live Patreon smoke disabled; set {RUN_FLAG}=1 to run")
    missing = [name for name in REQUIRED_LIVE_ENV if not os.environ.get(name)]
    if missing:
        pytest.fail(
            f"live Patreon smoke was enabled but required env vars are missing: {', '.join(missing)}",
            pytrace=False,
        )
    try:
        await live_resync(os.environ)
    except PilotError as exc:
        pytest.fail(str(exc), pytrace=False)
    except Exception as exc:
        pytest.fail(f"Live Patreon pilot failed ({type(exc).__name__})", pytrace=False)
