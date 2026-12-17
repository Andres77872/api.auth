"""Only a complete, internally consistent JSON:API read can prove absence."""

import copy
import json

import pytest

from src.Util.patreon.client import PatreonAPIError, PatreonClient
from src.Util.patreon.sync import iter_campaign_member_pages
from tests.unit.test_patreon_client import FakeAiohttpResponse, FakeAiohttpSession


def member():
    return {"id": "member-1", "type": "member", "attributes": {"patron_status": "active_patron"},
            "relationships": {
                "user": {"data": {"type": "user", "id": "u"}},
                "campaign": {"data": {"type": "campaign", "id": "c"}},
                "currently_entitled_tiers": {"data": [{"type": "tier", "id": "t"}]},
            }}


def client(*pages, **options):
    session = FakeAiohttpSession([FakeAiohttpResponse(payload=p) for p in pages])
    return PatreonClient(access_token="fixture-only", session=session, **options), session


@pytest.mark.parametrize("payload", [
    {}, {"data": None}, {"data": {}}, {"data": [None]}, {"data": [{}]},
    {"data": [], "errors": [{}]}, {"data": [], "included": "not resources"},
    {"data": [], "meta": {"pagination": {"cursors": {"next": []}}}},
    {"data": [], "links": {"next": "https://other.test/campaigns/c/members?page[cursor]=x"}},
    {"data": [], "links": {"next": "/api/oauth2/v2/campaigns/other/members?page[cursor]=x"}},
    {"data": [], "links": {"next": "/api/oauth2/v2/campaigns/c/members"}},
    {"data": [], "meta": {"pagination": {"cursors": {"next": "a"}}},
     "links": {"next": "/api/oauth2/v2/campaigns/c/members?page[cursor]=b"}},
])
async def test_invalid_page_never_means_no_members(payload):
    api, session = client(payload)
    with pytest.raises(PatreonAPIError):
        await api.fetch_campaign_members("c")
    assert len(session.calls) == 1


@pytest.mark.parametrize("field", ["user", "campaign", "currently_entitled_tiers", "status", "wrong_campaign",
                                   "invalid_tier", "contradiction", "bad_status", "bad_type"])
async def test_member_requires_a_verifiable_identity_and_tier_relationship(field):
    item = member()
    rel = item["relationships"]
    if field == "status":
        item["attributes"].clear()
    elif field == "wrong_campaign":
        rel["campaign"]["data"]["id"] = "other"
    elif field == "invalid_tier":
        rel["currently_entitled_tiers"]["data"] = [{}]
    elif field == "contradiction":
        item["attributes"]["patron_status"] = "former_patron"
    elif field == "bad_status":
        item["attributes"]["patron_status"] = "future_value"
    elif field == "bad_type":
        item["type"] = "user"
    else:
        del rel[field]
    api, _ = client({"data": [item]})
    with pytest.raises(PatreonAPIError):
        await api.list_campaign_members("c")


async def test_valid_empty_collection_is_distinct_from_a_single_member():
    api, session = client({"data": []}, {"data": member()}, {"data": []}, {"data": member()})
    assert (await api.fetch_campaign_members("c"))["data"] == []
    assert (await api.get_member("member-1"))["data"] == member()
    with pytest.raises(PatreonAPIError):
        await api.get_member("member-1")
    with pytest.raises(PatreonAPIError):
        await api.get_member("other")
    assert all(call.get("allow_redirects") is False for call in session.calls)


@pytest.mark.parametrize("status", [None, "former_patron"])
async def test_zero_cost_tier_with_no_paid_status_is_valid_but_never_grants_a_paid_level(status):
    from src.Util.patreon.sync import classify_member_payload
    from src.Util.patreon.config import load_patreon_config

    entry = member()
    entry["attributes"] = {"patron_status": status, "currently_entitled_amount_cents": 0}
    tier = {"type": "tier", "id": "t", "attributes": {"amount_cents": 0}}
    payload = {"data": [entry], "included": [tier]}
    api, _ = client(payload)
    [page] = [p async for p in iter_campaign_member_pages(api, "c")]
    cfg = load_patreon_config(env={"APP_ENV": "test", "PATREON_CAMPAIGN_TIER_MAP": json.dumps([
        {"campaign_id": "c", "tier_id": "t", "tier_code": "gold", "plan_code": "paid"},
    ])})
    result = classify_member_payload(page, config=cfg).classification
    assert result.link_status == "linked" and result.plan_code == "free" and result.tier_code is None
    assert result.status == ("free" if status is None else "former")
    for value in (30, False, None, "0"):
        bad = copy.deepcopy(payload)
        bad["included"][0]["attributes"]["amount_cents"] = value
        with pytest.raises(PatreonAPIError):
            await client(bad)[0].list_campaign_members("c")
    entry["attributes"]["currently_entitled_amount_cents"] = 99
    with pytest.raises(PatreonAPIError):
        await client(payload)[0].list_campaign_members("c")


async def test_repeated_cursor_incomplete_last_page_and_budget_abort_read():
    page = {"data": [], "meta": {"pagination": {"cursors": {"next": "abc"}}}}
    for second in (page, {}):
        api, session = client(page, second)
        with pytest.raises(PatreonAPIError):
            _ = [part async for part in iter_campaign_member_pages(api, "c")]
        assert len(session.calls) == 2
    api, session = client(page, max_pages_per_sync=1)
    with pytest.raises(PatreonAPIError):
        _ = [part async for part in iter_campaign_member_pages(api, "c")]
    assert len(session.calls) == 1


async def test_duplicate_member_or_user_on_a_later_page_invalidates_the_read():
    for key in ("id", "user"):
        item = copy.deepcopy(member())
        if key == "id":
            item["relationships"]["user"]["data"]["id"] = "another"
        else:
            item["id"] = "another"
        api, _ = client({"data": [member()], "next_cursor": "b"}, {"data": [item]})
        with pytest.raises(PatreonAPIError):
            await api.fetch_campaign_members("c")


async def test_malformed_json_never_becomes_an_empty_page():
    class Broken(FakeAiohttpResponse):
        async def json(self):
            raise json.JSONDecodeError("html", "", 0)

    session = FakeAiohttpSession([Broken(text="<html>private</html>")])
    with pytest.raises(PatreonAPIError) as failed:
        await PatreonClient(access_token="fixture-only", session=session).fetch_campaign_members("c")
    assert "private" not in str(failed.value)


async def test_email_lookup_rejects_different_owners_across_campaigns_and_accepts_one_owner_twice():
    from types import SimpleNamespace
    from src.routes.auth_patreon import _discover_member_for_link

    first = member()
    first["attributes"]["email"] = "owner@example.test"
    second = copy.deepcopy(first)
    second["relationships"]["campaign"]["data"]["id"] = "b"
    second["id"] = "other"
    config = SimpleNamespace(campaign_ids=("c", "b"))

    async def lookup():
        api, _ = client({"data": [first]}, {"data": [second]})
        return await _discover_member_for_link(provider_client=api, config=config, email_hint="owner@example.test")

    assert (await lookup())[1]["id"] == first["id"]
    second["relationships"]["user"]["data"]["id"] = "someone-else"
    assert (await lookup()) == ({}, None, None)


@pytest.mark.parametrize("case", ["disabled", "missing_job", "unchanged", "wrong_tier", "unlinked", "leaked"])
async def test_pilot_does_not_accept_neutral_or_unverified_results(case):
    from datetime import datetime, timedelta, timezone
    from scripts.patreon_pilot import PilotError, verify_resync

    now = datetime.now(timezone.utc)
    calls = []

    async def request(method, path):
        calls.append(method)
        if method == "POST":
            return {"user_hash": "user", "success": True, "accepted": case != "disabled", "status": "queued",
                    "correlation_id": None if case == "missing_job" else "job"}
        stamp = now if len(calls) > 1 and case != "unchanged" else now - timedelta(seconds=10)
        info = {"status": "active", "link_status": "none" if case == "unlinked" else "linked",
                "last_synced_at": stamp.isoformat(), "stale_after": (now+timedelta(days=1)).isoformat(),
                "tier_code": "other" if case == "wrong_tier" else "gold"}
        if case == "leaked":
            info["patreon_member_id"] = "private"
        return {"success": True, "user_hash": "user", "entitlement": info}

    with pytest.raises(PilotError):
        await verify_resync(request, user_hash="user", expected_tier="gold", timeout=0.01, interval=0.01)
    if case in {"unlinked", "leaked"}:
        assert calls == ["GET"]


def test_provider_cooldown_honors_body_header_and_http_date():
    from datetime import datetime, timezone
    from unittest.mock import patch
    from src.Util.patreon import client as api

    error = {"errors": [{"retry_after_seconds": 2}, {"retry_after_seconds": 7.5}]}
    assert api._retry_after_from_payload(error, {"Retry-After": "5"}) == 8
    assert api._retry_after_from_payload(error, {"Retry-After": "12"}) == 12
    now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
    with patch.object(api, "_utc_now", return_value=now):
        assert api._retry_after_from_payload(error, {"retry-after": "Thu, 17 Dec 2026 12:02:00 GMT"}) == 120
        assert api._retry_after_from_payload({}, {"Retry-After": "bad date"}) is None


async def test_campaign_reader_cannot_start_after_deadline_and_cancels_a_slow_page():
    import asyncio
    import time

    api, session = client({"data": []})
    with pytest.raises(PatreonAPIError) as exc:
        _ = [p async for p in iter_campaign_member_pages(api, "c", deadline=time.monotonic()-1)]
    assert exc.value.timeout and not session.calls
    cancelled = asyncio.Event()

    class Slow:
        async def list_campaign_members(self, *args, **kwargs):
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()

    with pytest.raises(PatreonAPIError) as exc:
        _ = [p async for p in iter_campaign_member_pages(Slow(), "c", deadline=time.monotonic()+0.05)]
    assert exc.value.timeout and cancelled.is_set()


async def test_oversized_decompressed_page_is_rejected_before_parsing(monkeypatch):
    import aiohttp
    from unittest.mock import MagicMock
    from src.Util.patreon import documents

    async def chunks(size):
        yield b'{"data":'
        yield b' []}'
        raise AssertionError("reader continued after reaching byte budget")

    monkeypatch.setattr(documents, "PAGE_BYTES", 8)
    response = MagicMock(spec=aiohttp.ClientResponse)
    response.content.iter_chunked.side_effect = chunks
    with pytest.raises(PatreonAPIError) as exc:
        await client()[0]._read_json_payload(response)
    assert exc.value.metadata["reason"] == "oversized_response"


@pytest.mark.parametrize("bad", ["offline", "wrong_key", "swapped", "missing_refresh"])
def test_invalid_rotated_state_never_reuses_old_credentials(bad):
    from types import SimpleNamespace
    from src.Util.patreon import client as api

    cfg = SimpleNamespace(creator_token_refresh_enabled=True, provider_token_encryption_key="encrypted-test-key",
                          provider_token_encryption_key_id="test")
    def read():
        if bad == "offline":
            raise ConnectionError("private diagnostic")
        access = api._encrypt_provider_token_payload(
            token_value="access", key=cfg.provider_token_encryption_key, token_kind="creator_access",
        )
        refresh = api._encrypt_provider_token_payload(
            token_value="renewal", key=cfg.provider_token_encryption_key, token_kind="creator_refresh",
        )
        return {"status": "active", "encryption_key_id": "old" if bad == "wrong_key" else "test",
                "access_token_ciphertext": refresh if bad == "swapped" else access,
                "refresh_token_ciphertext": None if bad == "missing_refresh" else refresh}

    db = SimpleNamespace(get_patreon_provider_token_state_encrypted=read)
    with pytest.raises(api.PatreonClientConfigurationError) as exc:
        api.load_persisted_creator_tokens(cfg, db_module=db)
    assert "private diagnostic" not in str(exc.value)
    db.get_patreon_provider_token_state_encrypted = lambda: None
    assert api.load_persisted_creator_tokens(cfg, db_module=db) == (None, None)
