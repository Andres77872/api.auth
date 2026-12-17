"""Phase 1 RED tests for the Patreon sync worker and retention loop.

Trace: `.dev/sdd/changes/patreon-account-link/tasks.md` task `1.12`.

The future worker module is imported only inside tests so this file collects
before production Patreon code exists. Missing worker APIs fail with explicit
RED messages instead of import-time errors.
"""

from __future__ import annotations

import inspect
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from importlib import import_module
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[2]
FIXTURE_ROOT = ROOT / "tests" / "fixtures" / "patreon"


class FakePatreonRateLimited(Exception):
    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__(f"rate limited; retry after {retry_after_seconds}s")
        self.retry_after_seconds = retry_after_seconds


def _member_fixture(name: str) -> dict[str, Any]:
    path = FIXTURE_ROOT / "members" / name
    return json.loads(path.read_text(encoding="utf-8"))


def _active_member() -> dict[str, Any]:
    return _member_fixture("active_mapped_member.json")["data"][0]


def _former_member() -> dict[str, Any]:
    return _member_fixture("former_member.json")["data"][0]


@dataclass
class FakePatreonClient:
    campaign_pages: dict[tuple[str, str | None], dict[str, Any]] = field(default_factory=dict)
    member_results: dict[str, dict[str, Any]] = field(default_factory=dict)
    fail_with: Exception | None = None
    calls: list[tuple[str, Any]] = field(default_factory=list)

    async def list_campaign_members(self, campaign_id: str, *, page_cursor: str | None = None, **_kwargs) -> dict[str, Any]:
        self.calls.append(("list_campaign_members", campaign_id, page_cursor))
        if self.fail_with is not None:
            raise self.fail_with
        return self.campaign_pages.get((campaign_id, page_cursor), {"data": [], "next_cursor": None})

    async def get_member(self, member_id: str, **_kwargs) -> dict[str, Any]:
        self.calls.append(("get_member", member_id))
        if self.fail_with is not None:
            raise self.fail_with
        return self.member_results[member_id]

    async def refresh_creator_token(self) -> None:
        self.calls.append(("refresh_creator_token", None))
        if self.fail_with is not None:
            raise self.fail_with


@dataclass
class FakePatreonSyncStore:
    campaigns: list[dict[str, Any]] = field(default_factory=list)
    jobs: list[dict[str, Any]] = field(default_factory=list)
    observations: list[dict[str, Any]] = field(default_factory=list)
    current_entitlements: list[dict[str, Any]] = field(default_factory=list)
    activities: list[dict[str, Any]] = field(default_factory=list)
    completed_jobs: list[dict[str, Any]] = field(default_factory=list)
    purge_calls: list[dict[str, Any]] = field(default_factory=list)
    destructive_delete_attempts: list[dict[str, Any]] = field(default_factory=list)

    def list_enabled_patreon_campaigns(self) -> list[dict[str, Any]]:
        return list(self.campaigns)

    def list_enabled_campaigns(self) -> list[dict[str, Any]]:
        return self.list_enabled_patreon_campaigns()

    def get_patreon_scan_targets(self, *, user_id=None):
        from src.Util.patreon.security import hash_patreon_identifier
        subject = _active_member()["relationships"]["user"]["data"]["id"]
        return [{"external_account_id": "uea-1", "user_hash": "uh", "user_id": "u",
                 "provider_sub_hash": hash_patreon_identifier(raw_id=subject, kind="user", pepper=_worker_config().provider_sub_pepper),
                 "observation_version": 1}]

    def get_entitlement_by_user_hash(self, user_hash):
        return {"link_status": "linked", "entitlement_status": "pending"}

    def renew_patreon_sync_job(self, **kwargs):
        return True

    def upsert_patreon_entitlement_snapshot(self, **kwargs):
        self.observations.append(kwargs)
        return {"snapshot_id": kwargs["snapshot_id"]}

    def list_active_patreon_memberships(self, **kwargs):
        return []

    def claim_patreon_sync_jobs(self, *, worker_id: str, limit: int, lease_seconds: int) -> list[dict[str, Any]]:
        claimed: list[dict[str, Any]] = []
        for job in self.jobs:
            if job.get("status", "pending") != "pending":
                continue
            job["status"] = "processing"
            job["claimed_by"] = worker_id
            job["lease_seconds"] = lease_seconds
            claimed.append(dict(job))
            if len(claimed) >= int(limit):
                break
        return claimed

    def record_member_observation(self, **kwargs) -> dict[str, Any]:
        self.observations.append(dict(kwargs))
        return {"status": "observed", **kwargs}

    def upsert_member_observation(self, **kwargs) -> dict[str, Any]:
        return self.record_member_observation(**kwargs)

    def upsert_current_entitlement(self, **kwargs) -> dict[str, Any]:
        self.current_entitlements.append(dict(kwargs))
        return {"status": "upserted", **kwargs}

    def append_entitlement_history(self, **kwargs) -> dict[str, Any]:
        self.current_entitlements.append({"history": dict(kwargs)})
        return {"status": "history_appended", **kwargs}

    def record_patreon_activity(self, **kwargs) -> dict[str, Any]:
        self.activities.append(dict(kwargs))
        return {"status": "recorded", **kwargs}

    def record_activity(self, **kwargs) -> dict[str, Any]:
        return self.record_patreon_activity(**kwargs)

    def complete_patreon_sync_job(self, **kwargs) -> dict[str, Any]:
        self.completed_jobs.append(dict(kwargs))
        return {"status": kwargs.get("status", "completed"), **kwargs}

    def run_patreon_retention_purge(self, **kwargs) -> dict[str, Any]:
        """Same keyword contract and result row as ``db_patreon.run_patreon_retention_purge``."""
        self.purge_calls.append(dict(kwargs))
        return {
            "proof_requests_purged": 2,
            "webhook_delivery_hashes_purged": 3,
            "raw_payloads_purged": 4,
            "sync_jobs_purged": 0,
            "history_retention_status": "link_snapshot_unlink_history_preserved_indefinitely",
        }

    def delete_patreon_history(self, **kwargs) -> None:
        self.destructive_delete_attempts.append(dict(kwargs))
        raise AssertionError("sync worker must never destructively delete Patreon link/snapshot/unlink history")


def _require_worker_class():
    try:
        module = import_module("src.workers.patreon_sync_worker")
    except ImportError as exc:
        pytest.fail(
            "missing future module `src.workers.patreon_sync_worker`; task 8.1 must implement "
            f"the Patreon sync worker before this RED proof can pass ({exc})",
            pytrace=False,
        )
    for class_name in ("PatreonSyncWorker", "PatreonWorker"):
        worker_class = getattr(module, class_name, None)
        if worker_class is not None:
            return worker_class
    pytest.fail("future Patreon worker module must expose `PatreonSyncWorker`", pytrace=False)


def _worker_config() -> SimpleNamespace:
    return SimpleNamespace(
        sync_enabled=True,
        sync_max_attempts=8,
        provider_sub_pepper="test-only-patreon-provider-hash-key",
        id_hmac_secret="test-only-patreon-member-hash-key",
        worker_batch_size=25,
        worker_lease_seconds=60,
        worker_poll_seconds=1,
        stale_after_seconds=86_400,
        retention_purge_interval_seconds=1,
        proof_retention_after_expiry_hours=24,
        webhook_delivery_retention_days=90,
        raw_payload_retention_days=30,
        preserve_history_indefinitely=True,
    )


def _make_worker(*, fake_redis, client: FakePatreonClient, store: FakePatreonSyncStore):
    worker_class = _require_worker_class()
    attempts = (
        {"worker_id": "patreon-red-worker", "client": client, "db_module": store, "redis": fake_redis, "config": _worker_config()},
        {"worker_id": "patreon-red-worker", "patreon_client": client, "db_module": store, "redis": fake_redis, "config": _worker_config()},
        {"worker_id": "patreon-red-worker", "client": client, "db": store, "redis": fake_redis, "config": _worker_config()},
        {"worker_id": "patreon-red-worker", "patreon_client": client, "db": store, "redis": fake_redis, "config": _worker_config()},
    )
    errors: list[str] = []
    for kwargs in attempts:
        try:
            return worker_class(**kwargs)
        except TypeError as exc:
            errors.append(str(exc))
    pytest.fail(
        "PatreonSyncWorker must accept injected fake client/db/redis/config for hermetic RED tests; "
        f"constructor errors: {errors}",
        pytrace=False,
    )


async def _run_worker_once(worker: Any, **kwargs) -> Any:
    for method_name in ("run_once", "drain_once", "process_once", "sync_once"):
        method = getattr(worker, method_name, None)
        if method is None:
            continue
        try:
            result = method(**kwargs)
        except TypeError:
            result = method()
        if inspect.isawaitable(result):
            return await result
        return result
    pytest.fail("PatreonSyncWorker must expose a one-shot method (`run_once`/`drain_once`/`process_once`)", pytrace=False)


@pytest.mark.asyncio
async def test_full_campaign_sweep_paginates_all_configured_campaigns_without_raw_id_leak(fake_redis):
    beta = _active_member()
    beta["relationships"]["campaign"]["data"]["id"] = "campaign-mw-beta"
    store = FakePatreonSyncStore(
        campaigns=[{"campaign_id": "campaign-mw-alpha"}, {"campaign_id": "campaign-mw-beta"}],
    )
    client = FakePatreonClient(
        campaign_pages={
            ("campaign-mw-alpha", None): {"data": [_active_member()], "next_cursor": "cursor-alpha-2"},
            ("campaign-mw-alpha", "cursor-alpha-2"): {"data": [_former_member()], "next_cursor": None},
            ("campaign-mw-beta", None): {"data": [beta], "next_cursor": None},
        }
    )
    worker = _make_worker(fake_redis=fake_redis, client=client, store=store)

    await _run_worker_once(worker, mode="full_campaign_sweep")

    assert client.calls == [
        ("list_campaign_members", "campaign-mw-alpha", None),
        ("list_campaign_members", "campaign-mw-alpha", "cursor-alpha-2"),
        ("list_campaign_members", "campaign-mw-beta", None),
    ]
    assert len(store.observations) == 1  # One decision across both campaigns.
    assert len(store.observations[0]["other_observations"]) == 1
    assert all("campaign-mw-" not in str(item).lower() for item in store.activities), "activities must not leak raw campaign IDs"


@pytest.mark.asyncio
async def test_legacy_targeted_job_cannot_adopt_a_new_link(fake_redis):
    store = FakePatreonSyncStore(jobs=[{
        "job_id": "old-job", "job_type": "user_member", "user_id": "u", "status": "pending",
        "expected_external_account_id": None, "claim_version": 1,
    }])
    client = FakePatreonClient()
    worker = _make_worker(fake_redis=fake_redis, client=client, store=store)
    result = await worker.process_queued_jobs()
    assert result[0].status == "cancelled"
    assert not client.calls and not store.current_entitlements
    assert store.completed_jobs[0]["status"] == "cancelled"


@pytest.mark.asyncio
async def test_per_member_manual_resync_claims_one_job_and_completes_idempotently(fake_redis):
    member = _active_member()
    store = FakePatreonSyncStore(
        campaigns=[{"campaign_id": "campaign-mw-alpha"}],
        jobs=[{"job_id": "sync-job-001", "kind": "manual_member", "user_id": "u", "status": "pending",
               "expected_external_account_id": "uea-1", "claim_version": 1}],
    )
    client = FakePatreonClient(campaign_pages={("campaign-mw-alpha", None): {"data": [member]}})
    worker = _make_worker(fake_redis=fake_redis, client=client, store=store)

    await _run_worker_once(worker)

    assert ("list_campaign_members", "campaign-mw-alpha", None) in client.calls
    assert len(store.observations) == 1
    assert store.completed_jobs, "manual per-member resync must complete or safely finalize the claimed job"
    assert len(store.completed_jobs) == 1, "a retried manual job must not create duplicate completion side effects"


@pytest.mark.asyncio
async def test_provider_429_backs_off_and_marks_existing_snapshot_stale_without_downgrade(fake_redis):
    store = FakePatreonSyncStore(campaigns=[{"campaign_id": "campaign-mw-alpha"}])
    client = FakePatreonClient(fail_with=FakePatreonRateLimited(retry_after_seconds=42))
    worker = _make_worker(fake_redis=fake_redis, client=client, store=store)

    await _run_worker_once(worker, mode="full_campaign_sweep")

    failures = [activity for activity in store.activities if activity.get("event") == "patreon_sync_failed"]
    assert failures, "Patreon 429 must produce patreon_sync_failed backoff evidence"
    assert any(record["details"].get("retry_after_seconds") == 42 for record in failures), "retry_after_seconds must be preserved"
    assert not any(record.get("status") in {"free", "revoked"} for record in store.current_entitlements), (
        "rate limits must not destructively downgrade current entitlement"
    )


@pytest.mark.asyncio
async def test_worker_records_heartbeat_after_one_shot_processing(fake_redis, monkeypatch):
    store = FakePatreonSyncStore(campaigns=[{"campaign_id": "campaign-mw-alpha"}])
    client = FakePatreonClient(campaign_pages={("campaign-mw-alpha", None): {"data": [_active_member()], "next_cursor": None}})
    worker = _make_worker(fake_redis=fake_redis, client=client, store=store)
    heartbeats: list[dict[str, Any]] = []
    worker_module = import_module("src.workers.patreon_sync_worker")
    monkeypatch.setattr(
        worker_module.SystemMetrics,
        "record_patreon_worker_heartbeat",
        lambda worker_id, **kwargs: heartbeats.append({"worker_id": worker_id, **kwargs}) or True,
    )

    await _run_worker_once(worker, mode="full_campaign_sweep")

    assert heartbeats, "worker heartbeat must be recorded in Redis for system health"
    assert all("creator_access_token" not in str(heartbeat).lower() for heartbeat in heartbeats)


@pytest.mark.asyncio
async def test_retention_purge_passes_the_configured_windows_and_never_deletes_history(fake_redis):
    store = FakePatreonSyncStore()
    client = FakePatreonClient()
    worker = _make_worker(fake_redis=fake_redis, client=client, store=store)

    run = await _run_worker_once(worker, mode="retention_only", now=datetime(2026, 6, 15, tzinfo=timezone.utc))

    assert store.purge_calls == [
        {
            "proof_retention_after_expiry_hours": 24,
            "webhook_delivery_retention_days": 90,
            "raw_payload_retention_days": 30,
        }
    ]
    assert not store.destructive_delete_attempts, "retention must never delete link/snapshot/unlink history"

    (result,) = run.results
    assert result.status == "completed"
    assert (result.proof_requests_purged, result.webhook_delivery_hashes_purged, result.raw_payloads_purged) == (2, 3, 4)
    assert [activity["event"] for activity in store.activities] == ["patreon_retention_purged"]
