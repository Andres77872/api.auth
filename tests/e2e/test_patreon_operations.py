"""Reconciliation against the isolated MySQL and Redis services, never a live creator."""

import asyncio
import json
import secrets
from dataclasses import replace
from unittest.mock import patch

import pytest

from src.Util.db import db_patreon as db
from src.Util.db_config import CONNECTION_CONFIG, REDIS_CONFIG, redis_client
from src.Util.patreon import catalog, progress, sync
from src.Util.patreon.client import PatreonAPIError, PatreonClient, PatreonRateLimitError
from src.Util.patreon.config import load_patreon_config
from src.Util.patreon.outbound import BudgetUnavailable, CreatorBudget
from src.Util.patreon.security import hash_patreon_identifier
from src.Util.system_metrics import SystemMetrics
from src.workers.patreon_sync_worker import PatreonSyncWorker
from tests.integration.conftest import RealDBFactory
from tests.integration.test_patreon_real_db import _link
from tests.unit.test_patreon_client import FakeAiohttpResponse, FakeAiohttpSession

pytestmark = pytest.mark.real_db


@pytest.fixture(autouse=True)
def disposable(real_db_conn):
    assert real_db_conn.host == CONNECTION_CONFIG["host"] == "mysql-test"
    assert REDIS_CONFIG["host"] == "redis-test"


class Provider:
    def __init__(self):
        self.calls = []
        self.members = {}
        for key in ("a", "b"):
            self.members[key] = {
                "id": "member-" + key, "type": "member",
                "attributes": {"patron_status": "active_patron", "next_charge_date": "2030-05-10T01:23:00Z"},
                "relationships": {
                    "campaign": {"data": {"type": "campaign", "id": key}},
                    "user": {"data": {"type": "user", "id": "subject"}},
                    "currently_entitled_tiers": {"data": [{"type": "tier", "id": "tier-" + key}]},
                },
            }

    async def list_campaign_members(self, campaign_id, *, page_cursor=None):
        self.calls.append(campaign_id)
        member = self.members.get(campaign_id)
        return {"data": [member] if member is not None else []}


def config():
    return load_patreon_config(env={
        "APP_ENV": "test", "PATREON_SYNC_ENABLED": "true", "PATREON_LINKING_ENABLED": "true",
        "PATREON_CLIENT_ID": secrets.token_hex(20), "PATREON_CREATOR_ACCESS_TOKEN": secrets.token_hex(20),
        "PATREON_PROVIDER_SUB_PEPPER": secrets.token_hex(32), "PATREON_ID_HMAC_SECRET": secrets.token_hex(32),
        "PATREON_SYNC_MAX_ATTEMPTS": "3", "PATREON_API_MAX_PAGES_PER_SYNC": "12",
        "PATREON_CAMPAIGN_TIER_MAP": json.dumps([
            {"campaign_id": "a", "tier_id": "tier-a", "priority": 10, "plan_code": "basic", "tier_code": "silver"},
            {"campaign_id": "b", "tier_id": "tier-b", "priority": 90, "plan_code": "extra", "tier_code": "gold"},
        ]),
    })


def one(conn, query, args=()):
    with conn.cursor() as c:
        c.execute(query, args)
        value = c.fetchone()
    conn.commit()
    return value


def change(conn, query, args=()):
    with conn.cursor() as c:
        c.execute(query, args)
    conn.commit()


@pytest.fixture
def owner(real_db_conn, request):
    factory = RealDBFactory(real_db_conn)
    request.addfinalizer(factory.cleanup)
    user = factory.create_user()
    cfg = config()
    catalog.ensure_patreon_catalog(cfg, force=True)
    link = _link(
        user["id"], catalog.campaign_db_id("a", cfg),
        hash_patreon_identifier(raw_id="subject", kind="user", pepper=cfg.provider_sub_pepper),
        hash_patreon_identifier(raw_id="member-a", kind="member", pepper=cfg.id_hmac_secret),
    )
    return cfg, user, link


@pytest.mark.asyncio
async def test_campaign_order_fallback_ties_and_failure_atomicity(owner, real_db_conn):
    cfg, user, link = owner
    api = Provider()
    worker = PatreonSyncWorker(client=api, config=cfg)

    async def observe():
        return await worker.run_per_member_sync(user_id=user["id"])

    def state():
        return one(real_db_conn, """SELECT c.tier_code,c.entitlement_status,c.observation_version,
                   c.stale_after,c.last_synced_at,m.campaign_id FROM patreon_entitlements_current c
                   JOIN patreon_memberships m ON m.id=c.membership_id WHERE c.user_id=%s""", (user["id"],))

    def winner(code, campaign):
        row = state()
        assert row["tier_code"] == code and row["entitlement_status"] == "active"
        assert row["campaign_id"] == catalog.campaign_db_id(campaign, cfg)

    assert (await observe()).members_persisted == 1
    winner("gold", "b")
    assert len(db.list_active_patreon_memberships(user_id=user["id"])) == 2
    assert api.calls == ["a", "b"]
    worker.config = replace(cfg, campaign_tier_maps=tuple(reversed(cfg.campaign_tier_maps)))
    await observe()
    assert api.calls[-2:] == ["b", "a"]
    winner("gold", "b")
    before = state()
    removed = api.members.pop("b")
    # A late malformed page must not publish the remaining level or absence.
    good = api.members["a"]
    api.members["a"] = {"type": "member"}
    assert (await observe()).status == "retry"
    assert state() == before
    api.members["a"] = good
    await observe()
    winner("silver", "a")
    assert one(real_db_conn, "SELECT COUNT(*) n FROM patreon_entitlement_history WHERE user_id=%s "
               "AND new_status='former'", (user["id"],))["n"] == 0

    api.members["b"] = removed
    # Even if the normalized outputs tie, the same membership must win.
    tied = tuple(replace(item, priority=20, plan_code="extra", tier_code="gold") for item in cfg.campaign_tier_maps)
    for order in (tied, tuple(reversed(tied))):
        worker.config = replace(cfg, campaign_tier_maps=order)
        catalog.ensure_patreon_catalog(worker.config, force=True)
        await observe()
        winner("gold", "b")
    api.members.clear()
    await observe()
    assert state()["entitlement_status"] == "former"
    assert db.get_entitlement_by_user_hash(user["user_hash"])["link_status"] == "linked"
    assert one(real_db_conn, "SELECT COUNT(*) n FROM patreon_member_snapshots s JOIN patreon_memberships m "
               "ON m.id=s.membership_id WHERE m.user_id=%s AND s.patron_status_normalized='former_patron'",
               (user["id"],))["n"] == 2
    api.members["a"] = good
    await observe()
    winner("gold", "a")
    db.unlink_patreon_account(user_id=user["id"], unlinked_by=user["id"], reason="test", history_id=None)
    assert db.list_active_patreon_memberships(user_id=user["id"]) == []


@pytest.mark.asyncio
async def test_redis_budget_shared_across_replicas_and_rotations():
    family = secrets.token_hex(16)
    policy = {"PATREON_API_ACCESS_TOKEN_RATE_LIMIT": "2"}
    first, second = [CreatorBudget(family, env=policy) for _ in range(2)]
    first.reserve()
    second.reserve()
    with pytest.raises(BudgetUnavailable) as rejected:
        first.reserve()
    assert 1 <= rejected.value.retry_after_seconds <= 60
    other = CreatorBudget(secrets.token_hex(16), env=policy)
    other.reserve()
    other.failed(429, 35)
    with pytest.raises(BudgetUnavailable) as limited:
        other.reserve()
    assert 33 <= limited.value.retry_after_seconds <= 35
    guarded = CreatorBudget(secrets.token_hex(16))
    guarded.failed(401, None)
    with pytest.raises(BudgetUnavailable):
        guarded.reserve()
    stamp = guarded.begin_refresh(5)
    with pytest.raises(BudgetUnavailable):
        guarded.begin_refresh(5)
    guarded.finish_refresh(stamp, persisted=True)
    guarded.reserve()
    with pytest.raises(BudgetUnavailable):
        guarded.reserve(refresh=True)
    session = FakeAiohttpSession([FakeAiohttpResponse(status=429)])
    api = PatreonClient(access_token="fake", session=session, budget=guarded)
    for _ in range(2):
        with pytest.raises(PatreonRateLimitError):
            await api.list_campaign_members("a")
    assert len(session.calls) == 1


def queue(key, *, limit=3):
    return db.enqueue_patreon_sync_job(
        job_id=f"psj-{secrets.token_hex(12)}", job_type="full_campaign", campaign_id=None,
        member_id_hash=None, user_id=None, dedupe_key_hash=key, priority=-100, not_before=None,
        source="manual", max_attempts=limit,
    )["job_id"]


def test_exhausted_jobs_cannot_be_claimed_or_renewed(real_db_conn):
    from scripts.migrations.patreon_link_upgrade import maintenance_lock

    jobs = []
    for status, attempts in (("retry", 269), ("pending", 8), ("running", 8)):
        job = queue(secrets.token_bytes(32), limit=8)
        jobs.append(job)
        change(real_db_conn, """UPDATE patreon_sync_jobs SET status=%s, attempts=%s, claimed_by='old',
               claim_version=1, lease_until=UTC_TIMESTAMP() WHERE id=%s""", (status, attempts, job))
    live = queue(secrets.token_bytes(32))
    health = SystemMetrics.get_patreon_sync_queue_metrics()
    assert health["status"] == "degraded" and health["expired_leases"] >= 1 and health["exhausted_jobs"] >= 2
    assert health["ready_jobs"] >= 1 and health["oldest_ready_age_seconds"] >= 0
    [claimed] = db.claim_patreon_sync_jobs(worker_id="worker", limit=1, lease_seconds=60)
    assert claimed["id"] == live and claimed["attempts"] == claimed["claim_version"] == 1
    # The maintenance connection is closed by the fixture, releasing its named lock.
    with real_db_conn.cursor() as cur, pytest.raises(RuntimeError, match="Drain active Patreon leases"):
        maintenance_lock(cur)
    for job in jobs:
        assert one(real_db_conn, "SELECT status FROM patreon_sync_jobs WHERE id=%s", (job,))["status"] == "failed"
        assert not db.renew_patreon_sync_job(job_id=job, worker_id="old", claim_version=1, lease_seconds=60)
    old = {"job_id": live, "worker_id": "worker", "claim_version": 1}
    assert db.renew_patreon_sync_job(**old, lease_seconds=20)
    change(real_db_conn, "UPDATE patreon_sync_jobs SET lease_until=UTC_TIMESTAMP() WHERE id=%s", (live,))
    assert not db.renew_patreon_sync_job(**old, lease_seconds=60)
    [second] = db.claim_patreon_sync_jobs(worker_id="worker", limit=1, lease_seconds=50)
    assert second["id"] == live and second["claim_version"] == second["attempts"] == 2
    assert not db.renew_patreon_sync_job(**old, lease_seconds=60)
    assert db.complete_patreon_sync_job(
        **old, status="completed", retry_after_seconds=None, last_error_redacted=None,
    )["job_status"] == "discarded"
    assert db.complete_patreon_sync_job(
        job_id=live, worker_id="worker", claim_version=2, status="completed",
        retry_after_seconds=None, last_error_redacted=None,
    )["job_status"] == "completed"


def test_manual_enqueue_does_not_shorten_provider_cooldown_or_reset_attempts(real_db_conn):
    key = secrets.token_bytes(32)
    job = queue(key, limit=2)
    [first] = db.claim_patreon_sync_jobs(worker_id="A", limit=1, lease_seconds=60)
    assert first["id"] == job
    assert db.complete_patreon_sync_job(
        worker_id="A", job_id=job, claim_version=1, status="retry", retry_after_seconds=7200,
        last_error_redacted="provider_rate_limited",
    )["job_status"] == "retry"
    assert queue(key, limit=8) == job
    row = one(real_db_conn, """SELECT attempts, max_attempts,
              TIMESTAMPDIFF(SECOND, UTC_TIMESTAMP(), not_before) AS remaining FROM patreon_sync_jobs WHERE id=%s""", (job,))
    assert (row["attempts"], row["max_attempts"]) == (1, 2) and row["remaining"] >= 7100
    change(real_db_conn, "UPDATE patreon_sync_jobs SET not_before=UTC_TIMESTAMP() WHERE id=%s", (job,))
    [second] = db.claim_patreon_sync_jobs(worker_id="B", limit=1, lease_seconds=60)
    assert second["id"] == job
    assert db.complete_patreon_sync_job(
        worker_id="B", job_id=job, claim_version=2, status="retry", retry_after_seconds=5,
        last_error_redacted="provider_failure",
    )["job_status"] == "failed"


def test_keyset_visits_more_than_5000_members_without_committing_fixtures():
    from contextlib import nullcontext
    from tests.integration.test_patreon_real_db import _tuple_connection
    prefix = "cap-" + secrets.token_hex(5)
    with _tuple_connection() as conn, conn.cursor() as cur:
        try:
            rows = [(f"{prefix}-{n:04d}", f"{prefix}-{n:04d}", f"{prefix}-{n:04d}") for n in range(5001)]
            cur.executemany("INSERT INTO users(id,user_hash,username,password_hash,user_type,is_active) "
                            "VALUES(%s,%s,%s,'fixture','consumer',1)", rows)
            cur.execute("""INSERT INTO user_external_accounts(id,user_id,provider,provider_sub_hash,provider_sub_fingerprint)
                           SELECT CONCAT('e-',id),id,'patreon',UNHEX(SHA2(id,256)),LEFT(SHA2(id,256),12)
                           FROM users WHERE id LIKE %s""", (prefix+"-%",))
            cur.execute("""INSERT INTO patreon_campaigns(id,campaign_id_hash,campaign_id_fingerprint,status,enabled)
                           VALUES(%s,UNHEX(SHA2(%s,256)),LEFT(SHA2(%s,256),12),'enabled',1)""", (prefix, prefix, prefix))
            cur.execute("""INSERT INTO patreon_memberships(id,user_id,external_account_id,campaign_id,member_id_hash,
                           member_id_fingerprint,patreon_user_id_hash,patreon_user_id_fingerprint,status)
                           SELECT CONCAT('m-',id),user_id,id,%s,provider_sub_hash,provider_sub_fingerprint,
                           provider_sub_hash,provider_sub_fingerprint,'active' FROM user_external_accounts
                           WHERE user_id LIKE %s""", (prefix, prefix+"-%"))
            with patch.object(db, "get_connection", lambda: nullcontext(conn)):
                members = db.list_active_patreon_memberships(campaign_id=prefix)
                targets = db.get_patreon_scan_targets()
            assert len(members) == len({r["membership_id"] for r in members}) == 5001
            assert {row["user_id"] for row in targets if row["user_id"].startswith(prefix)} == {r[0] for r in rows}
        finally:
            conn.rollback()


@pytest.mark.asyncio
async def test_due_sweep_progresses_with_manual_backlog_and_invalid_pages_do_not_reset_success(owner, real_db_conn):
    cfg, user, _ = owner
    api = Provider()
    worker = PatreonSyncWorker(config=cfg, client=api)
    with patch.object(SystemMetrics, "record_patreon_worker_heartbeat", return_value=True):
        run = await worker.run_once(limit=1)
    assert run.results[0].job_type == "full_campaign" and run.results[0].status == "completed"
    before = progress.read(redis_client, cfg)
    assert before["status"] == "healthy" and before["complete_campaigns"] == 2
    reversed_cfg = replace(cfg, campaign_tier_maps=tuple(reversed(cfg.campaign_tier_maps)))
    assert progress.read(redis_client, reversed_cfg)["last_complete_at"] == before["last_complete_at"]
    changed = replace(cfg, campaign_tier_maps=tuple(replace(t, priority=0) for t in cfg.campaign_tier_maps))
    assert progress.read(redis_client, changed)["last_complete_at"] is None
    with patch("src.Util.system_metrics.load_patreon_config", return_value=cfg):
        health = SystemMetrics.get_patreon_metrics()
    assert health["reconciliation"]["last_complete_at"] == before["last_complete_at"]
    assert health["metrics"]["patreon_last_complete_age_seconds"] is not None
    assert one(real_db_conn, "SELECT COUNT(*) n FROM patreon_sync_jobs WHERE user_id=%s AND status='pending'",
               (user["id"],))["n"] == 1
    api.members["b"] = {"type": "member"}
    result = await worker.run_full_campaign_sweep()
    assert result[0].status == "retry"
    after = progress.read(redis_client, cfg)
    assert after["last_complete_at"] == before["last_complete_at"] and after["today_utc"]["incomplete_reads"] == 1
    assert after["complete_pages"] == 2 and after["last_pages"] == 1
    assert db.get_entitlement_by_user_hash(user["user_hash"])["tier_code"] == "gold"
    db.unlink_patreon_account(user_id=user["id"], unlinked_by=user["id"], reason="test", history_id=None)


def test_repair_previews_exact_changes_preserves_history_and_never_replaces_spent_attempts(owner, real_db_conn):
    from scripts.migrations import patreon_repair
    from tests.integration.test_patreon_real_db import _create_proof

    cfg, user, info = owner
    uid = user["id"]
    account = info["external_account_id"]
    # Unlike the operator in the upgrade rehearsal, the application account
    # cannot inspect the definer's source. Exercise every data query and lock.
    def repair(apply=False):
        with patch.object(patreon_repair.upgrade, "verify", autospec=True):
            return patreon_repair.repair(real_db_conn, apply=apply, max_attempts=3)

    def jobs():
        return one(real_db_conn, "SELECT COUNT(*) AS n FROM patreon_sync_jobs WHERE user_id=%s", (uid,))["n"]

    change(real_db_conn, "DELETE FROM patreon_entitlements_current WHERE user_id=%s", (uid,))
    change(real_db_conn, """UPDATE patreon_sync_jobs SET expected_external_account_id=NULL,
           status='retry', attempts=269 WHERE id=%s""", (info["recovery_job_id"],))
    before = repair()
    assert before["before"] == before["after"]
    assert before["actions"]["jobs_cancelled"] == before["actions"]["pending_rebuilt"] == 1
    assert before["actions"]["recovery_queued"] == 1
    assert jobs() == 1
    assert SystemMetrics.get_patreon_snapshot_metrics()["linked_without_projection_count"] >= 1
    applied = repair(True)
    assert applied["actions"] == before["actions"] and jobs() == 2
    assert applied["after"]["account_without_projection"] == applied["after"]["obsolete_jobs"] == 0
    current = db.get_entitlement_by_user_hash(user["user_hash"])
    assert current["link_status"] == "linked" and current["entitlement_status"] == "pending"
    change(real_db_conn, "UPDATE patreon_sync_jobs SET attempts=max_attempts WHERE user_id=%s AND status='pending'",
           (uid,))
    assert repair()["actions"] == {"exhausted_closed": 1}
    assert repair(True)["actions"] == {"exhausted_closed": 1}
    assert repair(True)["actions"] == {} and jobs() == 2
    lookup = _create_proof(uid, catalog.campaign_db_id("a", cfg), secrets.token_bytes(32))
    db.unlink_patreon_account(user_id=uid, unlinked_by=uid, reason="test", history_id=None)
    change(real_db_conn, "UPDATE patreon_link_proofs SET status='pending' WHERE lookup_id=%s", (lookup,))
    change(real_db_conn, """UPDATE patreon_entitlements_current SET link_status='linked', entitlement_status='active',
           plan_code='extra', tier_code='gold', next_renewal_at=UTC_TIMESTAMP() WHERE user_id=%s""", (uid,))
    assert SystemMetrics.get_patreon_snapshot_metrics()["divergent_count"] >= 1
    expected = {"proofs_revoked": 1, "orphan_levels_closed": 1}
    assert repair()["actions"] == repair(True)["actions"] == expected
    assert repair(True)["actions"] == {}
    current = db.get_entitlement_by_user_hash(user["user_hash"])
    assert current["link_status"] == "unlinked" and not current["tier_code"] and not current["next_renewal_at"]
    assert one(real_db_conn, "SELECT COUNT(*) n FROM patreon_entitlement_history WHERE user_id=%s AND "
               "external_account_id=%s AND reason='projection_repair'", (uid, account))["n"] == 2


@pytest.mark.asyncio
async def test_no_freshness_credit_for_lost_completion_even_when_provider_was_read(real_db_conn):
    cfg = config()
    worker = PatreonSyncWorker(config=cfg, client=Provider())
    job = queue(secrets.token_bytes(32))
    # Simulate a worker losing its claim after the last provider page.
    with patch.object(db, "complete_patreon_sync_job", return_value={"job_status": "discarded"}):
        [result] = await worker.process_queued_jobs(limit=1)
    assert result.status == "discarded" and result.job_id == job
    now = progress.read(redis_client, cfg)
    assert not now["last_complete_at"] and now["today_utc"]["lost_claims"] == 1
    change(real_db_conn, "UPDATE patreon_sync_jobs SET lease_until=UTC_TIMESTAMP() WHERE id=%s", (job,))
    [recovered] = await worker.process_queued_jobs(limit=1)
    assert recovered.status == "completed"
    assert progress.read(redis_client, cfg)["status"] == "healthy"


@pytest.mark.asyncio
async def test_webhook_burst_is_one_scan_and_older_event_cannot_restore_paid_access(real_db_conn, request):
    import copy
    from tests.integration.test_patreon_real_db import _record
    factory = RealDBFactory(real_db_conn)
    request.addfinalizer(factory.cleanup)
    cfg = config()
    catalog.ensure_patreon_catalog(cfg, force=True)
    rows = []
    users = []
    inactive = factory.create_user()
    retired_subject = secrets.token_bytes(32)
    retired = _link(inactive["id"], catalog.campaign_db_id("a", cfg), retired_subject, secrets.token_bytes(32))
    change(real_db_conn, "UPDATE patreon_sync_jobs SET status='completed' WHERE id=%s", (retired["recovery_job_id"],))
    assert _record(secrets.token_bytes(32), subject=retired_subject)["reason"] == "member_queued"
    change(real_db_conn, "UPDATE users SET is_active=FALSE WHERE id=%s", (inactive["id"],))
    for index in range(4):
        subject = f"subject-{index}"
        user = factory.create_user()
        users.append(user)
        item = copy.deepcopy(Provider().members["a"])
        item["id"] = f"member-{index}"
        item["relationships"]["user"]["data"]["id"] = subject
        digest = hash_patreon_identifier(raw_id=subject, kind="user", pepper=cfg.provider_sub_pepper)
        info = _link(user["id"], catalog.campaign_db_id("a", cfg), digest,
                     hash_patreon_identifier(raw_id=item["id"], kind="member", pepper=cfg.id_hmac_secret))
        change(real_db_conn, "UPDATE patreon_sync_jobs SET status='completed' WHERE id=%s", (info["recovery_job_id"],))
        receipt = _record(secrets.token_bytes(32), subject=digest)
        assert receipt["delivery_status"] == "processed"
        assert one(real_db_conn, "SELECT COUNT(*) n FROM patreon_sync_jobs WHERE user_id=%s "
                   "AND status='pending' AND source='webhook'", (user["id"],))["n"] == 1
        assert receipt["reason"] == ("member_queued" if index == 0 else "webhook_batch")
        rows.append(item)
    change(real_db_conn, "UPDATE patreon_sync_jobs SET status='cancelled' WHERE user_id=%s AND status='pending'",
           (inactive["id"],))

    class Feed:
        calls = []

        async def list_campaign_members(self, campaign, **kwargs):
            self.calls.append(campaign)
            return {"data": rows if campaign == "a" else []}

    worker = PatreonSyncWorker(config=cfg, client=Feed())
    [result] = await worker.process_queued_jobs()
    assert result.job_type == "full_campaign" and result.status == "completed"
    assert Feed.calls == ["a", "b"]
    for user in users:
        assert db.get_entitlement_by_user_hash(user["user_hash"])["tier_code"] == "silver"
    rows.clear()
    await worker.run_full_campaign_sweep()
    # A late update should only trigger re-observation of the current feed.
    _record(secrets.token_bytes(32), subject=digest)
    await worker.process_queued_jobs()
    for user in users:
        value = db.get_entitlement_by_user_hash(user["user_hash"])
        assert value["entitlement_status"] == "former" and value["tier_code"] is None
        db.unlink_patreon_account(user_id=user["id"], unlinked_by=user["id"], reason="test", history_id=None)
    db.unlink_patreon_account(user_id=inactive["id"], unlinked_by=None, reason="test", history_id=None)


@pytest.mark.asyncio
async def test_claimed_sweep_uses_real_attempt_for_backoff_then_stops(real_db_conn):
    cfg = replace(config(), sync_backoff_seconds=(6, 19), api_retry_jitter_seconds=0)

    class Unavailable:
        async def list_campaign_members(self, *args, **kwargs):
            raise PatreonAPIError(status_code=503)

    worker = PatreonSyncWorker(config=cfg, client=Unavailable())
    job = queue(secrets.token_bytes(32), limit=3)
    for i, expected in enumerate((6, 19, None), start=1):
        change(real_db_conn, "UPDATE patreon_sync_jobs SET not_before=UTC_TIMESTAMP() WHERE id=%s", (job,))
        [result] = await worker.process_queued_jobs(limit=1)
        assert result.retry_after_seconds == expected
        stored = one(real_db_conn, "SELECT attempts,status FROM patreon_sync_jobs WHERE id=%s", (job,))
        assert stored["attempts"] == i
        assert result.status == stored["status"] == ("retry" if i < 3 else "failed")
    assert not await worker.process_queued_jobs(limit=1)
