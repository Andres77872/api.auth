"""Patreon link, snapshot, queue, ledger and retention procedures against real MySQL.

The route/worker suites replace ``db_patreon`` with fakes, so they cannot see what the
stored procedures and triggers actually do. These tests run the real procedures and
pin the behaviours that broke silently before: proof replay, relinking after unlink,
re-syncing an unchanged member, re-created members, multi-campaign entitlements,
queue dedupe ids, failed-delivery redelivery, absent-member downgrades and retention.

Needs the disposable MySQL from ``docker-compose.test.yml``; skipped otherwise.
"""

from __future__ import annotations

import hashlib
import secrets
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from threading import Barrier
from unittest.mock import patch

import pymysql
import pytest

from src.Util.db import db_patreon
from src.Util.error_handler import DatabaseError
from src.Util.patreon import catalog as patreon_catalog
from src.Util.patreon import sync as patreon_sync
from src.Util.system_metrics import SystemMetrics
from tests.integration.conftest import _REAL_DB_CONFIG


pytestmark = pytest.mark.real_db


def _tuple_connection():
    cfg = {**_REAL_DB_CONFIG}
    cfg.pop("cursorclass", None)
    return pymysql.connect(**cfg)


@contextmanager
def _real_db():
    with patch("src.Util.db.db_patreon.get_connection", _tuple_connection), \
         patch("src.Util.system_metrics.get_connection", _tuple_connection):
        yield


def _digest() -> bytes:
    return secrets.token_bytes(32)


def _fp(digest: bytes) -> str:
    return digest.hex()[:12]


def _utc(**delta) -> datetime:
    return (datetime.now(timezone.utc) + timedelta(**delta)).replace(microsecond=0, tzinfo=None)


@pytest.fixture
def create_consumer(real_factory, real_db_conn):
    owners = []

    def create():
        user = real_factory.create_user(user_type="consumer")
        owners.append(user["id"])
        return user

    yield create

    # Close only this test's links before the factory deactivates their owners.
    # Otherwise a simulated worker lease can block the next maintenance check.
    real_db_conn.rollback()
    with _real_db():
        for uid in owners:
            if _count(real_db_conn, "SELECT COUNT(*) FROM user_external_accounts "
                      "WHERE user_id=%s AND provider='patreon' AND status='linked'", (uid,)):
                db_patreon.unlink_patreon_account(user_id=uid, unlinked_by=uid, reason="test", history_id=None)


@pytest.fixture
def consumer(create_consumer):
    return create_consumer()


@pytest.fixture
def campaign():
    digest = _digest()
    campaign_db_id = f"pcamp-{_fp(digest)}"
    with _real_db():
        db_patreon.upsert_patreon_catalog_campaign(
            campaign_db_id=campaign_db_id,
            campaign_id_hash=digest,
            campaign_id_fingerprint=_fp(digest),
            display_name="Real DB campaign",
            enabled=True,
        )
        tier_hash = _digest()
        db_patreon.upsert_patreon_catalog_tier(
            tier_map_id=f"ptm-{_fp(tier_hash)}", campaign_db_id=campaign_db_id,
            tier_id_hash=tier_hash, tier_id_fingerprint=_fp(tier_hash),
            plan_code="pro", tier_code="artisan", tier_name="Artisan", priority=10, active=True,
        )
    return campaign_db_id


def _link(user_id: str, campaign_db_id: str, provider_hash: bytes, member_hash: bytes):
    secret = _digest()
    lookup = _create_proof(user_id, campaign_db_id, secret, provider_hash=provider_hash, member_hash=member_hash)
    linked = _confirm(user_id, lookup, secret)
    assert linked["consume_status"] == "consumed"
    return linked


def _add_membership(uid, linked, campaign, provider_hash, member_hash, *, suggested_id=None):
    return _snapshot(
        uid, linked["external_account_id"], suggested_id or f"pmem-{_fp(member_hash)}",
        observation={
            "campaign_id": campaign, "member_id_hash": member_hash, "member_id_fingerprint": _fp(member_hash),
            "patreon_user_id_hash": provider_hash, "patreon_user_id_fingerprint": _fp(provider_hash),
            "status": "active",
        },
    )


def _snapshot(
    user_id: str, external_id: str, membership_id: str, *, status="active", plan="pro", tier="artisan",
    payload_hash=None, reason="snapshot_upsert", observed_at=None, observation=None, version=None,
    job_id=None, claim_version=None,
):
    versions = db_patreon.get_patreon_link_versions(user_id=user_id)
    return db_patreon.upsert_patreon_entitlement_snapshot(
        expected_version=versions.get(external_id, 0) if version is None else version,
        observation=observation,
        job_id=job_id,
        claim_version=claim_version,
        snapshot_id=f"psnap-{secrets.token_hex(8)}",
        history_id=None,
        current_id=None,
        user_id=user_id,
        external_account_id=external_id,
        membership_id=membership_id,
        observed_at=observed_at or _utc(),
        sync_source="api_pull",
        patron_status_normalized="active_patron" if status == "active" else "former_patron",
        tier_hashes_json=[],
        last_charge_status_normalized=None,
        next_charge_at=None,
        payload_hash=payload_hash if payload_hash is not None else _digest(),
        is_complete=True,
        requires_resync=False,
        entitlement_status=status,
        link_status="linked",
        plan_code=plan,
        tier_code=tier if plan != "free" else None,
        tier_name=None,
        next_renewal_at=None,
        grace_period_until=None,
        stale_after=_utc(hours=24),
        reason=reason,
        safe_metadata={"source": "real_db_test"},
    )


def _count(real_db_conn, sql: str, params: tuple) -> int:
    with real_db_conn.cursor() as cursor:
        cursor.execute(sql, params)
        row = cursor.fetchone()
    real_db_conn.commit()
    return int(next(iter(row.values())))


def _effective(consumer, status):
    row = db_patreon.get_entitlement_by_user_hash(consumer["user_hash"])
    assert row["entitlement_status"] == status
    rows, total = db_patreon.list_patreon_entitlements_admin(
        status=status, plan_code=row["plan_code"], link_status=row["link_status"],
        search=consumer["user_hash"], limit=1, offset=0,
    )
    assert total == len(rows) == 1
    for key in ("link_status", "entitlement_status", "tier_code", "plan_code", "next_renewal_at"):
        assert rows[0][key] == row[key]
    return row


def test_missing_projection_still_shows_the_link_and_never_the_old_tier(consumer, campaign, real_db_conn):
    uid = consumer["id"]
    with _real_db():
        baseline = SystemMetrics.get_patreon_snapshot_metrics()
        linked = _link(uid, campaign, _digest(), _digest())
        _snapshot(uid, linked["external_account_id"], linked["membership_id"])
        assert SystemMetrics.get_patreon_snapshot_metrics()["active_paid_count"] == baseline["active_paid_count"] + 1
        with real_db_conn.cursor() as cur:
            cur.execute("DELETE FROM patreon_entitlements_current WHERE user_id=%s", (uid,))
        real_db_conn.commit()
        assert _count(real_db_conn, "SELECT COUNT(*) FROM user_external_accounts "
                      "WHERE user_id=%s AND provider='patreon' AND status='linked'", (uid,)) == 1
        row = _effective(consumer, "pending")
        metrics = SystemMetrics.get_patreon_snapshot_metrics()
        for key in ("linked_count", "pending_count", "linked_without_projection_count"):
            assert metrics[key] == baseline[key] + 1
        assert metrics["status"] == "degraded" and metrics["active_paid_count"] == baseline["active_paid_count"]
        _snapshot(uid, linked["external_account_id"], linked["membership_id"])
        assert _effective(consumer, "active")["tier_code"] == "artisan"
        restored = SystemMetrics.get_patreon_snapshot_metrics()
        assert restored["linked_without_projection_count"] == baseline["linked_without_projection_count"]
    assert (row["link_status"], row["plan_code"], row["tier_code"]) == ("linked", "free", None)


def test_late_snapshot_cannot_restore_an_unlinked_account(consumer, campaign, real_db_conn):
    uid = consumer["id"]
    with _real_db():
        link = _link(uid, campaign, _digest(), _digest())
        _snapshot(uid, link["external_account_id"], link["membership_id"])
        db_patreon.unlink_patreon_account(user_id=uid, unlinked_by=uid, reason="user_requested", history_id=None)
        assert _count(real_db_conn, "SELECT COUNT(*) FROM user_external_accounts "
                      "WHERE user_id=%s AND provider='patreon' AND status='linked'", (uid,)) == 0
        late = _snapshot(uid, link["external_account_id"], link["membership_id"])
        assert not late["current_updated"]
        row = _effective(consumer, "free")
    assert row["link_status"] == "unlinked" and row["tier_code"] is None
    assert _count(real_db_conn, "SELECT COUNT(*) FROM patreon_entitlements_current "
                  "WHERE user_id=%s AND link_status='linked'", (uid,)) == 0
    assert _count(real_db_conn, "SELECT COUNT(*) FROM patreon_member_snapshots "
                  "WHERE membership_id=%s", (link["membership_id"],)) == 1


def test_stale_is_effective_before_filter_count_and_pagination(consumer, campaign, real_db_conn):
    uid = consumer["id"]
    with _real_db():
        baseline = SystemMetrics.get_patreon_snapshot_metrics()
        link = _link(uid, campaign, _digest(), _digest())
        _snapshot(uid, link["external_account_id"], link["membership_id"], observed_at=_utc(hours=-24))
        with real_db_conn.cursor() as cur:
            cur.execute("UPDATE patreon_entitlements_current SET stale_after=UTC_TIMESTAMP() WHERE user_id=%s", (uid,))
        real_db_conn.commit()
        row = _effective(consumer, "stale")
        metrics = SystemMetrics.get_patreon_snapshot_metrics()
        assert metrics["stale_snapshot_count"] == baseline["stale_snapshot_count"] + 1
        assert metrics["active_paid_count"] == baseline["active_paid_count"]
        assert row["tier_code"] == "artisan"
        assert db_patreon.list_patreon_entitlements_admin(
            status="active", plan_code=None, link_status=None, search=consumer["user_hash"], limit=1, offset=0,
        ) == ([], 0)


def test_global_unlink_closes_all_memberships_and_pending_proofs(consumer, campaign, real_db_conn):
    uid, provider, token = consumer["id"], _digest(), _digest()
    other_campaign = f"pcamp-{_fp(_digest())}"
    with _real_db():
        digest = _digest()
        db_patreon.upsert_patreon_catalog_campaign(
            campaign_db_id=other_campaign, campaign_id_hash=digest, campaign_id_fingerprint=_fp(digest),
            display_name="Second", enabled=True,
        )
        first = _link(uid, campaign, provider, _digest())
        _snapshot(uid, first["external_account_id"], first["membership_id"])
        _add_membership(uid, first, other_campaign, provider, _digest())
        _create_proof(uid, campaign, token)
        _create_proof(uid, other_campaign, token)
        with real_db_conn.cursor() as cur:
            cur.execute("UPDATE patreon_entitlements_current SET next_renewal_at=NOW(), "
                        "grace_period_until=NOW() WHERE user_id=%s", (uid,))
        real_db_conn.commit()
        db_patreon.unlink_patreon_account(user_id=uid, unlinked_by=uid, reason="user_requested", history_id=None)
        row = _effective(consumer, "free")
    assert row["next_renewal_at"] is row["grace_period_until"] is None
    assert _count(real_db_conn, "SELECT COUNT(*) FROM patreon_memberships "
                  "WHERE user_id=%s AND status='unlinked'", (uid,)) == 2
    assert _count(real_db_conn, "SELECT COUNT(*) FROM patreon_link_proofs "
                  "WHERE user_id=%s AND status='revoked'", (uid,)) == 2


# ---------------------------------------------------------------------------
# Proof lifecycle
# ---------------------------------------------------------------------------


def _create_proof(user_id: str, campaign_db_id: str, token_hash: bytes, *, provider_hash=None, member_hash=None) -> str:
    from src.Util.email.config import load_email_config
    from src.Util.email.security import hash_email
    lookup_id = secrets.token_hex(8)
    provider_hash = provider_hash or _digest()
    member_hash = member_hash or _digest()
    db_patreon.create_patreon_proof(
        proof_id=f"plp-{secrets.token_hex(8)}",
        user_id=user_id,
        campaign_id=campaign_db_id,
        patreon_user_id_hash=provider_hash,
        patreon_user_id_fingerprint=_fp(provider_hash),
        member_id_hash=member_hash,
        member_id_fingerprint=_fp(member_hash),
        proof_email_hash=_digest(),
        proof_email_masked="p***@example.test",
        lookup_id=lookup_id,
        token_hash=token_hash,
        token_fingerprint="c" * 12,
        proof_ttl_seconds=900,
        email_message_id=f"em-{secrets.token_hex(8)}",
        recipient_email="patron@example.test",
        delivery_hash=hash_email("patron@example.test", pepper=load_email_config().hash_pepper_bytes),
        provider="fake",
        provider_idempotency_key=f"patreon-link-proof-{lookup_id}",
        render_payload_ciphertext=b"ciphertext",
        created_ip_hash=None,
        created_user_agent_hash=None,
        metadata={"source": "real_db_test"},
    )
    with _tuple_connection() as con, con.cursor() as cursor:
        cursor.execute("SELECT p.proof_email_hash,m.recipient_hash FROM patreon_link_proofs p "
                       "JOIN email_messages m ON m.id=p.email_message_id WHERE p.lookup_id=%s", (lookup_id,))
        proof_hash, delivery = cursor.fetchone()
        assert delivery != proof_hash
        assert delivery == hash_email("patron@example.test", pepper=load_email_config().hash_pepper_bytes)
    return lookup_id


def _confirm(uid, lookup, digest):
    return db_patreon.consume_patreon_proof(
        user_id=uid, lookup_id=lookup, token_hash=digest,
        consumed_ip_hash=None, consumed_user_agent_hash=None,
    )


def test_confirmation_rolls_back_and_same_proof_can_recover(consumer, real_db_conn):
    uid, secret, campaign_hash = consumer["id"], _digest(), _digest()
    missing = f"pcamp-{_fp(campaign_hash)}"
    with _real_db():
        lookup = _create_proof(uid, missing, secret)
        # A missing catalog reference fails the membership insert after consuming
        # the code and inserting the external account. Neither change can survive.
        with pytest.raises(DatabaseError) as error:
            _confirm(uid, lookup, secret)
        assert error.value.details["mysql_error_code"] == 1452
        assert _count(real_db_conn, "SELECT COUNT(*) FROM patreon_link_proofs "
                      "WHERE lookup_id=%s AND status='pending' AND attempts=0", (lookup,)) == 1
        assert _count(real_db_conn, "SELECT COUNT(*) FROM user_external_accounts WHERE user_id=%s", (uid,)) == 0
        db_patreon.upsert_patreon_catalog_campaign(
            campaign_db_id=missing, campaign_id_hash=campaign_hash, campaign_id_fingerprint=_fp(campaign_hash),
            display_name=None, enabled=True,
        )
        saved = _confirm(uid, lookup, secret)
        assert saved["consume_status"] == "consumed"
        assert _confirm(uid, lookup, secret)["consume_status"] == "already_consumed"
        assert _effective(consumer, "pending")["link_status"] == "linked"
        merged = patreon_sync.enqueue_member_resync(user_id=uid, source="manual")
        assert merged.correlation_id == saved["recovery_job_id"]
        assert _count(real_db_conn, "SELECT COUNT(*) FROM patreon_sync_jobs WHERE "
                      "user_id=%s AND status='pending' AND expected_external_account_id=%s",
                      (uid, saved["external_account_id"])) == 1


def test_concurrent_confirmations_have_one_winner_and_one_recovery(consumer, campaign, create_consumer, real_db_conn):
    owners = [consumer["id"], create_consumer()["id"]]
    subject = _digest()
    barrier = Barrier(2)

    def race(proof):
        barrier.wait(timeout=10)
        return _confirm(*proof)["consume_status"]

    with _real_db():
        proofs = []
        for owner in owners:
            secret = _digest()
            proofs.append((owner, _create_proof(owner, campaign, secret, provider_hash=subject), secret))
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(race, proofs))
    assert sorted(results) == ["conflict", "consumed"]
    assert _count(real_db_conn, "SELECT COUNT(*) FROM user_external_accounts "
                  "WHERE active_provider_sub_hash=%s", (subject,)) == 1
    assert _count(real_db_conn, "SELECT COUNT(*) FROM patreon_sync_jobs "
                  "WHERE user_id IN (%s,%s) AND status='pending'", tuple(owners)) == 1


def test_pending_proof_replacement_expiry_and_attempts_are_durable(consumer, campaign, real_db_conn):
    uid, secret = consumer["id"], _digest()
    with _real_db():
        replaced = _create_proof(uid, campaign, _digest())
        lookup = _create_proof(uid, campaign, secret)
        assert _confirm(uid, replaced, secret)["consume_status"] == "revoked"
        for _ in range(8):
            assert _confirm(uid, lookup, _digest())["consume_status"] == "invalid"
        assert _confirm(uid, lookup, secret)["consume_status"] == "blocked"
        expired = _create_proof(uid, campaign, secret)
        with real_db_conn.cursor() as cur:
            cur.execute("UPDATE patreon_link_proofs SET expires_at=UTC_TIMESTAMP(), "
                        "purge_after_at=UTC_TIMESTAMP()+INTERVAL 1 HOUR WHERE lookup_id=%s", (expired,))
        real_db_conn.commit()
        assert _confirm(uid, expired, secret)["consume_status"] == "expired"
        assert not db_patreon.get_patreon_link_versions(user_id=uid)


def test_resync_cannot_cross_a_relink_or_overwrite_a_later_observation(consumer, campaign, real_db_conn):
    uid, secret, subject = consumer["id"], _digest(), _digest()
    with _real_db():
        lookup = _create_proof(uid, campaign, secret, provider_hash=subject)
        first = _confirm(uid, lookup, secret)
        [old] = db_patreon.list_active_patreon_memberships(user_id=uid)
        _snapshot(uid, first["external_account_id"], first["membership_id"])
        assert not patreon_sync.persist_absent_membership(old)
        assert _effective(consumer, "active")["tier_code"] == "artisan"
        db_patreon.unlink_patreon_account(user_id=uid, unlinked_by=uid, reason="user_requested", history_id=None)
        lookup = _create_proof(uid, campaign, secret, provider_hash=subject)
        latest = _confirm(uid, lookup, secret)
        assert latest["recovery_job_id"] != first["recovery_job_id"]
        assert latest["external_account_id"] != first["external_account_id"]
        assert not patreon_sync.persist_absent_membership(old)
        assert _effective(consumer, "pending")["tier_code"] is None
        assert _count(real_db_conn, "SELECT COUNT(*) FROM patreon_sync_jobs "
                      "WHERE id=%s AND status='cancelled'", (first["recovery_job_id"],)) == 1
        assert _count(real_db_conn, "SELECT COUNT(*) FROM patreon_sync_jobs "
                      "WHERE id=%s AND status='pending'", (latest["recovery_job_id"],)) == 1


def test_proof_is_single_use_and_a_replay_releases_nothing(consumer, campaign):
    token_hash = _digest()
    with _real_db():
        lookup_id = _create_proof(consumer["id"], campaign, token_hash)
        first = db_patreon.consume_patreon_proof(
            lookup_id=lookup_id, token_hash=token_hash, consumed_ip_hash=None,
            consumed_user_agent_hash=None, user_id=consumer["id"],
        )
        replay = db_patreon.consume_patreon_proof(
            lookup_id=lookup_id, token_hash=token_hash, consumed_ip_hash=None,
            consumed_user_agent_hash=None, user_id=consumer["id"],
        )

    assert first["consume_status"] == "consumed"
    assert first["proof_id"] and first["member_id_hash"]
    assert replay["consume_status"] == "already_consumed"
    assert "proof_id" not in replay and "member_id_hash" not in replay


def test_proof_rejects_wrong_secret_and_other_users(consumer, campaign, create_consumer):
    other = create_consumer()
    token_hash = _digest()
    with _real_db():
        lookup_id = _create_proof(consumer["id"], campaign, token_hash)
        wrong_secret = db_patreon.consume_patreon_proof(
            lookup_id=lookup_id, token_hash=_digest(), consumed_ip_hash=None,
            consumed_user_agent_hash=None, user_id=consumer["id"],
        )
        other_user = db_patreon.consume_patreon_proof(
            lookup_id=lookup_id, token_hash=token_hash, consumed_ip_hash=None,
            consumed_user_agent_hash=None, user_id=other["id"],
        )
    assert wrong_secret["consume_status"] == "invalid"
    assert other_user["consume_status"] == "not_found"


# ---------------------------------------------------------------------------
# Link / unlink / relink and membership resolution
# ---------------------------------------------------------------------------


def test_relink_after_unlink_gets_a_fresh_membership(consumer, campaign):
    provider_hash, member_hash = _digest(), _digest()
    with _real_db():
        first = _link(consumer["id"], campaign, provider_hash, member_hash)
        _snapshot(consumer["id"], first["external_account_id"], first["membership_id"])
        db_patreon.unlink_patreon_account(
            user_id=consumer["id"], unlinked_by=consumer["id"], reason="user_requested", history_id=None
        )
        second = _link(consumer["id"], campaign, provider_hash, member_hash)
        observed = _add_membership(
            consumer["id"], second, campaign, provider_hash, member_hash, suggested_id=first["membership_id"]
        )

    assert second["consume_status"] == "consumed"
    assert second["membership_id"] != first["membership_id"]
    assert observed["membership_id"] == second["membership_id"]
    assert observed["current_updated"] in (1, True)


def test_same_member_cannot_be_linked_to_a_second_user(consumer, campaign, create_consumer):
    other = create_consumer()
    member_hash = _digest()
    with _real_db():
        _link(consumer["id"], campaign, _digest(), member_hash)
        secret = _digest()
        lookup = _create_proof(other["id"], campaign, secret, member_hash=member_hash)
        assert _confirm(other["id"], lookup, secret) == {"consume_status": "conflict"}
        assert db_patreon.get_patreon_link_versions(user_id=other["id"]) == {}


def test_only_a_patreon_proof_can_establish_the_reserved_identity(consumer, real_db_conn):
    uid, subject = consumer["id"], _digest()
    prefix = [f"uea-{_fp(subject)}", uid]
    suffix = [subject, _fp(subject), None, None, True, uid, None]
    with real_db_conn.cursor() as cur:
        for name, args in (
            ("sp_link_external_account", ["patreon"]),
            ("sp_link_external_identity", ["patreon", "patreon", None]),
            ("sp_link_external_identity", ["google", "patreon", None]),
        ):
            with pytest.raises(pymysql.MySQLError, match="requires a verified link proof"):
                cur.callproc(name, prefix + args + suffix)
            real_db_conn.rollback()
    assert _count(real_db_conn, "SELECT COUNT(*) FROM user_external_accounts WHERE user_id=%s", (uid,)) == 0


@pytest.mark.parametrize("procedure", ["sp_unlink_external_account", "sp_patreon_relink_account"])
def test_generic_and_relink_paths_cannot_leave_a_partial_closure(consumer, campaign, real_db_conn, procedure):
    uid = consumer["id"]
    with _real_db():
        old = _link(uid, campaign, _digest(), _digest())
        _snapshot(uid, old["external_account_id"], old["membership_id"])
        token = _digest()
        proof = _create_proof(uid, campaign, token)
        with real_db_conn.cursor() as cur:
            with pytest.raises(pymysql.MySQLError, match="dedicated Patreon unlink"):
                cur.callproc("sp_unlink_external_identity", [uid, "patreon", "patreon", uid, "test"])
            real_db_conn.rollback()
            assert _effective(consumer, "active")["link_status"] == "linked"
            args = [uid, "patreon", uid, "test"] if procedure == "sp_unlink_external_account" else [uid, uid, "test"]
            cur.callproc(procedure, args)
            assert cur.fetchone()["affected_rows"] == 1
        real_db_conn.commit()
        assert _effective(consumer, "free")["link_status"] == "unlinked"
        assert _confirm(uid, proof, token)["consume_status"] == "revoked"
        assert db_patreon.list_active_patreon_memberships(user_id=uid) == []
        assert _count(real_db_conn, "SELECT COUNT(*) FROM patreon_sync_jobs "
                      "WHERE user_id=%s AND status='cancelled'", (uid,)) == 1


def test_discarded_write_cannot_replace_membership_or_history(consumer, campaign, real_db_conn):
    uid, subject, member = consumer["id"], _digest(), _digest()
    with _real_db():
        linked = _link(uid, campaign, subject, member)
        ext, mid = linked["external_account_id"], linked["membership_id"]
        _snapshot(uid, ext, mid)
        changed = _digest()
        observation = {
            "campaign_id": campaign, "member_id_hash": changed, "member_id_fingerprint": _fp(changed),
            "patreon_user_id_hash": subject, "patreon_user_id_fingerprint": _fp(subject), "status": "active",
        }
        stale = _snapshot(uid, ext, mid, observation=observation, version=linked["observation_version"])
        assert stale["discarded"] == "newer_observation"
        # A rejected claim is checked at the end of the transaction, after the
        # membership and history would have changed. All must roll back.
        job = linked["recovery_job_id"]
        with real_db_conn.cursor() as cur:
            cur.execute("UPDATE patreon_sync_jobs SET status='running', claimed_by='B', "
                        "lease_until=NOW()+INTERVAL 5 MINUTE, claim_version=2 WHERE id=%s", (job,))
        real_db_conn.commit()
        lost = _snapshot(uid, ext, mid, observation=observation, job_id=job, claim_version=1)
        assert lost["discarded"] == "lost_claim"
        result = db_patreon.complete_patreon_sync_job(
            job_id=job, status="completed", worker_id="A", claim_version=1,
            retry_after_seconds=None, last_error_redacted=None,
        )
        assert result["job_status"] == "discarded"
        assert _count(real_db_conn, "SELECT COUNT(*) FROM patreon_sync_jobs "
                      "WHERE id=%s AND status='running' AND claimed_by='B'", (job,)) == 1
        assert _count(real_db_conn, "SELECT COUNT(*) FROM patreon_memberships WHERE user_id=%s", (uid,)) == 1
        assert _count(real_db_conn, "SELECT COUNT(*) FROM patreon_entitlement_history WHERE user_id=%s", (uid,)) == 1
        assert _effective(consumer, "active")["tier_code"] == "artisan"


def test_recreated_member_supersedes_the_old_membership(consumer, campaign):
    provider_hash = _digest()
    old_member, new_member = _digest(), _digest()
    with _real_db():
        linked = _link(consumer["id"], campaign, provider_hash, old_member)
        observed = _add_membership(consumer["id"], linked, campaign, provider_hash, new_member)
        active = db_patreon.list_active_patreon_memberships(user_id=consumer["id"])

    assert observed["membership_id"] != linked["membership_id"]
    assert [row["membership_id"] for row in active] == [observed["membership_id"]]


# ---------------------------------------------------------------------------
# Snapshots, history and multi-campaign entitlements
# ---------------------------------------------------------------------------


def test_unchanged_resync_succeeds_without_growing_history(consumer, campaign, real_db_conn):
    payload_hash = _digest()
    with _real_db():
        linked = _link(consumer["id"], campaign, _digest(), _digest())
        first = _snapshot(consumer["id"], linked["external_account_id"], linked["membership_id"], payload_hash=payload_hash)
        second = _snapshot(consumer["id"], linked["external_account_id"], linked["membership_id"], payload_hash=payload_hash)

    assert second["snapshot_id"] == first["snapshot_id"]
    history = _count(real_db_conn, "SELECT COUNT(*) FROM patreon_entitlement_history WHERE user_id=%s", (consumer["id"],))
    snapshots = _count(
        real_db_conn,
        "SELECT COUNT(*) FROM patreon_member_snapshots WHERE membership_id=%s",
        (linked["membership_id"],),
    )
    assert history == 1
    assert snapshots == 1


def test_free_membership_does_not_overwrite_paid_one_from_another_campaign(consumer, campaign):
    other_digest = _digest()
    other_campaign = f"pcamp-{_fp(other_digest)}"
    provider_hash = _digest()
    with _real_db():
        db_patreon.upsert_patreon_catalog_campaign(
            campaign_db_id=other_campaign, campaign_id_hash=other_digest,
            campaign_id_fingerprint=_fp(other_digest), display_name=None, enabled=True,
        )
        paid = _link(consumer["id"], campaign, provider_hash, _digest())
        free = _add_membership(consumer["id"], paid, other_campaign, provider_hash, _digest())
        _snapshot(consumer["id"], paid["external_account_id"], paid["membership_id"])
        kept = _snapshot(
            consumer["id"], paid["external_account_id"], free["membership_id"], status="former", plan="free"
        )
        current_after_free = db_patreon.get_entitlement_by_user_hash(consumer["user_hash"])
        _snapshot(consumer["id"], paid["external_account_id"], paid["membership_id"], status="former", plan="free")
        current_after_cancel = db_patreon.get_entitlement_by_user_hash(consumer["user_hash"])

    assert kept["current_updated"] in (0, False)
    assert current_after_free["plan_code"] == "pro"
    assert current_after_cancel["plan_code"] == "free"
    assert current_after_cancel["entitlement_status"] == "former"


def test_absent_member_is_downgraded_once_and_reuses_its_snapshot(consumer, campaign, real_db_conn):
    member_hash = _digest()
    with _real_db():
        linked = _link(consumer["id"], campaign, _digest(), member_hash)
        _snapshot(consumer["id"], linked["external_account_id"], linked["membership_id"])
        [membership] = db_patreon.list_active_patreon_memberships(member_id_hash=member_hash)
        assert patreon_sync.persist_absent_membership(membership, db_module=db_patreon)
        assert not patreon_sync.persist_absent_membership(membership, db_module=db_patreon)
        [membership] = db_patreon.list_active_patreon_memberships(member_id_hash=member_hash)
        assert patreon_sync.persist_absent_membership(membership, db_module=db_patreon)
        current = db_patreon.get_entitlement_by_user_hash(consumer["user_hash"])

    assert current["entitlement_status"] == "former"
    assert current["plan_code"] == "free"
    assert current["link_status"] == "linked"
    absent_snapshots = _count(
        real_db_conn,
        "SELECT COUNT(*) FROM patreon_member_snapshots WHERE membership_id=%s AND patron_status_normalized='former_patron'",
        (linked["membership_id"],),
    )
    assert absent_snapshots == 1


def test_admin_reads_search_and_history(consumer, campaign):
    with _real_db():
        linked = _link(consumer["id"], campaign, _digest(), _digest())
        _snapshot(consumer["id"], linked["external_account_id"], linked["membership_id"], observed_at=_utc(minutes=-5))
        _snapshot(consumer["id"], linked["external_account_id"], linked["membership_id"], status="former", plan="free")
        rows, total = db_patreon.list_patreon_entitlements_admin(
            status=None, plan_code=None, link_status="linked", search=consumer["username"], limit=10, offset=0
        )
        history = db_patreon.list_patreon_entitlement_history_admin(user_hash=consumer["user_hash"], limit=10)

    assert total == 1 and rows[0]["user_hash"] == consumer["user_hash"]
    assert [item["new_status"] for item in history] == ["former", "active"]
    assert all("hash" not in key or key == "user_hash" for item in history for key in item)


# ---------------------------------------------------------------------------
# Sync-job queue
# ---------------------------------------------------------------------------


def _enqueue(dedupe: bytes):
    return db_patreon.enqueue_patreon_sync_job(
        job_id=f"psj-{secrets.token_hex(8)}",
        job_type="full_campaign",
        campaign_id=None,
        member_id_hash=None,
        user_id=None,
        dedupe_key_hash=dedupe,
        priority=5,
        not_before=None,
        source="manual",
        sanitized_metadata={"source": "real_db_test"},
    )


def test_enqueue_reports_the_active_job_it_merged_into():
    dedupe = _digest()
    with _real_db():
        first = _enqueue(dedupe)
        second = _enqueue(dedupe)
    assert first["job_status"] == "enqueued"
    assert second["job_status"] == "deduplicated"
    assert second["job_id"] == first["job_id"]


def test_request_during_a_running_job_reruns_it(real_db_conn):
    dedupe = _digest()
    with _real_db():
        job_id = _enqueue(dedupe)["job_id"]
    with real_db_conn.cursor() as cursor:
        cursor.execute("UPDATE patreon_sync_jobs SET status='running', attempts=1, claim_version=1, "
                       "claimed_by='worker', lease_until=NOW()+INTERVAL 5 MINUTE WHERE id=%s", (job_id,))
    real_db_conn.commit()
    with _real_db():
        merged = _enqueue(dedupe)
        completed = db_patreon.complete_patreon_sync_job(
            job_id=job_id, worker_id="worker", claim_version=1, status="completed",
            retry_after_seconds=None, last_error_redacted=None,
        )
    assert merged["job_id"] == job_id
    assert completed["job_status"] == "pending"
    with real_db_conn.cursor() as cursor:
        cursor.execute("SELECT status, attempts, sanitized_metadata FROM patreon_sync_jobs WHERE id=%s", (job_id,))
        row = cursor.fetchone()
    real_db_conn.commit()
    assert row["status"] == "pending" and row["attempts"] == 0
    assert "rerun_requested" not in (row["sanitized_metadata"] or "")


# ---------------------------------------------------------------------------
# Webhook ledger
# ---------------------------------------------------------------------------


def _record(delivery_hash: bytes, *, subject=None, member=None, campaign=None):
    return db_patreon.accept_patreon_webhook(
        delivery_id=f"pwhd-{secrets.token_hex(8)}", delivery_hash=delivery_hash,
        event_type="members:pledge:update", member_id_hash=member, campaign_id_hash=campaign,
        raw_body_sha256=hashlib.sha256(b"{}").digest(), provider_sub_hash=subject,
        allowed=True, retention_days=30, max_attempts=4,
    )


@pytest.mark.parametrize("initial", ["received", "processing", "failed"])
def test_unfinished_delivery_is_reprocessed_and_processed_one_is_a_replay(real_db_conn, initial):
    key = _digest()
    with _real_db():
        first = _record(key, subject=_digest())
        assert first["delivery_status"] == "ignored"
        with real_db_conn.cursor() as cur:
            cur.execute("UPDATE patreon_webhook_deliveries SET status=%s WHERE delivery_hash=%s", (initial, key))
        real_db_conn.commit()
        redelivered = _record(key, subject=_digest())
        replay = _record(key, subject=_digest())
    assert redelivered["delivery_id"] == first["delivery_id"]
    assert redelivered["delivery_status"] == "ignored" and replay["delivery_status"] == "replay"


def test_webhook_resolves_member_only_and_serializes_concurrent_duplicates(consumer, campaign, real_db_conn):
    uid, subject, member, key = consumer["id"], _digest(), _digest(), _digest()
    with _real_db():
        link = _link(uid, campaign, subject, member)
        _snapshot(uid, link["external_account_id"], link["membership_id"])
        with real_db_conn.cursor() as cur:
            cur.execute("UPDATE patreon_sync_jobs SET status='completed' WHERE user_id=%s", (uid,))
            cur.execute("SELECT campaign_id_hash FROM patreon_campaigns WHERE id=%s", (campaign,))
            campaign_hash = cur.fetchone()["campaign_id_hash"]
        real_db_conn.commit()
        start = Barrier(2)

        def deliver(_):
            start.wait(timeout=10)
            return _record(key, member=member, campaign=campaign_hash)["delivery_status"]

        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sorted(pool.map(deliver, range(2))) == ["processed", "replay"]
        assert _effective(consumer, "pending")["tier_code"] == "artisan"
    assert _count(real_db_conn, "SELECT COUNT(*) FROM patreon_sync_jobs WHERE user_id=%s "
                  "AND status='pending' AND max_attempts=4 AND expected_external_account_id=%s",
                  (uid, link["external_account_id"])) == 1


def test_failed_webhook_enqueue_rolls_back_ledger_and_pending_state(consumer, campaign, real_db_conn):
    uid, subject, key = consumer["id"], _digest(), _digest()
    with _real_db():
        linked = _link(uid, campaign, subject, _digest())
        _snapshot(uid, linked["external_account_id"], linked["membership_id"])
        with real_db_conn.cursor() as cur:
            # Force a queue constraint failure after the ledger and current updates.
            with pytest.raises(pymysql.MySQLError, match="attempts"):
                cur.callproc("sp_patreon_webhook_accept", [
                    f"pwhd-{_fp(key)}", key, "members:delete", None, None, key, subject, True, 30, 0,
                ])
        real_db_conn.rollback()
        assert _count(real_db_conn, "SELECT COUNT(*) FROM patreon_webhook_deliveries WHERE delivery_hash=%s", (key,)) == 0
        assert _effective(consumer, "active")["tier_code"] == "artisan"
        assert _record(key, subject=subject)["delivery_status"] == "processed"
        assert _record(key, subject=subject)["delivery_status"] == "replay"
        assert _effective(consumer, "pending")["tier_code"] == "artisan"
        assert _count(real_db_conn, "SELECT COUNT(*) FROM patreon_sync_jobs WHERE user_id=%s "
                      "AND status='pending'", (uid,)) == 1


# ---------------------------------------------------------------------------
# Retention and catalog mirror
# ---------------------------------------------------------------------------


def test_retention_purges_old_finished_jobs_only(real_db_conn):
    with _real_db():
        old_done = _enqueue(_digest())["job_id"]
        old_pending = _enqueue(_digest())["job_id"]
    with real_db_conn.cursor() as cursor:
        cursor.execute(
            "UPDATE patreon_sync_jobs SET status='completed', completed_at=DATE_SUB(NOW(), INTERVAL 40 DAY) WHERE id=%s",
            (old_done,),
        )
        cursor.execute(
            "UPDATE patreon_sync_jobs SET created_at=DATE_SUB(NOW(), INTERVAL 40 DAY) WHERE id=%s",
            (old_pending,),
        )
    real_db_conn.commit()
    with _real_db():
        summary = db_patreon.run_patreon_retention_purge(
            proof_retention_after_expiry_hours=24,
            webhook_delivery_retention_days=90,
            raw_payload_retention_days=30,
            sync_job_retention_days=30,
        )
    assert summary["sync_jobs_purged"] >= 1
    assert _count(real_db_conn, "SELECT COUNT(*) FROM patreon_sync_jobs WHERE id=%s", (old_done,)) == 0
    assert _count(real_db_conn, "SELECT COUNT(*) FROM patreon_sync_jobs WHERE id=%s", (old_pending,)) == 1


@dataclass(frozen=True)
class _Entry:
    campaign_id: str
    tier_id: str
    plan_code: str
    tier_code: str
    tier_name: str | None = None
    priority: int = 0
    active: bool = True
    campaign_name: str | None = None


@dataclass
class _CatalogConfig:
    campaign_tier_maps: tuple = ()
    id_hmac_secret: str = field(default_factory=lambda: secrets.token_hex(32))

    @property
    def campaign_ids(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(entry.campaign_id for entry in self.campaign_tier_maps))


def test_catalog_mirror_upserts_and_retires_tiers(real_db_conn):
    campaign_raw = f"camp-{secrets.token_hex(4)}"
    config = _CatalogConfig(
        campaign_tier_maps=(
            _Entry(campaign_raw, "tier-a", "plus", "artisan", "Artisan", 10, campaign_name="Main"),
            _Entry(campaign_raw, "tier-b", "plus", "pro", "Pro", 20),
        )
    )
    patreon_catalog.reset_catalog_cache()
    with _real_db():
        first = patreon_catalog.ensure_patreon_catalog(config, db_module=db_patreon)
        campaign_ref = patreon_catalog.campaign_db_id(campaign_raw, config)
        config.campaign_tier_maps = config.campaign_tier_maps[:1]
        patreon_catalog.ensure_patreon_catalog(config, db_module=db_patreon)
    patreon_catalog.reset_catalog_cache()

    assert first == {"campaigns": 1, "tiers": 2, "skipped": 0}
    assert patreon_catalog.raw_campaign_id_for(campaign_ref, config) == campaign_raw
    active = _count(
        real_db_conn,
        "SELECT COUNT(*) FROM patreon_tier_map WHERE campaign_id=%s AND active=1",
        (campaign_ref,),
    )
    assert active == 1


@pytest.mark.parametrize("proof_state", ["pending", "consumed", "expired", "replaced"])
def test_patreon_dispatch_requires_its_current_independent_proof(consumer, campaign, proof_state, monkeypatch):
    from src.Util.db import db_email
    from tests.integration.test_email_delivery_real_db import claim, begin, execute

    monkeypatch.setattr(db_email, "get_connection", _tuple_connection)
    digest = _digest()
    with _real_db():
        lookup = _create_proof(consumer["id"], campaign, digest)
        proof, = execute("SELECT email_message_id,expires_at FROM patreon_link_proofs WHERE lookup_id=%s", (lookup,))
        mid = proof["email_message_id"]
        execute("UPDATE email_messages SET priority=0 WHERE id=%s", (mid,))
        row = claim()
        assert row["id"] == mid and row["proof_expires_at"] == proof["expires_at"]
        if proof_state == "consumed":
            db_patreon.consume_patreon_proof(
                lookup_id=lookup, token_hash=digest, consumed_ip_hash=None, consumed_user_agent_hash=None,
                user_id=consumer["id"],
            )
        if proof_state == "expired":
            execute("UPDATE patreon_link_proofs SET expires_at=UTC_TIMESTAMP(),purge_after_at=UTC_TIMESTAMP()+INTERVAL 1 HOUR "
                    "WHERE lookup_id=%s", (lookup,))
        if proof_state == "replaced":
            _create_proof(consumer["id"], campaign, _digest())
        outcome = begin(row, lookup, digest)
        assert outcome == "dispatching" if proof_state == "pending" else outcome in ("lost_lease", "cancelled")
        execute("DELETE FROM email_messages WHERE id=%s", (mid,))
