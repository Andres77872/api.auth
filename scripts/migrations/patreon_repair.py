"""Preview and repair existing Patreon data after installing the protected writers.

No identity is created from an entitlement. Stop writers first. The default
mode uses read-only transactions and emits aggregate counts only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import uuid
from collections import Counter
from pathlib import Path

import pymysql

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.migrations import patreon_link_upgrade as upgrade

# Cap each owner walk and job transaction, independently of database size.
BATCH_SIZE = 200
ACTIVE_MEMBER = "('pending','proof_required','active','stale')"
TARGETED = "('user_member','campaign_member','webhook_resync')"


def integrity(cur):
    cur.execute(f"""
      SELECT
        (SELECT COUNT(*) FROM patreon_entitlements_current c
         LEFT JOIN user_external_accounts e ON e.id=c.external_account_id AND e.user_id=c.user_id
           AND e.provider='patreon' AND e.identity_namespace='patreon' AND e.status='linked'
         WHERE c.link_status='linked' AND e.id IS NULL) linked_without_account,
        (SELECT COUNT(*) FROM v_patreon_effective_entitlements WHERE missing_projection=1) account_without_projection,
        (SELECT COUNT(*) FROM patreon_entitlements_current c
         LEFT JOIN v_patreon_effective_entitlements e ON e.user_id=c.user_id
         WHERE c.entitlement_status='active' AND (e.user_id IS NULL OR e.link_status<>'linked'
           OR e.entitlement_status NOT IN ('active','stale'))) invalid_active,
        (SELECT COUNT(*) FROM patreon_memberships m
         LEFT JOIN user_external_accounts e ON e.id=m.external_account_id AND e.user_id=m.user_id
           AND e.provider='patreon' AND e.identity_namespace='patreon' AND e.status='linked'
         WHERE m.status IN {ACTIVE_MEMBER} AND e.id IS NULL) detached_memberships,
        (SELECT COUNT(*) FROM patreon_entitlements_current
         WHERE link_status IN ('unlinked','revoked') AND (tier_code IS NOT NULL OR tier_name IS NOT NULL
           OR next_renewal_at IS NOT NULL OR grace_period_until IS NOT NULL)) closed_with_terms,
        (SELECT COUNT(*) FROM patreon_entitlements_current
         WHERE entitlement_status='active' AND stale_after<=UTC_TIMESTAMP()) past_freshness,
        (SELECT COUNT(*) FROM patreon_link_proofs p WHERE p.status='pending' AND EXISTS (
           SELECT 1 FROM user_external_accounts e WHERE e.user_id=p.user_id AND e.provider='patreon'
             AND e.identity_namespace='patreon' AND e.status IN ('unlinked','revoked')
             AND e.unlinked_at>=p.created_at)) pre_closure_proofs,
        (SELECT COUNT(*) FROM patreon_sync_jobs WHERE attempts>=max_attempts AND
          (status IN ('pending','retry') OR (status='running' AND
           (lease_until IS NULL OR lease_until<=UTC_TIMESTAMP())))) exhausted_ready,
        (SELECT COUNT(*) FROM patreon_sync_jobs j LEFT JOIN user_external_accounts e
           ON e.id=j.expected_external_account_id AND e.user_id=j.user_id AND e.provider='patreon'
           AND e.identity_namespace='patreon' AND e.status='linked'
         WHERE j.job_type IN {TARGETED} AND j.status IN ('pending','retry','running')
           AND e.id IS NULL) obsolete_jobs
    """)
    return {key: int(value) for key, value in cur.fetchone().items()}


def _page(cur, after):
    cur.execute("""
        SELECT id FROM users u WHERE u.id>%s AND (
            EXISTS(SELECT 1 FROM user_external_accounts e WHERE e.user_id=u.id AND e.provider='patreon')
            OR EXISTS(SELECT 1 FROM patreon_memberships m WHERE m.user_id=u.id)
            OR EXISTS(SELECT 1 FROM patreon_entitlements_current c WHERE c.user_id=u.id)
            OR EXISTS(SELECT 1 FROM patreon_sync_jobs j WHERE j.user_id=u.id AND j.status IN ('pending','retry','running'))
        ) ORDER BY u.id LIMIT %s
    """, (after, BATCH_SIZE))
    return [row["id"] for row in cur.fetchall()]


def _owner(cur, uid, changes, *, apply, max_attempts):
    lock = " FOR UPDATE" if apply else ""
    cur.execute("SELECT is_active,user_type FROM users WHERE id=%s" + lock, (uid,))
    user = cur.fetchone()
    if not user:
        return
    cur.execute("""SELECT id,status,identity_namespace,unlinked_at FROM user_external_accounts
                   WHERE user_id=%s AND provider='patreon' ORDER BY unlinked_at DESC,id DESC""" + lock, (uid,))
    accounts = cur.fetchall()
    linked = [row for row in accounts if row["status"] == "linked"]
    if len(linked) > 1 or any(row["identity_namespace"] != "patreon" for row in accounts) or (
        linked and (not user["is_active"] or user["user_type"] != "consumer")
    ):
        changes["quarantined_owners"] += 1
        return
    active = linked[0]["id"] if linked else None
    last = next((r for r in accounts if r["status"] in {"unlinked", "revoked"}), {})
    if last.get("unlinked_at"):
        cur.execute("""SELECT id FROM patreon_link_proofs
                       WHERE user_id=%s AND status='pending' AND created_at<=%s ORDER BY id""" + lock,
                    (uid, last["unlinked_at"]))
        for proof in cur.fetchall():
            changes["proofs_revoked"] += 1
            if apply:
                cur.execute("""UPDATE patreon_link_proofs SET status='revoked',updated_at=UTC_TIMESTAMP()
                               WHERE id=%s""", (proof["id"],))
    cur.execute(f"""SELECT id,external_account_id FROM patreon_memberships
                    WHERE user_id=%s AND status IN {ACTIVE_MEMBER} ORDER BY campaign_id,id""" + lock, (uid,))
    members = []
    for row in cur.fetchall():
        if active and row["external_account_id"] == active:
            members.append(row["id"])
        else:
            changes["memberships_closed"] += 1
            if apply:
                cur.execute("""UPDATE patreon_memberships SET status='unlinked',unlinked_at=UTC_TIMESTAMP(),
                               unlink_reason='detached_repair',updated_at=UTC_TIMESTAMP() WHERE id=%s""", (row["id"],))
    cur.execute("""SELECT id,external_account_id,membership_id,link_status,entitlement_status,plan_code,
                   tier_code,tier_name,next_renewal_at,grace_period_until FROM patreon_entitlements_current
                   WHERE user_id=%s""" + lock, (uid,))
    previous = cur.fetchone() or {}
    cur.execute("SELECT entitlement_status FROM v_patreon_effective_entitlements WHERE user_id=%s", (uid,))
    effective = (cur.fetchone() or {}).get("entitlement_status")
    target = None
    if active:
        if (previous.get("link_status") != "linked" or previous.get("external_account_id") != active
                or (previous.get("entitlement_status") == "active" and effective not in ("active", "stale"))
                or (previous.get("membership_id") is not None and previous["membership_id"] not in members)):
            target = ("linked", "pending", active, members[0] if members else None)
    elif previous:
        terminal = last.get("status", "unlinked")
        status = "revoked" if terminal == "revoked" else "free"
        if (previous["link_status"] != terminal or previous["entitlement_status"] != status
                or previous["plan_code"] != "free" or any(previous[k] is not None for k in (
                    "tier_code", "tier_name", "next_renewal_at", "grace_period_until"))):
            target = (terminal, status, last.get("id"), None)
    if target:
        changes["pending_rebuilt" if active else "orphan_levels_closed"] += 1
        if apply:
            _replace_projection(cur, uid, previous, *target)

    cur.execute(f"""SELECT id,expected_external_account_id,attempts,max_attempts FROM patreon_sync_jobs
                    WHERE user_id=%s AND job_type IN {TARGETED}
                      AND status IN ('pending','running','retry') ORDER BY id""" + lock, (uid,))
    recover = bool(target and active)
    has_work = False
    for job in cur.fetchall():
        if not active or job["expected_external_account_id"] != active:
            changes["jobs_cancelled"] += 1
            recover = bool(active)
            if apply:
                _finish(cur, job["id"], "cancelled", "obsolete_link")
        else:
            # Includes a final attempt awaiting closure below. Never replace it
            # with a new budget just because the projection requires repair.
            has_work = True
    # A stable pending state with a previous terminal attempt is not a new
    # activation. Do not restart the same exhausted retry budget on every run.
    if active and effective == "pending" and not recover and not has_work:
        cur.execute("""SELECT id FROM patreon_sync_jobs WHERE user_id=%s AND expected_external_account_id=%s
                       AND status IN ('completed','failed') LIMIT 1""", (uid, active))
        recover = cur.fetchone() is None
    if active and recover and not has_work:
        changes["recovery_queued"] += 1
        if apply:
            cur.callproc("sp_patreon_sync_job_enqueue_v3", [
                "psj-" + uuid.uuid4().hex, "user_member", None, None, uid,
                hashlib.sha256(f"user_member::{uid}:".encode()).digest(), 2, None, "manual",
                '{"reason":"projection_repair"}', active, max_attempts, False,
            ])
            while cur.nextset():
                pass


def _replace_projection(cur, uid, previous, link, status, account, member):
    cur.execute("""
        INSERT INTO patreon_entitlements_current(id,user_id,external_account_id,membership_id,link_status,
                    entitlement_status,plan_code,sync_source,observation_version)
        VALUES(%s,%s,%s,%s,%s,%s,'free','admin_correction',1)
        ON DUPLICATE KEY UPDATE external_account_id=VALUES(external_account_id),
            membership_id=VALUES(membership_id),link_status=VALUES(link_status),
            entitlement_status=VALUES(entitlement_status),plan_code='free',tier_code=NULL,tier_name=NULL,
            next_renewal_at=NULL,grace_period_until=NULL,subscription_status=NULL,last_synced_at=NULL,
            stale_after=NULL,sync_source='admin_correction',safe_metadata=NULL,
            observation_version=observation_version+1,updated_at=UTC_TIMESTAMP()
    """, ("pec-" + uuid.uuid4().hex, uid, account, member, link, status))
    cur.execute("""
        INSERT INTO patreon_entitlement_history(id,user_id,external_account_id,membership_id,
                    previous_status,new_status,previous_plan_code,new_plan_code,previous_tier_code,
                    link_status,reason,sync_source,observed_at)
        VALUES(%s,%s,%s,%s,%s,%s,%s,'free',%s,%s,'projection_repair','admin_correction',UTC_TIMESTAMP())
    """, ("peh-" + uuid.uuid4().hex, uid, account, member, previous.get("entitlement_status"), status,
          previous.get("plan_code"), previous.get("tier_code"), link))


def _finish(cur, job, status, reason):
    cur.execute("""UPDATE patreon_sync_jobs SET status=%s,completed_at=UTC_TIMESTAMP(),lease_until=NULL,
                   claimed_by=NULL,last_error_redacted=%s,updated_at=UTC_TIMESTAMP() WHERE id=%s""",
                (status, reason, job))


def _jobs(conn, cur, changes, apply):
    last = ""
    while True:
        lock = " FOR UPDATE" if apply else ""
        # Obsolete jobs belonging to an owner were already counted by _owner,
        # even in read-only mode. Don't also count them as exhausted.
        cur.execute(f"""SELECT j.id,j.job_type,j.user_id FROM patreon_sync_jobs j WHERE j.id>%s AND (
                    (j.job_type IN {TARGETED} AND j.user_id IS NULL AND j.status IN ('pending','retry','running'))
                    OR (j.attempts>=j.max_attempts AND (j.status IN ('pending','retry')
                        OR (j.status='running' AND (j.lease_until IS NULL OR j.lease_until<=UTC_TIMESTAMP())))
                        AND (j.job_type NOT IN {TARGETED} OR EXISTS (
                            SELECT 1 FROM user_external_accounts e WHERE e.id=j.expected_external_account_id
                              AND e.user_id=j.user_id AND e.status='linked'
                              AND e.provider='patreon' AND e.identity_namespace='patreon'))))
                    ORDER BY j.id LIMIT %s""" + lock, (last, BATCH_SIZE))
        rows = cur.fetchall()
        if not rows:
            break
        for row in rows:
            orphan = not row["user_id"] and row["job_type"] in ("user_member", "webhook_resync", "campaign_member")
            changes["jobs_cancelled" if orphan else "exhausted_closed"] += 1
            if apply:
                _finish(cur, row["id"], "cancelled" if orphan else "failed",
                        "obsolete_link" if orphan else "attempts_exhausted")
        last = rows[-1]["id"]
        if apply:
            conn.commit()


def repair(conn, *, apply=False, max_attempts=8):
    if not 1 <= max_attempts <= 100:
        raise ValueError("Invalid sync retry budget")
    changes = Counter()
    with conn.cursor() as cur:
        if apply:
            upgrade.maintenance_lock(cur)
            cur.execute("SET SESSION innodb_lock_wait_timeout=15")
        else:
            cur.execute("START TRANSACTION READ ONLY")
        upgrade.verify(cur)
        before = integrity(cur)
        last = ""
        while owners := _page(cur, last):
            for uid in owners:
                _owner(cur, uid, changes, apply=apply, max_attempts=max_attempts)
                if apply:
                    conn.commit()
            last = owners[-1]
        _jobs(conn, cur, changes, apply)
        after = integrity(cur)
    conn.rollback()
    return {"mode": "apply" if apply else "dry-run", "before": before, "actions": dict(changes), "after": after}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if args.env_file:
        upgrade.schema._load_env_file(args.env_file)
    try:
        with upgrade.schema._connect() as conn:
            report = repair(conn, apply=args.apply, max_attempts=int(os.getenv("PATREON_SYNC_MAX_ATTEMPTS", "8")))
    except pymysql.MySQLError as exc:
        raise SystemExit(f"MySQL error {exc.args[0]}. Check privileges and replay the bounded repair.") from None
    except (RuntimeError, ValueError) as exc:
        raise SystemExit(str(exc)) from None
    print(json.dumps(report, sort_keys=True))
    if args.apply and (report["actions"].get("quarantined_owners") or
                       any(v for k, v in report["after"].items() if k != "past_freshness")):
        raise SystemExit("Unresolved Patreon inconsistencies require review")


if __name__ == "__main__":
    main()
