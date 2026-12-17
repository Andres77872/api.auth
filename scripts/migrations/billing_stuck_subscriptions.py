#!/usr/bin/env python3
"""Queue a re-read from Stripe for subscriptions stuck in `incomplete` or `pending`.

Stripe keeps a subscription `incomplete` for 23 hours at most: then it is paid or it ends
as `incomplete_expired`. A local row still `incomplete` or `pending` a day after it was
created missed that last change. While it stays so it holds the user's only subscription
slot in its billing group, and a subscription the user buys afterwards cannot be stored.

Dry-run is the default: it lists the stuck rows and changes nothing. --apply queues two
sync jobs per row and changes nothing else:

1. a `subscription` job, which reads that subscription from Stripe and stores what Stripe
   says (an ended one is stored as `canceled` and frees the slot);
2. a `webhook_resync` job for the user and billing group, held back some minutes, which
   lists the customer's subscriptions and stores the current one. This is the job that
   registers a subscription the user paid for while the slot was taken.

The sync worker runs the jobs, so BILLING_ENABLED must be on (with it off --apply refuses to
queue), and so must the `sync_enabled` capability of each row's billing group: the worker
runs none of a group's jobs while it is off, so --apply skips those rows and reports them as
`skipped: group_sync_disabled`. Running --apply twice is safe: a job that is
still queued is not queued again. Rows are never edited here, and Stripe ids are neither
read nor printed.

Run it once per billing group (--billing-group-id), and run the dry-run again afterwards:
a row that is still listed was not repaired (see the job's `last_error_redacted`).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.migrations.billing_provider_bootstrap import _connect, _db_config, _load_env_file

PROVIDER = "stripe"
STUCK_STATUSES = ("incomplete", "pending")
# Stripe ends an unpaid first invoice after 23 hours, so a row this old has a final state there.
DEFAULT_MIN_AGE_HOURS = 24
# Rows handled in one run. Each queues two jobs, the worker queues a third when it stores
# the row as ended, and each job is one Stripe API call made by the worker, so a run stays
# a small, known amount of work.
DEFAULT_LIMIT = 200
MAX_LIMIT = 1000
# How long the user-level job waits, so the subscription job normally runs first. If it
# does not, the user-level job fails to write and the worker retries it later.
DEFAULT_RESYNC_DELAY_MINUTES = 15
# Lower numbers run first. Webhooks queue with priority 3 and the S2S resync route with 5 (1
# when forced), so the repair never goes ahead of live traffic; within one user the
# subscription job goes first.
SUBSCRIPTION_JOB_PRIORITY = 6
USER_RESYNC_JOB_PRIORITY = 7
REASON = "stuck_subscription_repair"


def find_stuck(connection, *, min_age_hours: int, billing_group_id: str | None, limit: int) -> list[dict]:
    """Subscriptions still `incomplete` or `pending` `min_age_hours` after they were created, oldest first.

    Returns one row more than `limit` when there are more, so the caller can say so.
    The age is counted from `created_at`: a later write of the same status does not make
    the subscription any younger in Stripe.
    """

    statuses = ", ".join(["%s"] * len(STUCK_STATUSES))
    group_filter = "AND bs.billing_group_id = %s" if billing_group_id else ""
    params: list = [PROVIDER, *STUCK_STATUSES, int(min_age_hours)]
    if billing_group_id:
        params.append(billing_group_id)
    params.append(int(limit) + 1)
    with connection.cursor() as cursor:
        cursor.execute(
            f"""SELECT bs.id AS subscription_id, bs.user_id, bs.billing_group_id, bs.customer_id,
                       bs.status, bs.created_at, bs.last_synced_at,
                       (bs.provider_subscription_id_ciphertext IS NOT NULL) AS has_stripe_id,
                       COALESCE(bg.sync_enabled, 0) AS group_sync_enabled
                FROM billing_subscriptions bs
                LEFT JOIN billing_groups bg ON bg.id = bs.billing_group_id
                WHERE bs.provider = %s
                  AND bs.status IN ({statuses})
                  AND bs.created_at < NOW() - INTERVAL %s HOUR
                  {group_filter}
                ORDER BY bs.created_at, bs.id
                LIMIT %s""",
            params,
        )
        return [dict(row) for row in cursor.fetchall()]


def _enqueue(connection, *, job_type: str, row: dict, subscription_id: str | None, customer_id: str | None,
             priority: int, delay_minutes: int, secret: str) -> None:
    from src.Util.billing import sync as billing_sync

    dedupe = billing_sync.sync_job_dedupe_hmac(
        provider=PROVIDER,
        job_type=job_type,
        secret=secret,
        user_id=row["user_id"],
        billing_group_id=row["billing_group_id"],
        customer_id=customer_id,
        subscription_id=subscription_id,
        reason=REASON,
    )
    metadata = json.dumps({"reason": REASON, "billing_group_id": row["billing_group_id"]})
    with connection.cursor() as cursor:
        # `not_before` is computed by the database, on the clock the worker claims jobs with.
        cursor.execute(
            """CALL sp_billing_sync_job_enqueue(%s, %s, %s, %s, NULL, %s, %s, %s, NULL, %s, %s,
                                               NOW() + INTERVAL %s MINUTE, 'manual', %s)""",
            (f"bsj-{uuid.uuid4().hex}", PROVIDER, job_type, row["user_id"], row["billing_group_id"],
             customer_id, subscription_id, dedupe, priority, int(delay_minutes), metadata),
        )
        cursor.fetchall()
        while cursor.nextset():
            pass


def queue_repair(connection, row: dict, *, secret: str, resync_delay_minutes: int) -> list[str]:
    """Queue the jobs that repair one stuck row and commit both, or neither.

    Returns which jobs were queued. A row without a stored Stripe id cannot be read by id:
    only the user-level job is queued. On an error nothing of this row stays queued and
    the error is raised.
    """

    from src.Util.billing import sync as billing_sync

    queued = []
    try:
        if row["has_stripe_id"]:
            _enqueue(connection, job_type=billing_sync.JOB_TYPE_SUBSCRIPTION, row=row,
                     subscription_id=row["subscription_id"], customer_id=row["customer_id"],
                     priority=SUBSCRIPTION_JOB_PRIORITY, delay_minutes=0, secret=secret)
            queued.append("subscription")
        _enqueue(connection, job_type=billing_sync.JOB_TYPE_WEBHOOK_RESYNC, row=row,
                 subscription_id=None, customer_id=None,
                 priority=USER_RESYNC_JOB_PRIORITY, delay_minutes=resync_delay_minutes, secret=secret)
        queued.append("user_resync")
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    return queued


def _sync_settings() -> tuple[bool, str | None]:
    """Whether the worker of this environment runs jobs (BILLING_ENABLED), and the secret that keys job dedupe.

    Each group's own `sync_enabled` capability is read with the rows.
    """

    from src.Util.billing.config import load_billing_config

    billing = load_billing_config()
    return bool(billing.billing_enabled), billing.id_hmac_secret


def _listed(row: dict) -> dict:
    return {
        "subscription_id": row["subscription_id"],
        "user_id": row["user_id"],
        "billing_group_id": row["billing_group_id"],
        "status": row["status"],
        "created_at": row["created_at"].isoformat(sep=" ") if row["created_at"] else None,
        "last_synced_at": row["last_synced_at"].isoformat(sep=" ") if row["last_synced_at"] else None,
        "has_stripe_id": bool(row["has_stripe_id"]),
        "group_sync_enabled": bool(row.get("group_sync_enabled")),
    }


def _positive(name: str, minimum: int, maximum: int):
    def parse(value: str) -> int:
        number = int(value)
        if not minimum <= number <= maximum:
            raise argparse.ArgumentTypeError(f"{name} must be between {minimum} and {maximum}")
        return number

    return parse


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--env-file")
    parser.add_argument("--expected-host", required=True)
    parser.add_argument("--billing-group-id", help="Only rows of this billing group (its internal id).")
    parser.add_argument("--min-age-hours", type=_positive("--min-age-hours", 24, 24 * 3650), default=DEFAULT_MIN_AGE_HOURS)
    parser.add_argument("--limit", type=_positive("--limit", 1, MAX_LIMIT), default=DEFAULT_LIMIT)
    parser.add_argument("--resync-delay-minutes", type=_positive("--resync-delay-minutes", 0, 24 * 60),
                        default=DEFAULT_RESYNC_DELAY_MINUTES)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    os.umask(0o077)
    connection = None
    try:
        _load_env_file(args.env_file)
        config = _db_config()
        if config["host"] != args.expected_host or config["database"] != "magic_auth":
            raise ValueError("Database target does not match the requested host and magic_auth database")
        sync_enabled, secret = _sync_settings()
        if args.apply and not sync_enabled:
            raise ValueError("Billing is off in this environment (BILLING_ENABLED): the worker would close the jobs without running them")
        if args.apply and not secret:
            raise ValueError("BILLING_ID_HMAC_SECRET is required to queue jobs")
        connection = _connect()
        found = find_stuck(connection, min_age_hours=args.min_age_hours,
                           billing_group_id=args.billing_group_id, limit=args.limit)
        rows, more = found[: args.limit], len(found) > args.limit
        by_group: dict[str, dict[str, int]] = {}
        for row in rows:
            counts = by_group.setdefault(row["billing_group_id"], {})
            counts[row["status"]] = counts.get(row["status"], 0) + 1
        listed = [_listed(row) for row in rows]
        report = {
            "target": {"host": config["host"], "database": config["database"]},
            "applied": False,
            "filters": {"billing_group_id": args.billing_group_id, "min_age_hours": args.min_age_hours, "limit": args.limit},
            "sync_enabled": sync_enabled,
            "stuck_subscriptions": len(rows),
            "more_than_limit": more,
            "without_stripe_id": sum(1 for row in rows if not row["has_stripe_id"]),
            "by_group": by_group,
            "rows": listed,
        }
        failed = 0
        if args.apply:
            queued = {"subscription": 0, "user_resync": 0}
            skipped = 0
            for row, item in zip(rows, listed):
                if not item["group_sync_enabled"]:
                    # The worker would close these jobs without running them.
                    item["queued"], item["skipped"] = [], "group_sync_disabled"
                    skipped += 1
                    continue
                try:
                    item["queued"] = queue_repair(connection, row, secret=secret, resync_delay_minutes=args.resync_delay_minutes)
                except Exception as exc:
                    # One row that cannot be queued must not hide the rows after it. The
                    # database message can carry sensitive evidence, so only its type is kept.
                    item["queued"], item["error_type"] = [], type(exc).__name__
                    failed += 1
                for name in item["queued"]:
                    queued[name] += 1
            report.update(applied=True, queued_jobs=queued, rows_not_queued=failed,
                          rows_skipped_group_sync_off=skipped, resync_delay_minutes=args.resync_delay_minutes)
        connection.rollback()
        print(json.dumps(report, indent=2))
        return 1 if failed else 0
    except Exception as exc:
        error = {"error_type": type(exc).__name__, "rerun_is_safe": True}
        if exc.args and isinstance(exc.args[0], int):
            error["database_error_code"] = exc.args[0]
        elif isinstance(exc, ValueError):
            error["reason"] = str(exc)
        # Database exceptions can include sensitive evidence; never print their message.
        print(json.dumps(error), file=sys.stderr)
        return 1
    finally:
        if connection is not None:
            connection.close()


if __name__ == "__main__":
    raise SystemExit(main())
