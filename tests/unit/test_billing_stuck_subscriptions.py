"""The repair of stuck subscriptions: what it lists, what it queues, and when it refuses.

`scripts/migrations/billing_stuck_subscriptions.py` finds subscriptions still `incomplete`
or `pending` a day after they were created and queues sync jobs that read them from Stripe
again. It must change nothing without `--apply`, queue nothing the worker would throw
away, and never read or print a Stripe id. The database is a double here; the same script
runs against real MySQL in `tests/integration/test_billing_subscription_slot_real_db.py`.
"""
from __future__ import annotations

import json
from datetime import datetime
from unittest.mock import MagicMock

import pymysql
import pytest

from scripts.migrations import billing_stuck_subscriptions as repair

CREATED = datetime(2030, 1, 1, 12, 0, 0)


def _row(number: int, *, group: str = "bg-1", status: str = "incomplete", has_stripe_id: int = 1,
         group_sync_enabled: int = 1) -> dict:
    return {"subscription_id": f"bsubrow-{number}", "user_id": f"usr-{number}", "billing_group_id": group,
            "customer_id": f"bcustrow-{number}", "status": status, "created_at": CREATED,
            "last_synced_at": CREATED, "has_stripe_id": has_stripe_id, "group_sync_enabled": group_sync_enabled}


def _connection(rows: list[dict], *, failing_user: str | None = None):
    """A connection whose stuck-rows query returns `rows`; `failing_user`'s jobs are refused by the database."""

    connection = MagicMock()
    cursor = connection.cursor.return_value.__enter__.return_value
    cursor.nextset.return_value = False

    def execute(statement, params=None):
        if statement.lstrip().startswith("CALL") and failing_user is not None and failing_user in params:
            raise pymysql.err.OperationalError(1644, "Billing customer ownership conflict for cus_secret_id")

    def fetchall():
        statement = cursor.execute.call_args.args[0]
        return [dict(row) for row in rows] if "FROM billing_subscriptions" in statement else []

    cursor.execute.side_effect = execute
    cursor.fetchall.side_effect = fetchall
    return connection, cursor


def _run(monkeypatch, capsys, connection, *argv, sync_enabled: bool = True, secret: str | None = "test-secret"):
    monkeypatch.setattr(repair, "_db_config", lambda: {"host": "db.test", "database": "magic_auth"})
    monkeypatch.setattr(repair, "_connect", lambda: connection)
    monkeypatch.setattr(repair, "_sync_settings", lambda: (sync_enabled, secret))
    code = repair.main(["--expected-host", "db.test", *argv])
    captured = capsys.readouterr()
    return code, (json.loads(captured.out) if captured.out else None), captured.err


def _queued(cursor) -> list[tuple]:
    """Parameters of every job the script asked the database to queue, in order."""

    return [call.args[1] for call in cursor.execute.call_args_list if call.args[0].lstrip().startswith("CALL")]


def _select(cursor) -> tuple[str, list]:
    [call] = [call for call in cursor.execute.call_args_list if "FROM billing_subscriptions" in call.args[0]]
    return call.args[0], list(call.args[1])


# Positions in the parameters of the CALL the script sends.
JOB_TYPE, USER, GROUP, CUSTOMER, SUBSCRIPTION, DEDUPE, PRIORITY, DELAY = 2, 3, 4, 5, 6, 7, 8, 9


def test_dry_run_lists_the_stuck_rows_and_changes_nothing(monkeypatch, capsys):
    connection, cursor = _connection([_row(1), _row(2, status="pending"), _row(3, group="bg-2", has_stripe_id=0)])

    code, report, _ = _run(monkeypatch, capsys, connection)

    assert code == 0
    assert report["applied"] is False and report["stuck_subscriptions"] == 3
    assert report["by_group"] == {"bg-1": {"incomplete": 1, "pending": 1}, "bg-2": {"incomplete": 1}}
    assert report["without_stripe_id"] == 1
    assert report["rows"][0] == {"subscription_id": "bsubrow-1", "user_id": "usr-1", "billing_group_id": "bg-1",
                                 "status": "incomplete", "created_at": "2030-01-01 12:00:00",
                                 "last_synced_at": "2030-01-01 12:00:00", "has_stripe_id": True,
                                 "group_sync_enabled": True}
    assert _queued(cursor) == []
    connection.commit.assert_not_called()


def test_query_asks_for_incomplete_and_pending_rows_older_than_a_day_by_creation_time(monkeypatch, capsys):
    connection, cursor = _connection([])

    _run(monkeypatch, capsys, connection)

    statement, params = _select(cursor)
    assert "bs.status IN (%s, %s)" in statement and "bs.created_at < NOW() - INTERVAL %s HOUR" in statement
    assert "billing_group_id = %s" not in statement
    assert params == ["stripe", "incomplete", "pending", 24, repair.DEFAULT_LIMIT + 1]


def test_stripe_ids_are_never_selected(monkeypatch, capsys):
    """Only whether the row has one. The ciphertext itself never leaves the database."""

    connection, cursor = _connection([_row(1)])

    _, report, _ = _run(monkeypatch, capsys, connection)

    statement, _ = _select(cursor)
    selected = statement.split("FROM billing_subscriptions")[0]
    assert "(bs.provider_subscription_id_ciphertext IS NOT NULL) AS has_stripe_id" in selected
    assert selected.count("ciphertext") == 1 and "hmac" not in selected and "fingerprint" not in selected
    assert not {"provider_subscription_id_ciphertext", "customer_id"} & set(report["rows"][0])


def test_group_filter_limits_the_query_to_one_billing_group(monkeypatch, capsys):
    connection, cursor = _connection([])

    _, report, _ = _run(monkeypatch, capsys, connection, "--billing-group-id", "bg-7", "--min-age-hours", "48", "--limit", "5")

    statement, params = _select(cursor)
    assert "AND bs.billing_group_id = %s" in statement
    assert params == ["stripe", "incomplete", "pending", 48, "bg-7", 6]
    assert report["filters"] == {"billing_group_id": "bg-7", "min_age_hours": 48, "limit": 5}


def test_rows_beyond_the_limit_are_reported_and_left_for_another_run(monkeypatch, capsys):
    connection, cursor = _connection([_row(1), _row(2), _row(3)])

    code, report, _ = _run(monkeypatch, capsys, connection, "--limit", "2", "--apply")

    assert code == 0
    assert report["more_than_limit"] is True and report["stuck_subscriptions"] == 2
    assert {params[USER] for params in _queued(cursor)} == {"usr-1", "usr-2"}


def test_apply_queues_the_subscription_read_and_then_a_user_resync(monkeypatch, capsys):
    connection, cursor = _connection([_row(1)])

    code, report, _ = _run(monkeypatch, capsys, connection, "--apply")

    assert code == 0
    assert report["applied"] is True and report["queued_jobs"] == {"subscription": 1, "user_resync": 1}
    assert report["rows"][0]["queued"] == ["subscription", "user_resync"]
    subscription_job, user_job = _queued(cursor)
    assert (subscription_job[JOB_TYPE], subscription_job[SUBSCRIPTION], subscription_job[CUSTOMER]) == (
        "subscription", "bsubrow-1", "bcustrow-1")
    assert (user_job[JOB_TYPE], user_job[SUBSCRIPTION], user_job[CUSTOMER]) == ("webhook_resync", None, None)
    assert subscription_job[USER] == user_job[USER] == "usr-1" and subscription_job[GROUP] == user_job[GROUP] == "bg-1"
    # The subscription job is claimed first and the user resync waits for it.
    assert subscription_job[PRIORITY] < user_job[PRIORITY]
    assert (subscription_job[DELAY], user_job[DELAY]) == (0, repair.DEFAULT_RESYNC_DELAY_MINUTES)
    # Neither goes ahead of a job a webhook queued (priority 3).
    assert subscription_job[PRIORITY] > 3
    connection.commit.assert_called_once()


def test_row_without_a_stripe_id_gets_only_the_user_resync(monkeypatch, capsys):
    connection, cursor = _connection([_row(1, has_stripe_id=0)])

    _, report, _ = _run(monkeypatch, capsys, connection, "--apply")

    assert report["rows"][0]["queued"] == ["user_resync"]
    assert [params[JOB_TYPE] for params in _queued(cursor)] == ["webhook_resync"]


def test_running_twice_sends_the_same_dedupe_keys_so_queued_jobs_are_not_duplicated(monkeypatch, capsys):
    """The database keeps one active job per key; the key must not change between runs."""

    keys = []
    for _ in range(2):
        connection, cursor = _connection([_row(1), _row(2)])
        _run(monkeypatch, capsys, connection, "--apply")
        keys.append([params[DEDUPE] for params in _queued(cursor)])

    assert keys[0] == keys[1]
    assert len(set(keys[0])) == 4, "each job of each user has its own key"
    assert all(isinstance(key, bytes) and len(key) == 32 for key in keys[0])


def test_apply_refuses_to_queue_while_billing_is_off(monkeypatch, capsys):
    """With BILLING_ENABLED off the worker closes every job without running it: the repair would be lost."""

    connection, cursor = _connection([_row(1)])

    code, report, error = _run(monkeypatch, capsys, connection, "--apply", sync_enabled=False)

    assert code == 1 and report is None
    assert "BILLING_ENABLED" in json.loads(error)["reason"]
    assert _queued(cursor) == []
    connection.commit.assert_not_called()


def test_dry_run_works_with_sync_off_and_says_so(monkeypatch, capsys):
    connection, _ = _connection([_row(1)])

    code, report, _ = _run(monkeypatch, capsys, connection, sync_enabled=False)

    assert code == 0 and report["sync_enabled"] is False and report["stuck_subscriptions"] == 1


def test_apply_skips_rows_of_a_group_whose_sync_is_off(monkeypatch, capsys):
    """The worker closes that group's jobs without running them, so none is queued for it."""

    connection, cursor = _connection([_row(1), _row(2, group="bg-2", group_sync_enabled=0)])

    code, report, _ = _run(monkeypatch, capsys, connection, "--apply")

    assert code == 0
    assert report["rows_skipped_group_sync_off"] == 1 and report["rows_not_queued"] == 0
    assert report["rows"][1]["queued"] == [] and report["rows"][1]["skipped"] == "group_sync_disabled"
    assert {params[GROUP] for params in _queued(cursor)} == {"bg-1"}


def test_query_reads_each_rows_group_sync_capability(monkeypatch, capsys):
    connection, cursor = _connection([])

    _run(monkeypatch, capsys, connection)

    statement, _ = _select(cursor)
    assert "COALESCE(bg.sync_enabled, 0) AS group_sync_enabled" in statement
    assert "LEFT JOIN billing_groups bg ON bg.id = bs.billing_group_id" in statement


def test_apply_refuses_without_the_secret_that_keys_job_dedupe(monkeypatch, capsys):
    connection, cursor = _connection([_row(1)])

    code, _, error = _run(monkeypatch, capsys, connection, "--apply", secret=None)

    assert code == 1 and "BILLING_ID_HMAC_SECRET" in json.loads(error)["reason"]
    assert _queued(cursor) == []


def test_other_database_than_the_expected_one_is_refused_before_connecting(monkeypatch, capsys):
    connect = MagicMock()
    monkeypatch.setattr(repair, "_db_config", lambda: {"host": "db.production", "database": "magic_auth"})
    monkeypatch.setattr(repair, "_connect", connect)
    monkeypatch.setattr(repair, "_sync_settings", lambda: (True, "test-secret"))

    code = repair.main(["--expected-host", "db.test", "--apply"])

    assert code == 1 and "does not match" in json.loads(capsys.readouterr().err)["reason"]
    connect.assert_not_called()


def test_row_the_database_refuses_does_not_stop_the_rows_after_it(monkeypatch, capsys):
    connection, cursor = _connection([_row(1), _row(2), _row(3)], failing_user="usr-2")

    code, report, _ = _run(monkeypatch, capsys, connection, "--apply")

    assert code == 1, "the run must not look clean when a row was left out"
    assert report["rows_not_queued"] == 1 and report["queued_jobs"] == {"subscription": 2, "user_resync": 2}
    assert [row["queued"] for row in report["rows"]] == [["subscription", "user_resync"], [], ["subscription", "user_resync"]]
    assert report["rows"][1]["error_type"] == "OperationalError"
    # The database message can name provider ids: only the error type is reported.
    assert "cus_secret_id" not in json.dumps(report)
    assert connection.commit.call_count == 2 and connection.rollback.call_count >= 1


@pytest.mark.parametrize("argv", [["--min-age-hours", "23"], ["--limit", "0"], ["--limit", "1001"], ["--resync-delay-minutes", "-1"]])
def test_values_outside_the_allowed_range_are_rejected(monkeypatch, capsys, argv):
    """A row younger than a day can still be paid in Stripe: it is not stuck yet."""

    connection, cursor = _connection([_row(1)])
    monkeypatch.setattr(repair, "_connect", lambda: connection)

    with pytest.raises(SystemExit) as exit_info:
        repair.main(["--expected-host", "db.test", "--apply", *argv])

    assert exit_info.value.code == 2
    assert cursor.execute.call_count == 0
