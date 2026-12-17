#!/usr/bin/env python3
"""Add the provider-id indexes of billing_purchase_events to an existing database.

The purchase ownership check looks a purchase up by its payment intent id and by its
charge id. Without an index on each, that lookup reads and locks every row of the table,
and two purchase writes running at once deadlock.

Dry-run is the default: it reports which indexes exist and changes nothing. --apply adds
the missing ones online (ALGORITHM=INPLACE, LOCK=NONE), so the API and the worker keep
running while MySQL builds them. Columns and rows are not touched. MySQL DDL is not
transactional: an interrupted run leaves each index either added or not, and running
the script again adds what is missing.

Fresh databases get the same indexes from schemas/tables/12_billing_provider_facts.sql,
and the dev database from scripts/schema_sync.py.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.migrations.billing_provider_bootstrap import _connect, _db_config, _load_env_file
from scripts.migrations.billing_scope_upgrade import LOCK_NAME

TABLE = "billing_purchase_events"
# Index name -> its columns, in order. The ownership check in
# schemas/stored_procedures/17_billing_provider_facts.sql names these indexes.
INDEXES = {
    "idx_billing_purchase_payment_hmac": ("provider", "provider_payment_intent_id_hmac"),
    "idx_billing_purchase_charge_hmac": ("provider", "provider_charge_id_hmac"),
}
# An ALTER waiting for a long transaction on the table makes every later query on it
# wait too. Give up after this many seconds instead; the script can be run again.
LOCK_WAIT_SECONDS = 15


def add_index_sql(name: str) -> str:
    """The statement that adds one of INDEXES without blocking reads or writes."""

    columns = ", ".join(INDEXES[name])
    return f"ALTER TABLE {TABLE} ADD INDEX {name} ({columns}), ALGORITHM=INPLACE, LOCK=NONE"


def table_columns(connection) -> list[tuple[str, str]]:
    """Each column of the table with its type, in order."""

    with connection.cursor() as cursor:
        cursor.execute(
            """SELECT COLUMN_NAME AS name, COLUMN_TYPE AS type FROM information_schema.COLUMNS
               WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s ORDER BY ORDINAL_POSITION""",
            (TABLE,),
        )
        return [(row["name"], row["type"]) for row in cursor.fetchall()]


def index_states(connection) -> dict[str, str]:
    """`present`, `missing` or `different` for each of INDEXES.

    `different` is an index of that name over other columns. The script never replaces
    one: somebody created it on purpose, and dropping it is their decision.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            """SELECT INDEX_NAME AS name, COLUMN_NAME AS column_name FROM information_schema.STATISTICS
               WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s ORDER BY INDEX_NAME, SEQ_IN_INDEX""",
            (TABLE,),
        )
        found: dict[str, list[str]] = {}
        for row in cursor.fetchall():
            found.setdefault(row["name"], []).append(row["column_name"])
    states = {}
    for name, columns in INDEXES.items():
        if name not in found:
            states[name] = "missing"
        else:
            states[name] = "present" if tuple(found[name]) == columns else "different"
    return states


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file")
    parser.add_argument("--expected-host", required=True)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    os.umask(0o077)
    connection, lock_held = None, False
    try:
        _load_env_file(args.env_file)
        config = _db_config()
        if config["host"] != args.expected_host or config["database"] != "magic_auth":
            raise ValueError("Database target does not match the requested host and magic_auth database")
        connection = _connect()
        with connection.cursor() as cursor:
            cursor.execute(f"SET SESSION lock_wait_timeout={LOCK_WAIT_SECONDS}")
            cursor.execute("SELECT GET_LOCK(%s, 0) AS acquired", (LOCK_NAME,))
            lock_held = cursor.fetchone()["acquired"] == 1
            if not lock_held:
                raise ValueError("Another billing migration holds the database lock")
        columns_before = table_columns(connection)
        if not columns_before:
            raise ValueError("The purchase table does not exist in this database")
        before = index_states(connection)
        if "different" in before.values():
            raise ValueError("An index with one of these names covers other columns")
        report = {"target": {"host": config["host"], "database": config["database"]},
                  "table": TABLE, "applied": False, "indexes": before}
        if args.apply:
            added = [name for name, state in before.items() if state == "missing"]
            with connection.cursor() as cursor:
                for name in added:
                    cursor.execute(add_index_sql(name))
            after = index_states(connection)
            if set(after.values()) != {"present"}:
                raise ValueError("An index is still missing after the migration")
            if table_columns(connection) != columns_before:
                raise ValueError("The purchase table columns changed during the migration")
            report.update(applied=True, added=added, indexes=after, columns_unchanged=True)
        connection.rollback()
        print(json.dumps(report, indent=2))
        return 0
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
            try:
                if lock_held:
                    with connection.cursor() as cursor:
                        cursor.execute("SELECT RELEASE_LOCK(%s)", (LOCK_NAME,))
            finally:
                connection.close()


if __name__ == "__main__":
    raise SystemExit(main())
