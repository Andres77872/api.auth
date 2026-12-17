#!/usr/bin/env python3
"""Upgrade the email tables of an existing database to the dispatch-evidence schema.

The outbox now keeps dispatch evidence for every send: a claim id, a delivery reference,
the sealed envelope and the template revision it was rendered from. An earlier outbox has
none of it, and its rows cannot be given any after the fact, so scripts/schema_sync.py
refuses to run against it. This script closes that gap:

1. It replaces email_messages and email_delivery_attempts with the empty canonical tables
   of schemas/tables/09_email_activation_tables.sql.
2. It adds the columns the other email tables gained, brings their indexes to the
   canonical columns, and gives their timestamp columns the canonical UTC default.

Then run scripts/schema_sync.py --apply --verify. It installs the procedures, triggers and
views, and creates email_provider_events and email_recipient_controls.

It refuses to change anything unless every outbox message is finished (nothing pending,
in flight or waiting for a retry), no other session is connected to the database, and the
new unique keys hold for the rows already there. Before it drops a table it writes the
table's definition and rows as SQL under --backup-dir. Other tables that reference a
dropped message get NULL there, as their foreign keys do when a message is deleted; the
backup restores those references too.

Dry-run is the default: it prints the plan and what would block it. MySQL DDL is not
transactional. An interrupted run can be started again, and schema_sync.py creates any
outbox table the run dropped but did not get to create.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts import schema_sync as sync  # noqa: E402

LOCK_NAME = "magic_auth.email_outbox_rebuild"
# An ALTER waiting behind a long transaction makes every later query on the table wait
# too. Give up after this many seconds instead; the script can be run again.
LOCK_WAIT_SECONDS = 15
TABLES_SQL = ROOT / "schemas" / "tables" / "09_email_activation_tables.sql"
MESSAGES, ATTEMPTS = "email_messages", "email_delivery_attempts"
# Outbox statuses that need no further work. A row in any other status is still being
# delivered, and dropping it would lose that email.
FINISHED_STATUSES = ("sent", "delivered", "bounced", "complained", "suppressed", "dead", "cancelled")

# (table, column, statement): each statement runs when its column is absent. The
# definitions match the canonical CREATE TABLE statements.
ADDED_COLUMNS = (
    ("email_template_catalog", "builtin_digest",
     "ALTER TABLE email_template_catalog ADD COLUMN builtin_digest CHAR(64) NULL AFTER revision"),
    ("email_templates", "active_code",
     "ALTER TABLE email_templates ADD COLUMN active_code VARCHAR(100) "
     "GENERATED ALWAYS AS (IF(is_active,template_code,NULL)) VIRTUAL AFTER is_active"),
    ("email_suppressions", "active_hash",
     "ALTER TABLE email_suppressions ADD COLUMN active_hash BINARY(32) "
     "GENERATED ALWAYS AS (IF(is_active,email_hash,NULL)) VIRTUAL"),
    ("patreon_link_proofs", "delivery_hash",
     "ALTER TABLE patreon_link_proofs ADD COLUMN delivery_hash BINARY(32) NOT NULL AFTER proof_email_hash"),
)
# (table, index, unique, columns) as the canonical tables declare them. A missing index is
# added; one of the same name over other columns is replaced in the same statement.
CANONICAL_INDEXES = (
    ("email_templates", "uk_email_template_active", True, ("active_code",)),
    # The earlier key also covered is_active, so a second lifted suppression of the same
    # address and reason was refused.
    ("email_suppressions", "uk_email_suppression_active", True, ("active_hash", "reason")),
    ("patreon_link_proofs", "idx_patreon_delivery_hash", False, ("delivery_hash", "status")),
    ("patreon_link_proofs", "uk_patreon_proofs_message", True, ("email_message_id",)),
)
# (table, index): the index MySQL created for a foreign key before the canonical unique
# key on the same column existed. Dropped once that key is in place.
RETIRED_INDEXES = (("patreon_link_proofs", "fk_patreon_proofs_message"),)
# (table, column): timestamps whose canonical default is UTC_TIMESTAMP(). Earlier tables
# default to CURRENT_TIMESTAMP, which follows the session time zone.
UTC_DEFAULTS = (
    ("user_emails", "added_at"),
    ("user_email_link_tokens", "created_at"),
    ("email_suppressions", "created_at"),
    ("email_idempotency_keys", "created_at"),
    ("email_template_catalog", "created_at"),
    ("email_templates", "created_at"),
)
# (index, query): rows that would break a unique key this script adds.
UNIQUE_KEY_CONFLICTS = {
    "uk_email_template_active": """SELECT COUNT(*) AS n FROM (SELECT template_code FROM email_templates
                                   WHERE is_active GROUP BY template_code HAVING COUNT(*) > 1) d""",
    "uk_email_suppression_active": """SELECT COUNT(*) AS n FROM (SELECT email_hash FROM email_suppressions
                                      WHERE is_active GROUP BY email_hash, reason HAVING COUNT(*) > 1) d""",
    "uk_patreon_proofs_message": """SELECT COUNT(*) AS n FROM (SELECT email_message_id FROM patreon_link_proofs
                                    WHERE email_message_id IS NOT NULL GROUP BY email_message_id
                                    HAVING COUNT(*) > 1) d""",
}


def canonical_create(table: str) -> str:
    """The CREATE TABLE statement for one outbox table, as the canonical SQL has it."""

    pattern = re.compile(rf"CREATE TABLE IF NOT EXISTS {table}\s*\(", re.IGNORECASE)
    for statement in sync._split_sql_statements(TABLES_SQL.read_text(encoding="utf-8")):
        if pattern.match(statement):
            return statement
    raise ValueError(f"{TABLES_SQL.name} has no CREATE TABLE for {table}")


def outbox_state(cursor, table: str) -> str:
    """`absent`, `current`, or `earlier` when a dispatch-evidence column is missing."""

    if not sync._table_exists(cursor, table):
        return "absent"
    for (name, column), expected in sync.GENERATION_COLUMNS.items():
        if name == table and sync._column_type(cursor, name, column) != expected:
            return "earlier"
    return "current"


def tables_to_replace(cursor) -> list[str]:
    """Outbox tables to drop, children first. Attempts reference messages, so replacing
    the messages replaces the attempts too."""

    if outbox_state(cursor, MESSAGES) == "earlier":
        return [ATTEMPTS, MESSAGES]
    if outbox_state(cursor, ATTEMPTS) == "earlier":
        return [ATTEMPTS]
    return []


def message_references(cursor) -> list[dict]:
    """Columns outside the outbox with a foreign key to email_messages."""

    cursor.execute(
        """SELECT k.TABLE_NAME AS table_name, k.COLUMN_NAME AS column_name, c.IS_NULLABLE AS nullable
           FROM information_schema.KEY_COLUMN_USAGE k
           JOIN information_schema.COLUMNS c
             ON c.TABLE_SCHEMA = k.TABLE_SCHEMA AND c.TABLE_NAME = k.TABLE_NAME AND c.COLUMN_NAME = k.COLUMN_NAME
           WHERE k.TABLE_SCHEMA = DATABASE() AND k.REFERENCED_TABLE_NAME = %s AND k.TABLE_NAME <> %s
           ORDER BY 1, 2""",
        (MESSAGES, ATTEMPTS),
    )
    return list(cursor.fetchall())


def primary_key(cursor, table: str) -> list[str]:
    cursor.execute(
        """SELECT COLUMN_NAME AS name FROM information_schema.KEY_COLUMN_USAGE
           WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s AND CONSTRAINT_NAME = 'PRIMARY'
           ORDER BY ORDINAL_POSITION""",
        (table,),
    )
    return [row["name"] for row in cursor.fetchall()]


def index_columns(cursor, table: str, name: str) -> tuple[str, ...] | None:
    cursor.execute(
        """SELECT COLUMN_NAME AS name FROM information_schema.STATISTICS
           WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s AND INDEX_NAME = %s ORDER BY SEQ_IN_INDEX""",
        (table, name),
    )
    columns = tuple(row["name"] for row in cursor.fetchall())
    return columns or None


def index_statement(table: str, name: str, unique: bool, columns: tuple[str, ...], *, replace: bool) -> str:
    drop = f"DROP INDEX `{name}`, " if replace else ""
    kind = "UNIQUE KEY" if unique else "INDEX"
    return f"ALTER TABLE `{table}` {drop}ADD {kind} `{name}` ({', '.join(f'`{c}`' for c in columns)})"


def count(cursor, query: str, params: tuple = ()) -> int:
    cursor.execute(query, params)
    return int(cursor.fetchone()["n"])


def column_default(cursor, table: str, column: str) -> str | None:
    cursor.execute(
        """SELECT COLUMN_DEFAULT AS d FROM information_schema.COLUMNS
           WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s AND COLUMN_NAME = %s""",
        (table, column),
    )
    row = cursor.fetchone()
    return None if row is None or row["d"] is None else str(row["d"]).lower()


def other_sessions(cursor) -> dict[str, int]:
    """Client address -> sessions connected to this database, other than this one."""

    cursor.execute(
        """SELECT SUBSTRING_INDEX(HOST, ':', 1) AS client, COUNT(*) AS n
           FROM information_schema.PROCESSLIST
           WHERE DB = DATABASE() AND ID <> CONNECTION_ID() GROUP BY client ORDER BY client"""
    )
    return {row["client"]: int(row["n"]) for row in cursor.fetchall()}


def build_plan(cursor) -> dict:
    replace = tables_to_replace(cursor)
    references = message_references(cursor) if MESSAGES in replace else []
    columns = [(t, c, sql) for t, c, sql in ADDED_COLUMNS
               if sync._table_exists(cursor, t) and sync._column_type(cursor, t, c) is None]
    indexes = []
    for table, name, unique, wanted in CANONICAL_INDEXES:
        if not sync._table_exists(cursor, table):
            continue
        current = index_columns(cursor, table, name)
        if current != wanted:
            indexes.append((table, name, index_statement(table, name, unique, wanted, replace=current is not None)))
    retired = [(t, i) for t, i in RETIRED_INDEXES if sync._index_exists(cursor, t, i)]
    defaults = [(t, c) for t, c in UTC_DEFAULTS
                if sync._table_exists(cursor, t) and column_default(cursor, t, c) != "utc_timestamp()"]

    blockers = []
    archived = {table: count(cursor, f"SELECT COUNT(*) AS n FROM `{table}`") for table in replace}
    if MESSAGES in replace:
        placeholders = ", ".join(["%s"] * len(FINISHED_STATUSES))
        unfinished = count(cursor, f"SELECT COUNT(*) AS n FROM {MESSAGES} WHERE status NOT IN ({placeholders})",
                           FINISHED_STATUSES)
        if unfinished:
            blockers.append(f"{unfinished} outbox messages are not finished")
    for ref in references:
        held = count(cursor, f"SELECT COUNT(*) AS n FROM `{ref['table_name']}` WHERE `{ref['column_name']}` IS NOT NULL")
        ref["rows"] = held
        if held and ref["nullable"] != "YES":
            blockers.append(f"{ref['table_name']}.{ref['column_name']} cannot be cleared: it is NOT NULL")
    if any(t == "patreon_link_proofs" for t, _, _ in columns):
        proofs = count(cursor, "SELECT COUNT(*) AS n FROM patreon_link_proofs")
        if proofs:
            blockers.append(f"{proofs} Patreon link proofs exist; their delivery_hash cannot be derived here")
    for _, name, _ in indexes:
        if name in UNIQUE_KEY_CONFLICTS and count(cursor, UNIQUE_KEY_CONFLICTS[name]):
            blockers.append(f"existing rows conflict with the new unique key {name}")
    sessions = other_sessions(cursor)
    if sessions:
        blockers.append("other sessions use this database: " + ", ".join(f"{k} ({v})" for k, v in sessions.items()))

    return {
        "replace_tables": replace,
        "archived_rows": archived,
        "cleared_references": [f"{r['table_name']}.{r['column_name']} ({r['rows']} rows)" for r in references],
        "add_columns": [f"{t}.{c}" for t, c, _ in columns],
        "set_indexes": [f"{t}.{i}" for t, i, _ in indexes],
        "drop_indexes": [f"{t}.{i}" for t, i in retired],
        "utc_defaults": [f"{t}.{c}" for t, c in defaults],
        "blockers": blockers,
        "_columns": columns, "_indexes": indexes, "_retired": retired, "_defaults": defaults,
        "_references": references,
    }


def sql_literal(connection, value) -> str:
    """A value as SQL text. Binary values become hex literals, so the file stays UTF-8."""

    if isinstance(value, (bytes, bytearray)):
        return f"X'{bytes(value).hex()}'"
    return connection.escape(value)


def write_backup(connection, cursor, plan: dict, backup_dir: Path) -> Path:
    """Write the definitions and rows of the tables to be dropped, and the references
    other tables hold to their rows, as SQL. Load it into an empty schema to inspect it."""

    backup_dir.mkdir(parents=True, exist_ok=True)
    path = backup_dir / "email_outbox.sql"
    lines = ["-- Email outbox before scripts/migrations/email_outbox_rebuild.py replaced it.",
             "SET FOREIGN_KEY_CHECKS=0;"]
    for table in reversed(plan["replace_tables"]):
        cursor.execute(f"SHOW CREATE TABLE `{table}`")
        lines.append(cursor.fetchone()["Create Table"] + ";")
        cursor.execute(
            """SELECT COLUMN_NAME AS name FROM information_schema.COLUMNS
               WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s AND EXTRA NOT LIKE '%%GENERATED%%'
               ORDER BY ORDINAL_POSITION""",
            (table,),
        )
        names = [row["name"] for row in cursor.fetchall()]
        column_list = ", ".join(f"`{name}`" for name in names)
        cursor.execute(f"SELECT {column_list} FROM `{table}`")
        for row in cursor.fetchall():
            values = ", ".join(sql_literal(connection, row[name]) for name in names)
            lines.append(f"INSERT INTO `{table}` ({column_list}) VALUES ({values});")
    for ref in plan["_references"]:
        table, column = ref["table_name"], ref["column_name"]
        keys = primary_key(cursor, table)
        cursor.execute(f"SELECT {', '.join(f'`{k}`' for k in keys)}, `{column}` AS ref FROM `{table}` "
                       f"WHERE `{column}` IS NOT NULL")
        for row in cursor.fetchall():
            match = " AND ".join(f"`{k}` = {sql_literal(connection, row[k])}" for k in keys)
            lines.append(f"UPDATE `{table}` SET `{column}` = {sql_literal(connection, row['ref'])} WHERE {match};")
    lines.append("SET FOREIGN_KEY_CHECKS=1;")
    with path.open("w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    return path


def apply_plan(connection, cursor, plan: dict) -> None:
    if plan["replace_tables"]:
        cursor.execute("SET SESSION foreign_key_checks = 0")
        try:
            for ref in plan["_references"]:
                cursor.execute(f"UPDATE `{ref['table_name']}` SET `{ref['column_name']}` = NULL "
                               f"WHERE `{ref['column_name']}` IS NOT NULL")
            connection.commit()
            for table in plan["replace_tables"]:
                cursor.execute(f"DROP TABLE IF EXISTS `{table}`")
            for table in reversed(plan["replace_tables"]):
                cursor.execute(canonical_create(table))
        finally:
            cursor.execute("SET SESSION foreign_key_checks = 1")
    for _, _, statement in plan["_columns"]:
        cursor.execute(statement)
    for _, _, statement in plan["_indexes"]:
        cursor.execute(statement)
    for table, name in plan["_retired"]:
        cursor.execute(f"ALTER TABLE `{table}` DROP INDEX `{name}`")
    for table, column in plan["_defaults"]:
        cursor.execute(f"ALTER TABLE `{table}` ALTER COLUMN `{column}` SET DEFAULT (UTC_TIMESTAMP())")


def remaining_work(cursor) -> list[str]:
    """What still differs from the canonical email tables after a run."""

    plan = build_plan(cursor)
    left = [f"replace {t}" for t in plan["replace_tables"]]
    for key in ("add_columns", "set_indexes", "drop_indexes", "utc_defaults"):
        left += [f"{key}: {item}" for item in plan[key]]
    left += [f"absent column {c}" for c in sync._incompatible_delivery_schema(cursor)]
    return left


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--env-file", required=True)
    parser.add_argument("--expected-host", required=True)
    parser.add_argument("--backup-dir", type=Path,
                        help="Where the dropped rows are written (default: .migration-backups/email-outbox-<host>-<UTC time>)")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    os.umask(0o077)
    connection, lock_held, step = None, False, "connect"
    try:
        sync._load_env_file(Path(args.env_file))
        config = sync._db_config()
        if config["host"] != args.expected_host or config["database"] != "magic_auth":
            raise ValueError("Database target does not match the requested host and magic_auth database")
        connection = sync._connect()
        with connection.cursor() as cursor:
            cursor.execute(f"SET SESSION lock_wait_timeout={LOCK_WAIT_SECONDS}")
            cursor.execute("SELECT GET_LOCK(%s, 0) AS acquired", (LOCK_NAME,))
            lock_held = cursor.fetchone()["acquired"] == 1
            if not lock_held:
                raise ValueError("Another email outbox migration holds the database lock")
            step = "plan"
            plan = build_plan(cursor)
            report = {"target": {"host": config["host"], "database": config["database"]}, "applied": False}
            report.update({k: v for k, v in plan.items() if not k.startswith("_")})
            if args.apply:
                if plan["blockers"]:
                    raise ValueError("Refusing to apply: " + "; ".join(plan["blockers"]))
                if plan["replace_tables"]:
                    step = "backup"
                    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                    backup_dir = args.backup_dir or ROOT / ".migration-backups" / f"email-outbox-{config['host']}-{stamp}"
                    report["backup"] = str(write_backup(connection, cursor, plan, backup_dir))
                step = "apply"
                apply_plan(connection, cursor, plan)
                step = "verify"
                left = remaining_work(cursor)
                if left:
                    raise ValueError("Still different after the migration: " + "; ".join(left))
                report["applied"] = True
            connection.rollback()
        print(json.dumps(report, indent=2, default=str))
        return 1 if plan["blockers"] and not args.apply else 0
    except Exception as exc:
        error = {"step": step, "error_type": type(exc).__name__, "rerun_is_safe": True}
        if exc.args and isinstance(exc.args[0], int):
            error["database_error_code"] = exc.args[0]
        elif isinstance(exc, ValueError):
            error["reason"] = str(exc)
        # Database exceptions can include row values; never print their message.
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
