"""scripts/migrations/email_outbox_rebuild.py must produce the canonical email tables.

The script rebuilds the outbox from the canonical CREATE TABLE statements, but adds the
other email columns and indexes with its own ALTER statements. These checks keep those
statements equal to the canonical SQL, so a migrated database matches a fresh one.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from scripts.migrations import email_outbox_rebuild as migration

pytestmark = pytest.mark.static

ROOT = Path(__file__).resolve().parents[2]
TABLES = ROOT / "schemas" / "tables"


def _create_block(table: str) -> str:
    for path in sorted(TABLES.glob("*.sql")):
        block = re.search(rf"CREATE TABLE IF NOT EXISTS {table} \((.*?)\n\)", path.read_text(encoding="utf-8"), re.S)
        if block:
            return block.group(1)
    raise AssertionError(f"no canonical CREATE TABLE for {table}")


def _lines(table: str) -> list[str]:
    return [re.sub(r"--.*", "", line).strip().rstrip(",") for line in _create_block(table).splitlines()]


def _column_definition(table: str, column: str) -> str:
    for line in _lines(table):
        match = re.fullmatch(rf"{column}\s+(.+)", line)
        if match:
            return match.group(1)
    raise AssertionError(f"{table}.{column} is not in the canonical CREATE TABLE")


def test_the_outbox_tables_come_from_the_canonical_sql():
    for table in (migration.MESSAGES, migration.ATTEMPTS):
        assert migration.canonical_create(table).startswith(f"CREATE TABLE IF NOT EXISTS {table}")


def test_added_columns_match_the_canonical_definitions():
    for table, column, statement in migration.ADDED_COLUMNS:
        added = re.fullmatch(rf"ALTER TABLE {table} ADD COLUMN {column} (.+?)(?: AFTER \w+)?", statement)
        assert added, statement
        assert added.group(1) == _column_definition(table, column), (table, column)


def test_indexes_match_the_canonical_keys():
    for table, name, unique, columns in migration.CANONICAL_INDEXES:
        declared = [
            match for line in _lines(table)
            if (match := re.fullmatch(rf"(UNIQUE KEY|INDEX|KEY) {name} \((.+)\)", line))
        ]
        assert len(declared) == 1, f"{table}.{name} is not declared once in the canonical SQL"
        kind, declared_columns = declared[0].groups()
        assert (kind == "UNIQUE KEY") == unique, (table, name)
        assert tuple(c.strip() for c in declared_columns.split(",")) == columns, (table, name)


def test_utc_defaults_match_the_canonical_definitions():
    for table, column in migration.UTC_DEFAULTS:
        assert "DEFAULT (UTC_TIMESTAMP())" in _column_definition(table, column), (table, column)


def test_every_outbox_status_is_classified():
    """A status the script does not list as finished blocks the rebuild, so a new status
    that still needs delivery can never be dropped by accident."""
    statuses = re.search(r"ENUM\((.+)\)", _column_definition("email_messages", "status")).group(1)
    statuses = {s.strip().strip("'") for s in statuses.split(",")}
    assert set(migration.FINISHED_STATUSES) <= statuses
    assert statuses - set(migration.FINISHED_STATUSES) == {"pending", "processing", "retry"}


def test_binary_values_are_written_as_hex():
    assert migration.sql_literal(None, b"\x00\xff\xd8") == "X'00ffd8'"
    assert migration.sql_literal(None, bytearray(b"")) == "X''"
