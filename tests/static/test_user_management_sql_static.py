"""sp_delete_user must report the users row, not the memberships update.

``delete_user`` treats ``rows_affected == 0`` as "not deleted". The procedure used to
return ``ROW_COUNT()`` of its second UPDATE (group memberships), so soft-deleting a
user without active memberships deactivated the account but answered 500, and bulk
delete reported it as "Delete failed".
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.static

ROOT = Path(__file__).resolve().parents[2]
USER_PROCEDURES = ROOT / "schemas" / "stored_procedures" / "01_user_management.sql"


def _procedure_body(name: str) -> str:
    sql = USER_PROCEDURES.read_text(encoding="utf-8")
    match = re.search(rf"CREATE PROCEDURE {name}\(.*?\)\s*BEGIN(.*?)END\$\$", sql, re.S | re.I)
    assert match, f"{name} not found in {USER_PROCEDURES.name}"
    # Drop comments so they cannot satisfy or break the checks below.
    return re.sub(r"--[^\n]*", "", match.group(1))


def test_sp_delete_user_reports_the_users_update_row_count():
    statements = [s.strip() for s in _procedure_body("sp_delete_user").split(";") if s.strip()]

    users_update = next(i for i, s in enumerate(statements) if re.match(r"UPDATE\s+users\b", s, re.I))
    captured = statements[users_update + 1]
    assignment = re.fullmatch(r"SET\s+(\w+)\s*=\s*ROW_COUNT\(\)", captured, re.I)
    assert assignment, f"ROW_COUNT() must be captured right after the users UPDATE, found: {captured!r}"

    final = statements[-1]
    assert re.fullmatch(rf"SELECT\s+{assignment.group(1)}\s+as\s+rows_affected", final, re.I), final
    assert "ROW_COUNT()" not in final.upper()


def test_schema_sync_reapplies_the_user_procedures():
    """Existing databases get the fixed procedure through scripts/schema_sync.py."""
    source = (ROOT / "scripts" / "schema_sync.py").read_text(encoding="utf-8")
    patch_files = re.search(r"PATCH_FILES = \((.*?)\n\)", source, re.S).group(1)

    assert '"stored_procedures/01_user_management.sql"' in patch_files


# Columns every installation had before the credential generation. Any other column in
# these tables reaches an existing database only through a schema_sync COLUMN_PATCHES entry.
_BASELINE_COLUMNS = {
    ("02_create_tables.sql", "users"): {
        "id", "user_hash", "username", "password_hash", "user_type", "role_id",
        "created_at", "last_login", "updated_at", "created_by", "is_active",
    },
    ("09_email_activation_tables.sql", "user_email_link_tokens"): {
        "id", "user_id", "user_email_id", "purpose", "lookup_id", "token_hash",
        "token_fingerprint", "expires_at", "consumed_at", "consumed_ip_hash",
        "consumed_user_agent_hash", "revoked_at", "revocation_reason", "created_at",
        "created_ip_hash",
    },
}


def _canonical_columns(table_file: str, table: str) -> dict[str, str]:
    sql = (ROOT / "schemas" / "tables" / table_file).read_text(encoding="utf-8")
    block = re.search(rf"CREATE TABLE IF NOT EXISTS {table} \((.*?)\n\)", sql, re.S)
    assert block, f"{table} not found in {table_file}"
    columns = {}
    for line in block.group(1).splitlines():
        line = re.sub(r"--.*", "", line).strip().rstrip(",")
        match = re.match(r"([a-z_]+)\s+(.+)", line)
        if match and match.group(1) not in {"primary", "unique", "key", "index", "constraint", "foreign"}:
            columns[match.group(1)] = match.group(2)
    return columns


def test_schema_sync_adds_every_new_user_and_token_column_to_existing_databases():
    """CREATE TABLE IF NOT EXISTS never alters a live table.

    Without a column patch, the canonical procedures install over a table that lacks the
    column, and every login fails at runtime with a short result row.
    """
    from scripts import schema_sync

    patches = dict(schema_sync.COLUMN_PATCHES)
    for (table_file, table), baseline in _BASELINE_COLUMNS.items():
        for column, definition in _canonical_columns(table_file, table).items():
            if column in baseline:
                continue
            label = f"{table}.{column}"
            assert label in patches, f"{label} has no COLUMN_PATCHES entry in scripts/schema_sync.py"
            patched = re.fullmatch(
                rf"ALTER TABLE {table} ADD COLUMN {column} (.+?)(?: AFTER \w+)?", patches[label].strip()
            )
            assert patched and patched.group(1) == definition, (label, patches[label], definition)
            assert (table, column) in schema_sync.GENERATION_COLUMNS, f"--verify does not check {label}"


def test_schema_sync_adds_the_auth_cleanup_index():
    from scripts import schema_sync

    sql = (ROOT / "schemas" / "tables" / "02_create_tables.sql").read_text(encoding="utf-8")
    assert "INDEX idx_users_auth_cleanup (auth_cleanup_after)" in sql
    assert any(
        (table, name, action) == ("users", "idx_users_auth_cleanup", "add")
        and sql_text.endswith("ADD INDEX idx_users_auth_cleanup (auth_cleanup_after)")
        for _, table, name, action, sql_text in schema_sync.INDEX_PATCHES
    )
