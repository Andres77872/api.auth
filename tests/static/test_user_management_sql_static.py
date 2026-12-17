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


ACTIVITY_TRIGGERS = ROOT / "schemas" / "triggers" / "01_activity_logging_triggers.sql"


def _trigger_body(name: str) -> str:
    sql = ACTIVITY_TRIGGERS.read_text(encoding="utf-8")
    match = re.search(rf"CREATE TRIGGER {name}\b.*?\bBEGIN(.*?)\nEND//", sql, re.S)
    assert match, f"{name} not found in {ACTIVITY_TRIGGERS.name}"
    return re.sub(r"--[^\n]*", "", match.group(1))


def test_sp_update_last_login_changes_only_last_login_and_skips_a_noop():
    """An UPDATE that matches a row fires the users triggers even when nothing changes."""
    body = " ".join(_procedure_body("sp_update_last_login").split())

    assert body == "UPDATE users SET last_login = NOW() WHERE id = p_user_id AND NOT (last_login <=> NOW());"


def _only_last_login_columns(trigger: str) -> set[str]:
    """Columns that the trigger's "only last_login changed" test holds equal."""
    flag = re.search(r"SET v_only_last_login = \((.*?)\);", _trigger_body(trigger), re.S)
    assert flag, f"{trigger} must compute v_only_last_login"

    terms = [" ".join(term.split()) for term in re.split(r"\bAND\b", flag.group(1))]
    assert terms[0] == "NOT (OLD.last_login <=> NEW.last_login)"
    compared = set()
    for term in terms[1:]:
        match = re.fullmatch(r"\((?:BINARY )?OLD\.(\w+) <=> (?:BINARY )?NEW\.(\w+)\)", term)
        assert match and match.group(1) == match.group(2), term
        compared.add(match.group(1))
    return compared


# Every users column but the sign-in stamp and the timestamp that tr_users_updated_at keeps.
# A new users column must join both triggers' comparison.
_ACCOUNT_COLUMNS = set(_canonical_columns("02_create_tables.sql", "users")) - {"last_login", "updated_at"}


def test_user_update_trigger_logs_nothing_when_only_last_login_changed():
    """Every sign-in stamps last_login, and the sign-in already has its own activity row.

    The trigger compares every other account column, so an update that also changes
    anything else is still logged.
    """
    assert _only_last_login_columns("trg_after_user_update") == _ACCOUNT_COLUMNS

    body = _trigger_body("trg_after_user_update")
    guarded = re.search(r"IF NOT v_only_last_login THEN(.*?)END IF;", body, re.S)
    assert guarded and "INSERT INTO activity_logs" in guarded.group(1)
    assert body.count("INSERT INTO activity_logs") == 1


def test_a_sign_in_stamp_leaves_updated_at_alone():
    """updated_at records account changes; tr_users_updated_at skips the same stamp."""
    assert _only_last_login_columns("tr_users_updated_at") == _ACCOUNT_COLUMNS

    body = " ".join(_trigger_body("tr_users_updated_at").split())
    assert body.endswith("IF NOT v_only_last_login THEN SET NEW.updated_at = NOW(); END IF;")

    # Existing databases get it because schema_sync re-applies this file, which drops the
    # old definition first. A fresh install must not create a second copy beforehand.
    triggers = ACTIVITY_TRIGGERS.read_text(encoding="utf-8")
    assert "DROP TRIGGER IF EXISTS tr_users_updated_at//" in triggers
    constraints = (ROOT / "schemas" / "tables" / "04_add_constraints.sql").read_text(encoding="utf-8")
    assert "CREATE TRIGGER tr_users_updated_at" not in constraints

    source = (ROOT / "scripts" / "schema_sync.py").read_text(encoding="utf-8")
    patch_files = re.search(r"PATCH_FILES = \((.*?)\n\)", source, re.S).group(1)
    assert '"triggers/01_activity_logging_triggers.sql"' in patch_files
