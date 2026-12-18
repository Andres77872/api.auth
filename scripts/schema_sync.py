#!/usr/bin/env python3
"""Audit and apply canonical MySQL schema catch-up for the dev database.

This tool is intentionally conservative: it does not drop or recreate the
database. It applies only canonical schema files and explicit stale-artifact
cleanup that can be verified from the checked-out SQL.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import pymysql
import pymysql.cursors


ROOT = Path(__file__).resolve().parents[1]
SCHEMAS_DIR = ROOT / "schemas"

PATCH_FILES = (
    "tables/15_group_scope.sql",
    "tables/09_email_activation_tables.sql",
    "tables/10_external_accounts.sql",
    "tables/11_patreon_entitlements.sql",
    "tables/13_oauth_connections.sql",
    "tables/14_assistant.sql",
    "tables/16_mcp_oauth.sql",
    "tables/06_create_views.sql",
    "stored_procedures/01_user_management.sql",
    "stored_procedures/02_user_groups.sql",
    "stored_procedures/03_projects.sql",
    "stored_procedures/04_project_groups.sql",
    "stored_procedures/05_global_roles.sql",
    "stored_procedures/06_permission_assignments.sql",
    "stored_procedures/07_sessions_analytics.sql",
    "stored_procedures/08_admin_operations.sql",
    "stored_procedures/09_system_maintenance.sql",
    "stored_procedures/10_error_logging.sql",
    "stored_procedures/11_activity_logging.sql",
    "stored_procedures/12_activity_context.sql",
    "stored_procedures/13_api_keys.sql",
    "stored_procedures/14_email_activation.sql",
    "stored_procedures/15_external_accounts.sql",
    "stored_procedures/16_patreon_entitlements.sql",
    "stored_procedures/17_billing_provider_facts.sql",
    "stored_procedures/18_billing_groups.sql",
    "stored_procedures/19_oauth_connections.sql",
    "triggers/01_activity_logging_triggers.sql",
    "triggers/02_permission_activity_triggers.sql",
    "triggers/03_api_key_activity_triggers.sql",
    "triggers/04_email_activation_triggers.sql",
    "triggers/05_external_accounts_triggers.sql",
    "triggers/06_patreon_entitlements_triggers.sql",
    "triggers/07_billing_provider_facts_triggers.sql",
    "triggers/08_oauth_connections_triggers.sql",
    "triggers/09_group_scope_triggers.sql",
)

# Shared with the targeted Patreon upgrade. Existing observations start at
# version zero. An older queued job must never guess a new account identity.
PATREON_COLUMN_PATCHES = (
    ("patreon_entitlements_current.observation_version",
     "ALTER TABLE patreon_entitlements_current ADD COLUMN observation_version BIGINT UNSIGNED NOT NULL DEFAULT 0"),
    ("patreon_sync_jobs.expected_external_account_id",
     "ALTER TABLE patreon_sync_jobs ADD COLUMN expected_external_account_id VARCHAR(64) NULL"),
    ("patreon_sync_jobs.claim_version",
     "ALTER TABLE patreon_sync_jobs ADD COLUMN claim_version BIGINT UNSIGNED NOT NULL DEFAULT 0"),
)

# Additive column catch-up for existing DBs (MySQL has no ADD COLUMN IF NOT EXISTS).
COLUMN_PATCHES = (
    *PATREON_COLUMN_PATCHES,
    ("mcp_oauth_resources.profiles", "ALTER TABLE mcp_oauth_resources ADD COLUMN profiles JSON NULL"),
    ("mcp_oauth_resources.non_revoking_edits",
     "ALTER TABLE mcp_oauth_resources ADD COLUMN non_revoking_edits BIGINT UNSIGNED NULL"),
    ("mcp_oauth_clients.non_revoking_edits",
     "ALTER TABLE mcp_oauth_clients ADD COLUMN non_revoking_edits BIGINT UNSIGNED NULL"),
    ("mcp_oauth_resources.admin_only",
     "ALTER TABLE mcp_oauth_resources ADD COLUMN admin_only BOOLEAN NOT NULL DEFAULT FALSE"),
    ("user_project_api_keys.root_owner_authorized",
     "ALTER TABLE user_project_api_keys ADD COLUMN root_owner_authorized BOOLEAN NULL DEFAULT NULL"),
    ("api_audit_log.endpoint_digest", "ALTER TABLE api_audit_log ADD COLUMN endpoint_digest BINARY(32) NULL"),
    ("api_audit_log.affected_project_id", "ALTER TABLE api_audit_log ADD COLUMN affected_project_id VARCHAR(64) NULL"),
    ("activity_logs.affected_project_id", "ALTER TABLE activity_logs ADD COLUMN affected_project_id VARCHAR(64) NULL"),
    ("user_groups.scope_project_id", "ALTER TABLE user_groups ADD COLUMN scope_project_id VARCHAR(64) NULL"),
    ("project_groups.scope_project_id", "ALTER TABLE project_groups ADD COLUMN scope_project_id VARCHAR(64) NULL"),
    # Credential generation (session revocation). The v_users view and the user and reset
    # procedures read these columns, so they must exist before PATCH_FILES runs. Existing
    # users and outstanding reset tokens both start at generation 1, so they stay valid.
    ("users.auth_generation",
     "ALTER TABLE users ADD COLUMN auth_generation BIGINT UNSIGNED NOT NULL DEFAULT 1 AFTER password_hash"),
    ("users.preserved_session",
     "ALTER TABLE users ADD COLUMN preserved_session BINARY(32) NULL AFTER auth_generation"),
    ("users.auth_cleanup_after",
     "ALTER TABLE users ADD COLUMN auth_cleanup_after DATETIME NULL AFTER preserved_session"),
    ("users.auth_cleanup_attempts",
     "ALTER TABLE users ADD COLUMN auth_cleanup_attempts SMALLINT UNSIGNED NOT NULL DEFAULT 0 AFTER auth_cleanup_after"),
    ("user_email_link_tokens.auth_generation",
     "ALTER TABLE user_email_link_tokens ADD COLUMN auth_generation BIGINT UNSIGNED NOT NULL DEFAULT 1 AFTER token_hash"),
    (
        "billing_groups.last_catalog_synced_at",
        "ALTER TABLE billing_groups ADD COLUMN last_catalog_synced_at DATETIME NULL",
    ),
    (
        "billing_groups.catalog_sync_status",
        "ALTER TABLE billing_groups ADD COLUMN catalog_sync_status ENUM('never','ok','drift','error') NOT NULL DEFAULT 'never'",
    ),
    (
        "billing_groups.catalog_sync_error_redacted",
        "ALTER TABLE billing_groups ADD COLUMN catalog_sync_error_redacted TEXT NULL",
    ),
    # Per-group sync capability. Off by default: the code before it ignores the column.
    (
        "billing_groups.sync_enabled",
        "ALTER TABLE billing_groups ADD COLUMN sync_enabled BOOLEAN NOT NULL DEFAULT FALSE AFTER webhooks_enabled",
    ),
    # Namespace-keyed external identities (docs/USAGE/oauth). Additive: the HMAC input and
    # the pepper are untouched, so every existing link keeps resolving.
    (
        "user_external_accounts.identity_namespace",
        "ALTER TABLE user_external_accounts ADD COLUMN identity_namespace VARCHAR(191) NOT NULL DEFAULT '' AFTER provider",
    ),
    (
        "user_external_accounts.connection_id",
        "ALTER TABLE user_external_accounts ADD COLUMN connection_id VARCHAR(64) NULL AFTER identity_namespace",
    ),
    (
        "user_external_accounts.active_user_namespace",
        """
        ALTER TABLE user_external_accounts ADD COLUMN active_user_namespace VARCHAR(256)
            GENERATED ALWAYS AS (
                CASE WHEN status = 'linked' THEN CONCAT(user_id, ':', identity_namespace) ELSE NULL END
            ) VIRTUAL
        """,
    ),
)

# Idempotent data backfills, run after PATCH_FILES. Existing rows predate the namespace
# column; their namespace is their provider ('google', 'patreon').
DATA_PATCHES = (
    (
        "user_external_accounts.identity_namespace backfill",
        "SELECT COUNT(*) AS count FROM user_external_accounts WHERE identity_namespace = ''",
        "UPDATE user_external_accounts SET identity_namespace = provider WHERE identity_namespace = ''",
    ),
)

# Index swap for the namespace-keyed identity, run after the backfill. Each entry is
# (label, table, index_name, action, sql); 'add' runs when the index is missing, 'drop'
# when it is still present. No row is ever deleted.
INDEX_PATCHES = (
    ("add API audit project/time index", "api_audit_log", "idx_affected_project_time", "add",
     "ALTER TABLE api_audit_log ADD INDEX idx_affected_project_time (affected_project_id, request_timestamp DESC)"),
    ("add activity project/time index", "activity_logs", "idx_affected_project_time", "add",
     "ALTER TABLE activity_logs ADD INDEX idx_affected_project_time (affected_project_id, created_at DESC)"),
    (
        "add uk_external_accounts_active_namespace_sub",
        "user_external_accounts",
        "uk_external_accounts_active_namespace_sub",
        "add",
        "ALTER TABLE user_external_accounts ADD UNIQUE KEY uk_external_accounts_active_namespace_sub (identity_namespace, active_provider_sub_hash)",
    ),
    (
        "add uk_external_accounts_user_namespace",
        "user_external_accounts",
        "uk_external_accounts_user_namespace",
        "add",
        "ALTER TABLE user_external_accounts ADD UNIQUE KEY uk_external_accounts_user_namespace (active_user_namespace)",
    ),
    (
        "drop provider-keyed uk_external_accounts_active_sub",
        "user_external_accounts",
        "uk_external_accounts_active_sub",
        "drop",
        "ALTER TABLE user_external_accounts DROP INDEX uk_external_accounts_active_sub",
    ),
    (
        "drop provider-keyed uk_external_accounts_user_provider",
        "user_external_accounts",
        "uk_external_accounts_user_provider",
        "drop",
        "ALTER TABLE user_external_accounts DROP INDEX uk_external_accounts_user_provider",
    ),
)

INDEX_PATCHES += (
    ("add idx_users_auth_cleanup", "users", "idx_users_auth_cleanup", "add",
     "ALTER TABLE users ADD INDEX idx_users_auth_cleanup (auth_cleanup_after)"),
    ("drop retired idx_email", "users", "idx_email", "drop", "ALTER TABLE users DROP INDEX idx_email"),
    ("drop retired idx_users_email_password", "users", "idx_users_email_password", "drop", "ALTER TABLE users DROP INDEX idx_users_email_password"),
    ("drop retired idx_pob_init_mode", "project_oauth_bindings", "idx_pob_init_mode", "drop", "ALTER TABLE project_oauth_bindings DROP INDEX idx_pob_init_mode"),
)

# Plain (non-unique) indexes added to existing Patreon tables for the admin lists, the
# tier-map-miss metric and retention. CREATE TABLE IF NOT EXISTS never adds them to a
# live table, so they are patched in the same idempotent way.
INDEX_PATCHES += (
    (
        "add idx_patreon_current_updated",
        "patreon_entitlements_current",
        "idx_patreon_current_updated",
        "add",
        "ALTER TABLE patreon_entitlements_current ADD INDEX idx_patreon_current_updated (updated_at)",
    ),
    (
        "add idx_patreon_history_reason_time",
        "patreon_entitlement_history",
        "idx_patreon_history_reason_time",
        "add",
        "ALTER TABLE patreon_entitlement_history ADD INDEX idx_patreon_history_reason_time (reason, observed_at)",
    ),
    (
        "add idx_patreon_sync_created",
        "patreon_sync_jobs",
        "idx_patreon_sync_created",
        "add",
        "ALTER TABLE patreon_sync_jobs ADD INDEX idx_patreon_sync_created (created_at)",
    ),
    (
        "add idx_patreon_sync_terminal",
        "patreon_sync_jobs",
        "idx_patreon_sync_terminal",
        "add",
        "ALTER TABLE patreon_sync_jobs ADD INDEX idx_patreon_sync_terminal (status, completed_at)",
    ),
)

# The purchase ownership check looks a purchase up by each provider id. Without these two
# indexes that lookup reads, and locks, every row of billing_purchase_events.
# scripts/migrations/billing_purchase_indexes.py adds the same two on a production database.
INDEX_PATCHES += (
    (
        "add idx_billing_purchase_payment_hmac",
        "billing_purchase_events",
        "idx_billing_purchase_payment_hmac",
        "add",
        "ALTER TABLE billing_purchase_events ADD INDEX idx_billing_purchase_payment_hmac (provider, provider_payment_intent_id_hmac)",
    ),
    (
        "add idx_billing_purchase_charge_hmac",
        "billing_purchase_events",
        "idx_billing_purchase_charge_hmac",
        "add",
        "ALTER TABLE billing_purchase_events ADD INDEX idx_billing_purchase_charge_hmac (provider, provider_charge_id_hmac)",
    ),
)

# Generated columns made obsolete by INDEX_PATCHES; dropped only once their index is gone.
STALE_COLUMNS = (
    ("user_external_accounts", "active_user_provider"),
    ("users", "email"),
    ("project_oauth_bindings", "init_mode"),
    ("project_oauth_bindings", "legacy_redeem_url_ciphertext"),
    ("project_oauth_bindings", "legacy_redeem_token_ciphertext"),
    ("project_oauth_bindings", "legacy_redeem_key_id"),
)

CANONICAL_ENUMS = {
    ("user_external_accounts", "provider"): "enum('google','patreon','github','discord','microsoft','oidc')",
    (
        "email_messages",
        "purpose",
    ): "enum('email_activation','password_reset','admin_password_reset','security_notification','delivery_operation','patreon_link_proof')",
    (
        "email_delivery_attempts",
        "status",
    ): "enum('sent','temporary_failure','permanent_failure','suppressed','cancelled','dispatching','uncertain')",
}

# Credential-generation columns as information_schema reports them, checked by --verify.
GENERATION_COLUMNS = {
    ("api_audit_log", "endpoint_digest"): "binary(32)",
    ("users", "auth_generation"): "bigint unsigned",
    ("users", "preserved_session"): "binary(32)",
    ("users", "auth_cleanup_after"): "datetime",
    ("users", "auth_cleanup_attempts"): "smallint unsigned",
    ("user_email_link_tokens", "auth_generation"): "bigint unsigned",
    ("email_messages", "claim_id"): "char(32)",
    ("email_messages", "status_revision"): "bigint unsigned",
    ("email_messages", "status_uncertain"): "tinyint unsigned",
    ("email_messages", "delivery_ref"): "char(32)",
    ("email_provider_events", "event_digest"): "binary(32)",
    ("email_messages", "delivery_envelope"): "longblob",
    ("email_messages", "template_revision"): "int",
    ("email_messages", "template_version"): "int",
    ("email_messages", "template_digest"): "char(64)",
    ("email_messages", "reconcile_until"): "datetime",
    ("email_delivery_attempts", "claim_id"): "char(32)",
    ("email_template_catalog", "builtin_digest"): "char(64)",
}

ENUM_PATCHES = (
    (
        "user_external_accounts.provider",
        # Widened only by APPENDING values; 'google','patreon' keep their positions.
        "ALTER TABLE user_external_accounts MODIFY provider ENUM('google','patreon','github','discord','microsoft','oidc') NOT NULL",
    ),
    (
        "email_messages.purpose",
        """
        ALTER TABLE email_messages
            MODIFY purpose ENUM(
                'email_activation',
                'password_reset',
                'admin_password_reset',
                'security_notification',
                'delivery_operation',
                'patreon_link_proof'
            ) NOT NULL
        """,
    ),
    (
        "email_delivery_attempts.status",
        """
        ALTER TABLE email_delivery_attempts
            MODIFY status ENUM(
                'sent',
                'temporary_failure',
                'permanent_failure',
                'suppressed',
                'cancelled',
                'dispatching',
                'uncertain'
            ) NOT NULL
        """,
    ),
)

STALE_VIEWS = ("v_active_user_sessions",)
STALE_TRIGGERS = ("tr_validate_session_expiry", "trg_after_session_insert", "trg_after_session_update")
STALE_TABLES = ("user_sessions",)

STALE_PROCEDURES = (
    "sp_record_email_delivery_attempt",
    "sp_email_enqueue_patreon_link_proof",
    "sp_cleanup_expired_sessions",
    "sp_get_project_stats",
    "sp_backfill_legacy_user_emails",
    "sp_oauth_binding_set_legacy_redeem",
    "sp_oauth_binding_get_legacy_redeem",
    "sp_oauth_binding_list_legacy",
)
STALE_TEMPLATE_CODE = "free_credit_invite"


@dataclass(frozen=True)
class Drift:
    kind: str
    missing_in_db: tuple[str, ...]
    extra_in_db: tuple[str, ...]


def _load_env_file(path: Path) -> None:
    if not path.exists():
        raise SystemExit(f"Env file not found: {path}")

    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if (
            len(value) >= 2
            and value[0] == value[-1]
            and value[0] in {"'", '"'}
        ):
            value = value[1:-1]
        os.environ.setdefault(key, value)


def _db_config() -> dict[str, object]:
    return {
        "host": os.getenv("DB_HOST", "localhost"),
        "port": int(os.getenv("DB_PORT", "3306")),
        "user": os.getenv("DB_USER", "root"),
        "password": os.getenv("DB_MYSQL_PASSWORD"),
        "database": os.getenv("DB_NAME", "magic_auth"),
        "charset": "utf8mb4",
        "cursorclass": pymysql.cursors.DictCursor,
        "autocommit": False,
        "init_command": "SET SESSION time_zone='+00:00'",
        "connect_timeout": 10,
        "read_timeout": 30,
        "write_timeout": 30,
    }


def _connect():
    cfg = _db_config()
    if not cfg["password"]:
        raise SystemExit("Missing DB_MYSQL_PASSWORD")
    return pymysql.connect(**cfg)


def _target_label() -> str:
    cfg = _db_config()
    return f"{cfg['host']}:{cfg['port']}/{cfg['database']} as {cfg['user']} (password redacted)"


def _split_sql_statements(sql_content: str) -> list[str]:
    current_delimiter = ";"
    current_statement: list[str] = []
    statements: list[str] = []

    def flush() -> None:
        if not current_statement:
            return
        stmt = "\n".join(current_statement).strip()
        current_statement.clear()
        if stmt:
            statements.append(stmt)

    for line in sql_content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("--"):
            continue
        if stripped.upper().startswith("DELIMITER"):
            flush()
            parts = stripped.split()
            if len(parts) > 1:
                current_delimiter = parts[1]
            continue

        current_statement.append(line)
        if stripped.endswith(current_delimiter):
            stmt = "\n".join(current_statement).strip()
            if current_delimiter == ";":
                stmt = stmt[:-1].strip()
            else:
                stmt = stmt[: -len(current_delimiter)].strip()
            current_statement.clear()
            if stmt:
                statements.append(stmt)

    flush()
    return statements


def _execute_statements(cursor, statements: Iterable[str]) -> int:
    count = 0
    for statement in statements:
        try:
            cursor.execute(statement)
        except Exception:
            # DDL commits implicitly, so everything before this statement is already live
            # and rollback() cannot undo it. Show where the run stopped; re-running --apply
            # converges because every statement is idempotent.
            head = " ".join(statement.split())[:160]
            print(f"  ! failed after {count} statement(s) of this file, at: {head}", file=sys.stderr)
            raise
        count += 1
    return count


def _run_sql_file(cursor, relative_path: str) -> int:
    path = SCHEMAS_DIR / relative_path
    if not path.exists():
        raise SystemExit(f"Missing canonical SQL file: {path}")
    statements = _split_sql_statements(path.read_text(encoding="utf-8"))
    return _execute_statements(cursor, statements)


def _column_type(cursor, table: str, column: str) -> str | None:
    cursor.execute(
        """
        SELECT COLUMN_TYPE
        FROM information_schema.columns
        WHERE table_schema = DATABASE()
          AND table_name = %s
          AND column_name = %s
        """,
        (table, column),
    )
    row = cursor.fetchone()
    return None if row is None else str(row["COLUMN_TYPE"]).lower()


def _table_exists(cursor, table: str) -> bool:
    cursor.execute(
        """
        SELECT COUNT(*) AS count
        FROM information_schema.tables
        WHERE table_schema = DATABASE()
          AND table_name = %s
        """,
        (table,),
    )
    return int(cursor.fetchone()["count"]) == 1


def _apply_enum_patches(cursor, *, dry_run: bool) -> list[str]:
    changed: list[str] = []
    for label, sql in ENUM_PATCHES:
        table, column = label.split(".", 1)
        current = _column_type(cursor, table, column)
        expected = CANONICAL_ENUMS[(table, column)]
        if current is None:
            changed.append(f"skip missing column {label}; canonical files will create it if needed")
            continue
        if current == expected:
            continue
        changed.append(f"widen {label}: {current} -> {expected}")
        if not dry_run:
            cursor.execute(sql)
    return changed


def _widen_mcp_client_ids(cursor, *, dry_run: bool) -> list[str]:
    """Extend both sides of the client FK without dropping it or rewriting grants."""
    pending = []
    for table in ("mcp_oauth_clients", "mcp_oauth_bindings"):
        if not _table_exists(cursor, table):
            continue  # The canonical table file creates it at the current width.
        cursor.execute(
            """SELECT COLUMN_TYPE, COLLATION_NAME, IS_NULLABLE FROM information_schema.columns
               WHERE table_schema=DATABASE() AND table_name=%s AND column_name='client_id'""",
            (table,),
        )
        row = cursor.fetchone()
        if (not row or row["COLLATION_NAME"] != "ascii_bin" or row["IS_NULLABLE"] != "NO"
                or row["COLUMN_TYPE"] not in {"varchar(100)", "varchar(255)"}):
            raise ValueError(f"Unexpected {table}.client_id definition. Review the schema before upgrading.")
        if row["COLUMN_TYPE"] == "varchar(100)":
            pending.append(table)
    if not dry_run:
        # Both ASCII widths have a one-byte length prefix. Fail rather than
        # copying a table or disabling FK checks if the server can't do this online.
        for table in pending:
            cursor.execute(f"ALTER TABLE {table} MODIFY COLUMN client_id "
                           "VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL, "
                           "ALGORITHM=INPLACE, LOCK=NONE")
    return [f"widen {table}.client_id: varchar(100) -> varchar(255)" for table in pending]


def _apply_column_patches(cursor, *, dry_run: bool, mcp_only: bool = False) -> list[str]:
    changed = _widen_mcp_client_ids(cursor, dry_run=dry_run)
    for label, sql in COLUMN_PATCHES:
        table, column = label.split(".", 1)
        if mcp_only and not table.startswith("mcp_oauth_"):
            continue
        if table.startswith("patreon_") and not _table_exists(cursor, table):
            # The canonical table file will include these columns on first install.
            continue
        if (table in {"mcp_oauth_resources", "mcp_oauth_clients", "user_email_link_tokens"}
                and not _table_exists(cursor, table)):
            # Older installations may predate OAuth or email activation. Tables 16 and 09
            # create these tables below, with the column already in place.
            continue
        if _column_type(cursor, table, column) is not None:
            continue
        changed.append(f"add column {label}")
        if not dry_run:
            cursor.execute(sql)
    return changed


def _index_exists(cursor, table: str, index_name: str) -> bool:
    cursor.execute(
        """
        SELECT COUNT(*) AS count
        FROM information_schema.statistics
        WHERE table_schema = DATABASE()
          AND table_name = %s
          AND index_name = %s
        """,
        (table, index_name),
    )
    return int(cursor.fetchone()["count"]) > 0


def _apply_data_patches(cursor, *, dry_run: bool) -> list[str]:
    changed: list[str] = []
    for label, count_sql, update_sql in DATA_PATCHES:
        table = label.split(".", 1)[0]
        column = label.split(".", 1)[1].split(" ", 1)[0]
        if not _table_exists(cursor, table) or _column_type(cursor, table, column) is None:
            # Only reachable in a dry run: --apply adds the column first. Say what will
            # happen rather than "skip", which hides the one bulk UPDATE of the plan.
            total = 0
            if _table_exists(cursor, table):
                cursor.execute(f"SELECT COUNT(*) AS count FROM {table}")
                total = int(cursor.fetchone()["count"])
            changed.append(f"{label}: runs once the column is added ({total} existing row(s))")
            continue
        cursor.execute(count_sql)
        pending = int(cursor.fetchone()["count"])
        if pending == 0:
            continue
        changed.append(f"{label}: {pending} row(s)")
        if not dry_run:
            cursor.execute(update_sql)
    return changed


def _apply_index_patches(cursor, *, dry_run: bool) -> list[str]:
    changed: list[str] = []
    for label, table, index_name, action, sql in INDEX_PATCHES:
        if not _table_exists(cursor, table):
            continue
        present = _index_exists(cursor, table, index_name)
        if (action == "add" and present) or (action == "drop" and not present):
            continue
        changed.append(label)
        if not dry_run:
            cursor.execute(sql)
    for table, column in STALE_COLUMNS:
        if _table_exists(cursor, table) and _column_type(cursor, table, column) is not None:
            changed.append(f"drop retired column {table}.{column}")
            if not dry_run:
                cursor.execute(f"ALTER TABLE {table} DROP COLUMN {column}")
    return changed


def _extract_patreon_activity_upsert() -> str:
    source = (SCHEMAS_DIR / "tables/08_activity_logging_tables.sql").read_text(
        encoding="utf-8"
    )
    marker = "-- Patreon Entitlement/Link Activities"
    start = source.find(marker)
    if start < 0:
        raise SystemExit("Could not find Patreon activity catalog block")
    insert_start = source.find("INSERT INTO activity_catalog", start)
    update_end = source.find("is_active = VALUES(is_active);", insert_start)
    if insert_start < 0 or update_end < 0:
        raise SystemExit("Could not extract Patreon activity catalog upsert")
    update_end += len("is_active = VALUES(is_active);")
    return source[insert_start:update_end]


def _extract_oauth_activity_upsert() -> str:
    source = (SCHEMAS_DIR / "tables/08_activity_logging_tables.sql").read_text(encoding="utf-8")
    marker = "-- Provider-agnostic OAuth Activities"
    start = source.find(marker)
    if start < 0:
        raise SystemExit("Could not find OAuth activity catalog block")
    insert_start = source.find("INSERT INTO activity_catalog", start)
    update_end = source.find("is_active = VALUES(is_active);", insert_start)
    if insert_start < 0 or update_end < 0:
        raise SystemExit("Could not extract OAuth activity catalog upsert")
    return source[insert_start : update_end + len("is_active = VALUES(is_active);")]


def _apply_oauth_activity_catalog(cursor, *, dry_run: bool) -> str:
    cursor.execute("SELECT COUNT(*) AS count FROM activity_catalog WHERE activity_code LIKE 'oauth\\_%'")
    before = int(cursor.fetchone()["count"])
    if dry_run:
        return f"upsert provider-agnostic OAuth activity catalog rows (currently {before})"
    cursor.execute(_extract_oauth_activity_upsert())
    return "upserted provider-agnostic OAuth activity catalog rows"


def _apply_patreon_activity_catalog(cursor, *, dry_run: bool) -> str:
    cursor.execute(
        """
        SELECT COUNT(*) AS count
        FROM activity_catalog
        WHERE activity_code LIKE 'patreon_%'
        """
    )
    before = int(cursor.fetchone()["count"])
    if dry_run:
        return f"upsert Patreon activity catalog rows (currently {before})"
    cursor.execute(_extract_patreon_activity_upsert())
    return "upserted Patreon activity catalog rows"


def _cleanup_stale_objects(cursor, *, dry_run: bool) -> list[str]:
    actions: list[str] = []
    for procedure in STALE_PROCEDURES:
        cursor.execute(
            """
            SELECT COUNT(*) AS count
            FROM information_schema.routines
            WHERE routine_schema = DATABASE()
              AND routine_type = 'PROCEDURE'
              AND routine_name = %s
            """,
            (procedure,),
        )
        if int(cursor.fetchone()["count"]) > 0:
            actions.append(f"drop stale procedure {procedure}")
            if not dry_run:
                cursor.execute(f"DROP PROCEDURE IF EXISTS {procedure}")

    for kind, names, metadata_table, schema_column, name_column in (
        ("VIEW", STALE_VIEWS, "views", "table_schema", "table_name"),
        ("TRIGGER", STALE_TRIGGERS, "triggers", "trigger_schema", "trigger_name"),
        ("TABLE", STALE_TABLES, "tables", "table_schema", "table_name"),
    ):
        for name in names:
            cursor.execute(
                f"SELECT COUNT(*) AS count FROM information_schema.{metadata_table} "
                f"WHERE {schema_column} = DATABASE() AND {name_column} = %s",
                (name,),
            )
            if int(cursor.fetchone()["count"]):
                actions.append(f"drop retired {kind.lower()} {name}")
                if not dry_run:
                    cursor.execute(f"DROP {kind} IF EXISTS {name}")

    if _table_exists(cursor, "activity_catalog"):
        cursor.execute("SELECT COUNT(*) AS count FROM activity_catalog "
                       "WHERE activity_code LIKE 'google\\_oauth\\_%' AND is_active = TRUE")
        if int(cursor.fetchone()["count"]):
            actions.append("deactivate retired Google OAuth activity catalog rows; keep audit history")
            if not dry_run:
                cursor.execute("UPDATE activity_catalog SET is_active = FALSE "
                               "WHERE activity_code LIKE 'google\\_oauth\\_%' AND is_active = TRUE")

    # The stale template is DEACTIVATED, never deleted. Removing its catalog row (below)
    # already makes the code unreachable -- rendering and the admin listing both resolve
    # through email_template_catalog -- so a DELETE would add nothing except risk:
    # email_templates is version history, a delete would take operator-authored versions
    # with it, and gating it on "no email_messages row references the code" would make
    # this tool destroy history at whatever later moment that stops being true.
    active_template_rows = 0
    if _table_exists(cursor, "email_templates"):
        cursor.execute(
            "SELECT COUNT(*) AS count FROM email_templates WHERE template_code = %s AND is_active = TRUE",
            (STALE_TEMPLATE_CODE,),
        )
        active_template_rows = int(cursor.fetchone()["count"])
    if active_template_rows:
        # Reported only while something is still active: a converged database plans nothing.
        actions.append(
            f"deactivate stale template {STALE_TEMPLATE_CODE} ({active_template_rows} active version(s); rows are kept)"
        )
        if not dry_run:
            cursor.execute(
                """
                UPDATE email_templates
                   SET is_active = FALSE
                 WHERE template_code = %s
                   AND is_active = TRUE
                """,
                (STALE_TEMPLATE_CODE,),
            )

    catalog_rows = 0
    if _table_exists(cursor, "email_template_catalog"):
        cursor.execute(
            "SELECT COUNT(*) AS count FROM email_template_catalog WHERE template_code = %s",
            (STALE_TEMPLATE_CODE,),
        )
        catalog_rows = int(cursor.fetchone()["count"])
    if catalog_rows:
        actions.append(f"remove stale catalog row {STALE_TEMPLATE_CODE}")
        if not dry_run:
            cursor.execute(
                "DELETE FROM email_template_catalog WHERE template_code = %s",
                (STALE_TEMPLATE_CODE,),
            )

    return actions


def _clean_name(name: str) -> str:
    cleaned = name.strip().strip("`")
    if "." in cleaned:
        cleaned = cleaned.split(".")[-1].strip("`")
    return cleaned


def _expected_objects() -> dict[str, set[str]]:
    patterns = {
        "tables": re.compile(
            r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([`\w.]+)",
            re.IGNORECASE,
        ),
        "views": re.compile(
            r"CREATE\s+(?:OR\s+REPLACE\s+)?VIEW\s+([`\w.]+)",
            re.IGNORECASE,
        ),
        "procedures": re.compile(
            r"CREATE\s+PROCEDURE\s+([`\w.]+)",
            re.IGNORECASE,
        ),
        "triggers": re.compile(
            r"CREATE\s+TRIGGER\s+([`\w.]+)",
            re.IGNORECASE,
        ),
    }
    expected = {kind: set() for kind in patterns}
    for path in sorted(SCHEMAS_DIR.glob("**/*.sql")):
        source = path.read_text(encoding="utf-8")
        for kind, pattern in patterns.items():
            expected[kind].update(_clean_name(match.group(1)) for match in pattern.finditer(source))
    return expected


def _live_objects(cursor) -> dict[str, set[str]]:
    queries = {
        "tables": """
            SELECT table_name AS name
            FROM information_schema.tables
            WHERE table_schema = DATABASE()
              AND table_type = 'BASE TABLE'
        """,
        "views": """
            SELECT table_name AS name
            FROM information_schema.views
            WHERE table_schema = DATABASE()
        """,
        "procedures": """
            SELECT routine_name AS name
            FROM information_schema.routines
            WHERE routine_schema = DATABASE()
              AND routine_type = 'PROCEDURE'
        """,
        "triggers": """
            SELECT trigger_name AS name
            FROM information_schema.triggers
            WHERE trigger_schema = DATABASE()
        """,
    }
    live: dict[str, set[str]] = {}
    for kind, query in queries.items():
        cursor.execute(query)
        live[kind] = {str(row["name"]) for row in cursor.fetchall()}
    return live


def _diff_objects(cursor) -> list[Drift]:
    expected = _expected_objects()
    live = _live_objects(cursor)
    drift: list[Drift] = []
    for kind in ("tables", "views", "procedures", "triggers"):
        missing = tuple(sorted(expected[kind] - live[kind]))
        extra = tuple(sorted(live[kind] - expected[kind]))
        drift.append(Drift(kind, missing, extra))
    return drift


def _verify_markers(cursor) -> list[str]:
    failures = _widen_mcp_client_ids(cursor, dry_run=True)
    live = _live_objects(cursor)
    cursor.execute(
        "SELECT COUNT(*) AS count FROM information_schema.parameters "
        "WHERE specific_schema=DATABASE() AND specific_name='sp_email_template_save_and_activate' "
        "AND ordinal_position=6 AND parameter_mode='IN' AND parameter_name='p_expected_revision' "
        "AND data_type='int'"
    )
    if int(cursor.fetchone()["count"]) != 1:
        failures.append("missing email template revision guard in sp_email_template_save_and_activate")
    if _column_type(cursor, "user_project_api_keys", "root_owner_authorized") != "tinyint(1)":
        failures.append("missing or invalid user_project_api_keys.root_owner_authorized")
    # The group reads and the sync job claim read it; without it every billing sync stops.
    if _column_type(cursor, "billing_groups", "sync_enabled") != "tinyint(1)":
        failures.append("missing or invalid billing_groups.sync_enabled")
    # The drift report compares names only; procedures that read a missing column still
    # install, and every login then fails at runtime.
    for (table, column), expected in GENERATION_COLUMNS.items():
        current = _column_type(cursor, table, column)
        if current != expected:
            failures.append(f"{table}.{column} is {current!r}, expected {expected!r}")
    for table, name in (
        ("email_messages", "uk_email_claim_id"),
        ("email_messages", "uk_email_delivery_ref"),
        ("email_messages", "uk_email_messages_provider_message"),
        ("email_delivery_attempts", "uk_email_attempt_claim"),
        ("email_delivery_attempts", "uk_email_attempt_no"),
        ("email_templates", "uk_email_template_active"),
        ("email_provider_events", "idx_email_event_due"),
        ("email_idempotency_keys", "uk_email_idempotency_scope_key"),
        ("email_internal_receipts", "uk_email_internal_message"),
    ):
        if not _index_exists(cursor, table, name):
            failures.append(f"missing index {table}.{name}")
    if not _index_exists(cursor, "users", "idx_users_auth_cleanup"):
        failures.append("missing index users.idx_users_auth_cleanup")
    for kind, names in (("tables", STALE_TABLES), ("views", STALE_VIEWS), ("triggers", STALE_TRIGGERS)):
        for name in names:
            if name in live[kind]:
                failures.append(f"retired {kind[:-1]} still exists: {name}")
    cursor.execute("SELECT COUNT(*) AS count FROM activity_catalog "
                   "WHERE activity_code LIKE 'google\\_oauth\\_%' AND is_active = TRUE")
    if int(cursor.fetchone()["count"]):
        failures.append("retired Google OAuth activity catalog rows are still active")
    for (table, column), expected in CANONICAL_ENUMS.items():
        current = _column_type(cursor, table, column)
        if current != expected:
            failures.append(f"{table}.{column} is {current!r}, expected {expected!r}")

    for table in (
        "email_internal_receipts",
        "email_template_catalog",
        "patreon_link_proofs",
        "patreon_campaigns",
        "patreon_tier_map",
        "patreon_memberships",
        "patreon_member_snapshots",
        "patreon_member_snapshot_history",
        "patreon_entitlements_current",
        "patreon_entitlement_history",
        "patreon_webhook_deliveries",
        "patreon_sync_jobs",
        "patreon_raw_payload_quarantine",
        "patreon_provider_token_state",
    ):
        cursor.execute(
            """
            SELECT COUNT(*) AS count
            FROM information_schema.tables
            WHERE table_schema = DATABASE()
              AND table_name = %s
            """,
            (table,),
        )
        if int(cursor.fetchone()["count"]) != 1:
            failures.append(f"missing table {table}")

    for procedure in STALE_PROCEDURES:
        cursor.execute(
            """
            SELECT COUNT(*) AS count
            FROM information_schema.routines
            WHERE routine_schema = DATABASE()
              AND routine_type = 'PROCEDURE'
              AND routine_name = %s
            """,
            (procedure,),
        )
        if int(cursor.fetchone()["count"]) != 0:
            failures.append(f"stale procedure still exists: {procedure}")

    cursor.execute(
        """
        SELECT COUNT(*) AS count
        FROM email_templates
        WHERE template_code = %s
          AND is_active = TRUE
        """,
        (STALE_TEMPLATE_CODE,),
    )
    if int(cursor.fetchone()["count"]) != 0:
        failures.append(f"stale template still active: {STALE_TEMPLATE_CODE}")

    cursor.execute(
        """
        SELECT COUNT(*) AS count
        FROM activity_catalog
        WHERE activity_code LIKE 'patreon_%'
        """
    )
    if int(cursor.fetchone()["count"]) < 16:
        failures.append("Patreon activity catalog range is incomplete")

    for label, _ in PATREON_COLUMN_PATCHES:
        table, column = label.split(".")
        expected = "varchar(64)" if column == "expected_external_account_id" else "bigint unsigned"
        if _column_type(cursor, table, column) != expected:
            failures.append(f"invalid or missing Patreon column {label}")

    for _, patch_table, index_name, action, _ in INDEX_PATCHES:
        if not patch_table.startswith("patreon_"):
            continue
        if action == "add" and not _index_exists(cursor, patch_table, index_name):
            failures.append(f"missing index {patch_table}.{index_name}")

    failures.extend(_verify_oauth_markers(cursor))
    return failures


def _verify_oauth_markers(cursor) -> list[str]:
    """Outcome checks for the namespace-keyed identity migration.

    The drift report compares object NAMES only, so a half-applied index swap, a skipped
    backfill or an empty provider catalog would otherwise pass verification.
    """
    failures: list[str] = []
    table = "user_external_accounts"

    for _, patch_table, index_name, action, _ in INDEX_PATCHES:
        if patch_table != table:
            continue
        present = _index_exists(cursor, table, index_name)
        if action == "add" and not present:
            failures.append(f"missing unique key {index_name}")
        if action == "drop" and present:
            failures.append(f"provider-keyed unique key still present: {index_name}")
    for stale_table, column in STALE_COLUMNS:
        if _column_type(cursor, stale_table, column) is not None:
            failures.append(f"retired column still present: {stale_table}.{column}")

    if _column_type(cursor, table, "identity_namespace") is None:
        failures.append("missing column user_external_accounts.identity_namespace")
    else:
        cursor.execute("SELECT COUNT(*) AS count FROM user_external_accounts WHERE identity_namespace = ''")
        pending = int(cursor.fetchone()["count"])
        if pending:
            failures.append(f"identity_namespace backfill incomplete: {pending} row(s)")

    if not _table_exists(cursor, "oauth_provider_catalog"):
        failures.append("missing table oauth_provider_catalog")
    else:
        # The external-account triggers refuse any provider without a catalog row.
        cursor.execute(
            """
            SELECT COUNT(*) AS count
            FROM (SELECT DISTINCT provider FROM user_external_accounts) used
            LEFT JOIN oauth_provider_catalog c ON c.provider_type = used.provider
            WHERE c.provider_type IS NULL
            """
        )
        uncovered = int(cursor.fetchone()["count"])
        if uncovered:
            failures.append(f"{uncovered} provider value(s) in use have no oauth_provider_catalog row")
        for provider_type in ("google", "patreon"):
            cursor.execute(
                "SELECT COUNT(*) AS count FROM oauth_provider_catalog WHERE provider_type = %s",
                (provider_type,),
            )
            if int(cursor.fetchone()["count"]) != 1:
                failures.append(f"oauth_provider_catalog is missing the {provider_type} row")

    expected_oauth_codes = len(re.findall(r"\(\s*'act-cat-\d+'", _extract_oauth_activity_upsert()))
    cursor.execute("SELECT COUNT(*) AS count FROM activity_catalog WHERE activity_code LIKE 'oauth\\_%'")
    if int(cursor.fetchone()["count"]) < expected_oauth_codes:
        failures.append("provider-agnostic OAuth activity catalog range is incomplete")

    return failures


def _print_drift(drift: Iterable[Drift]) -> bool:
    has_drift = False
    for item in drift:
        if item.missing_in_db or item.extra_in_db:
            has_drift = True
        print(
            f"{item.kind}: missing_in_db={len(item.missing_in_db)} extra_in_db={len(item.extra_in_db)}"
        )
        for name in item.missing_in_db:
            print(f"  missing: {name}")
        for name in item.extra_in_db:
            print(f"  extra: {name}")
    return has_drift


def _backfill_mcp(cursor):
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from src.mcp_auth.bindings import backfill
    return backfill(cursor)


def sync_mcp(*, apply: bool, verify: bool) -> int:
    """Isolated additive rollout. Never run unrelated DDL or cleanup for an MCP update."""
    tables = ("mcp_oauth_resources", "mcp_oauth_clients", "mcp_oauth_bindings",
              "mcp_internal_tool_policies", "mcp_internal_settings")
    connection = _connect()
    try:
        with connection.cursor() as cursor:
            if apply:
                cursor.execute("SET SESSION lock_wait_timeout = %s",
                               (int(os.getenv("SCHEMA_SYNC_LOCK_WAIT_TIMEOUT", "15")),))
            pending = _apply_column_patches(cursor, dry_run=not apply, mcp_only=True)
            for action in pending:
                print(action)
            missing = [name for name in tables if not _table_exists(cursor, name)]
            if missing:
                print("Missing MCP tables", ", ".join(missing))
            if apply:
                _run_sql_file(cursor, "tables/16_mcp_oauth.sql")
                print("Initialized links", _backfill_mcp(cursor))
            elif pending or missing:
                return 1 if verify else 0
            cursor.execute("SELECT client_id, resource_ids, non_revoking_edits FROM mcp_oauth_clients")
            clients = cursor.fetchall()
            cursor.execute("SELECT client_id, resource_id FROM mcp_oauth_bindings WHERE enabled=1")
            actual = {(r["client_id"], r["resource_id"]) for r in cursor.fetchall()}
            expected = {(r["client_id"], key) for r in clients for key in json.loads(r["resource_ids"])}
            cursor.execute("SELECT COUNT(*) AS pending FROM mcp_oauth_resources WHERE non_revoking_edits IS NULL")
            uninitialized = cursor.fetchone()["pending"] + sum(r["non_revoking_edits"] is None for r in clients)
            print("Active links", len(actual), "unmatched", len(expected ^ actual), "uninitialized", uninitialized)
            if expected != actual or uninitialized:
                connection.rollback()
                return 1
            if apply:
                connection.commit()
            return 0
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _incompatible_delivery_schema(cursor) -> list[str]:
    """The old outbox cannot be upgraded by replaying CREATE TABLE IF NOT EXISTS."""
    incompatible = []
    for (table, column), expected in GENERATION_COLUMNS.items():
        if table in {"email_messages", "email_delivery_attempts", "email_template_catalog", "email_provider_events"}:
            if _table_exists(cursor, table) and _column_type(cursor, table, column) != expected:
                incompatible.append(f"{table}.{column}")
    return incompatible


def run(*, dry_run: bool, apply: bool, verify: bool) -> int:
    print(f"Target: {_target_label()}")
    connection = _connect()
    try:
        with connection.cursor() as cursor:
            if apply or dry_run:
                incompatible = _incompatible_delivery_schema(cursor)
                if incompatible:
                    print("Incompatible email schema. No changes made. Upgrade an existing database "
                          "with scripts/migrations/email_outbox_rebuild.py, or provision a fresh "
                          "development database. Invalid or absent columns: " + ", ".join(incompatible))
                    return 1
            if dry_run:
                print("\nPlanned schema actions:")
                enum_actions = _apply_enum_patches(cursor, dry_run=True)
                for action in enum_actions:
                    print(f"  - {action}")
                for action in _apply_column_patches(cursor, dry_run=True):
                    print(f"  - {action}")
                for relative_path in PATCH_FILES:
                    print(f"  - execute canonical SQL {relative_path}")
                print("  - backfill existing MCP client-resource links without rotating credentials")
                for action in _apply_data_patches(cursor, dry_run=True):
                    print(f"  - {action}")
                for action in _apply_index_patches(cursor, dry_run=True):
                    print(f"  - {action}")
                print(f"  - {_apply_patreon_activity_catalog(cursor, dry_run=True)}")
                print(f"  - {_apply_oauth_activity_catalog(cursor, dry_run=True)}")
                for action in _cleanup_stale_objects(cursor, dry_run=True):
                    print(f"  - {action}")
                print("\nCurrent object drift:")
                _print_drift(_diff_objects(cursor))
                return 0

            if apply:
                print("\nApplying canonical schema catch-up...")
                # A DDL statement that cannot get its metadata lock queues, and every later
                # query on that table queues behind it. Fail fast instead of stalling logins;
                # keep this below the connection's read timeout so the server gives up first.
                lock_wait = int(os.getenv("SCHEMA_SYNC_LOCK_WAIT_TIMEOUT", "15"))
                cursor.execute("SET SESSION lock_wait_timeout = %s", (lock_wait,))
                print(f"  - session lock_wait_timeout = {lock_wait}s")
                for action in _apply_enum_patches(cursor, dry_run=False):
                    print(f"  - {action}")
                for action in _apply_column_patches(cursor, dry_run=False):
                    print(f"  - {action}")
                # Column patches must precede the billing procs file (some procs reference the
                # new columns at runtime; MySQL doesn't validate proc bodies at CREATE time, but
                # ordering keeps a clean apply log).
                for relative_path in PATCH_FILES:
                    count = _run_sql_file(cursor, relative_path)
                    print(f"  - executed {relative_path} ({count} statements)")
                # Backfill before the index swap: the new unique keys are built over the
                # namespace column, so it must be populated first.
                print(f"  - initialized {_backfill_mcp(cursor)} MCP links")
                for action in _apply_data_patches(cursor, dry_run=False):
                    print(f"  - {action}")
                for action in _apply_index_patches(cursor, dry_run=False):
                    print(f"  - {action}")
                print(f"  - {_apply_patreon_activity_catalog(cursor, dry_run=False)}")
                print(f"  - {_apply_oauth_activity_catalog(cursor, dry_run=False)}")
                for action in _cleanup_stale_objects(cursor, dry_run=False):
                    print(f"  - {action}")
                connection.commit()

            if verify:
                print("\nVerifying live DB against canonical SQL...")
                drift = _diff_objects(cursor)
                has_drift = _print_drift(drift)
                failures = _verify_markers(cursor)
                if failures:
                    print("\nMarker failures:")
                    for failure in failures:
                        print(f"  - {failure}")
                if has_drift or failures:
                    return 1
                print("Verification passed: live DB matches canonical SQL and cleanup markers.")
                return 0

        return 0
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit/apply canonical schema cleanup, including retired columns and objects, against a MySQL env file."
    )
    parser.add_argument("--env-file", default=".env", help="Env file with DB_* settings")
    parser.add_argument("--mcp-only", action="store_true", help="Only additive MCP columns, tables and link migration")
    parser.add_argument("--dry-run", action="store_true", help="Show planned actions")
    parser.add_argument("--apply", action="store_true", help="Apply canonical definitions and retire obsolete schema objects")
    parser.add_argument("--verify", action="store_true", help="Verify object drift and markers")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.dry_run and args.apply:
        parser.error("--dry-run cannot be combined with --apply")

    env_path = Path(args.env_file)
    if not env_path.is_absolute():
        env_path = ROOT / env_path
    _load_env_file(env_path)

    if args.mcp_only:
        return sync_mcp(apply=args.apply, verify=args.verify)
    dry_run = args.dry_run or not args.apply and not args.verify
    return run(dry_run=dry_run, apply=args.apply, verify=args.verify)


if __name__ == "__main__":
    raise SystemExit(main())
