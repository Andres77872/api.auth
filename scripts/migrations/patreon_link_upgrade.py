"""Upgrade an existing Patreon installation without touching other schema families.

Dry run by default. Stop old Patreon writers before --apply. MySQL DDL is
not transactional, so each step is repeatable and no history is removed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

import pymysql

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts import schema_sync as schema


VIEW = "v_patreon_effective_entitlements"
# Limit shared changes to the account creation and closure guards.
SHARED = {
    "sp_link_external_account", "sp_unlink_external_account",
    "sp_link_external_identity", "sp_unlink_external_identity",
    "sp_create_consumer_user_from_external_identity",
}
PROCEDURES = {
    "sp_patreon_link_versions_v2",
    "sp_patreon_proof_consume_v3",
    "sp_patreon_relink_account",
    "sp_patreon_unlink_account",
    "sp_patreon_list_active_memberships_v2",
    "sp_patreon_entitlement_snapshot_upsert_v3",
    "sp_patreon_get_entitlement_by_user_hash",
    "sp_patreon_sync_job_enqueue_v3",
    "sp_patreon_sync_job_claim",
    "sp_patreon_sync_job_renew",
    "sp_patreon_webhook_accept",
    "sp_patreon_sync_job_complete_v2",
    "sp_patreon_admin_list_entitlements",
}
REPLACED = {
    "sp_patreon_webhook_delivery_record", "sp_patreon_webhook_delivery_mark",
    "sp_patreon_proof_consume", "sp_patreon_link_account", "sp_patreon_membership_observe",
    "sp_patreon_entitlement_snapshot_upsert", "sp_patreon_sync_job_enqueue", "sp_patreon_sync_job_complete",
    "sp_patreon_proof_consume_v2", "sp_patreon_link_versions", "sp_patreon_list_active_memberships",
    "sp_patreon_entitlement_snapshot_upsert_v2", "sp_patreon_sync_job_enqueue_v2",
}
# These names also existed before the upgrade. Their presence alone cannot
# establish that the old writers have stopped bypassing the proof or closure.
GUARDS = {
    "sp_link_external_account": "Patreon requires a verified link proof",
    "sp_unlink_external_account": "CALL sp_patreon_unlink_account",
    "sp_link_external_identity": "p_identity_namespace = 'patreon'",
    "sp_unlink_external_identity": "p_identity_namespace = 'patreon'",
    "sp_create_consumer_user_from_external_identity": "p_identity_namespace = 'patreon'",
    "sp_patreon_get_entitlement_by_user_hash": VIEW,
    "sp_patreon_admin_list_entitlements": VIEW,
    "sp_patreon_relink_account": "CALL sp_patreon_unlink_account",
    "sp_patreon_unlink_account": "UPDATE patreon_link_proofs",
    "sp_patreon_sync_job_claim": "attempts < max_attempts",
    "sp_patreon_sync_job_renew": "claim_version=p_claim_version",
    "sp_patreon_sync_job_complete_v2": "v_exhausted",
    "sp_patreon_webhook_accept": "webhook_batch",
    "sp_patreon_entitlement_snapshot_upsert_v3": "claimed_by = p_worker_id",
    "sp_patreon_sync_job_enqueue_v3": "p_max_attempts",
    "sp_patreon_list_active_memberships_v2": "observation_version",
}


def canonical_statements() -> list[str]:
    """Select whole definitions from the same files used on a fresh install."""
    definitions = {}
    for filename, names in (
        ("16_patreon_entitlements.sql", PROCEDURES),
        ("15_external_accounts.sql", SHARED),
        ("19_oauth_connections.sql", SHARED),
    ):
        path = schema.SCHEMAS_DIR / "stored_procedures" / filename
        for sql in schema._split_sql_statements(path.read_text(encoding="utf-8")):
            match = re.match(r"CREATE PROCEDURE (\w+)\(", sql)
            if match and match[1] in names:
                definitions[match[1]] = sql
            if sql.startswith(f"CREATE OR REPLACE VIEW {VIEW} AS"):
                definitions[VIEW] = sql
    if definitions.keys() != PROCEDURES | SHARED | {VIEW}:
        raise RuntimeError("Incomplete Patreon upgrade definitions")
    statements = ["SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci", definitions.pop(VIEW)]
    for name, sql in definitions.items():
        statements.extend([f"DROP PROCEDURE IF EXISTS {name}", sql])
    statements.extend(f"DROP PROCEDURE IF EXISTS {name}" for name in sorted(REPLACED))
    return statements


def pending_columns(cursor) -> list[tuple[str, str]]:
    missing = []
    for label, ddl in schema.PATREON_COLUMN_PATCHES:
        table, column = label.split(".")
        cursor.execute(
            "SELECT COLUMN_TYPE AS kind, IS_NULLABLE AS nullable, COLUMN_DEFAULT AS initial "
            "FROM information_schema.columns WHERE table_schema=DATABASE() "
            "AND table_name=%s AND column_name=%s", (table, column),
        )
        row = cursor.fetchone()
        if row is None:
            missing.append((label, ddl))
            continue
        expected = ("varchar(64)", "YES", None) if column == "expected_external_account_id" else (
            "bigint unsigned", "NO", "0",
        )
        if (row["kind"].lower(), row["nullable"], row["initial"]) != expected:
            raise RuntimeError(f"Incompatible column {label}")
    return missing


def verify(cursor):
    if pending_columns(cursor):
        raise RuntimeError("Missing Patreon upgrade columns")
    tracked = sorted(SHARED | PROCEDURES | REPLACED)
    placeholders = ", ".join(["%s"] * len(tracked))
    cursor.execute(
        "SELECT ROUTINE_NAME AS name, ROUTINE_DEFINITION AS body FROM information_schema.routines "
        f"WHERE routine_schema=DATABASE() AND routine_type='PROCEDURE' AND routine_name IN ({placeholders})",
        tuple(tracked),
    )
    bodies = {r["name"]: r["body"] or "" for r in cursor.fetchall()}
    names = set(bodies)
    if not (SHARED | PROCEDURES) <= names or REPLACED & names:
        raise RuntimeError("Incomplete Patreon procedure upgrade")
    for name, marker in GUARDS.items():
        if marker not in bodies[name]:
            raise RuntimeError(f"Missing or unreadable Patreon guard in {name}")
    cursor.execute(f"SELECT user_id, link_status, entitlement_status, tier_code, missing_projection FROM {VIEW} LIMIT 0")
    cursor.fetchall()
    cursor.execute("CALL sp_patreon_get_entitlement_by_user_hash(NULL)")
    while cursor.nextset():
        pass


def save_definitions(cursor, directory: Path):
    """Operator-only DDL backup, never raw rows or a replay of unsafe old writers."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    manifest = {}
    for name in sorted(PROCEDURES | SHARED | REPLACED | {VIEW}):
        kind = "VIEW" if name == VIEW else "PROCEDURE"
        try:
            cursor.execute(f"SHOW CREATE {kind} `{name}`")
        except pymysql.MySQLError as exc:
            if exc.args[0] in (1146, 1305):
                continue
            raise
        definition = cursor.fetchone()["Create " + kind.title()]
        if not definition:
            raise RuntimeError(f"Definition unavailable for {name}")
        content = definition.encode("utf-8")
        path = directory / (name + ".sql")
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(content)
        manifest[path.name] = hashlib.sha256(content).hexdigest()
    if not manifest:
        raise RuntimeError("No previous definitions visible")
    (directory / "sha256.json").write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n")
    if any(hashlib.sha256((directory / path).read_bytes()).hexdigest() != digest for path, digest in manifest.items()):
        raise RuntimeError("Incomplete Patreon routine backup")
    print(f"Saved and checked {len(manifest)} definitions")


def maintenance_lock(cursor):
    cursor.execute("SELECT GET_LOCK(CONCAT('patreon:', LEFT(SHA2(DATABASE(),256),48)),0) AS acquired")
    if cursor.fetchone()["acquired"] != 1:
        raise RuntimeError("Another Patreon migration or repair is running")
    cursor.execute("SELECT COUNT(*) AS n FROM patreon_sync_jobs WHERE status='running' AND lease_until>UTC_TIMESTAMP()")
    if cursor.fetchone()["n"]:
        raise RuntimeError("Drain active Patreon leases before maintenance")


def upgrade(cursor, *, apply=False, backup_dir=None):
    definitions = canonical_statements()
    for table in ("user_external_accounts", "patreon_entitlements_current", "patreon_sync_jobs",
                  "patreon_link_proofs", "patreon_memberships", "patreon_tier_map", "patreon_campaigns",
                  "oauth_provider_catalog", "project_oauth_bindings"):
        if not schema._table_exists(cursor, table):
            raise RuntimeError(f"Existing installation required, missing {table}")
    if schema._column_type(cursor, "user_external_accounts", "identity_namespace") is None:
        raise RuntimeError("Apply the external account namespace migration first")
    cursor.execute(
        "SELECT ROUTINE_NAME AS name FROM information_schema.routines "
        "WHERE routine_schema=DATABASE() AND routine_type='PROCEDURE' AND definer <> CURRENT_USER()"
    )
    others = {row["name"] for row in cursor.fetchall()} & (PROCEDURES | SHARED | REPLACED)
    if others:
        print(f"Check migration privileges before applying. {len(others)} procedures have another definer.")
    missing = pending_columns(cursor)
    for label, _ in missing:
        print(f"Add {label}")
    print(f"Refresh {VIEW} and {len(SHARED | PROCEDURES)} procedures. Retire {len(REPLACED)} old signatures.")
    if not apply:
        return
    maintenance_lock(cursor)
    if backup_dir:
        save_definitions(cursor, backup_dir)
    cursor.execute("SET SESSION lock_wait_timeout = 15")
    schema._execute_statements(cursor, [ddl for _, ddl in missing])
    schema._execute_statements(cursor, definitions)
    verify(cursor)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path)
    parser.add_argument("--backup-dir", type=Path, help="New private directory for the pre-apply DDL and checksums")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.env_file:
        schema._load_env_file(args.env_file)
    try:
        if args.backup_dir and not args.apply:
            parser.error("--backup-dir requires --apply")
        with schema._connect() as conn, conn.cursor() as cursor:
            if args.verify:
                verify(cursor)
            else:
                upgrade(cursor, apply=args.apply, backup_dir=args.backup_dir)
            if args.apply:
                conn.commit()
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from None
    except pymysql.MySQLError as exc:
        raise SystemExit(
            f"MySQL error {exc.args[0]}. Check the selected schema and DDL privileges. "
            "An interrupted apply may have committed some definitions. Keep writers stopped and retry."
        ) from None
    print("Verified Patreon schema" if args.verify or args.apply else "Dry run only")


if __name__ == "__main__":
    main()
