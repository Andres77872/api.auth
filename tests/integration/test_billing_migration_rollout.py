"""Static contracts over the billing SQL files and the provider bootstrap script.

File reads only: the billing table/procedure families exist, the bootstrap
scripts register the billing SQL in dependency order, history tables are never
purged by SQL, and the readiness queries alias information_schema columns.
"""

from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
BILLING_TABLES_SQL = ROOT / "schemas" / "tables" / "12_billing_provider_facts.sql"
BILLING_SP_SQL = ROOT / "schemas" / "stored_procedures" / "17_billing_provider_facts.sql"
BILLING_TRIGGERS_SQL = ROOT / "schemas" / "triggers" / "07_billing_provider_facts_triggers.sql"
CREATE_DATABASE_SCRIPT = ROOT / "scripts" / "create_database.py"
RECREATE_DATABASE_SCRIPT = ROOT / "scripts" / "recreate_database.py"
BOOTSTRAP_SCRIPT = ROOT / "scripts" / "migrations" / "billing_provider_bootstrap.py"

BILLING_TABLES = {
    "billing_providers",
    "billing_customers",
    "billing_checkout_intents",
    "billing_subscriptions",
    "billing_subscription_snapshots",
    "billing_entitlements_current",
    "billing_entitlement_history",
    "billing_purchase_events",
    "billing_purchase_history",
    "billing_webhook_deliveries",
    "billing_sync_jobs",
    "billing_raw_payload_quarantine",
}

BILLING_PROCEDURES = {
    "sp_billing_resolve_user_project",
    "sp_billing_get_current_by_user_project",
    "sp_billing_checkout_intent_begin",
    "sp_billing_checkout_intent_complete",
    "sp_billing_customer_upsert",
    "sp_billing_get_customer_operational_ref",
    "sp_billing_webhook_delivery_record",
    "sp_billing_webhook_delivery_mark",
    "sp_billing_subscription_observe",
    "sp_billing_purchase_event_record",
    "sp_billing_resolve_event_scope",
    "sp_billing_get_sync_context",
    "sp_billing_sync_job_enqueue",
    "sp_billing_sync_job_claim",
    "sp_billing_sync_job_complete",
    "sp_billing_retention_purge",
}


def _read(path: Path) -> str:
    assert path.exists(), f"missing expected billing rollout artifact: {path.relative_to(ROOT)}"
    return path.read_text(encoding="utf-8", errors="ignore")


def test_billing_schema_procedure_and_trigger_files_exist_with_required_table_family():
    table_sql = _read(BILLING_TABLES_SQL).lower()
    sp_sql = _read(BILLING_SP_SQL).lower()
    trigger_sql = _read(BILLING_TRIGGERS_SQL).lower()

    for table in BILLING_TABLES:
        assert f"create table" in table_sql and table in table_sql, f"missing billing table {table}"
    for procedure in BILLING_PROCEDURES:
        assert procedure in sp_sql, f"missing billing stored procedure {procedure}"

    assert "provider_customer_id_ciphertext" in table_sql
    assert "provider_customer_id_hmac" in table_sql
    assert "provider_customer_id_fingerprint" in table_sql
    assert "provider_ref_key_id" in table_sql
    assert "signal sqlstate" in trigger_sql or "raise" in trigger_sql


def test_billing_history_tables_are_never_purged_by_sql():
    combined = (_read(BILLING_TABLES_SQL) + "\n" + _read(BILLING_SP_SQL) + "\n" + _read(BILLING_TRIGGERS_SQL)).lower()
    assert "delete from billing_entitlement_history" not in combined
    assert "delete from billing_purchase_history" not in combined


def test_database_bootstrap_registers_billing_sql_after_existing_patreon_artifacts():
    required_order = (
        "tables/11_patreon_entitlements.sql",
        "stored_procedures/16_patreon_entitlements.sql",
        "triggers/06_patreon_entitlements_triggers.sql",
        "tables/12_billing_provider_facts.sql",
        "stored_procedures/17_billing_provider_facts.sql",
        "triggers/07_billing_provider_facts_triggers.sql",
    )
    for script_path in (CREATE_DATABASE_SCRIPT, RECREATE_DATABASE_SCRIPT):
        source = _read(script_path)
        positions = [source.find(fragment) for fragment in required_order]
        assert all(position >= 0 for position in positions), f"{script_path.name} must register Patreon and billing SQL files"
        assert positions == sorted(positions), f"{script_path.name} must load Patreon before additive billing artifacts"


def test_bootstrap_readiness_queries_alias_information_schema_columns_and_embed_no_secrets():
    source = _read(BOOTSTRAP_SCRIPT).lower()
    # MySQL 8 returns upper-case information_schema keys unless aliased; the
    # readiness check reads these rows by lower-case key.
    assert "table_name as table_name" in source
    assert "routine_name as routine_name" in source
    assert "sk_" not in source
    assert "whsec_" not in source
    assert "cus_" not in source
