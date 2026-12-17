"""The purchase provider-id indexes: one definition in four places, and a migration that only adds.

The purchase ownership check names these indexes. They are declared in the canonical
table file, patched into the dev database by `schema_sync`, and added to a production
database by `scripts/migrations/billing_purchase_indexes.py`. The four must agree.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from scripts import schema_sync
from scripts.migrations import billing_purchase_indexes as migration

ROOT = Path(__file__).resolve().parents[2]
TABLES_SQL = (ROOT / "schemas" / "tables" / "12_billing_provider_facts.sql").read_text(encoding="utf-8")
PROCEDURES_SQL = (ROOT / "schemas" / "stored_procedures" / "17_billing_provider_facts.sql").read_text(encoding="utf-8")


def _statistics_rows(indexes: dict[str, tuple[str, ...]]) -> list[dict]:
    """Rows as information_schema.STATISTICS returns them: one per indexed column."""

    return [{"name": name, "column_name": column} for name, columns in indexes.items() for column in columns]


def _connection(*, indexes_by_read: list[dict[str, tuple[str, ...]]], columns=(("id", "varchar(64)"),)):
    """A connection whose table has `columns`, and at each index read the next of `indexes_by_read`."""

    connection = MagicMock()
    cursor = connection.cursor.return_value.__enter__.return_value
    cursor.fetchone.return_value = {"acquired": 1}
    column_rows = [{"name": name, "type": kind} for name, kind in columns]
    reads = iter(indexes_by_read)

    def fetchall():
        statement = cursor.execute.call_args.args[0]
        if "information_schema.COLUMNS" in statement:
            return column_rows
        return _statistics_rows(next(reads))

    cursor.fetchall.side_effect = fetchall
    return connection, cursor


def _run(monkeypatch, connection, *argv):
    monkeypatch.setattr(migration, "_db_config", lambda: {"host": "db.test", "database": "magic_auth"})
    monkeypatch.setattr(migration, "_connect", lambda: connection)
    return migration.main(["--expected-host", "db.test", *argv])


def _alters(cursor) -> list[str]:
    return [call.args[0] for call in cursor.execute.call_args_list if call.args[0].startswith("ALTER ")]


@pytest.mark.parametrize("name, columns", sorted(migration.INDEXES.items()))
def test_each_index_is_declared_the_same_everywhere(name, columns):
    declaration = f"INDEX {name} ({', '.join(columns)})"

    assert declaration in TABLES_SQL
    patches = [sql for _, table, index, action, sql in schema_sync.INDEX_PATCHES
               if (table, index, action) == (migration.TABLE, name, "add")]
    assert patches == [f"ALTER TABLE {migration.TABLE} ADD {declaration}"]
    assert migration.add_index_sql(name) == f"ALTER TABLE {migration.TABLE} ADD {declaration}, ALGORITHM=INPLACE, LOCK=NONE"


def test_the_ownership_check_names_exactly_these_indexes():
    body = PROCEDURES_SQL.split("CREATE PROCEDURE sp_billing_assert_purchase_upsert(")[1].split("END$$")[0]

    hinted = re.findall(r"/\*\+ INDEX\((\w+) (\w+)\) \*/", body)

    assert sorted(hinted) == sorted((migration.TABLE, name) for name in migration.INDEXES)


def test_a_target_other_than_the_expected_host_is_never_connected(monkeypatch, capsys):
    connect = MagicMock()
    monkeypatch.setattr(migration, "_connect", connect)
    monkeypatch.setattr(migration, "_db_config", lambda: {"host": "other", "database": "magic_auth"})

    assert migration.main(["--expected-host", "db.test", "--apply"]) == 1

    connect.assert_not_called()
    assert "does not match" in capsys.readouterr().err


def test_dry_run_reports_what_is_missing_and_changes_nothing(monkeypatch, capsys):
    only_payment = {"idx_billing_purchase_payment_hmac": migration.INDEXES["idx_billing_purchase_payment_hmac"]}
    connection, cursor = _connection(indexes_by_read=[only_payment])

    assert _run(monkeypatch, connection) == 0

    report = json.loads(capsys.readouterr().out)
    assert report["applied"] is False
    assert report["indexes"] == {"idx_billing_purchase_payment_hmac": "present", "idx_billing_purchase_charge_hmac": "missing"}
    assert _alters(cursor) == []
    connection.close.assert_called_once()


def test_apply_adds_only_the_missing_index_without_blocking_writes(monkeypatch, capsys):
    only_payment = {"idx_billing_purchase_payment_hmac": migration.INDEXES["idx_billing_purchase_payment_hmac"]}
    connection, cursor = _connection(indexes_by_read=[only_payment, dict(migration.INDEXES)])

    assert _run(monkeypatch, connection, "--apply") == 0

    assert _alters(cursor) == [
        "ALTER TABLE billing_purchase_events ADD INDEX idx_billing_purchase_charge_hmac "
        "(provider, provider_charge_id_hmac), ALGORITHM=INPLACE, LOCK=NONE"
    ]
    report = json.loads(capsys.readouterr().out)
    assert report["applied"] is True
    assert report["added"] == ["idx_billing_purchase_charge_hmac"]
    assert set(report["indexes"].values()) == {"present"}


def test_apply_on_a_database_that_has_both_indexes_runs_no_ddl(monkeypatch, capsys):
    connection, cursor = _connection(indexes_by_read=[dict(migration.INDEXES), dict(migration.INDEXES)])

    assert _run(monkeypatch, connection, "--apply") == 0

    assert _alters(cursor) == []
    assert json.loads(capsys.readouterr().out)["added"] == []


def test_an_index_of_that_name_over_other_columns_is_left_alone(monkeypatch, capsys):
    other = {"idx_billing_purchase_charge_hmac": ("provider_charge_id_hmac",)}
    connection, cursor = _connection(indexes_by_read=[other])

    assert _run(monkeypatch, connection, "--apply") == 1

    assert _alters(cursor) == []
    assert "covers other columns" in capsys.readouterr().err


def test_a_database_without_the_purchase_table_is_refused(monkeypatch, capsys):
    connection, cursor = _connection(indexes_by_read=[{}], columns=())

    assert _run(monkeypatch, connection, "--apply") == 1

    assert _alters(cursor) == []
    assert "does not exist" in capsys.readouterr().err


def test_an_index_still_missing_after_the_ddl_fails_the_run(monkeypatch, capsys):
    connection, _ = _connection(indexes_by_read=[{}, {}])

    assert _run(monkeypatch, connection, "--apply") == 1

    assert "still missing" in capsys.readouterr().err


def test_a_database_error_is_reported_by_code_without_its_message(monkeypatch, capsys):
    connection, cursor = _connection(indexes_by_read=[{}])
    real_execute = cursor.execute.side_effect

    def execute(statement, *args):
        if statement.startswith("ALTER "):
            raise RuntimeError(1205, "Lock wait timeout exceeded; secret-looking detail")
        return real_execute

    cursor.execute.side_effect = execute

    assert _run(monkeypatch, connection, "--apply") == 1

    error = json.loads(capsys.readouterr().err)
    assert error == {"error_type": "RuntimeError", "rerun_is_safe": True, "database_error_code": 1205}


def test_the_migration_lock_is_released_and_the_connection_closed(monkeypatch):
    connection, cursor = _connection(indexes_by_read=[dict(migration.INDEXES)])

    _run(monkeypatch, connection)

    statements = [call.args[0] for call in cursor.execute.call_args_list]
    assert statements[-1] == "SELECT RELEASE_LOCK(%s)"
    connection.close.assert_called_once()
