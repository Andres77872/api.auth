"""External registration uses the real catalog without writing to shared tables."""
import json
from unittest.mock import Mock

import pytest

from tests.integration.mcp_catalog import temporary_bindings

from scripts import schema_sync
from scripts.provision_mcp_service import provision, reconcile_bindings
from src.mcp_auth import catalog
from src.mcp_auth.bindings import backfill
from src.mcp_auth.config import digest
from src.Util import db_config


@pytest.mark.parametrize("widths,pending", [
    ((100, 100), ["mcp_oauth_clients", "mcp_oauth_bindings"]),
    ((255, 100), ["mcp_oauth_bindings"]),
    ((255, 255), []),
])
def test_client_id_upgrade_only_alters_old_columns(monkeypatch, widths, pending):
    monkeypatch.setattr(schema_sync, "_table_exists", lambda *_: True)
    cursor = Mock()
    for dry_run in (True, False):
        cursor.reset_mock()
        cursor.fetchone.side_effect = [
            {"COLUMN_TYPE": f"varchar({width})", "COLLATION_NAME": "ascii_bin", "IS_NULLABLE": "NO"}
            for width in widths
        ]
        actions = schema_sync._widen_mcp_client_ids(cursor, dry_run=dry_run)
        assert len(actions) == len(pending)
        ddl = [call.args[0] for call in cursor.execute.call_args_list if call.args[0].startswith("ALTER")]
        assert [stmt.split()[2] for stmt in ddl] == ([] if dry_run else pending)
        assert all("VARCHAR(255)" in stmt and "COLLATE ascii_bin" in stmt
                   and "ALGORITHM=INPLACE, LOCK=NONE" in stmt for stmt in ddl)


def test_client_id_upgrade_refuses_unexpected_schema_before_ddl(monkeypatch):
    monkeypatch.setattr(schema_sync, "_table_exists", lambda *_: True)
    cursor = Mock()
    cursor.fetchone.side_effect = [
        {"COLUMN_TYPE": "varchar(100)", "COLLATION_NAME": "ascii_bin", "IS_NULLABLE": "NO"},
        {"COLUMN_TYPE": "varchar(512)", "COLLATION_NAME": "ascii_bin", "IS_NULLABLE": "NO"},
    ]
    with pytest.raises(ValueError, match="mcp_oauth_bindings"):
        schema_sync._widen_mcp_client_ids(cursor, dry_run=False)
    assert all("ALTER" not in call.args[0] for call in cursor.execute.call_args_list)


@pytest.mark.real_db
def test_external_registration_is_scoped_atomic_and_repeatable(real_db_conn, real_factory, tmp_path, monkeypatch):
    issuer = "https://issuer.example"
    monkeypatch.setenv("PUBLIC_API_BASE_URL", issuer)
    project = real_factory.create_project()["project_hash"]
    with real_db_conn.cursor() as cur:
        for table in ("mcp_oauth_resources", "mcp_oauth_clients"):
            cur.execute(f"SHOW CREATE TABLE {table}")
            cur.execute(cur.fetchone()["Create Table"].replace("CREATE TABLE", "CREATE TEMPORARY TABLE", 1))
        temporary_bindings(cur)
        cur.execute("INSERT INTO mcp_oauth_resources "
                    "(resource_id, audience, audience_digest, display_name, project_hashes) "
                    "VALUES ('api-auth-mcp',%s,UNHEX(SHA2(%s,256)),'api.auth',JSON_ARRAY())",
                    (issuer + "/mcp", issuer + "/mcp"))
    real_db_conn.commit()
    db = Mock(wraps=real_db_conn)
    db.close = Mock()
    # Catalog borrows the transaction opened by the operator command.
    monkeypatch.setattr(db_config, "get_connection", lambda: db)
    # Force catalog calls to use the borrower even with a patched factory.
    from src.Util.db_transaction import current_connection
    monkeypatch.setattr(catalog, "get_connection", current_connection)
    args = dict(project=project, audience="https://worlds.example/mcp", service="Worlds",
                clients=[("Worlds CLI", "http://127.0.0.1/callback")])
    assert provision(**args)["resource_id"] is None
    output = tmp_path / "resource.env"
    output.write_text("existing")
    with pytest.raises(FileExistsError):
        provision(**args, output=output)
    assert output.read_text() == "existing"
    assert provision(**args)["resource_id"] is None
    output = tmp_path / "new.env"
    result = provision(**args, output=output)
    saved = dict(line.split("=", 1) for line in output.read_text().splitlines())
    assert output.stat().st_mode & 0o777 == 0o600
    assert saved["MCP_RESOURCE_SECRET"] not in json.dumps(result)
    assert set(saved) == {"MCP_ISSUER", "MCP_RESOURCE_ID", "MCP_RESOURCE_URL", "MCP_RESOURCE_SECRET"}
    assert provision(**args, output=output)["missing"] == []
    with real_db_conn.cursor() as cur:
        cur.execute("SELECT project_hashes,secret_digest,revision FROM mcp_oauth_resources WHERE resource_id=%s",
                    (saved["MCP_RESOURCE_ID"],))
        row = cur.fetchone()
        assert json.loads(row["project_hashes"]) == [project]
        assert row["secret_digest"] == digest(saved["MCP_RESOURCE_SECRET"])
        assert row["revision"] == 1
        cur.execute("SELECT resource_ids,secret_digest,revision FROM mcp_oauth_clients")
        client, = cur.fetchall()
        assert json.loads(client["resource_ids"]) == [saved["MCP_RESOURCE_ID"]]
        assert client["secret_digest"] is None and client["revision"] == 1
    with pytest.raises(ValueError, match="different settings"):
        provision(**{**args, "clients": [("Worlds CLI", "https://different.example/callback")]}, output=output)

    manifest = {
        "issuer": issuer, "audience": args["audience"], "resource_id": saved["MCP_RESOURCE_ID"],
        "revision": 1, "project_hash": project, "admin_only": False, "profiles": ["reader.v1"],
        "links": [{"client_id": result["registered"]["Worlds CLI"], "revision": 1,
                   "profile": "reader.v1", "legacy_key": "old"}],
    }
    # A client created after migration has no rights over pre-migration data.
    for apply in (False, True):
        with pytest.raises(ValueError, match="original, unmodified"):
            reconcile_bindings(manifest, apply=apply)
    with real_db_conn.cursor() as cur:
        cur.execute("INSERT INTO mcp_oauth_clients (client_id,display_name,redirect_uris,resource_ids) "
                    "VALUES ('original','Previous CLI',JSON_ARRAY('http://127.0.0.1/callback'),JSON_ARRAY(%s))",
                    (saved["MCP_RESOURCE_ID"],))
        assert backfill(cur) == 1
    real_db_conn.commit()
    manifest["links"][0]["client_id"] = "original"
    preview = reconcile_bindings(manifest)
    assert preview["publish_profiles"] and preview["changes"][0]["action"] == "update"
    assert saved["MCP_RESOURCE_SECRET"] not in json.dumps(preview)
    with pytest.raises(ValueError):
        reconcile_bindings({**manifest, "project_hash": "wrong"}, apply=True)
    assert reconcile_bindings(manifest, apply=True)["applied"]
    second = reconcile_bindings(manifest, apply=True)
    assert not second["applied"] and second["changes"][0]["action"] == "unchanged"
    with real_db_conn.cursor() as cur:
        cur.execute("SELECT profile, legacy_key, revision FROM mcp_oauth_bindings WHERE client_id='original'")
        assert cur.fetchone() == {"profile": "reader.v1", "legacy_key": "old", "revision": 2}


@pytest.mark.parametrize("extra", [
    {"secret": "unexpected"}, {"legacy_shared": True, "legacy_key": 42}, {"revision": 0},
    {"profile": "*"}, {"profile": "not valid"}, {"legacy_shared": True}, {"legacy_key": "invalid history"},
])
def test_binding_manifest_rejects_ambiguous_or_credentialed_input_before_sql(monkeypatch, extra):
    from pydantic import ValidationError

    def unexpected():
        pytest.fail("Invalid plans must not contact the catalog")

    monkeypatch.setattr(db_config, "get_connection", unexpected)
    link = {"client_id": "app", "revision": 1, "profile": "reader.v1"}
    manifest = {"issuer": "https://issuer.example", "audience": "https://reports.example/mcp",
                "resource_id": "reports", "project_hash": "project", "revision": 1,
                "admin_only": False, "profiles": ["reader.v1"], "links": [{**link, **extra}]}
    with pytest.raises(ValidationError) as invalid:
        reconcile_bindings(manifest, apply=True)
    assert "unexpected" not in str(invalid.value)
