"""Audit and activity SQL against a real MySQL (AA-19).

* ``sp_update_api_response`` marks 3xx as success, and keeps the duration the middleware
  measured instead of a whole-second value derived from DATETIME columns.
* ``trg_after_user_insert`` writes the one ``user_registration`` row; a self-registered
  account is its own actor.
* ``trg_after_api_key_update`` logs a description that goes from NULL to a value, a new
  ``expires_at`` on an active key and a case-only rename, and still ignores ``last_used_at``.

Run against the ``mysql-test`` service of ``docker-compose.test.yml``.
"""

from __future__ import annotations

import json
import os
import secrets
import uuid
from unittest.mock import patch

import pymysql
import pytest

from src.Util.api_audit_logger import APIAuditLogger
from tests.integration.conftest import _REAL_DB_CONFIG


pytestmark = pytest.mark.real_db


def _connect():
    config = {**_REAL_DB_CONFIG}
    config.pop("cursorclass", None)
    return pymysql.connect(**config)


def _one(conn, sql: str, args=()) -> dict | None:
    with conn.cursor() as cur:
        cur.execute(sql, args)
        return cur.fetchone()


def _all(conn, sql: str, args=()) -> list[dict]:
    with conn.cursor() as cur:
        cur.execute(sql, args)
        return list(cur.fetchall())


# ─────────────────────────────────────────────────────────────── API audit log

@pytest.fixture
def audit_rows(real_db_conn):
    created: list[str] = []

    def record(status: int, duration_ms: int | None) -> dict:
        audit_id = f"audit-{uuid.uuid4()}"
        created.append(audit_id)
        with patch("src.Util.api_audit_logger.get_connection", _connect):
            assert APIAuditLogger.log_request(
                audit_id=audit_id, request_id=f"req-{uuid.uuid4()}", http_method="GET",
                endpoint_path="/auth/oauth/callback", route_pattern="/auth/oauth/callback",
                user_id=None, user_type=None, session_id=None, request_headers=None,
                request_body=None, request_query=None, request_size_bytes=0,
                client_ip="127.0.0.1", user_agent="real-db", referer=None, project_id=None,
                metadata=None, auth_method="oauth",
            )
            assert APIAuditLogger.log_response(
                audit_id=audit_id, response_status=status, response_body=None,
                response_headers=None, response_size_bytes=0, error_code=None,
                error_message=None, target_resource_type=None, target_resource_id=None,
                tags=None, security_event=False, duration_ms=duration_ms,
            )
        real_db_conn.commit()
        return _one(real_db_conn, "SELECT response_status, is_success, duration_ms FROM api_audit_log WHERE id = %s",
                    (audit_id,))

    yield record

    with real_db_conn.cursor() as cur:
        for audit_id in created:
            cur.execute("DELETE FROM api_audit_log WHERE id = %s", (audit_id,))
    real_db_conn.commit()


@pytest.mark.parametrize(
    ("status", "success"),
    [(200, 1), (204, 1), (302, 1), (303, 1), (307, 1), (400, 0), (404, 0), (429, 0), (500, 0)],
)
def test_success_is_2xx_and_3xx(audit_rows, status, success):
    row = audit_rows(status, duration_ms=12)

    assert row["response_status"] == status
    assert row["is_success"] == success


def test_the_measured_duration_is_stored_to_the_millisecond(audit_rows):
    assert audit_rows(200, duration_ms=1234)["duration_ms"] == 1234
    assert audit_rows(303, duration_ms=7)["duration_ms"] == 7


def test_the_procedure_no_longer_writes_a_whole_second_duration(real_db_conn):
    audit_id = f"audit-{uuid.uuid4()}"
    with real_db_conn.cursor() as cur:
        # A request that started three seconds ago, answered without a measurement.
        cur.execute(
            "INSERT INTO api_audit_log (id, http_method, endpoint_path, response_status, request_timestamp)"
            " VALUES (%s, 'GET', '/widgets', 0, NOW() - INTERVAL 3 SECOND)",
            (audit_id,),
        )
        cur.callproc("sp_update_api_response",
                     (audit_id, 200, None, None, 0, None, None, None, None, None, False))
    real_db_conn.commit()
    try:
        row = _one(real_db_conn, "SELECT is_success, duration_ms, response_timestamp FROM api_audit_log WHERE id = %s",
                   (audit_id,))
        assert row["is_success"] == 1
        assert row["response_timestamp"] is not None
        # Previously 3000: a duration made of whole seconds.
        assert row["duration_ms"] is None
    finally:
        with real_db_conn.cursor() as cur:
            cur.execute("DELETE FROM api_audit_log WHERE id = %s", (audit_id,))
        real_db_conn.commit()


# ─────────────────────────────────────────────────────────────── user registration

@pytest.fixture
def new_users(real_db_conn):
    created: list[str] = []

    def create(created_by: str | None) -> str:
        user_id = f"usr-{uuid.uuid4()}"
        created.append(user_id)
        with real_db_conn.cursor() as cur:
            cur.callproc("sp_create_consumer_user", (
                user_id, f"uh-{secrets.token_hex(8)}", f"aa19_{secrets.token_hex(6)}",
                f"$argon2id$fake_{secrets.token_hex(8)}", created_by,
            ))
        real_db_conn.commit()
        return user_id

    yield create

    with real_db_conn.cursor() as cur:
        for user_id in created:
            cur.execute("DELETE FROM users WHERE id = %s", (user_id,))
            cur.execute("DELETE FROM activity_logs WHERE target_user_id = %s OR user_id = %s", (user_id, user_id))
    real_db_conn.commit()


def _registration_rows(conn, user_id: str) -> list[dict]:
    return _all(conn, "SELECT user_id, target_user_id FROM activity_logs "
                      "WHERE activity_type = 'user_registration' AND target_user_id = %s", (user_id,))


def test_a_self_registered_account_gets_one_row_with_itself_as_actor(real_db_conn, new_users):
    user_id = new_users(created_by=None)

    assert _registration_rows(real_db_conn, user_id) == [{"user_id": user_id, "target_user_id": user_id}]


def test_an_account_created_by_an_admin_keeps_the_admin_as_actor(real_db_conn, real_factory, new_users):
    admin = real_factory.create_user(username="aa19_admin", user_type="admin")
    user_id = new_users(created_by=admin["id"])

    assert _registration_rows(real_db_conn, user_id) == [{"user_id": admin["id"], "target_user_id": user_id}]


# ─────────────────────────────────────────────────────────────── API key updates

@pytest.fixture
def api_key(real_db_conn, real_factory):
    owner = real_factory.create_user(username="aa19_key_owner")
    project = real_factory.create_project(project_name=f"aa19 keys {uuid.uuid4().hex[:8]}")
    key_id = f"apk-{uuid.uuid4()}"
    with real_db_conn.cursor() as cur:
        cur.execute(
            """INSERT INTO user_project_api_keys
               (id, public_id, project_id, owner_user_id, created_by, name, description, secret_hash,
                fingerprint, secret_last4, is_active, expires_at)
               VALUES (%s, %s, %s, %s, %s, 'original', NULL, %s, %s, 'abcd', TRUE, NOW() + INTERVAL 30 DAY)""",
            (key_id, secrets.token_hex(8), project["id"], owner["id"], owner["id"], os.urandom(32),
             secrets.token_hex(6)),
        )
    real_db_conn.commit()
    yield key_id
    with real_db_conn.cursor() as cur:
        cur.execute("DELETE FROM activity_logs WHERE JSON_UNQUOTE(JSON_EXTRACT(metadata, '$.key_id')) = %s", (key_id,))
        cur.execute("DELETE FROM user_project_api_keys WHERE id = %s", (key_id,))
    real_db_conn.commit()


def _update(conn, key_id: str, assignment: str) -> None:
    with conn.cursor() as cur:
        cur.execute(f"UPDATE user_project_api_keys SET {assignment} WHERE id = %s", (key_id,))
    conn.commit()


def _key_updates(conn, key_id: str) -> list[dict]:
    rows = _all(conn, "SELECT metadata, affected_project_id FROM activity_logs WHERE activity_type = 'api_key_updated' "
                      "AND JSON_UNQUOTE(JSON_EXTRACT(metadata, '$.key_id')) = %s ORDER BY created_at, id", (key_id,))
    for row in rows:
        row["metadata"] = json.loads(row["metadata"])
    return rows


def test_a_description_set_for_the_first_time_is_logged(real_db_conn, api_key):
    _update(real_db_conn, api_key, "description = 'now described'")

    [row] = _key_updates(real_db_conn, api_key)
    assert row["metadata"]["old_description"] is None
    assert row["metadata"]["new_description"] == "now described"


def test_a_new_expiry_on_an_active_key_is_logged(real_db_conn, api_key):
    with real_db_conn.cursor() as cur:
        # The update route path: sp_update_api_key with only an expiry.
        cur.callproc("sp_update_api_key", (api_key, None, None, "2099-01-01 00:00:00"))
        cur.fetchall()
    real_db_conn.commit()

    [row] = _key_updates(real_db_conn, api_key)
    assert row["metadata"]["new_expires_at"].startswith("2099-01-01")
    assert row["metadata"]["old_expires_at"] is not None
    assert row["affected_project_id"] is not None


def test_a_case_only_rename_is_logged(real_db_conn, api_key):
    _update(real_db_conn, api_key, "name = 'Original'")

    [row] = _key_updates(real_db_conn, api_key)
    assert (row["metadata"]["old_name"], row["metadata"]["new_name"]) == ("original", "Original")


def test_use_of_a_key_is_not_an_update(real_db_conn, api_key):
    _update(real_db_conn, api_key, "last_used_at = NOW()")
    _update(real_db_conn, api_key, "description = NULL")  # NULL to NULL: no change either

    assert _key_updates(real_db_conn, api_key) == []
