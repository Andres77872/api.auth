"""Recovery invariants against canonical MySQL procedures, including lock races.

Run against reset_verify_* or the disposable Docker E2E service. These tests
create only uniquely named fake accounts and never send provider email.
"""

from __future__ import annotations

import hashlib
import os
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pymysql
import pytest

from src.Util.db import db_email
from src.Util.email.config import load_email_config
from src.Util.email.security import generate_link_token, hash_email, hash_link_token
from src.Util.error_handler import ConflictError
from src.Util.password_security import hash_password, verify_password
from tests.integration.conftest import _REAL_DB_CONFIG


pytestmark = pytest.mark.real_db
RESET_PURPOSES = ("password_reset", "admin_password_reset")
ORIGINAL_PASSWORD = "original recovery test passphrase"
NEW_PASSWORD = "replacement recovery test passphrase"


def _connect():
    config = dict(_REAL_DB_CONFIG)
    config.pop("cursorclass", None)
    return pymysql.connect(**config, autocommit=True)


def _call(connection, procedure, args):
    with connection.cursor(pymysql.cursors.DictCursor) as cursor:
        cursor.callproc(procedure, args)
        result = cursor.fetchone()
        while cursor.nextset():
            pass
    return result


class RecoveryAccount:
    def __init__(self):
        self.id = f"reset-test-{uuid.uuid4().hex}"
        self.email_id = f"reset-email-{uuid.uuid4().hex}"
        self.operator_id = f"reset-root-{uuid.uuid4().hex}"
        self.email = f"{self.id}@example.test"
        self.password_hash = hash_password(ORIGINAL_PASSWORD)
        self.config = load_email_config()
        self.execute(
            "INSERT INTO users (id,user_hash,username,password_hash) VALUES (%s,%s,%s,%s)",
            (self.id, self.id, self.id, self.password_hash),
        )
        # The Compose runner installs the schema without the development owner.
        self.execute(
            "INSERT INTO users (id,user_hash,username,password_hash,user_type) VALUES (%s,%s,%s,%s,'root')",
            (self.operator_id, self.operator_id, self.operator_id, self.password_hash),
        )
        self.execute(
            "INSERT INTO user_emails "
            "(id,user_id,email_normalized,email_hash,email_masked,status,is_primary,activated_at) "
            "VALUES (%s,%s,%s,%s,'r***@example.test','activated',TRUE,NOW())",
            (self.email_id, self.id, self.email, hash_email(self.email, pepper=self.config.hash_pepper_bytes)),
        )

    def execute(self, sql, args=()):
        with _connect() as connection, connection.cursor(pymysql.cursors.DictCursor) as cursor:
            cursor.execute(sql, args)
            return cursor.fetchall()

    def issue(self, purpose="password_reset", *, identifier=None, message_id=None):
        token = generate_link_token(purpose=purpose, ttl_seconds=3600, pepper=self.config.token_pepper_bytes)
        message_id = message_id or f"reset-message-{uuid.uuid4().hex}"
        args = dict(
            token_id=f"reset-token-{uuid.uuid4().hex}", lookup_id=token.lookup_id,
            token_hash=token.token_hash, token_fingerprint=token.token_fingerprint,
            token_ttl_seconds=3600, email_message_id=message_id,
            provider="fake", provider_idempotency_key=message_id,
            render_payload_ciphertext=b"test-only-no-provider-send", created_ip_hash=None,
        )
        if purpose == "password_reset":
            row = db_email.enqueue_password_reset_link(identifier=identifier or self.email, **args)
        else:
            row = db_email.enqueue_admin_password_reset_link(
                target_user_id=self.id, created_by=self.operator_id, auth_generation=1,
                session_binding=hashlib.sha256(b"fixture-operator").digest(), **args,
            )
        assert row and row["email_message_id"] == message_id
        return token

    def consume(self, token, password=NEW_PASSWORD, *, token_hash=None):
        row = db_email.consume_password_reset_token(
            lookup_id=token.lookup_id, token_hash=token_hash or token.token_hash,
            new_password_hash=hash_password(password), consumed_ip_hash=None, consumed_user_agent_hash=None,
        )
        assert row is not None
        return row

    def proof(self, token):
        return db_email.validate_password_reset_token(
            lookup_id=token.lookup_id,
            token_hash=hash_link_token(purpose="password_reset", lookup_id=token.lookup_id, secret=token.secret, pepper=self.config.token_pepper_bytes),
            admin_token_hash=hash_link_token(purpose="admin_password_reset", lookup_id=token.lookup_id, secret=token.secret, pepper=self.config.token_pepper_bytes),
        )

    def token_row(self, token):
        return self.execute("SELECT * FROM user_email_link_tokens WHERE lookup_id=%s", (token.lookup_id,))[0]

    def current_hash(self):
        return self.execute("SELECT password_hash FROM users WHERE id=%s", (self.id,))[0]["password_hash"]

    def cleanup(self):
        self.execute("DELETE FROM email_messages WHERE user_id=%s", (self.id,))
        self.execute("DELETE FROM user_email_link_tokens WHERE user_id=%s", (self.id,))
        self.execute("DELETE FROM user_emails WHERE user_id=%s", (self.id,))
        self.execute("DELETE FROM users WHERE id IN (%s,%s)", (self.id, self.operator_id))
        self.execute("DELETE FROM activity_logs WHERE user_id IN (%s,%s) OR target_user_id IN (%s,%s)",
                     (self.id, self.operator_id, self.id, self.operator_id))

    def seed_sibling(self, purpose="admin_password_reset"):
        """Simulate multiple outstanding v2 rows from an import or older issuer."""
        token = generate_link_token(purpose=purpose, ttl_seconds=3600, pepper=self.config.token_pepper_bytes)
        state = f"{self.id.encode().hex().upper()}:{self.current_hash().encode().hex().upper()}"
        state_hash = hashlib.sha256(state.encode()).hexdigest()
        material = f"password-reset:v2:{token.token_hash.hex().upper()}:{state_hash}"
        bound_hash = hashlib.sha256(material.encode()).digest()
        self.execute(
            "INSERT INTO user_email_link_tokens "
            "(id,user_id,user_email_id,purpose,lookup_id,token_hash,token_fingerprint,expires_at) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
            (f"reset-token-{uuid.uuid4().hex}", self.id, self.email_id, purpose, token.lookup_id,
             bound_hash, token.token_fingerprint, token.expires_at.replace(tzinfo=None)),
        )
        return token


@pytest.fixture
def account_factory():
    database = _REAL_DB_CONFIG["database"]
    compose_test = (
        os.environ.get("E2E_REQUIRE_REAL_INFRA", "").lower() == "true"
        and _REAL_DB_CONFIG["host"] == "mysql-test" and database == "magic_auth"
    )
    if not database.startswith("reset_verify_") and not compose_test:
        pytest.skip("Requires a disposable reset_verify_* schema or the isolated Docker E2E service")
    accounts = []

    def create():
        value = RecoveryAccount()
        accounts.append(value)
        return value

    with patch.object(db_email, "get_connection", _connect):
        try:
            yield create
        finally:
            for value in reversed(accounts):
                value.cleanup()


@pytest.fixture
def account(account_factory):
    return account_factory()


@pytest.mark.parametrize("older_purpose", RESET_PURPOSES)
@pytest.mark.parametrize("newer_purpose", RESET_PURPOSES)
def test_new_link_revokes_previous_across_both_reset_purposes(account, older_purpose, newer_purpose):
    older = account.issue(older_purpose, identifier=account.id)
    newer = account.issue(newer_purpose)
    old_row = account.token_row(older)
    assert old_row["revoked_at"] is not None
    assert old_row["revocation_reason"] == "superseded"
    assert not account.consume(older)["password_changed"]
    assert account.current_hash() == account.password_hash
    assert account.consume(newer)["password_changed"]
    recovered_hash = account.current_hash()
    assert verify_password(NEW_PASSWORD, recovered_hash)
    assert not account.consume(older)["password_changed"]
    assert not account.consume(newer)["password_changed"]
    assert account.current_hash() == recovered_hash


@pytest.mark.parametrize("purpose", RESET_PURPOSES)
def test_prevalidation_is_read_only_and_accepts_existing_bound_links(account, purpose):
    token = account.issue(purpose)
    before = account.token_row(token)
    assert account.proof(token) == {"token_valid": 1, "purpose": purpose}
    assert account.token_row(token) == before
    assert account.current_hash() == account.password_hash


@pytest.mark.parametrize("purpose", RESET_PURPOSES)
def test_additive_migration_preserves_existing_links_and_can_be_reapplied(account, purpose):
    from scripts.schema_sync import _split_sql_statements

    token = account.issue(purpose)
    before = account.token_row(token)
    migration = Path(__file__).resolve().parents[2] / "schemas/migrations/20261012_password_reset_prevalidation.sql"
    statements = _split_sql_statements(migration.read_text())
    # DDL is a deployment operation. MySQL requires SYSTEM_USER to replace a
    # root-defined routine, independently of the runtime account's EXECUTE grant.
    migration_config = dict(_REAL_DB_CONFIG)
    if _REAL_DB_CONFIG["host"] == "mysql-test" and os.environ.get("E2E_REQUIRE_REAL_INFRA", "").lower() == "true":
        migration_config.update(user="root", password="test_root")
    else:
        migration_config.update(
            user=os.environ.get("REAL_DB_ADMIN_USER", migration_config["user"]),
            password=os.environ.get("REAL_DB_ADMIN_PASSWORD", migration_config["password"]),
        )
    for _ in range(2):
        with pymysql.connect(**migration_config, autocommit=True) as connection, connection.cursor() as cursor:
            for statement in statements:
                cursor.execute(statement)
                while cursor.nextset():
                    pass
        assert account.proof(token) == {"token_valid": 1, "purpose": purpose}
        assert account.token_row(token) == before
        assert account.current_hash() == account.password_hash


@pytest.mark.asyncio
@pytest.mark.parametrize("purpose", RESET_PURPOSES)
@pytest.mark.parametrize("state", ["unknown", "wrong_secret", "expired", "revoked", "consumed", "password_changed", "inactive", "superseded", "legacy_binding", "activation"])
async def test_invalid_proof_at_public_route_causes_zero_hashing(client, integration_env, account, purpose, state):
    token = account.issue(purpose)
    presented = token.token
    if state == "unknown":
        presented = generate_link_token(purpose=purpose, ttl_seconds=3600, pepper=account.config.token_pepper_bytes).token
    elif state == "wrong_secret":
        presented = f"{token.lookup_id}.wrong-secret"
    elif state in {"expired", "revoked", "consumed"}:
        assignment = {"expired": "created_at=DATE_SUB(NOW(), INTERVAL 2 HOUR),expires_at=DATE_SUB(NOW(), INTERVAL 1 HOUR)", "revoked": "revoked_at=NOW()", "consumed": "consumed_at=NOW()"}[state]
        account.execute(f"UPDATE user_email_link_tokens SET {assignment} WHERE lookup_id=%s", (token.lookup_id,))
    elif state == "password_changed":
        account.execute("UPDATE users SET password_hash=%s WHERE id=%s", (hash_password(NEW_PASSWORD), account.id))
    elif state == "inactive":
        account.execute("UPDATE users SET is_active=FALSE WHERE id=%s", (account.id,))
    elif state == "superseded":
        account.issue("admin_password_reset")
    elif state == "legacy_binding":
        account.execute("UPDATE user_email_link_tokens SET token_hash=%s WHERE lookup_id=%s", (token.token_hash, token.lookup_id))
    elif state == "activation":
        account.execute("UPDATE user_email_link_tokens SET purpose='email_activation' WHERE lookup_id=%s", (token.lookup_id,))

    with patch.object(db_email, "get_connection", _connect), \
         patch("src.routes.auth.hash_password") as hashing, \
         patch("src.routes.auth.db_email.consume_password_reset_token") as consume:
        response = await client.post("/auth/password/reset", json={"token": presented, "new_password": NEW_PASSWORD})
    assert response.status_code == 202
    hashing.assert_not_called()
    consume.assert_not_called()


@pytest.mark.asyncio
async def test_password_change_between_prevalidation_and_consume_is_rechecked(client, integration_env, account):
    token = account.issue()
    changed_hash = hash_password("concurrent manual recovery test passphrase")

    def hash_after_manual_change(candidate):
        account.execute("UPDATE users SET password_hash=%s WHERE id=%s", (changed_hash, account.id))
        return hash_password(candidate)

    with patch.object(db_email, "get_connection", _connect), \
         patch("src.routes.auth.hash_password", side_effect=hash_after_manual_change) as hashing, \
         patch("src.routes.auth.cleanup_committed_auth") as revoke:
        response = await client.post("/auth/password/reset", json={"token": token.token, "new_password": NEW_PASSWORD})
    assert response.status_code == 202
    hashing.assert_called_once()
    revoke.assert_not_called()
    assert account.current_hash() == changed_hash
    assert account.token_row(token)["consumed_at"] is None


@pytest.mark.parametrize("purpose", RESET_PURPOSES)
@pytest.mark.parametrize("procedure", ["sp_change_user_password_if_hash_matches", "sp_update_password_hash"])
def test_manual_password_changes_invalidate_outstanding_links(account, purpose, procedure):
    token = account.issue(purpose)
    # Even choosing the same plaintext password changes its salted verifier.
    replacement_hash = hash_password(ORIGINAL_PASSWORD)
    with _connect() as connection:
        args = [account.id, account.password_hash, 1, replacement_hash]
        if procedure == "sp_change_user_password_if_hash_matches":
            args = [account.id, account.password_hash, replacement_hash, 1, bytes(32)]
        assert _call(connection, procedure, args)["rows_affected"] == 1
    assert account.token_row(token)["revoked_at"] is not None  # invalidation also cancels delivery
    assert not account.consume(token)["password_changed"]
    assert account.current_hash() == replacement_hash
    assert account.consume(account.issue(purpose))["password_changed"]


@pytest.mark.parametrize("statement", [
    "CALL sp_update_user_type(%s, 'admin')",
    "CALL sp_update_user(%s, NULL, 'admin')",
])
def test_role_change_revokes_previous_generation_and_pending_link(account, statement):
    def authority():
        row, = account.execute("SELECT auth_generation,preserved_session FROM users WHERE id=%s", (account.id,))
        return row

    proof = account.issue()
    account.execute("UPDATE users SET preserved_session=%s WHERE id=%s", (b"a" * 32, account.id))
    old = authority()
    account.execute(statement, (account.id,))
    assert authority() == {"auth_generation": old["auth_generation"] + 1, "preserved_session": None}
    assert not account.consume(proof)["password_changed"]
    account.execute(statement, (account.id,))
    assert authority()["auth_generation"] == old["auth_generation"] + 1


def test_unrelated_user_row_changes_do_not_invalidate_recovery(account):
    token = account.issue()
    account.execute("UPDATE users SET last_login=NOW(),updated_at=NOW() WHERE id=%s", (account.id,))
    assert account.consume(token)["password_changed"]


@pytest.mark.parametrize("consume_sibling", [False, True])
def test_success_revokes_all_siblings_including_pending_activation(account, consume_sibling):
    token = account.issue()
    sibling = account.seed_sibling()
    activation = generate_link_token(purpose="email_activation", ttl_seconds=3600, pepper=account.config.token_pepper_bytes)
    account.execute(
        "INSERT INTO user_email_link_tokens "
        "(id,user_id,user_email_id,purpose,lookup_id,token_hash,token_fingerprint,expires_at) "
        "VALUES (%s,%s,%s,'email_activation',%s,%s,%s,%s)",
        (f"reset-token-{uuid.uuid4().hex}", account.id, account.email_id, activation.lookup_id,
         activation.token_hash, activation.token_fingerprint, activation.expires_at.replace(tzinfo=None)),
    )
    chosen, remaining = (sibling, token) if consume_sibling else (token, sibling)
    assert account.consume(chosen)["password_changed"]
    assert account.token_row(remaining)["revocation_reason"] == "password_reset"
    assert not account.consume(remaining)["password_changed"]
    assert account.token_row(activation)["revocation_reason"] == "password_reset"


def test_supersession_covers_other_emails_without_touching_other_users(account_factory):
    account = account_factory()
    other = account_factory()
    secondary_email = f"secondary-{uuid.uuid4().hex}@example.test"
    account.execute(
        "INSERT INTO user_emails "
        "(id,user_id,email_normalized,email_hash,email_masked,status,is_primary,activated_at) "
        "VALUES (%s,%s,%s,%s,'s***@example.test','activated',FALSE,NOW())",
        (f"reset-email-{uuid.uuid4().hex}", account.id, secondary_email,
         hash_email(secondary_email, pepper=account.config.hash_pepper_bytes)),
    )
    old = account.issue(identifier=secondary_email)
    other_token = other.issue()
    latest = account.issue("admin_password_reset")
    assert account.token_row(old)["revocation_reason"] == "superseded"
    assert other.token_row(other_token)["revoked_at"] is None
    assert account.consume(latest)["password_changed"]
    assert other.consume(other_token)["password_changed"]


@pytest.mark.parametrize("purpose", RESET_PURPOSES)
def test_legacy_unbound_verifiers_fail_closed(account, purpose):
    token = account.issue(purpose)
    account.execute("UPDATE user_email_link_tokens SET token_hash=%s WHERE lookup_id=%s", (token.token_hash, token.lookup_id))
    assert not account.consume(token)["password_changed"]
    assert account.current_hash() == account.password_hash


@pytest.mark.parametrize("failure", ["wrong_secret", "wrong_purpose", "expired", "revoked", "inactive"])
def test_invalid_link_never_changes_password(account, failure):
    token = account.issue()
    candidate_hash = token.token_hash
    if failure == "wrong_secret":
        candidate_hash = hash_link_token(purpose="password_reset", lookup_id=token.lookup_id, secret="wrong-secret", pepper=account.config.token_pepper_bytes)
    elif failure == "wrong_purpose":
        candidate_hash = hash_link_token(purpose="admin_password_reset", lookup_id=token.lookup_id, secret=token.secret, pepper=account.config.token_pepper_bytes)
    elif failure == "expired":
        account.execute(
            "UPDATE user_email_link_tokens SET created_at=%s,expires_at=%s WHERE lookup_id=%s",
            (datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=2),
             datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=1), token.lookup_id),
        )
    elif failure == "revoked":
        account.execute("UPDATE user_email_link_tokens SET revoked_at=NOW(),revocation_reason='test' WHERE lookup_id=%s", (token.lookup_id,))
    else:
        account.execute("UPDATE users SET is_active=FALSE WHERE id=%s", (account.id,))
    assert not account.consume(token, token_hash=candidate_hash)["password_changed"]
    assert account.current_hash() == account.password_hash


def test_failed_issuance_rolls_back_sibling_revocation(account):
    token = account.issue(message_id="reset-message-" + uuid.uuid4().hex)
    message_id = account.execute("SELECT id FROM email_messages WHERE token_id=%s", (account.token_row(token)["id"],))[0]["id"]
    with pytest.raises(ConflictError):
        account.issue(message_id=message_id)  # duplicate outbox insert fails after supersession
    assert account.token_row(token)["revoked_at"] is None
    assert account.consume(token)["password_changed"]


def test_failed_password_update_rolls_back_consumption_and_sibling_changes(account):
    token = account.issue()
    sibling = account.seed_sibling()
    with _connect() as connection, pytest.raises(pymysql.IntegrityError):
        _call(connection, "sp_consume_password_reset_token", [token.lookup_id, token.token_hash] + [None] * 8)
    assert account.current_hash() == account.password_hash
    for pending in [token, sibling]:
        row = account.token_row(pending)
        assert row["consumed_at"] is None
        assert row["revoked_at"] is None
    assert account.consume(token)["password_changed"]


def test_concurrent_sibling_consumption_has_only_one_winner(account):
    first = account.issue()
    second = account.seed_sibling()
    barrier = threading.Barrier(2)

    def consume(token, password):
        barrier.wait(timeout=5)
        return account.consume(token, password)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(consume, token, f"concurrent recovery password {index}") for index, token in enumerate([first, second])]
        rows = [future.result(timeout=10) for future in futures]
    assert sum(bool(row["password_changed"]) for row in rows) == 1
    assert sum(account.token_row(token)["consumed_at"] is not None for token in [first, second]) == 1


def test_concurrent_issuance_leaves_only_one_valid_link(account):
    barrier = threading.Barrier(2)

    def issue(purpose):
        barrier.wait(timeout=5)
        return account.issue(purpose)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(issue, purpose) for purpose in RESET_PURPOSES]
        tokens = [future.result(timeout=10) for future in futures]
    rows = [account.token_row(token) for token in tokens]
    assert sum(row["revoked_at"] is None for row in rows) == 1
    assert sum(bool(account.consume(token)["password_changed"]) for token in tokens) == 1


def test_waiting_consumer_rechecks_password_after_manual_change(account):
    token = account.issue()
    replacement_hash = hash_password("manually changed recovery test passphrase")
    entered = threading.Event()

    def consume():
        entered.set()
        return account.consume(token)

    with _connect() as connection, ThreadPoolExecutor(max_workers=1) as pool:
        connection.begin()
        with connection.cursor() as cursor:
            cursor.execute("UPDATE users SET password_hash=%s WHERE id=%s", (replacement_hash, account.id))
        future = pool.submit(consume)
        assert entered.wait(timeout=5)
        try:
            with pytest.raises(TimeoutError):
                future.result(timeout=0.2)
        finally:
            connection.commit()
        assert not future.result(timeout=10)["password_changed"]
    assert account.current_hash() == replacement_hash
    assert account.token_row(token)["consumed_at"] is None


def test_concurrent_issuance_and_consumption_preserve_latest_link(account):
    older = account.issue()
    barrier = threading.Barrier(2)

    def issue():
        barrier.wait(timeout=5)
        return account.issue("admin_password_reset")

    def consume():
        barrier.wait(timeout=5)
        return account.consume(older)

    with ThreadPoolExecutor(max_workers=2) as pool:
        issued = pool.submit(issue)
        consumed = pool.submit(consume)
        newer = issued.result(timeout=10)
        consumed.result(timeout=10)
    assert not account.consume(older)["password_changed"]
    assert account.consume(newer)["password_changed"]


@pytest.mark.asyncio
@pytest.mark.parametrize("purpose", RESET_PURPOSES)
async def test_public_reset_route_rejects_superseded_links_and_accepts_latest(
    client, integration_env, account, purpose,
):
    older = account.issue()
    latest = account.issue(purpose)
    body = {"success": True, "message": "If the request can be processed, it has been accepted."}
    # integration_env isolates unrelated DB/audit calls; this seam uses real SQL.
    with patch.object(db_email, "get_connection", _connect), \
         patch("src.routes.auth.cleanup_committed_auth") as revoke:
        old_response = await client.post(
            "/auth/password/reset", json={"token": older.token, "new_password": NEW_PASSWORD},
        )
        assert account.current_hash() == account.password_hash
        revoke.assert_not_called()
        latest_response = await client.post(
            "/auth/password/reset", json={"token": latest.token, "new_password": NEW_PASSWORD},
        )
        assert verify_password(NEW_PASSWORD, account.current_hash())
        revoke.assert_called_once_with(account.id, reason="password_reset")
    assert old_response.status_code == latest_response.status_code == 202
    assert old_response.json() == latest_response.json() == body
    assert "access_token" not in latest_response.cookies
    assert "refresh_token" not in latest_response.cookies


@pytest.mark.parametrize("offset", ["-06:00", "+00:00", "+02:00"])
@pytest.mark.parametrize("purpose", RESET_PURPOSES)
def test_reset_uses_database_utc_even_in_a_non_utc_session(account, purpose, offset):
    def local_session():
        con = _connect()
        with con.cursor() as cursor:
            cursor.execute("SET SESSION time_zone=%s", (offset,))
        return con

    with patch.object(db_email, "get_connection", local_session):
        token = account.issue(purpose)
        data = account.token_row(token)
        assert (data["expires_at"] - data["created_at"]).total_seconds() == 3600
        assert account.proof(token)["token_valid"] == 1
        account.execute(
            "UPDATE user_email_link_tokens SET created_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR, "
            "expires_at=UTC_TIMESTAMP() WHERE lookup_id=%s", (token.lookup_id,)
        )
        assert account.proof(token)["token_valid"] == 0
        assert account.consume(token)["password_changed"] == 0


def test_pool_resets_time_zone_on_connection_recycle(account, monkeypatch):
    from src.Util import db_config

    monkeypatch.setattr(db_config, "_pool", None)
    monkeypatch.setattr(db_config, "DB_POOL_MAXUSAGE", 1)
    options = dict(_REAL_DB_CONFIG)
    options.pop("cursorclass", None)
    monkeypatch.setattr(db_config, "CONNECTION_CONFIG", {**db_config.CONNECTION_CONFIG, **options})
    with db_config.get_connection() as connection, connection.cursor() as cur:
        cur.execute("SELECT CONNECTION_ID(), @@session.time_zone")
        old_id, initial = cur.fetchone()
        cur.execute("SET SESSION time_zone='-06:00'")
    with db_config.get_connection() as connection, connection.cursor() as cur:
        cur.execute("SELECT CONNECTION_ID(), @@session.time_zone")
        new_id, current = cur.fetchone()
        assert new_id != old_id
        assert initial == current == "+00:00"
    connection._close()


def _receipt(key, *, request=b"request", ttl=3600):
    return dict(
        idempotency_id=uuid.uuid4().hex, idempotency_scope="test.reset",
        idempotency_key_hash=hashlib.sha256(key.encode()).digest(),
        idempotency_request_hash=hashlib.sha256(request).digest(), idempotency_ttl_seconds=ttl,
    )


def _reset_with_receipt(account, key, *, message_id=None, identifier=None, **intent):
    token = generate_link_token(purpose="password_reset", ttl_seconds=3600, pepper=account.config.token_pepper_bytes)
    message_id = message_id or uuid.uuid4().hex
    return db_email.enqueue_password_reset_link(
        identifier=identifier or account.email, token_id=uuid.uuid4().hex,
        lookup_id=token.lookup_id, token_hash=token.token_hash, token_fingerprint=token.token_fingerprint,
        token_ttl_seconds=3600, email_message_id=message_id,
        provider="fake", provider_idempotency_key=message_id,
        render_payload_ciphertext=b"test-only", created_ip_hash=None, **_receipt(key, **intent),
    )


def _read_receipt(account, key):
    return account.execute("SELECT * FROM email_idempotency_keys WHERE key_hash=%s",
                           (_receipt(key)["idempotency_key_hash"],))


def test_duplicate_intent_conflict_expiration_and_no_delivery_receipt(account):
    key = uuid.uuid4().hex
    barrier = threading.Barrier(2)

    def issue():
        barrier.wait(timeout=5)
        return _reset_with_receipt(account, key)

    with ThreadPoolExecutor(max_workers=2) as pool:
        rows = [future.result(timeout=10) for future in [pool.submit(issue), pool.submit(issue)]]
    assert sorted(row["request_status"] for row in rows) == ["accepted", "replayed"]
    original, = _read_receipt(account, key)
    assert original["status"] == "complete" and original["email_message_id"]
    assert _reset_with_receipt(account, key, request=b"other")["request_status"] == "conflict"
    assert _read_receipt(account, key)[0] == original
    assert len(account.execute("SELECT id FROM email_messages WHERE user_id=%s", (account.id,))) == 1
    account.execute("UPDATE email_idempotency_keys SET expires_at=UTC_TIMESTAMP() WHERE id=%s", (original["id"],))
    second = _reset_with_receipt(account, key, request=b"other")
    assert second["request_status"] == "accepted" and second["email_message_id"] != original["email_message_id"]
    assert _read_receipt(account, key)[0]["email_message_id"] == second["email_message_id"]
    empty_key = uuid.uuid4().hex
    neutral = _reset_with_receipt(account, empty_key, identifier="missing-"+key)
    assert neutral["email_message_id"] is None
    assert _read_receipt(account, empty_key)[0]["status"] == "complete"
    assert _read_receipt(account, empty_key)[0]["email_message_id"] is None
    account.execute("DELETE FROM email_idempotency_keys WHERE key_hash IN (%s,%s)",
                    tuple(_receipt(value)["idempotency_key_hash"] for value in (key, empty_key)))


def test_receipt_and_effect_rollback_together_and_retry_once(account):
    key, message = uuid.uuid4().hex, uuid.uuid4().hex
    token = account.issue(message_id=message)
    with pytest.raises(ConflictError):
        _reset_with_receipt(account, key, message_id=message)
    assert not _read_receipt(account, key)
    assert account.token_row(token)["revoked_at"] is None
    assert _reset_with_receipt(account, key)["request_status"] == "accepted"
    assert _reset_with_receipt(account, key)["request_status"] == "replayed"
    account.execute("DELETE FROM email_idempotency_keys WHERE key_hash=%s", (_receipt(key)["idempotency_key_hash"],))


def test_concurrent_consumption_gets_one_receipt_and_one_change(account):
    key = uuid.uuid4().hex
    token = account.issue()
    gate = threading.Barrier(2)
    new_hash = hash_password(NEW_PASSWORD)

    def consume():
        gate.wait(timeout=5)
        return db_email.consume_password_reset_token(
            lookup_id=token.lookup_id, token_hash=token.token_hash, new_password_hash=new_hash,
            consumed_ip_hash=None, consumed_user_agent_hash=None, **_receipt(key),
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        rows = [future.result(timeout=10) for future in [pool.submit(consume), pool.submit(consume)]]
    assert sorted(row["consume_status"] for row in rows) == ["password_changed", "replayed"]
    assert account.execute("SELECT auth_generation FROM users WHERE id=%s", (account.id,))[0]["auth_generation"] == 2
    assert _read_receipt(account, key)[0]["email_message_id"] is None
    account.execute("DELETE FROM email_idempotency_keys WHERE key_hash=%s", (_receipt(key)["idempotency_key_hash"],))


def _add_pending(account, email, binding, generation=1):
    token = generate_link_token(purpose="email_activation", ttl_seconds=3600, pepper=account.config.token_pepper_bytes)
    row = db_email.add_user_email_and_enqueue(
        user_email_id=uuid.uuid4().hex, user_id=account.id, email_normalized=email,
        email_hash=hash_email(email, pepper=account.config.hash_pepper_bytes), email_masked="t***@example.test",
        token_id=uuid.uuid4().hex, lookup_id=token.lookup_id, token_hash=token.token_hash,
        token_fingerprint=token.token_fingerprint, token_ttl_seconds=3600, email_message_id=uuid.uuid4().hex,
        provider="fake", provider_idempotency_key=uuid.uuid4().hex, render_payload_ciphertext=b"test-only",
        created_by=account.id, created_ip_hash=None, cooldown_seconds=60, session_binding=binding,
        auth_generation=generation,
    )
    return token, row


def _activate(token, **kwargs):
    return db_email.consume_email_activation_token(
        lookup_id=token.lookup_id, token_hash=token.token_hash, consumed_ip_hash=None,
        consumed_user_agent_hash=None, notice_provider="fake", notice_payload=b"notice", **kwargs,
    )


def test_repeated_add_respects_cooldown_and_reset_invalidates_pending_link(account):
    token, first = _add_pending(account, "t"+account.email, bytes(32))
    _, again = _add_pending(account, "t"+account.email, bytes(32))
    assert first["email_message_id"]
    assert again["lifecycle_status"] == "cooldown" and again["email_message_id"] is None
    assert account.consume(account.issue())["password_changed"]
    assert not _activate(token)["identity_changed"]
    assert account.token_row(token)["revoked_at"] is not None


def test_channel_changes_replace_session_exception_and_notify_old_primary(account):
    token, first = _add_pending(account, "t"+account.email, bytes(32))
    assert _activate(token)["auth_generation"] == 2
    binding = hashlib.sha256(b"user session").digest()
    params = dict(user_id=account.id, session_binding=binding, auth_generation=2,
                  notice_provider="fake", notice_payload=b"notice")
    primary = db_email.set_primary_user_email(user_email_id=first["user_email_id"], **params)
    assert primary["auth_generation"] == 3
    assert db_email.set_primary_user_email(user_email_id=first["user_email_id"], **params)["lifecycle_status"] == "already_primary"
    removed = db_email.remove_user_email(user_email_id=first["user_email_id"], removed_by=account.id, **params)
    assert removed["new_primary_email_id"] == account.email_id and removed["auth_generation"] == 4
    notices = account.execute("SELECT recipient_email FROM email_messages WHERE user_id=%s AND purpose='security_notification'",
                              (account.id,))
    assert sorted(n["recipient_email"] for n in notices) == sorted([account.email, account.email, "t"+account.email])
    assert account.consume(account.issue())["auth_generation"] == 5
    assert account.execute("SELECT preserved_session FROM users WHERE id=%s", (account.id,))[0]["preserved_session"] is None


def test_stale_login_can_never_rehash_over_a_reset(account):
    token = account.issue()
    assert account.consume(token)["password_changed"]
    with _connect() as connection:
        result = _call(connection, "sp_update_password_hash",
                       [account.id, account.password_hash, 1, hash_password(ORIGINAL_PASSWORD)])
    assert result["rows_affected"] == 0
    assert verify_password(NEW_PASSWORD, account.current_hash())


def test_sql_blocks_stale_tokens_during_redis_cleanup_failure(account, monkeypatch):
    """Retain Redis records deliberately. Only the SQL generation distinguishes them."""
    from fastapi import HTTPException
    from types import SimpleNamespace
    from src.Util import auth_cleanup, auth_lifecycle as lifecycle
    from src.Util.cache_manager import cache_manager
    from src.Util.db import db_users
    from tests.integration.conftest import _get_live_redis

    store = _get_live_redis()
    monkeypatch.setattr(lifecycle, "redis_client", store)
    monkeypatch.setattr(cache_manager, "redis", store)
    monkeypatch.setattr(db_users, "get_connection", _connect)
    monkeypatch.setattr(auth_cleanup, "get_connection", _connect)
    project = SimpleNamespace(id="prj", project_hash="fixture", project_name="Fixture", is_active=True)
    hooks = dict(
        get_project_by_hash_fn=lambda _: project, get_user_groups_in_project_by_hash_fn=lambda *_: ["members"],
        get_user_permissions_fn=lambda _: [], get_user_accessible_projects_fn=lambda _: [project],
    )

    def login(password):
        user = db_users.get_user_by_credentials(account.id, password)
        assert user and "auth_generation" not in user.model_dump()
        return lifecycle.issue_project_token_pair(user=user, project=project)

    current, other = login(ORIGINAL_PASSWORD), login(ORIGINAL_PASSWORD)
    assert lifecycle.validate_access_session(other.access_token, **hooks).user_id == account.id
    binding = lifecycle.session_binding(account.id, current.access_claims)
    result = db_users.change_user_password(
        user_id=account.id, current_password=ORIGINAL_PASSWORD, new_password=NEW_PASSWORD,
        auth_generation=1, session_binding=binding,
    )
    assert result["auth_generation"] == 2
    assert lifecycle.validate_access_session(current.access_token, **hooks).user_id == account.id
    with pytest.raises(HTTPException):
        lifecycle.validate_access_session(other.access_token, **hooks)
    rotated = lifecycle.rotate_refresh_family(current.refresh_token, **hooks).token_pair
    assert rotated.access_claims["auth_generation"] == 1
    assert lifecycle.validate_access_session(rotated.access_token, **hooks).user_id == account.id
    after_change = login(NEW_PASSWORD)
    assert after_change.access_claims["auth_generation"] == 2
    assert account.consume(account.issue(), password=ORIGINAL_PASSWORD)["password_changed"]
    with patch.object(store, "smembers", side_effect=ConnectionError):
        assert auth_cleanup.cleanup_committed_auth(account.id, reason="password_reset") is None
    assert account.execute("SELECT auth_cleanup_attempts FROM users WHERE id=%s", (account.id,))[0]["auth_cleanup_attempts"] == 1
    for pair in (rotated, after_change, other):
        with pytest.raises(HTTPException):
            lifecycle.validate_access_session(pair.access_token, **hooks)
        with pytest.raises(HTTPException):
            lifecycle.rotate_refresh_family(pair.refresh_token, target_project=project, **hooks)
        store.delete("session:" + pair.access_claims["jti"])
        assert store.exists("refresh_anchor:" + pair.access_claims["family_id"])
        with pytest.raises(HTTPException):
            lifecycle.rotate_refresh_family(pair.refresh_token, **hooks)
    latest = login(ORIGINAL_PASSWORD)
    account.execute("UPDATE users SET auth_cleanup_after=UTC_TIMESTAMP() WHERE id=%s", (account.id,))
    auth_cleanup.retry_auth_cleanup()
    assert account.execute("SELECT auth_cleanup_after FROM users WHERE id=%s", (account.id,))[0]["auth_cleanup_after"] is None
    assert lifecycle.validate_access_session(latest.access_token, **hooks).user_id == account.id
    assert lifecycle.is_refresh_family_revoked(rotated.access_claims["family_id"])
    lifecycle.revoke_user_auth_state(account.id, reason="test_cleanup")


def _reserve_link(account, token):
    from tests.integration.test_email_delivery_real_db import claim
    message = account.execute("SELECT id FROM email_messages WHERE token_id=%s", (account.token_row(token)["id"],))[0]
    account.execute("UPDATE email_messages SET priority=0 WHERE id=%s", (message["id"],))
    row = claim()
    assert row["id"] == message["id"]
    return row


@pytest.mark.parametrize("purpose", ("email_activation", "password_reset", "admin_password_reset"))
@pytest.mark.parametrize("state", ("valid", "wrong_hash", "expired", "superseded", "consumed"))
def test_dispatch_authorization_uses_current_proof(account, purpose, state):
    from tests.integration.test_email_delivery_real_db import begin
    activation = purpose == "email_activation"
    if activation:
        token, _ = _add_pending(account, "t"+account.email, bytes(32))
    else:
        token = account.issue(purpose)
    row = _reserve_link(account, token)
    if state == "expired":
        account.execute("UPDATE user_email_link_tokens SET created_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR,"
                        "expires_at=UTC_TIMESTAMP() WHERE lookup_id=%s", (token.lookup_id,))
    elif state == "superseded":
        if activation:
            account.execute("UPDATE user_emails SET last_activation_sent_at=NULL WHERE id=%s", (row["user_email_id"],))
            _add_pending(account, "t"+account.email, bytes(32))
        else:
            account.issue()
    elif state == "consumed":
        assert _activate(token)["identity_changed"] if activation else account.consume(token)["password_changed"]

    status = begin(row, token.lookup_id, bytes(32) if state == "wrong_hash" else token.token_hash)
    if state == "valid":
        assert status == "dispatching"
    else:
        assert status in {"lost_lease", "cancelled"}
        record, = account.execute("SELECT status,claim_id,render_payload_ciphertext FROM email_messages WHERE id=%s",
                                  (row["id"],))
        assert record == {"status": "cancelled", "claim_id": None, "render_payload_ciphertext": None}


@pytest.mark.parametrize("operation", ("deactivate", "hard_delete", "remove", "erasure", "credential_update"))
def test_identity_loss_cancels_in_flight_attempt_and_late_success_stays_cancelled(account, operation):
    from tests.integration.test_email_delivery_real_db import begin, binding
    token = account.issue()
    row = _reserve_link(account, token)
    assert begin(row, token.lookup_id, token.token_hash) == "dispatching"
    with _connect() as conn:
        if operation == "hard_delete":
            _call(conn, "sp_hard_delete_user", [account.id])
        elif operation == "deactivate":
            _call(conn, "sp_set_user_status", [account.id, False])
        elif operation == "erasure":
            _call(conn, "sp_anonymize_user_email_data", [account.id])
        elif operation == "credential_update":
            _call(conn, "sp_update_password_hash", [account.id, account.password_hash, 1, hash_password(NEW_PASSWORD)])
        else:
            removed = db_email.remove_user_email(
                user_id=account.id, user_email_id=account.email_id, removed_by=account.id,
                auth_generation=1, session_binding=bytes(32), notice_provider="fake", notice_payload=b"notice",
            )
            assert removed["last_contact_removed"]
    late = db_email.finalize_email_message(**binding(row), status="sent", provider_message_id="late-"+row["id"])
    assert late["status"] == "lost_lease"
    final, = account.execute("SELECT status,attempt_count,delivery_envelope FROM email_messages WHERE id=%s", (row["id"],))
    assert final == {"status": "cancelled", "attempt_count": 1, "delivery_envelope": None}
    if operation in {"erasure", "hard_delete"}:
        account.execute("DELETE FROM email_messages WHERE id=%s", (row["id"],))


@pytest.mark.parametrize("reason", ["manual", "hard_bounce", "complaint"])
def test_suppression_locks_new_issuance_and_projects_identity_policy(account, reason):
    secondary = "b"+account.email
    second_id = uuid.uuid4().hex
    digest = hash_email(account.email, pepper=account.config.hash_pepper_bytes)
    account.execute(
        "INSERT INTO user_emails (id,user_id,email_normalized,email_hash,email_masked,status,is_primary,activated_at) "
        "VALUES (%s,%s,%s,%s,'b***@example.test','activated',FALSE,UTC_TIMESTAMP())",
        (second_id, account.id, secondary, hash_email(secondary, pepper=account.config.hash_pepper_bytes)),
    )
    token = account.issue()
    try:
        with _connect() as conn:
            conn.begin()
            _call(conn, "sp_email_suppress_recipient", [digest, reason, "fake", None])
            conn.commit()
        assert not account.proof(token)["token_valid"]
        assert not account.consume(token)["password_changed"]
        assert not _reset_with_receipt(account, uuid.uuid4().hex)["email_message_id"]
        current, = account.execute("SELECT id FROM user_emails WHERE user_id=%s AND is_primary", (account.id,))
        assert current["id"] == (account.email_id if reason == "manual" else second_id)
        assert not account.execute("SELECT id FROM email_messages WHERE recipient_hash=%s "
                                   "AND status IN ('pending','retry','processing')", (digest,))
    finally:
        account.execute("DELETE FROM email_suppressions WHERE email_hash=%s", (digest,))
