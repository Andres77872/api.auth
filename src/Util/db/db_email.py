"""Database wrappers for transactional auth email stored procedures.

Trace:
- SDD `email-activation` task 4.10.
- Design decision: stored procedures own lifecycle state transitions; Python
  wrappers follow the existing `get_connection()` + positional `callproc(...)` +
  `handle_db_operation(...)` convention used by the repository.

Security posture:
- Do not log plaintext recipients, token secrets, full links, provider payloads,
  or raw idempotency keys in error contexts.
- Admin/delivery log helpers expose only hash + masked recipient fields.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Mapping

from pymysql import OperationalError
from pymysql.constants import ER

from src.Util.db_config import get_connection
from src.Util.email.internal_receipts import InternalOperation, RECEIPT_DAYS
from src.Util.db_error_wrapper import handle_db_operation


# Advertise this contract only after the matching deployment passed preflight.
EMAIL_GRANT_CONTRACT = "receipts-and-status-v1"


def email_contract_ready() -> bool:
    """Inspect the schema once per process, before advertising or draining the queue."""
    with get_connection() as con, con.cursor() as cur:
        try:
            cur.execute(
                """SELECT
                   (SELECT COUNT(*) FROM information_schema.columns
                    WHERE table_schema=DATABASE() AND table_name='email_messages'
                      AND column_name IN ('status_revision','status_uncertain','template_revision',
                                          'template_digest','claim_id','delivery_phase'))=6
                   AND (SELECT COUNT(*) FROM information_schema.columns
                        WHERE table_schema=DATABASE() AND table_name='email_internal_receipts'
                          AND column_name IN ('actor_hash','intent_hash','operation_hash','email_message_id',
                                              'template_code','expires_at'))=6
                   AND (SELECT COUNT(*) FROM information_schema.statistics
                        WHERE table_schema=DATABASE() AND table_name='email_internal_receipts'
                          AND non_unique=0 AND seq_in_index=1
                          AND ((index_name='PRIMARY' AND column_name='operation_hash')
                            OR (index_name='uk_email_internal_message' AND column_name='email_message_id')))=2
                   AND EXISTS (SELECT 1 FROM information_schema.parameters
                               WHERE specific_schema=DATABASE()
                                 AND specific_name='sp_email_template_save_and_activate'
                                 AND ordinal_position=6 AND parameter_name='p_expected_revision'
                                 AND parameter_mode='IN' AND data_type='int') AS ready"""
            )
            row = cur.fetchone()
            return bool(row and (row["ready"] if isinstance(row, dict) else row[0]) == 1)
        finally:
            con.rollback()


GENERIC_PUBLIC_REPLAY_BODY = {
    "success": True,
    "message": "If the request can be processed, it has been accepted.",
}


def _json_param(value: Mapping[str, Any] | list[Any] | str | None) -> str:
    if value is None:
        return json.dumps(GENERIC_PUBLIC_REPLAY_BODY, sort_keys=True, separators=(",", ":"))
    if isinstance(value, str):
        return value
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _decode_json_field(value: Any) -> Any:
    if isinstance(value, (dict, list)) or value is None:
        return value
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="ignore")
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    return value


def _row_to_dict(row: tuple[Any, ...] | None, description) -> dict[str, Any] | None:
    if row is None or not description:
        return None
    columns = [desc[0] for desc in description]
    result = dict(zip(columns, row))
    for key in ("replay_body", "response_metadata", "metadata"):
        if key in result:
            result[key] = _decode_json_field(result[key])
    return result


def _advance_to_result_set(cur) -> bool:
    if cur.description:
        return True
    while cur.nextset():
        if cur.description:
            return True
    return False


def _drain_remaining_result_sets(cur) -> None:
    while cur.nextset():
        pass


def _fetch_one_dict(cur) -> dict[str, Any] | None:
    if not _advance_to_result_set(cur):
        return None
    description = cur.description
    row = cur.fetchone()
    result = _row_to_dict(row, description)
    _drain_remaining_result_sets(cur)
    return result


def _fetch_all_dicts(cur) -> list[dict[str, Any]]:
    if not _advance_to_result_set(cur):
        return []
    description = cur.description
    rows = cur.fetchall()
    results = [_row_to_dict(row, description) for row in rows]
    _drain_remaining_result_sets(cur)
    return [row for row in results if row is not None]


def _callproc_one(proc_name: str, args: list[Any], *, context: str, commit: bool = False) -> dict[str, Any] | None:
    def _operation():
        with get_connection() as con:
            cur = con.cursor()
            cur.callproc(proc_name, args)
            result = _fetch_one_dict(cur)
            if commit:
                con.commit()
            return result

    def _transaction():
        # SQL-only retry. A provider request can never run inside this function.
        for attempt in range(3):
            try:
                return _operation()
            except OperationalError as exc:
                if attempt == 2 or not exc.args or exc.args[0] != ER.LOCK_DEADLOCK:
                    raise

    return handle_db_operation(_transaction, error_context=context)


def _callproc_all(proc_name: str, args: list[Any], *, context: str, commit: bool = False) -> list[dict[str, Any]]:
    def _operation():
        with get_connection() as con:
            cur = con.cursor()
            cur.callproc(proc_name, args)
            result = _fetch_all_dicts(cur)
            if commit:
                con.commit()
            return result

    return handle_db_operation(_operation, error_context=context, default_return=[])


# =============================================================================
# User email lifecycle and activation tokens
# =============================================================================


def add_user_email_and_enqueue(
    *,
    user_email_id: str,
    user_id: str,
    email_normalized: str,
    email_hash: bytes,
    email_masked: str,
    token_id: str,
    lookup_id: str,
    token_hash: bytes,
    token_fingerprint: str,
    token_ttl_seconds: int,
    email_message_id: str,
    provider: str,
    provider_idempotency_key: str,
    render_payload_ciphertext: bytes,
    created_by: str | None,
    created_ip_hash: bytes | None,
    idempotency_id: str | None = None,
    idempotency_scope: str | None = None,
    idempotency_key_hash: bytes | None = None,
    idempotency_request_hash: bytes | None = None,
    idempotency_ttl_seconds: int | None = None,
    cooldown_seconds: int,
    auth_generation: int,
    session_binding: bytes,
) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_user_email_add_and_enqueue",
        [
            user_email_id,
            user_id,
            email_normalized,
            email_hash,
            email_masked,
            token_id,
            lookup_id,
            token_hash,
            token_fingerprint,
            token_ttl_seconds,
            email_message_id,
            provider,
            provider_idempotency_key,
            render_payload_ciphertext,
            created_by,
            created_ip_hash,
            idempotency_id,
            idempotency_scope,
            idempotency_key_hash,
            idempotency_request_hash,
            idempotency_ttl_seconds,
            cooldown_seconds,
            auth_generation,
            session_binding,
        ],
        context=f"add_user_email_and_enqueue(user_id={user_id}, user_email_id={user_email_id})",
        commit=True,
    )


def resend_user_email_activation(
    *,
    user_id: str,
    user_email_id: str,
    token_id: str,
    lookup_id: str,
    token_hash: bytes,
    token_fingerprint: str,
    token_ttl_seconds: int,
    email_message_id: str,
    provider: str,
    provider_idempotency_key: str,
    render_payload_ciphertext: bytes,
    created_ip_hash: bytes | None,
    idempotency_id: str | None = None,
    idempotency_scope: str | None = None,
    idempotency_key_hash: bytes | None = None,
    idempotency_request_hash: bytes | None = None,
    idempotency_ttl_seconds: int | None = None,
    cooldown_seconds: int | None = None,
    actor_id: str,
    root_operation: bool = False,
    auth_generation: int,
    session_binding: bytes,
) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_user_email_resend_and_enqueue",
        [
            user_id,
            user_email_id,
            token_id,
            lookup_id,
            token_hash,
            token_fingerprint,
            token_ttl_seconds,
            email_message_id,
            provider,
            provider_idempotency_key,
            render_payload_ciphertext,
            created_ip_hash,
            idempotency_id,
            idempotency_scope,
            idempotency_key_hash,
            idempotency_request_hash,
            idempotency_ttl_seconds,
            cooldown_seconds,
            actor_id,
            root_operation,
            auth_generation,
            session_binding,
        ],
        context=f"resend_user_email_activation(user_id={user_id}, user_email_id={user_email_id})",
        commit=True,
    )


def consume_email_activation_token(
    *,
    lookup_id: str,
    token_hash: bytes,
    consumed_ip_hash: bytes | None,
    consumed_user_agent_hash: bytes | None,
    notice_provider: str,
    notice_payload: bytes,
    idempotency_id: str | None = None,
    idempotency_scope: str | None = None,
    idempotency_key_hash: bytes | None = None,
    idempotency_request_hash: bytes | None = None,
    idempotency_ttl_seconds: int | None = None,
) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_consume_email_activation_token",
        [
            lookup_id,
            token_hash,
            consumed_ip_hash,
            consumed_user_agent_hash,
            notice_provider,
            notice_payload,
            idempotency_id,
            idempotency_scope,
            idempotency_key_hash,
            idempotency_request_hash,
            idempotency_ttl_seconds,
        ],
        context="consume_email_activation_token(lookup_id=[REDACTED])",
        commit=True,
    )


def remove_user_email(
    *,
    user_id: str, user_email_id: str, removed_by: str | None,
    notice_provider: str,
    notice_payload: bytes,
    auth_generation: int,
    session_binding: bytes,
) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_user_email_remove",
        [
            user_id,
            user_email_id,
            removed_by,
            notice_provider,
            notice_payload,
            auth_generation,
            session_binding,
        ],
        context=f"remove_user_email(user_id={user_id}, user_email_id={user_email_id})",
        commit=True,
    )


def set_primary_user_email(
    *,
    user_id: str, user_email_id: str,
    notice_provider: str,
    notice_payload: bytes,
    auth_generation: int,
    session_binding: bytes,
) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_user_email_set_primary",
        [
            user_id,
            user_email_id,
            notice_provider,
            notice_payload,
            auth_generation,
            session_binding,
        ],
        context=f"set_primary_user_email(user_id={user_id}, user_email_id={user_email_id})",
        commit=True,
    )


def list_user_emails(user_id: str) -> list[dict[str, Any]]:
    return _callproc_all(
        "sp_user_email_list_for_user",
        [user_id],
        context=f"list_user_emails(user_id={user_id})",
    )


def list_admin_user_emails(target_user_id: str) -> list[dict[str, Any]]:
    return _callproc_all(
        "sp_admin_user_email_list",
        [target_user_id],
        context=f"list_admin_user_emails(target_user_id={target_user_id})",
    )


# =============================================================================
# Internal email credit grant notification support
# =============================================================================


def resolve_activated_email_identity(*, email_normalized: str) -> dict[str, Any] | None:
    """Resolve a linked/activated email to the active auth user projection."""

    def _operation():
        with get_connection() as con:
            cur = con.cursor()
            cur.execute(
                """
                SELECT u.id AS user_id,
                       u.user_hash,
                       u.username,
                       u.user_type,
                       ue.email_normalized,
                       ue.email_masked,
                       ue.is_primary,
                       ue.activated_at
                FROM user_emails ue
                JOIN users u ON u.id = ue.user_id
                WHERE u.is_active = TRUE
                  AND ue.status = 'activated'
                  AND ue.removed_at IS NULL
                  AND ue.email_normalized = %s
                ORDER BY ue.is_primary DESC, ue.activated_at ASC, ue.added_at ASC
                LIMIT 1
                """,
                [email_normalized],
            )
            return _fetch_one_dict(cur)

    return handle_db_operation(
        _operation,
        error_context="resolve_activated_email_identity(email=[REDACTED])",
    )


def _read_internal_receipt(cur, operation: InternalOperation, *, locked=False) -> dict[str, Any] | None:
    # Return server time even on a miss. Only a writer in this transaction can
    # see an unbound reservation. The primary key serializes concurrent requests.
    cur.execute(
        """SELECT UNIX_TIMESTAMP() AS server_time, r.actor_hash, r.intent_hash,
                  r.email_message_id, r.template_code,
                  (r.expires_at <= UTC_TIMESTAMP() AND m.status NOT IN ('pending','processing','retry')
                   AND (m.delivery_phase <> 'uncertain' OR m.reconcile_until <= UTC_TIMESTAMP())) AS expired
           FROM (SELECT 1) AS clock_row
           LEFT JOIN email_internal_receipts r ON r.operation_hash=%s
           LEFT JOIN email_messages m ON m.id=r.email_message_id""" + (" FOR UPDATE" if locked else ""),
        (operation.operation_hash,),
    )
    row = _fetch_one_dict(cur)
    if row is None:
        raise RuntimeError("Email operation clock unavailable")
    if row["actor_hash"] is not None and not row["email_message_id"] and not locked:
        raise RuntimeError("Incomplete internal email receipt")
    return operation.verify(row)


def get_internal_receipt(operation: InternalOperation) -> dict[str, Any] | None:
    with get_connection() as con:
        try:
            return _read_internal_receipt(con.cursor(), operation)
        finally:
            con.rollback()


def enqueue_template_delivery_email(
    *,
    email_message_id: str,
    purpose: str,
    template_code: str,
    expected_revision: int,
    recipient_email: str,
    recipient_hash: bytes,
    recipient_masked: str,
    provider: str,
    provider_idempotency_key: str,
    render_payload_ciphertext: bytes,
    payload_purge_at: datetime,
    priority: int = 4,
    operation: InternalOperation | None = None,
) -> dict[str, Any] | None:
    """Enqueue a generic template-backed email delivery message.

    Domain-specific ownership stays with the caller. This only creates a normal
    auth delivery outbox row using an existing email_messages purpose.
    """

    def _insert(cur):
        cur.execute(
            """
            INSERT INTO email_messages (
                id, user_id, user_email_id, token_id, purpose, template_code, template_revision,
                recipient_email, recipient_hash, recipient_masked, provider,
                provider_idempotency_key, status, priority, attempt_count, max_attempts,
                next_attempt_at, render_payload_ciphertext, payload_purge_at, created_at, updated_at
            ) VALUES (
                %s, NULL, NULL, NULL, %s, %s, %s,
                %s, %s, %s, %s,
                %s, 'pending', %s, 0, 8,
                UTC_TIMESTAMP(), %s, %s, UTC_TIMESTAMP(), UTC_TIMESTAMP()
            )
            """,
            [
                email_message_id,
                purpose,
                template_code,
                expected_revision,
                recipient_email,
                recipient_hash,
                recipient_masked,
                provider,
                provider_idempotency_key,
                int(priority),
                render_payload_ciphertext,
                payload_purge_at,
            ],
        )

    def _operation():
        with get_connection() as con:
            try:
                con.begin()
                cur = con.cursor()
                if operation is not None:
                    if not operation.intent_hash:
                        raise ValueError("Missing internal email intent")
                    cur.execute(
                        """INSERT INTO email_internal_receipts
                           (operation_hash, actor_hash, intent_hash, template_code, expires_at)
                           VALUES (%s,%s,%s,%s,DATE_ADD(UTC_TIMESTAMP(), INTERVAL %s DAY))
                           ON DUPLICATE KEY UPDATE operation_hash=operation_hash""",
                        (operation.operation_hash, operation.actor_hash, operation.intent_hash,
                         template_code, RECEIPT_DAYS),
                    )
                    prior = _read_internal_receipt(cur, operation, locked=True)
                    if prior is not None:
                        con.rollback()
                        return prior

                _insert(cur)
                if operation is not None:
                    cur.execute(
                        """UPDATE email_internal_receipts SET email_message_id=%s
                           WHERE operation_hash=%s AND email_message_id IS NULL""",
                        (email_message_id, operation.operation_hash),
                    )
                    if cur.rowcount != 1:
                        raise RuntimeError("Internal email admission lost its reservation")
                con.commit()
            except BaseException:
                con.rollback()
                raise
            return {
                "email_message_id": email_message_id,
                "lifecycle_status": "template_email_enqueued",
            }

    # Keyed requests have a dedicated public error vocabulary. Never export
    # database duplicate-key messages, constraint names or caller input.
    if operation is not None:
        return _operation()
    return handle_db_operation(
        _operation,
        error_context=f"enqueue_template_delivery_email(email_message_id={email_message_id})",
    )


# =============================================================================
# Password reset link enqueue / consume
# =============================================================================


def enqueue_password_reset_link(
    *,
    identifier: str,
    token_id: str,
    lookup_id: str,
    token_hash: bytes,
    token_fingerprint: str,
    token_ttl_seconds: int,
    email_message_id: str,
    provider: str,
    provider_idempotency_key: str,
    render_payload_ciphertext: bytes,
    created_ip_hash: bytes | None,
    idempotency_id: str | None = None,
    idempotency_scope: str | None = None,
    idempotency_key_hash: bytes | None = None,
    idempotency_request_hash: bytes | None = None,
    idempotency_ttl_seconds: int | None = None,
) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_password_reset_link_enqueue",
        [
            identifier,
            token_id,
            lookup_id,
            token_hash,
            token_fingerprint,
            token_ttl_seconds,
            email_message_id,
            provider,
            provider_idempotency_key,
            render_payload_ciphertext,
            created_ip_hash,
            idempotency_id,
            idempotency_scope,
            idempotency_key_hash,
            idempotency_request_hash,
            idempotency_ttl_seconds,
        ],
        context="enqueue_password_reset_link(identifier=[REDACTED])",
        commit=True,
    )


def enqueue_admin_password_reset_link(
    *,
    target_user_id: str,
    created_by: str,
    token_id: str,
    lookup_id: str,
    token_hash: bytes,
    token_fingerprint: str,
    token_ttl_seconds: int,
    email_message_id: str,
    provider: str,
    provider_idempotency_key: str,
    render_payload_ciphertext: bytes,
    created_ip_hash: bytes | None,
    auth_generation: int,
    session_binding: bytes,
) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_admin_password_reset_link_enqueue",
        [
            target_user_id,
            created_by,
            token_id,
            lookup_id,
            token_hash,
            token_fingerprint,
            token_ttl_seconds,
            email_message_id,
            provider,
            provider_idempotency_key,
            render_payload_ciphertext,
            created_ip_hash,
            auth_generation,
            session_binding,
        ],
        context=f"enqueue_admin_password_reset_link(target_user_id={target_user_id})",
        commit=True,
    )


def validate_password_reset_token(
    *, lookup_id: str, token_hash: bytes, admin_token_hash: bytes,
) -> dict[str, Any] | None:
    """Read-only proof check; the consumer must still revalidate under locks."""
    return _callproc_one(
        "sp_validate_password_reset_token",
        [lookup_id, token_hash, admin_token_hash],
        context="validate_password_reset_token(lookup_id=[REDACTED])",
    )


def consume_password_reset_token(
    *,
    lookup_id: str,
    token_hash: bytes,
    new_password_hash: str,
    consumed_ip_hash: bytes | None,
    consumed_user_agent_hash: bytes | None,
    idempotency_id: str | None = None,
    idempotency_scope: str | None = None,
    idempotency_key_hash: bytes | None = None,
    idempotency_request_hash: bytes | None = None,
    idempotency_ttl_seconds: int | None = None,
) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_consume_password_reset_token",
        [
            lookup_id,
            token_hash,
            new_password_hash,
            consumed_ip_hash,
            consumed_user_agent_hash,
            idempotency_id,
            idempotency_scope,
            idempotency_key_hash,
            idempotency_request_hash,
            idempotency_ttl_seconds,
        ],
        context="consume_password_reset_token(lookup_id=[REDACTED])",
        commit=True,
    )


# =============================================================================
# Outbox worker and provider webhook wrappers
# =============================================================================


def claim_email_messages(*, worker_id: str, provider: str, limit: int, lease_seconds: int) -> list[dict[str, Any]]:
    return _callproc_all(
        "sp_claim_email_messages",
        [worker_id, provider, limit, lease_seconds],
        context=f"claim_email_messages(worker_id={worker_id}, limit={limit})",
        commit=True,
    )


def recover_email_dispatches(provider: str) -> dict[str, Any] | None:
    return _callproc_one("sp_recover_email_dispatches", [provider], context="recover_email_dispatches", commit=True)


def begin_email_dispatch(
    *, email_message_id: str, worker_id: str, claim_id: str, provider: str,
    recipient_hash: bytes, envelope: bytes, lookup_id: str | None, verifier: bytes | None, payload_digest: bytes,
) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_begin_email_dispatch",
        [email_message_id, worker_id, claim_id, provider, recipient_hash, envelope, lookup_id, verifier, payload_digest],
        context="begin_email_dispatch", commit=True,
    )


def finalize_email_message(
    *, email_message_id: str, worker_id: str, claim_id: str, provider: str, status: str,
    provider_message_id: str | None = None, error_code: str | None = None,
    retry_after_seconds: int | None = None, response_metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_finalize_email_message",
        [email_message_id, worker_id, claim_id, provider, status, provider_message_id, error_code,
         retry_after_seconds, _json_param(response_metadata or {})],
        context="finalize_email_message", commit=True,
    )


def authorize_email_test(*, user_id: str, recipient_hash: bytes, template_code: str, revision: int) -> bool:
    """Authorize the root operator's own mailbox at the final test-send boundary."""
    with get_connection() as con, con.cursor() as cur:
        con.begin()
        cur.execute("CALL sp_email_lock_recipient(%s, @blocked)", (recipient_hash,))
        _drain_remaining_result_sets(cur)
        cur.execute(
            "SELECT 1 FROM users u JOIN user_emails ue ON ue.user_id=u.id "
            "JOIN email_template_catalog t ON t.template_code=%s AND t.revision=%s AND t.is_enabled "
            "WHERE u.id=%s AND u.is_active AND u.user_type='root' AND ue.email_hash=%s "
            "AND ue.status='activated' AND ue.removed_at IS NULL AND @blocked=FALSE LIMIT 1 FOR SHARE",
            (template_code, revision, user_id, recipient_hash),
        )
        result = cur.fetchone()
        con.commit()
        return result is not None


def receive_email_provider_event(
    *, provider: str, provider_event_id: str, event_digest: bytes, event_type: str, occurred_at: datetime,
    provider_message_id: str | None, claimed_message_id: str | None, delivery_ref: str | None,
    recipient_hash: bytes | None, status: str, reason: str | None,
) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_receive_email_provider_event",
        [provider, provider_event_id, event_digest, event_type, occurred_at, provider_message_id,
         claimed_message_id, delivery_ref, recipient_hash, status, reason],
        context="receive_email_provider_event", commit=True,
    )


def apply_email_provider_event(*, provider: str, provider_event_id: str) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_apply_email_provider_event", [provider, provider_event_id],
        context="apply_email_provider_event", commit=True,
    )


# Limit indexed receipt lookups per worker tick. The SQL procedure rechecks under a row lock.
EMAIL_EVENT_BATCH_SIZE = 50


def _postpone_failed_projection(provider: str, provider_event_id: str) -> None:
    # Leave room for later receipts even when a full batch repeatedly rolls back.
    # Never regress a receipt another worker already applied or rescheduled.
    with get_connection() as con, con.cursor() as cur:
        cur.execute(
            """
            UPDATE email_provider_events
            SET processing_attempts=processing_attempts+1,
                next_attempt_at=UTC_TIMESTAMP()+INTERVAL 60 SECOND,
                reason='projection_error',
                processed_at=IF(received_at<=UTC_TIMESTAMP()-INTERVAL 48 HOUR, UTC_TIMESTAMP(), NULL),
                status=IF(received_at<=UTC_TIMESTAMP()-INTERVAL 48 HOUR, 'review', 'pending')
            WHERE provider=%s AND provider_event_id=%s AND status='pending'
              AND next_attempt_at<=UTC_TIMESTAMP()
            """,
            (provider, provider_event_id),
        )
        con.commit()


def reconcile_email_events(provider: str | None = None, provider_message_id: str | None = None) -> int:
    import logging

    query = "SELECT provider,provider_event_id FROM email_provider_events WHERE status='pending' "
    if provider and provider_message_id:
        query += "AND provider=%s AND provider_message_id=%s "
        args = [provider, provider_message_id]
    else:
        query += "AND next_attempt_at<=UTC_TIMESTAMP() "
        args = []
    with get_connection() as con, con.cursor() as cur:
        cur.execute(query + "ORDER BY next_attempt_at, received_at LIMIT %s", [*args, EMAIL_EVENT_BATCH_SIZE])
        pending = list(cur.fetchall())
    applied = 0
    for emitter, delivery in pending:
        try:
            result = apply_email_provider_event(provider=emitter, provider_event_id=delivery)
        except Exception:
            logging.warning("Email event projection postponed")
            _postpone_failed_projection(emitter, delivery)
            continue
        if result and result["event_status"] == "applied":
            applied += 1
    return applied


# =============================================================================
# Durable idempotency wrappers
# =============================================================================


def get_email_idempotency(*, scope: str, key_hash: bytes, request_hash: bytes) -> dict[str, Any] | None:
    """Read an unexpired receipt. Reservation happens only inside the business procedure."""
    return _callproc_one(
        "sp_email_idempotency_get", [scope, key_hash, request_hash], context="get_email_idempotency",
    )


# =============================================================================
# Retention, anonymization, migration inventory
# =============================================================================


def run_email_retention_purge() -> dict[str, Any] | None:
    return _callproc_one(
        "sp_email_retention_purge",
        [],
        context="run_email_retention_purge()",
        commit=True,
    )


# =============================================================================
# Admin logs, suppression checks, and health queries
# =============================================================================


def list_email_delivery_logs(
    *,
    limit: int = 50,
    offset: int = 0,
    status: str | None = None,
    purpose: str | None = None,
    provider: str | None = None,
) -> list[dict[str, Any]]:
    """Return delivery log rows without plaintext recipient/body/template vars."""

    def _operation():
        clauses = []
        params: list[Any] = []
        if status:
            clauses.append("em.status = %s")
            params.append(status)
        if purpose:
            clauses.append("em.purpose = %s")
            params.append(purpose)
        if provider:
            clauses.append("em.provider = %s")
            params.append(provider)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"""
            SELECT em.id,
                   em.user_id,
                   em.user_email_id,
                   em.purpose,
                   em.template_code,
                   HEX(em.recipient_hash) AS recipient_hash,
                   em.recipient_masked,
                   em.provider,
                   em.provider_message_id,
                   em.status,
                   em.priority,
                   em.attempt_count,
                   em.max_attempts,
                   em.next_attempt_at,
                   em.sent_at,
                   em.terminal_at,
                   em.last_error_code,
                   em.created_at,
                   em.updated_at
            FROM email_messages em
            {where_sql}
            ORDER BY em.created_at DESC
            LIMIT %s OFFSET %s
        """
        params.extend([int(limit), int(offset)])
        with get_connection() as con:
            cur = con.cursor()
            cur.execute(query, params)
            return _fetch_all_dicts(cur)

    return handle_db_operation(
        _operation,
        error_context=f"list_email_delivery_logs(limit={limit}, offset={offset})",
        default_return=[],
    )


# Bound one indexed outbox read to the maximum Worlds page.
CREDIT_STATUS_PAGE = 200


def credit_notice_statuses(message_ids: list[str]) -> list[dict[str, Any]]:
    """Expose only the current credit-notice projection, never delivery metadata."""
    if not 1 <= len(message_ids) <= CREDIT_STATUS_PAGE or len(set(message_ids)) != len(message_ids):
        raise ValueError("Invalid status batch")
    markers = ",".join(["%s"] * len(message_ids))
    with get_connection() as con:
        try:
            cur = con.cursor()
            cur.execute(
                f"""SELECT id AS email_message_id, purpose, template_code, status,
                           status_revision AS revision, status_uncertain AS uncertain
                    FROM email_messages
                    WHERE id IN ({markers}) AND purpose='delivery_operation'
                    AND BINARY template_code='email_credit_grant_notification'""", message_ids,
            )
            rows = _fetch_all_dicts(cur)
        finally:
            con.rollback()
    requested = set(message_ids)
    return [{**row, "uncertain": bool(row["uncertain"])} for row in rows if row["email_message_id"] in requested]


def get_email_delivery_log(email_message_id: str) -> dict[str, Any] | None:
    """Return one delivery log row without plaintext recipient/body/template vars."""

    def _operation():
        with get_connection() as con:
            cur = con.cursor()
            cur.execute(
                """
                SELECT em.id,
                       em.user_id,
                       em.user_email_id,
                       em.purpose,
                       em.template_code,
                       HEX(em.recipient_hash) AS recipient_hash,
                       em.recipient_masked,
                       em.provider,
                       em.provider_message_id,
                       em.status,
                       em.priority,
                       em.attempt_count,
                       em.max_attempts,
                       em.next_attempt_at,
                       em.sent_at,
                       em.terminal_at,
                       em.last_error_code,
                       em.created_at,
                       em.updated_at
                FROM email_messages em
                WHERE em.id = %s
                LIMIT 1
                """,
                [email_message_id],
            )
            return _fetch_one_dict(cur)

    return handle_db_operation(
        _operation,
        error_context="get_email_delivery_log(email_message_id=[REDACTED])",
    )


def is_recipient_suppressed(recipient_hash: bytes) -> bool:
    def _operation():
        with get_connection() as con:
            cur = con.cursor()
            cur.execute(
                """
                SELECT 1
                FROM email_suppressions
                WHERE email_hash = %s
                  AND is_active = TRUE
                LIMIT 1
                """,
                [recipient_hash],
            )
            return cur.fetchone() is not None

    return handle_db_operation(
        _operation,
        error_context="is_recipient_suppressed(recipient_hash=[REDACTED])",
    )


def get_email_outbox_health() -> dict[str, Any]:
    """Return outbox status counts for future system health surfaces."""

    def _operation():
        with get_connection() as con:
            cur = con.cursor()
            cur.execute(
                """
                SELECT (SELECT COUNT(*) FROM email_provider_events WHERE status='pending') AS events_pending,
                       (SELECT COUNT(*) FROM email_provider_events WHERE status='pending'
                           AND received_at<=UTC_TIMESTAMP()-INTERVAL 5 MINUTE) AS events_overdue,
                       (SELECT COUNT(*) FROM email_provider_events WHERE status='review' OR has_conflict) AS events_review,
                       COALESCE(SUM(status = 'pending'), 0) AS pending_count,
                       COALESCE(SUM(provider='mailpit' AND status IN ('pending','retry')),0) AS mailpit_pending,
                       COALESCE(SUM(provider='resend' AND status IN ('pending','retry')),0) AS resend_pending,
                       COALESCE(SUM(provider='fake' AND status IN ('pending','retry')),0) AS fake_pending,
                       COALESCE(SUM(status = 'processing'), 0) AS processing_count,
                       COALESCE(SUM(status = 'retry'), 0) AS retry_count,
                       COALESCE(SUM(delivery_phase='uncertain'),0) AS uncertain_count,
                       COALESCE(SUM(delivery_phase='dispatching' AND lease_until<=UTC_TIMESTAMP()),0) AS expired_dispatches,
                       COALESCE(SUM(status = 'dead'), 0) AS dead_count,
                       COALESCE(SUM(status = 'sent'), 0) AS sent_count,
                       COALESCE(SUM(status IN ('delivered','bounced','complained','suppressed','cancelled')), 0) AS terminal_count,
                       TIMESTAMPDIFF(
                           SECOND,
                           MIN(CASE WHEN status IN ('pending','retry') THEN created_at ELSE NULL END),
                           UTC_TIMESTAMP()
                       ) AS oldest_pending_age_seconds
                FROM email_messages
                """
            )
            # An aggregate without GROUP BY must return one row even for an empty outbox.
            counters = _fetch_one_dict(cur)
            if counters is None:
                raise RuntimeError("Email outbox counts unavailable")
            return counters

    return handle_db_operation(
        _operation,
        error_context="get_email_outbox_health()",
    )


__all__ = [
    "GENERIC_PUBLIC_REPLAY_BODY",
    "add_user_email_and_enqueue",
    "apply_email_provider_event",
    "receive_email_provider_event",
    "reconcile_email_events",
    "get_email_idempotency",
    "claim_email_messages",
    "consume_email_activation_token",
    "consume_password_reset_token",
    "enqueue_admin_password_reset_link",
    "enqueue_password_reset_link",
    "enqueue_template_delivery_email",
    "finalize_email_message",
    "get_email_delivery_log",
    "credit_notice_statuses",
    "get_email_outbox_health",
    "is_recipient_suppressed",
    "list_admin_user_emails",
    "list_email_delivery_logs",
    "list_user_emails",
    "recover_email_dispatches",
    "begin_email_dispatch",
    "authorize_email_test",
    "remove_user_email",
    "resend_user_email_activation",
    "run_email_retention_purge",
    "set_primary_user_email",
    "validate_password_reset_token",
]
