"""RED integration contracts for email outbox and worker behavior.

Trace: `.dev/sdd/changes/email-activation/tasks.md` task 1.7.
"""

from __future__ import annotations

from pathlib import Path
from datetime import datetime

import pytest

from src.Util.email.security import encrypt_render_payload, hash_email
from src.Util.email.templates import TEMPLATES, _template_from_row, template_digest
from tests.email_fixtures import catalog_row as _catalog_row


@pytest.fixture(autouse=True)
def capture_transport(monkeypatch):
    monkeypatch.setenv("EMAIL_PROVIDER", "fake")
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://auth.example.test")


ROOT = Path(__file__).resolve().parents[2]
SP_SQL = ROOT / "schemas/stored_procedures/14_email_activation.sql"


class WorkerDbStub:
    def __init__(self) -> None:
        self.attempts = []
        self.finalized = []

    def claim_email_messages(self, *, provider, **kwargs):
        assert provider == "fake"
        return []

    def is_recipient_suppressed(self, recipient_hash):
        return False

    def begin_email_dispatch(self, **kwargs):
        self.envelope = kwargs["envelope"]
        return {"status": "dispatching"}

    def finalize_email_message(self, **kwargs):
        kind = {"dead": "permanent_failure", "retry": "temporary_failure"}.get(kwargs["status"], kwargs["status"])
        self.attempts.append({**kwargs, "status": kind})
        self.finalized.append(kwargs)
        return {"status": kwargs["status"]}


def _dynamic_template_row(**overrides):
    row = {
        "template_code": "ops_notice",
        "purpose": "delivery_operation",
        "allowed_variables": ["notice"],
        "required_variables": ["notice"],
        "is_builtin": False,
        "is_enabled": True,
        "revision": 1,
        "version": 1,
        "subject_template": "Notice $notice",
        "html_template": "<p>$notice</p>",
        "text_template": "$notice",
        "is_active": 1,
    }
    row.update(overrides)
    return row


def _message(worker, *, template_code: str = "ops_notice", variables=None, message_id: str = "emsg-template"):
    return {
        "id": message_id, "claim_id": "claim", "claimed_by": worker.worker_id,
        "purpose": "delivery_operation",
        "template_code": template_code,
        "provider": "fake",
        "provider_idempotency_key": message_id,
        "template_revision": 1, "template_version": 1,
        "template_digest": template_digest(_template_from_row("ops_notice", _dynamic_template_row())),
        "recipient_hash": hash_email("recipient@example.test", pepper=worker.config.hash_pepper_bytes),
        "recipient_email": "recipient@example.test",
        "recipient_masked": "r***@example.test",
        "render_payload_ciphertext": encrypt_render_payload(
            dict(variables or {}),
            key=worker.config.payload_key,
        ),
        "attempt_count": 0,
        "max_attempts": 8,
    }


def test_claim_email_messages_uses_mysql8_skip_locked():
    sql = SP_SQL.read_text()

    assert "sp_claim_email_messages" in sql
    assert "FOR UPDATE SKIP LOCKED" in sql
    assert "lease_until" in sql
    assert "claimed_by" in sql


def test_drain_with_nothing_to_claim_sends_nothing_and_records_a_heartbeat(fake_redis):
    from src.Util.email.fake_provider import FakeEmailProvider
    from src.Util.system_metrics import SystemMetrics
    from src.workers.email_worker import EmailWorker

    provider = FakeEmailProvider()
    worker = EmailWorker(worker_id="worker-a", provider=provider, redis=fake_redis, db_module=WorkerDbStub())

    assert worker.drain_once(limit=50) == []
    assert provider.sent_messages == []
    # An idle drain still reports liveness, so health can tell idle from dead.
    assert fake_redis.exists(SystemMetrics.email_worker_heartbeat_key("worker-a"))


def test_retry_backoff_dead_letters_after_eight_attempts():
    from src.workers.email_worker import compute_next_retry, should_dead_letter

    assert should_dead_letter(attempt_count=7, max_attempts=8) is False
    assert should_dead_letter(attempt_count=8, max_attempts=8) is True

    retry = compute_next_retry(attempt_count=3, base_schedule_seconds=[10, 30, 120, 600], jitter_seed=1)
    assert 0 <= retry.delay_seconds <= 600


def test_worker_startup_tolerates_disabled_delivery_with_incomplete_resend_config(fake_redis, monkeypatch):
    from src.Util.email.provider import DisabledEmailProvider
    from src.workers.email_worker import EmailWorker

    monkeypatch.setenv("EMAIL_DELIVERY_ENABLED", "false")
    monkeypatch.setenv("EMAIL_PROVIDER", "resend")
    monkeypatch.setenv("RESEND_API_KEY", "")
    monkeypatch.setenv("RESEND_WEBHOOK_SECRET", "")

    worker = EmailWorker(worker_id="worker-disabled-resend", redis=fake_redis, db_module=WorkerDbStub())

    assert worker.delivery_enabled is False
    assert isinstance(worker.provider, DisabledEmailProvider)
    assert worker.provider.health_check()["status"] == "disabled"
    assert worker.drain_once(limit=10) == []


def test_worker_enabled_delivery_rejects_incomplete_resend_config(fake_redis, monkeypatch):
    from src.Util.email.config import EmailConfigError
    from src.workers.email_worker import EmailWorker

    monkeypatch.setenv("EMAIL_DELIVERY_ENABLED", "true")
    monkeypatch.setenv("EMAIL_PROVIDER", "resend")
    monkeypatch.setenv("RESEND_API_KEY", "")
    monkeypatch.setenv("RESEND_WEBHOOK_SECRET", "")

    try:
        EmailWorker(worker_id="worker-bad-resend", redis=fake_redis, db_module=WorkerDbStub())
    except EmailConfigError as exc:
        assert "RESEND_API_KEY" in str(exc)
        assert "RESEND_WEBHOOK_SECRET" in str(exc)
    else:
        raise AssertionError("enabled delivery with incomplete Resend config must fail fast")


def test_worker_enabled_delivery_rejects_fake_provider_outside_test_runtime(fake_redis, monkeypatch):
    from src.Util.email.config import EmailConfigError
    from src.workers.email_worker import EmailWorker

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("EMAIL_DELIVERY_ENABLED", "true")
    monkeypatch.setenv("EMAIL_PROVIDER", "fake")

    try:
        EmailWorker(worker_id="worker-fake-dev", redis=fake_redis, db_module=WorkerDbStub())
    except EmailConfigError as exc:
        assert "EMAIL_PROVIDER" in str(exc)
    else:
        raise AssertionError("runtime fake provider must not be accepted outside explicit test runtime")


def test_suppression_skip_records_sanitized_attempt(fake_redis):
    from src.Util.email.fake_provider import FakeEmailProvider
    from src.workers.email_worker import EmailWorker

    provider = FakeEmailProvider()
    worker = EmailWorker(worker_id="worker-suppressed", provider=provider, redis=fake_redis, db_module=WorkerDbStub())

    result = worker.process_message(
        {
            "id": "emsg-suppressed", "claim_id": "claim", "claimed_by": worker.worker_id,
            "provider": "fake",
            "recipient_hash": b"1" * 32,
            "recipient_email": "suppressed@example.com",
            "template_code": "email_activation",
            "status": "processing",
            "attempt_count": 0,
            "max_attempts": 8,
            "suppressed": True,
        }
    )

    assert result.status == "suppressed"
    assert provider.sent_messages == []
    assert "suppressed@example.com" not in str(result.attempt_metadata)


def test_worker_sends_patreon_link_proof_without_logging_email_or_token(fake_redis, monkeypatch):
    from src.Util.db import db_email_templates
    from src.Util.email.fake_provider import FakeEmailProvider
    from src.workers.email_worker import EmailWorker

    monkeypatch.setattr(db_email_templates, "get_active_template", lambda code: _catalog_row(code, revision=1, version=1))

    monkeypatch.setenv("PATREON_PROOF_TOKEN_PEPPER", "test-pepper-XXXXXXXXXXXXXXXXXXXXX")
    raw_patreon_email = "patron-different@example.test"
    proof_token = "lookupABC1234.secretDEF5678"
    proof_url = f"https://auth.example.test/auth/patreon/link/confirm?token={proof_token}"
    provider = FakeEmailProvider()
    db = WorkerDbStub()
    worker = EmailWorker(worker_id="worker-patreon-proof", provider=provider, redis=fake_redis, db_module=db)
    ciphertext = encrypt_render_payload(
        {
            "purpose": "patreon_link_proof",
            "patreon_link_proof_url": proof_url,
            "proof_token": proof_token,
            "lookup_id": "lookupABC1234",
            "recipient_masked": "p***@example.test",
            "expires_at": "2026-01-01T00:15:00Z",
            "recipient_email": raw_patreon_email,  # must be ignored by the renderer/log metadata
        },
        key=worker.config.payload_key,
    )

    result = worker.process_message(
        {
            "id": "emsg-patreon-proof", "claim_id": "claim", "claimed_by": worker.worker_id,
            "proof_expires_at": datetime(2026, 1, 1, 0, 15),
            "purpose": "patreon_link_proof",
            "template_code": "patreon_link_proof",
            "provider": "fake", "template_revision": 1, "template_version": 1,
            "template_digest": template_digest(TEMPLATES["patreon_link_proof"]),
            "recipient_hash": hash_email(raw_patreon_email, pepper=worker.config.hash_pepper_bytes),
            "recipient_email": raw_patreon_email,
            "recipient_masked": "p***@example.test",
            "provider_idempotency_key": "patreon-link-proof-lookupABC1234",
            "render_payload_ciphertext": ciphertext,
            "attempt_count": 0,
            "max_attempts": 8,
        }
    )

    assert result.status == "sent"
    assert len(provider.sent_messages) == 1
    outbound = provider.sent_messages[0]
    assert outbound.to == [raw_patreon_email]
    assert proof_token in outbound.text
    assert proof_url in outbound.html
    assert outbound.tags["purpose"] == "patreon_link_proof"

    recorded = f"{result.attempt_metadata} {db.attempts} {db.finalized}"
    assert raw_patreon_email not in recorded
    assert proof_token not in recorded
    assert proof_url not in recorded


def test_worker_keeps_accepted_version_and_envelope_after_edits(fake_redis, monkeypatch):
    from src.Util.db import db_email_templates
    from src.Util.email.fake_provider import FakeEmailProvider
    from src.workers.email_worker import EmailWorker

    active_row = _dynamic_template_row(
        version=1,
        revision=1,
        subject_template="Old $notice",
        html_template="<p>Old $notice</p>",
        text_template="Old $notice",
    )
    monkeypatch.setattr(db_email_templates, "get_active_template", lambda code: dict(active_row))

    provider = FakeEmailProvider()
    db = WorkerDbStub()
    worker = EmailWorker(worker_id="worker-latest-template", provider=provider, redis=fake_redis, db_module=db)
    message = _message(worker, variables={"notice": "delivery state"})

    accepted_row = dict(active_row)
    message["template_digest"] = template_digest(_template_from_row("ops_notice", accepted_row))
    monkeypatch.setattr(db_email_templates, "get_template_version", lambda code, version: accepted_row)
    active_row.update(
        version=2,
        revision=2,
        subject_template="Latest $notice",
        html_template="<p>Latest $notice</p>",
        text_template="Latest $notice",
    )

    result = worker.process_message(message)

    assert result.status == "sent"
    assert len(provider.sent_messages) == 1
    outbound = provider.sent_messages[0]
    assert outbound.subject == "Old delivery state"
    assert outbound.headers["X-Template-Version"] == "1"
    assert outbound.headers["X-Template-Revision"] == "1"
    monkeypatch.setenv("EMAIL_FROM_ADDRESS", "Other <other@example.test>")
    retry = EmailWorker(worker_id="retry", provider=provider, redis=fake_redis, db_module=db)
    assert retry._build_send_request(dict(message, delivery_envelope=db.envelope)) == outbound


def test_worker_send_request_carries_configured_reply_to(fake_redis, monkeypatch):
    from src.Util.db import db_email_templates
    from src.Util.email.fake_provider import FakeEmailProvider
    from src.workers.email_worker import EmailWorker

    monkeypatch.setattr(db_email_templates, "get_active_template", lambda code: _dynamic_template_row())
    monkeypatch.setenv("EMAIL_REPLY_TO_ADDRESS", "support@example.test")

    provider = FakeEmailProvider()
    worker = EmailWorker(worker_id="worker-reply-to", provider=provider, redis=fake_redis, db_module=WorkerDbStub())

    result = worker.process_message(_message(worker, variables={"notice": "delivery state"}))

    assert result.status == "sent"
    assert provider.sent_messages[0].reply_to == "support@example.test"


def test_worker_send_request_has_no_reply_to_when_unset(fake_redis, monkeypatch):
    from src.Util.db import db_email_templates
    from src.Util.email.fake_provider import FakeEmailProvider
    from src.workers.email_worker import EmailWorker

    monkeypatch.setattr(db_email_templates, "get_active_template", lambda code: _dynamic_template_row())
    monkeypatch.setenv("EMAIL_REPLY_TO_ADDRESS", "")

    provider = FakeEmailProvider()
    worker = EmailWorker(worker_id="worker-no-reply-to", provider=provider, redis=fake_redis, db_module=WorkerDbStub())

    result = worker.process_message(_message(worker, variables={"notice": "delivery state"}))

    assert result.status == "sent"
    assert provider.sent_messages[0].reply_to is None


def test_worker_cancels_disabled_template_without_provider_send(fake_redis, monkeypatch):
    from src.Util.db import db_email_templates
    from src.Util.email.fake_provider import FakeEmailProvider
    from src.workers.email_worker import EmailWorker

    monkeypatch.setattr(
        db_email_templates,
        "get_active_template",
        lambda code: _dynamic_template_row(
            is_enabled=False,
            revision=7,
            version=3,
            subject_template="",
            html_template="",
            text_template="",
        ),
    )

    provider = FakeEmailProvider()
    db = WorkerDbStub()
    worker = EmailWorker(worker_id="worker-disabled-template", provider=provider, redis=fake_redis, db_module=db)
    result = worker.process_message(_message(worker, variables={"notice": "do not send"}))

    assert result.status == "cancelled"
    assert provider.sent_messages == []
    assert db.attempts[-1]["status"] == "cancelled"
    assert db.attempts[-1]["error_code"] == "EMAIL_TEMPLATE_DISABLED"
    assert db.finalized[-1]["status"] == "cancelled"
    assert db.finalized[-1]["error_code"] == "EMAIL_TEMPLATE_DISABLED"


def test_worker_retries_template_lookup_failure_without_fallback_send(fake_redis, monkeypatch):
    from src.Util.db import db_email_templates
    from src.Util.email.fake_provider import FakeEmailProvider
    from src.workers.email_worker import EmailWorker

    def boom(code):
        raise RuntimeError("template catalog unavailable")

    monkeypatch.setattr(db_email_templates, "get_active_template", boom)

    provider = FakeEmailProvider()
    db = WorkerDbStub()
    worker = EmailWorker(worker_id="worker-template-lookup-failed", provider=provider, redis=fake_redis, db_module=db)
    result = worker.process_message(
        _message(
            worker,
            template_code="delivery_operation",
            variables={"status_summary": "latest state"},
        )
    )

    assert result.status == "retry"
    assert provider.sent_messages == []
    assert db.attempts[-1]["status"] == "temporary_failure"
    assert db.attempts[-1]["error_code"] == "EMAIL_TEMPLATE_LOOKUP_FAILED"
    assert db.finalized[-1]["status"] == "retry"
    assert db.finalized[-1]["error_code"] == "EMAIL_TEMPLATE_LOOKUP_FAILED"


def test_worker_dead_letters_invalid_active_template(fake_redis, monkeypatch):
    from src.Util.db import db_email_templates
    from src.Util.email.fake_provider import FakeEmailProvider
    from src.workers.email_worker import EmailWorker

    monkeypatch.setattr(
        db_email_templates,
        "get_active_template",
        lambda code: {
            "template_code": "delivery_operation",
            "purpose": "delivery_operation",
            "allowed_variables": ["app_name", "support_email", "status_summary"],
            "required_variables": ["status_summary"],
            "is_builtin": True,
            "is_enabled": True,
            "revision": 1,
            "version": 1,  # Match the queued revision to exercise the broken body itself.
            "subject_template": "Broken template",
            "html_template": "<p>No status summary placeholder</p>",
            "text_template": "No status summary placeholder",
            "is_active": 1,
        },
    )

    provider = FakeEmailProvider()
    db = WorkerDbStub()
    worker = EmailWorker(worker_id="worker-invalid-template", provider=provider, redis=fake_redis, db_module=db)
    result = worker.process_message(
        _message(
            worker,
            template_code="delivery_operation",
            variables={"status_summary": "latest state"},
        )
    )

    assert result.status == "dead"
    assert provider.sent_messages == []
    assert db.attempts[-1]["status"] == "permanent_failure"
    assert db.attempts[-1]["error_code"] == "EMAIL_RENDER_FAILED"
    assert db.finalized[-1]["status"] == "dead"
    assert db.finalized[-1]["error_code"] == "EMAIL_RENDER_FAILED"


@pytest.mark.parametrize("mismatch", ["recipient", "provider", "adapter", "empty_result_id", "result_provider"])
def test_provider_and_recipient_must_match_the_accepted_row(fake_redis, monkeypatch, mismatch):
    from src.Util.db import db_email_templates
    from src.Util.email.fake_provider import FakeEmailProvider
    from src.Util.email.provider import EmailSendResult
    from src.workers.email_worker import EmailWorker

    monkeypatch.setattr(db_email_templates, "get_active_template", lambda code: _dynamic_template_row())
    provider = FakeEmailProvider()
    db = WorkerDbStub()
    worker = EmailWorker(provider=provider, db_module=db, redis=fake_redis)
    message = _message(worker, variables={"notice": "test"})
    if mismatch == "recipient":
        message["recipient_email"] = "other@example.test"
    if mismatch == "provider":
        message["provider"] = "resend"
    if mismatch == "adapter":
        provider.provider_name = "mailpit"
    if mismatch in {"empty_result_id", "result_provider"}:
        monkeypatch.setattr(provider, "send", lambda _: EmailSendResult(
            provider="resend" if mismatch == "result_provider" else "fake",
            provider_message_id="" if mismatch == "empty_result_id" else "id", status="sent",
        ))
    assert worker.process_message(message).status != "sent"
    assert provider.sent_messages == []
    assert not any(row.get("status") == "sent" for row in db.finalized)


@pytest.mark.parametrize("failure", ["unknown", "read", "preflight", "accepted_timeout", "lost_commit_response"])
def test_worker_treats_unknown_transport_and_authorization_separately(fake_redis, monkeypatch, failure):
    from unittest.mock import Mock
    from src.Util.db import db_email_templates
    from src.Util.email.fake_provider import FakeEmailProvider
    from src.workers.email_worker import EmailWorker

    monkeypatch.setattr(db_email_templates, "get_active_template", lambda _: _dynamic_template_row())
    db = WorkerDbStub()
    fake = FakeEmailProvider()
    worker = EmailWorker(provider=fake, redis=fake_redis, db_module=db)
    if failure == "unknown":
        db.is_recipient_suppressed = Mock(return_value=None)
    elif failure == "read":
        db.is_recipient_suppressed = Mock(side_effect=ConnectionError)
    elif failure == "preflight":
        db.begin_email_dispatch = Mock(side_effect=ConnectionError)
    elif failure == "accepted_timeout":
        fake.send = Mock(side_effect=TimeoutError)
    elif failure == "lost_commit_response":
        db.finalize_email_message = Mock(side_effect=ConnectionError)
    result = worker.process_message(_message(worker, variables={"notice": "test"}))
    if failure == "lost_commit_response":
        assert result.status == "unconfirmed"
        assert len(fake.sent_messages) == 1 and db.finalize_email_message.call_count == 2
    elif failure == "accepted_timeout":
        assert result.status == "uncertain"
        fake.send.assert_called_once()
    else:
        assert result.status == "retry" and not fake.sent_messages


@pytest.mark.parametrize(
    "retryable,uncertain,status,code",
    [
        (False, False, "dead", "EMAIL_PROVIDER_REJECTED"),
        (True, False, "retry", "EMAIL_PROVIDER_FAILED"),
        (False, True, "uncertain", "EMAIL_DELIVERY_UNCERTAIN"),
    ],
)
def test_a_failed_send_stores_the_provider_reason(fake_redis, monkeypatch, retryable, uncertain, status, code):
    from unittest.mock import Mock
    from src.Util.db import db_email_templates
    from src.Util.email.fake_provider import FakeEmailProvider
    from src.Util.email.provider import EmailProviderError
    from src.workers.email_worker import EmailWorker

    monkeypatch.setattr(db_email_templates, "get_active_template", lambda _: _dynamic_template_row())
    reason = {"http_status": "422", "error_type": "validation_error", "error": "Invalid `from` field."}
    fake = FakeEmailProvider()
    fake.send = Mock(side_effect=EmailProviderError(
        "rejected", metadata={"provider": "fake", **reason}, retryable=retryable, uncertain=uncertain,
    ))
    db = WorkerDbStub()
    worker = EmailWorker(provider=fake, redis=fake_redis, db_module=db)

    assert worker.process_message(_message(worker, variables={"notice": "test"})).status == status
    assert db.finalized[-1]["error_code"] == code
    assert db.finalized[-1]["response_metadata"]["provider_error"] == reason


@pytest.mark.parametrize("ready,expected", [(True, 0), (False, 78), (None, 75)])
def test_entrypoint_requires_current_mail_schema_before_first_claim(monkeypatch, ready, expected):
    from unittest.mock import Mock
    from src.workers import email_worker

    worker = Mock(delivery_enabled=True)
    probe = Mock(return_value=ready, side_effect=ConnectionError if ready is None else None)
    monkeypatch.setattr(email_worker, "EmailWorker", Mock(return_value=worker))
    monkeypatch.setattr(email_worker.db_email, "email_contract_ready", probe)
    assert email_worker.main(["--once"]) == expected
    probe.assert_called_once()
    if ready:
        worker.run_forever.assert_called_once_with(once=True)
    else:
        worker.run_forever.assert_not_called()


@pytest.mark.parametrize("enabled,ready", [(True, True), (True, False), (True, None), (False, True)])
def test_compatibility_signal_requires_delivery_and_a_confirmed_schema(monkeypatch, enabled, ready):
    from unittest.mock import Mock
    from src import main

    monkeypatch.setattr(main, "load_email_config", lambda: Mock(delivery_enabled=enabled))
    probe = Mock(return_value=ready, side_effect=ConnectionError if ready is None else None)
    monkeypatch.setattr(main.db_email, "email_contract_ready", probe)
    assert main._email_grants_ready() is (enabled and ready is True)
    assert probe.call_count == int(enabled)
