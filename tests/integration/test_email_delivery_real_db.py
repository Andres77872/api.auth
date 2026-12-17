"""Real MySQL delivery contracts. Only run on the isolated Compose lab."""

import os
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pymysql
import pytest

from src.Util.db import db_email, db_email_templates
from src.Util.email.config import load_email_config
from src.Util.email.security import encrypt_render_payload, hash_email
from src.Util.email.templates import TEMPLATES, pinned_template, render_template_parts, sample_variables
from tests.integration.conftest import _REAL_DB_CONFIG


pytestmark = pytest.mark.real_db


def connect():
    cfg = dict(_REAL_DB_CONFIG)
    cfg.pop("cursorclass", None)
    return pymysql.connect(**cfg, init_command="SET SESSION time_zone='+00:00'")


@pytest.fixture
def lab(monkeypatch):
    if os.environ.get("E2E_REQUIRE_REAL_INFRA", "").lower() != "true" or _REAL_DB_CONFIG["host"] != "mysql-test":
        pytest.skip("Requires the isolated MySQL Compose service")
    monkeypatch.setattr(db_email, "get_connection", connect)
    monkeypatch.setattr(db_email_templates, "get_connection", connect)
    ids = []
    yield ids
    with connect() as con, con.cursor() as cur:
        for mid in ids:
            cur.execute("DELETE FROM email_delivery_attempts WHERE email_message_id=%s", (mid,))
            cur.execute("DELETE FROM email_messages WHERE id=%s", (mid,))
        con.commit()


def execute(query, args=()):
    with connect() as con, con.cursor(pymysql.cursors.DictCursor) as cur:
        cur.execute(query, args)
        result = cur.fetchall()
        con.commit()
        return result


def queue(lab, *, provider="fake", code="delivery_operation", revision=1, address=None, variables=None):
    config = load_email_config()
    mid = uuid4().hex
    lab.append(mid)
    email = address or f"recipient-{mid}@example.test"
    db_email.enqueue_template_delivery_email(
        email_message_id=mid, purpose="delivery_operation", template_code=code, expected_revision=revision,
        recipient_email=email, recipient_masked="r***@example.test",
        recipient_hash=hash_email(email, pepper=config.hash_pepper_bytes),
        provider=provider, provider_idempotency_key=mid, priority=0,
        render_payload_ciphertext=encrypt_render_payload(
            variables or {"status_summary": "Fixture complete"}, key=config.payload_key,
        ),
        payload_purge_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    return mid


def test_mysql_seeds_match_code_and_preserve_operator_edits(lab):
    from scripts.generate_email_seeds import SCHEMA, SEEDED_CODES
    from scripts.schema_sync import _split_sql_statements

    with connect() as con, con.cursor() as cur:
        for code in SEEDED_CODES:
            cur.execute("SELECT subject_template,html_template,text_template FROM email_templates "
                        "WHERE template_code=%s AND version=1", (code,))
            tpl = TEMPLATES[code]
            assert cur.fetchone() == (tpl.subject_template, tpl.html_template, tpl.text_template)
            cur.execute("UPDATE email_templates SET is_active=0 WHERE template_code=%s", (code,))
            cur.execute("INSERT INTO email_templates (id,template_code,version,subject_template,html_template,text_template) "
                        "VALUES (%s,%s,2,'Operator','<p>Operator</p>','Operator')", (uuid4().hex, code))
        for stmt in _split_sql_statements(SCHEMA.read_text()):
            if stmt.startswith("INSERT INTO email_templates"):
                cur.execute(stmt)
        for code in SEEDED_CODES:
            cur.execute("SELECT version,subject_template FROM email_templates WHERE template_code=%s AND is_active", (code,))
            assert cur.fetchall() == ((2, "Operator"),)
        con.rollback()


def test_provider_scope_includes_expired_and_ready_messages(lab):
    expected = set()
    for provider in ("fake", "mailpit", "resend"):
        for expired in (False, True):
            mid = queue(lab, provider=provider)
            if provider == "mailpit":
                expected.add(mid)
            if expired:
                execute("UPDATE email_messages SET status='processing',delivery_phase='reserved',claimed_by='old', "
                        "lease_until=UTC_TIMESTAMP()-INTERVAL 1 SECOND WHERE id=%s", (mid,))
    rows = db_email.claim_email_messages(worker_id="local", provider="mailpit", limit=2, lease_seconds=60)
    assert {row["id"] for row in rows} == expected
    for row in rows:
        assert row["provider"] == "mailpit"
        template = pinned_template(row)
        assert template.source == "code" and template.code == "delivery_operation"
    remaining = execute("SELECT id,claimed_by FROM email_messages WHERE id IN %s AND provider<>'mailpit'", (tuple(lab),))
    assert len(remaining) == 4 and all(r["claimed_by"] in (None, "old") for r in remaining)


def test_template_revision_is_locked_at_enqueue_and_disable_wins(lab):
    from src.Util.email.templates import EmailTemplateDisabled

    code = "ops_" + uuid4().hex
    db_email_templates.create_dynamic_template(
        template_id=uuid4().hex, template_code=code, purpose="delivery_operation",
        allowed_variables=["notice"], required_variables=["notice"], subject_template="Original",
        html_template="<p>$notice</p>", text_template="$notice",
    )
    try:
        mid = queue(lab, code=code, variables={"notice": "sample"})
        db_email_templates.save_and_activate_template(
            template_id=uuid4().hex, template_code=code, subject_template="New",
            html_template="<p>New $notice</p>", text_template="New $notice",
        )
        with pytest.raises(Exception, match="control unavailable or changed"):
            queue(lab, code=code, revision=1)
        assert not execute("SELECT id FROM email_messages WHERE id=%s", (lab[-1],))
        row, = execute("SELECT * FROM email_messages WHERE id=%s", (mid,))
        tpl = pinned_template(row)
        assert tpl.revision == tpl.version == 1
        assert render_template_parts(tpl, sample_variables(code, ["notice"])).subject == "Original"
        db_email_templates.disable_template(template_code=code, disabled_by=None)
        with pytest.raises(EmailTemplateDisabled):
            pinned_template(row)
    finally:
        execute("DELETE FROM email_templates WHERE template_code=%s", (code,))
        execute("DELETE FROM email_template_catalog WHERE template_code=%s", (code,))


@pytest.mark.parametrize("provider", ["", "unsupported", "RESEND"])
def test_invalid_provider_cannot_enter_queue(lab, provider):
    with pytest.raises(Exception, match="Invalid delivery provider"):
        queue(lab, provider=provider)
    assert not execute("SELECT id FROM email_messages WHERE id=%s", (lab[-1],))


def claim(worker="lab", provider="fake"):
    row, = db_email.claim_email_messages(worker_id=worker, provider=provider, limit=1, lease_seconds=60)
    return row


def binding(row):
    return dict(email_message_id=row["id"], worker_id=row["claimed_by"], claim_id=row["claim_id"],
                provider=row["provider"])


def begin(row, lookup=None, verifier=None):
    import hashlib
    return db_email.begin_email_dispatch(
        **binding(row), recipient_hash=row["recipient_hash"], envelope=b"test-ciphertext",
        lookup_id=lookup, verifier=verifier, payload_digest=hashlib.sha256(row["render_payload_ciphertext"]).digest(),
    )["status"]


def state(mid):
    return execute("SELECT * FROM email_messages WHERE id=%s", (mid,))[0]


def expire(mid):
    execute("UPDATE email_messages SET lease_until=UTC_TIMESTAMP()-INTERVAL 1 SECOND WHERE id=%s", (mid,))


def test_slow_worker_cannot_send_or_close_the_next_reservation(lab):
    mid = queue(lab)
    first = claim("same-worker-id")
    expire(mid)
    second = claim("same-worker-id")
    assert first["id"] == second["id"] == mid and first["claim_id"] != second["claim_id"]
    assert begin(first) == "lost_lease"
    assert db_email.finalize_email_message(**binding(first), status="retry")["status"] == "lost_lease"
    assert state(mid)["attempt_count"] == 0
    assert begin(second) == "dispatching"
    assert begin(second) == "lost_lease"
    outcome = dict(**binding(second), status="sent", provider_message_id="test-"+mid)
    closed = db_email.finalize_email_message(**outcome)
    assert closed["status"] == "sent" and not closed["replayed"]
    assert db_email.finalize_email_message(**outcome)["replayed"]
    assert db_email.finalize_email_message(**binding(second), status="dead")["status"] == "lost_lease"
    row = state(mid)
    assert row["status"] == "sent" and row["attempt_count"] == 1
    assert all(row[key] is None for key in ("delivery_envelope", "render_payload_ciphertext", "claim_id", "claimed_by", "lease_until"))
    attempts = execute("SELECT status FROM email_delivery_attempts WHERE email_message_id=%s", (mid,))
    assert attempts == [{"status": "sent"}]


def test_two_independent_claimers_only_own_one_row_each(lab):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    mids = {queue(lab), queue(lab)}
    gate = Barrier(2)

    def reserve(worker):
        gate.wait(timeout=5)
        return db_email.claim_email_messages(worker_id=worker, provider="fake", limit=1, lease_seconds=60)

    with ThreadPoolExecutor(max_workers=2) as pool:
        answers = list(pool.map(reserve, ("first", "second")))
    claimed = [row for batch in answers for row in batch if row["id"] in mids]
    # SKIP LOCKED can return no rows while the first filesort is in progress.
    if len(claimed) < 2:
        claimed.append(claim("second-pass"))
    assert {row["id"] for row in claimed} == mids
    assert len({row["claim_id"] for row in claimed}) == 2


def test_loss_after_transport_start_never_reopens_the_message(lab):
    mid = queue(lab, provider="mailpit")
    job = claim(provider="mailpit")
    assert job["id"] == mid and begin(job) == "dispatching"
    expire(mid)
    assert db_email.recover_email_dispatches("mailpit")["uncertain"] == 1
    assert state(mid)["delivery_phase"] == "uncertain"
    assert not db_email.claim_email_messages(worker_id="later", provider="mailpit", limit=1, lease_seconds=60)
    late = "late-"+mid
    assert db_email.finalize_email_message(**binding(job), status="sent",
                                           provider_message_id=late)["status"] == "lost_lease"
    assert state(mid)["provider_message_id"] is None
    attempt, = execute("SELECT * FROM email_delivery_attempts WHERE email_message_id=%s", (mid,))
    assert attempt["status"] == "uncertain" and attempt["late_provider_message_id"] == late
    execute("UPDATE email_messages SET reconcile_until=UTC_TIMESTAMP() WHERE id=%s", (mid,))
    assert db_email.recover_email_dispatches("mailpit")["expired"] == 1
    assert state(mid)["status"] == "dead" and state(mid)["delivery_envelope"] is None


def test_actual_worker_only_retries_a_confirmed_rejection(lab, monkeypatch):
    from src.Util.email.fake_provider import FakeEmailProvider
    from src.Util.email.provider import EmailProviderError
    from src.workers.email_worker import EmailWorker

    monkeypatch.setenv("EMAIL_PROVIDER", "fake")
    mid = queue(lab)
    fake = FakeEmailProvider()
    sent = fake.send
    requests = []

    def reject(request):
        requests.append(request)
        raise EmailProviderError("temporary", retryable=True)

    monkeypatch.setattr(fake, "send", reject)
    first = EmailWorker(provider=fake, worker_id="worker")
    assert first.process_message(claim("worker")).status == "retry"
    assert state(mid)["delivery_envelope"]
    execute("UPDATE email_messages SET next_attempt_at=UTC_TIMESTAMP() WHERE id=%s", (mid,))
    monkeypatch.setenv("EMAIL_FROM_ADDRESS", "new-sender@example.test")
    monkeypatch.setattr(fake, "send", sent)
    second = EmailWorker(provider=fake, worker_id="another")
    result = second.process_message(claim("another"))
    assert result.status == "sent" and fake.sent_messages == requests
    assert state(mid)["attempt_count"] == 2 and state(mid)["delivery_envelope"] is None
    assert [r["status"] for r in execute(
        "SELECT status FROM email_delivery_attempts WHERE email_message_id=%s ORDER BY attempt_no", (mid,),
    )] == ["temporary_failure", "sent"]


def test_dispatch_rechecks_digest_suppression_after_reservation(lab):
    mid = queue(lab)
    row = claim()
    digest = row["recipient_hash"]
    try:
        execute("INSERT INTO email_suppressions(id,email_hash,reason,source) VALUES (%s,%s,'manual','test')",
                (uuid4().hex, digest))
        assert begin(row) == "suppressed"
        assert state(mid)["render_payload_ciphertext"] is None
        assert not execute("SELECT id FROM email_delivery_attempts WHERE email_message_id=%s", (mid,))
        for _ in range(2):
            execute("UPDATE email_suppressions SET is_active=0 WHERE email_hash=%s", (digest,))
            execute("INSERT INTO email_suppressions(id,email_hash,reason,source) VALUES (%s,%s,'manual','test')",
                    (uuid4().hex, digest))
        assert len(execute("SELECT id FROM email_suppressions WHERE email_hash=%s", (digest,))) == 3
    finally:
        execute("DELETE FROM email_suppressions WHERE email_hash=%s", (digest,))


@pytest.fixture
def signed_events(lab, monkeypatch):
    import base64
    import json
    import secrets

    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient
    from svix.webhooks import Webhook
    from src.routes.email_webhooks import router

    secret = "whsec_"+base64.b64encode(secrets.token_bytes(32)).decode()
    monkeypatch.setenv("RESEND_WEBHOOK_SECRET", secret)
    app = FastAPI()
    app.include_router(router)
    receipts = set()

    async def send(event_id, event, *, bad=False, stale=False):
        body = json.dumps(event, separators=(",", ":"))
        stamp = datetime.now(timezone.utc) - timedelta(seconds=600 if stale else 0)
        signature = Webhook(secret).sign(event_id, stamp, body)
        receipts.add(event_id)
        headers = {"svix-id": event_id, "svix-timestamp": str(int(stamp.timestamp())), "svix-signature": signature}
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            response = await client.post("/webhooks/email/resend", content=body+(" " if bad else ""), headers=headers)
        return response.status_code

    yield send
    for event_id in receipts:
        execute("DELETE FROM email_suppressions WHERE provider_event_id=%s", (event_id,))
        execute("DELETE FROM email_provider_events WHERE provider_event_id=%s", (event_id,))


def receipt(event_id):
    return execute("SELECT * FROM email_provider_events WHERE provider_event_id=%s", (event_id,))[0]


@pytest.mark.asyncio
async def test_signed_early_bounce_concurrent_duplicates_and_out_of_order_delivery(lab, signed_events, monkeypatch):
    import asyncio
    from unittest.mock import Mock
    from src.Util import db_config
    from src.workers.email_worker import EmailWorker

    mid = queue(lab, provider="resend")
    job = claim(provider="resend")
    assert job["id"] == mid and begin(job) == "dispatching"
    external = "ext-"+mid
    event_id = "msg_"+mid
    event = {"id": "irrelevant-body-value", "type": "email.bounced", "created_at": "2026-01-15T00:00:00Z",
             "data": {"email_id": external, "to": [job["recipient_email"]], "bounce": {"type": "Permanent"}}}
    monkeypatch.setattr(db_config, "redis_client", Mock(set=Mock(side_effect=ConnectionError)))
    assert await signed_events(event_id, event, bad=True) == 400
    assert await signed_events(event_id, event, stale=True) == 400
    assert not execute("SELECT 1 FROM email_provider_events WHERE provider_event_id=%s", (event_id,))
    assert await asyncio.gather(*(signed_events(event_id, event) for _ in range(3))) == [200]*3
    saved = receipt(event_id)
    assert saved["status"] == "pending" and saved["duplicate_count"] == 2
    assert job["recipient_email"] not in repr(saved)
    assert state(mid)["status"] == "processing"
    # No Resend transport. Simulate a provider acceptance at the commit boundary.
    from dataclasses import replace
    from src.Util.email.fake_provider import FakeEmailProvider
    worker = EmailWorker(worker_id=job["claimed_by"], provider=FakeEmailProvider(),
                         config=replace(load_email_config(), provider="resend"))
    assert worker._close(job, "sent", provider_message_id=external).status == "sent"
    assert receipt(event_id)["status"] == "applied"
    assert state(mid)["status"] == "bounced"
    delivered = {**event, "type": "email.delivered"}
    assert await signed_events(event_id, delivered) == 200
    assert receipt(event_id)["has_conflict"] and receipt(event_id)["event_type"] == "bounced"
    assert await signed_events("other-"+mid, delivered) == 200
    assert state(mid)["status"] == "bounced"
    assert await signed_events("complaint-"+mid, {**event, "type":"email.complained"}) == 200
    assert state(mid)["status"] == "complained"
    assert state(mid)["attempt_count"] == 1
    assert len(execute("SELECT id FROM email_delivery_attempts WHERE email_message_id=%s", (mid,))) == 1
    active = execute("SELECT reason FROM email_suppressions WHERE email_hash=%s AND is_active", (job["recipient_hash"],))
    assert {r["reason"] for r in active} == {"hard_bounce", "complaint"}
    assert len(execute("SELECT id FROM activity_logs WHERE activity_type='email_message_bounced' "
                       "AND JSON_UNQUOTE(JSON_EXTRACT(metadata,'$.email_message_id'))=%s", (mid,))) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("mismatch", ["recipient", "local_id", "reference", "multiple_recipients", "no_external_id"])
async def test_contradictory_signed_recipient_or_delivery_requires_review(lab, signed_events, mismatch):
    mid = queue(lab, provider="resend")
    job = claim(provider="resend")
    assert begin(job) == "dispatching"
    external = "ext-"+mid
    db_email.finalize_email_message(**binding(job), status="sent", provider_message_id=external)
    data = {"email_id": external, "to": [job["recipient_email"]]}
    if mismatch == "recipient":
        data["to"] = ["other@example.test"]
    if mismatch == "multiple_recipients":
        data["to"].append("other@example.test")
    if mismatch == "local_id":
        data["email_message_id"] = uuid4().hex
    if mismatch == "reference":
        data["tags"] = {"delivery_ref": uuid4().hex}
    if mismatch == "no_external_id":
        del data["email_id"]
    event_id = "review-"+mid
    assert await signed_events(event_id, {"type": "email.complained", "data": data}) == 200
    assert receipt(event_id)["status"] == "review" and state(mid)["status"] == "sent"
    assert not execute("SELECT 1 FROM email_suppressions WHERE provider_event_id=%s", (event_id,))


@pytest.mark.asyncio
async def test_signed_event_recovers_uncertain_dispatch_and_event_ttl(lab, signed_events):
    mid = queue(lab, provider="resend")
    job = claim(provider="resend")
    assert begin(job) == "dispatching"
    assert db_email.finalize_email_message(**binding(job), status="uncertain")["status"] == "uncertain"
    event_id = "msg-"+mid
    event = {"type": "email.delivered", "data": {"email_id": "ext-"+mid, "to": [job["recipient_email"]],
                                                "tags": {"delivery_ref": job["delivery_ref"]}}}
    assert await signed_events(event_id, event) == 200
    assert state(mid)["status"] == "delivered" and state(mid)["delivery_envelope"] is None
    assert state(mid)["attempt_count"] == 1
    assert receipt(event_id)["status"] == "applied"
    event["data"] = {"email_id": "unknown-"+mid}
    orphan = "orphan-"+mid
    assert await signed_events(orphan, event) == 200 and receipt(orphan)["status"] == "pending"
    execute("UPDATE email_provider_events SET received_at=UTC_TIMESTAMP()-INTERVAL 49 HOUR, "
            "next_attempt_at=UTC_TIMESTAMP() WHERE provider_event_id=%s", (orphan,))
    db_email.reconcile_email_events()
    assert receipt(orphan)["reason"] == "correlation_timeout" and receipt(orphan)["status"] == "review"
    execute("UPDATE email_provider_events SET received_at=UTC_TIMESTAMP()-INTERVAL 31 DAY WHERE provider_event_id=%s", (orphan,))
    assert db_email.run_email_retention_purge()["provider_event_rows_purged"] >= 1
    assert not execute("SELECT 1 FROM email_provider_events WHERE provider_event_id=%s", (orphan,))
    assert receipt(event_id)["status"] == "applied"


@pytest.mark.asyncio
async def test_projection_failure_yields_the_queue_and_expires_to_review(lab, signed_events, monkeypatch):
    from unittest.mock import Mock

    identifier = "error-" + uuid4().hex
    event = {"type": "email.delivered", "data": {"email_id": "unknown-" + uuid4().hex}}
    assert await signed_events(identifier, event) == 200
    saved = receipt(identifier)
    assert saved["status"] == "pending"
    execute("UPDATE email_provider_events SET next_attempt_at=UTC_TIMESTAMP() WHERE provider_event_id=%s", (identifier,))
    failed = Mock(side_effect=ConnectionError)
    monkeypatch.setattr(db_email, "apply_email_provider_event", failed)
    db_email.reconcile_email_events()
    failed.assert_any_call(provider="resend", provider_event_id=identifier)
    retry = receipt(identifier)
    assert retry["status"] == "pending" and retry["reason"] == "projection_error"
    assert retry["processing_attempts"] == saved["processing_attempts"] + 1
    failed.reset_mock()
    db_email.reconcile_email_events()
    assert all(c.kwargs["provider_event_id"] != identifier for c in failed.call_args_list)
    execute("UPDATE email_provider_events SET received_at=UTC_TIMESTAMP()-INTERVAL 49 HOUR, "
            "next_attempt_at=UTC_TIMESTAMP() WHERE provider_event_id=%s", (identifier,))
    db_email.reconcile_email_events()
    exhausted = receipt(identifier)
    assert exhausted["status"] == "review" and exhausted["processed_at"] is not None
    db_email._postpone_failed_projection("resend", identifier)
    assert receipt(identifier) == exhausted


@pytest.mark.asyncio
async def test_unclassified_bounce_keeps_the_channel_eligible(lab, signed_events):
    mid = queue(lab, provider="resend")
    job = claim(provider="resend")
    assert job["id"] == mid and begin(job) == "dispatching"
    identifier = "unclassified-" + mid
    event = {"type": "email.bounced", "data": {"email_id": "ext-" + mid, "to": [job["recipient_email"]]}}
    assert await signed_events(identifier, event) == 200
    saved = receipt(identifier)
    assert (saved["status"], saved["reason"]) == ("review", "unclassified_bounce")
    assert not db_email.is_recipient_suppressed(job["recipient_hash"])


@pytest.mark.parametrize("boundary", ["reserved", "authorized", "accepted", "committed"])
def test_real_process_exit_at_each_dispatch_boundary(lab, monkeypatch, boundary):
    import subprocess
    import sys

    from src.Util.email.fake_provider import FakeEmailProvider
    from src.workers.email_worker import EmailWorker

    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("EMAIL_PROVIDER", "fake")
    mid = queue(lab)
    child = subprocess.run(
        [sys.executable, "-B", "-c",
         "import sys; from tests.email_fixtures import exit_worker_at; exit_worker_at(*sys.argv[1:])",
         boundary, mid],
        timeout=20, capture_output=True,
    )
    assert child.returncode == 73
    assert child.stdout.count(b"accepted-once") == int(boundary in ("accepted", "committed"))
    if boundary != "committed":
        expire(mid)
    db_email.recover_email_dispatches("fake")
    sink = FakeEmailProvider()
    later = EmailWorker(worker_id="after-restart", provider=sink)
    later.drain_once(limit=1)
    assert len(sink.sent_messages) == int(boundary == "reserved")
    message = state(mid)
    expected = "uncertain" if boundary in ("authorized", "accepted") else "sent"
    if expected == "uncertain":
        assert message["delivery_phase"] == expected and message["status"] == "processing"
    else:
        assert message["status"] == expected and message["delivery_envelope"] is None
    assert message["attempt_count"] == 1
    assert execute("SELECT status FROM email_delivery_attempts WHERE email_message_id=%s", (mid,)) == [
        {"status": expected}
    ]
