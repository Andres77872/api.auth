"""Recoverable internal mail admission on a disposable SQL database only."""
from __future__ import annotations

import asyncio
from dataclasses import replace
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
import pymysql
from fastapi import FastAPI

from src.routes import internal_email as route
from src.Util.db import db_email, db_email_templates
from src.Util.email.config import load_email_config
from tests.integration.conftest import _REAL_DB_CONFIG

pytestmark = pytest.mark.real_db
SEND = "/internal/email/send-template"
LOOKUP = "/internal/email/receipts/lookup"


@pytest.fixture
def lab(monkeypatch):
    if (not _REAL_DB_CONFIG["database"].startswith("reset_verify_")
            and _REAL_DB_CONFIG["host"] != "mysql-test"):
        pytest.skip("Requires a disposable receipt test schema")

    def connect():
        options = dict(_REAL_DB_CONFIG)
        options.pop("cursorclass", None)
        options["init_command"] = "SET SESSION time_zone='+00:00'"
        return pymysql.connect(**options)

    def query(sql, params=()):
        with connect() as conn, conn.cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall()
            conn.commit()
            return rows

    config = replace(load_email_config(), provider="fake")
    monkeypatch.setattr(route, "load_route_email_config", lambda: config)
    monkeypatch.setattr(db_email, "get_connection", connect)
    monkeypatch.setattr(db_email_templates, "get_connection", connect)
    actor = SimpleNamespace(id="root-" + uuid4().hex)
    app = FastAPI()
    app.include_router(route.router)
    app.state.email_grants_ready = db_email.email_contract_ready()
    assert app.state.email_grants_ready is True
    app.dependency_overrides[route.require_root_user] = lambda: actor
    now = query("SELECT UNIX_TIMESTAMP()")[0][0]
    address = uuid4().hex + "@example.test"
    state = SimpleNamespace(
        app=app, actor=actor, now=now, config=config, query=query, address=address,
        payload=dict(template_code="delivery_operation", recipient_email=address,
                     variables={"status_summary": "Ready"}),
        headers={"Idempotency-Key": f"v1.{now}.{uuid4().hex}"},
    )
    try:
        yield state
    finally:
        query("DELETE r FROM email_internal_receipts r JOIN email_messages m ON m.id=r.email_message_id "
              "WHERE m.recipient_email=%s", (address,))
        query("DELETE FROM email_messages WHERE recipient_email=%s", (address,))


def client(lab):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=lab.app), base_url="http://test")


async def test_concurrent_and_lost_receipts_survive_provider_and_catalog_changes(lab, monkeypatch):
    async with client(lab) as api:
        missing = await api.post(LOOKUP, headers=lab.headers)
        assert missing.status_code == 404 and missing.json()["status"] == "error"
        assert missing.json()["error"]["code"] == "EMAIL_RECEIPT_NOT_FOUND"
        sends = await asyncio.gather(*(api.post(SEND, headers=lab.headers, json=lab.payload) for _ in range(3)))
        assert [s.status_code for s in sends] == [202, 202, 202]
        saved = sends[0].json()
        assert all(r.json() == saved for r in sends)
        assert set(saved) == {"accepted", "email_message_id", "template_code", "lifecycle_status"}
        assert lab.query("SELECT COUNT(*) FROM email_messages WHERE recipient_email=%s", (lab.address,))[0][0] == 1
        receipt = await api.post(LOOKUP, headers=lab.headers)
        assert receipt.status_code == 200 and receipt.json() == saved
        monkeypatch.setattr(route, "load_route_email_config", lambda: replace(
            lab.config, provider="mailpit", idempotency_pepper="different-pepper",
            receipt_previous_pepper=lab.config.idempotency_pepper,
        ))
        monkeypatch.setattr(route, "resolve_template", lambda *_: pytest.fail("replay rendered a new template"))
        normalized = dict(lab.payload, recipient_email=lab.address.upper())
        assert (await api.post(SEND, headers=lab.headers, json=normalized)).json() == saved
        for change in ({"priority": 7}, {"variables": {"status_summary": "Change"}}, {"notice_generation": 2}):
            conflict = await api.post(SEND, headers=lab.headers, json={**lab.payload, **change})
            assert conflict.status_code == 409
            assert not any(value in conflict.text for value in (saved["email_message_id"],lab.address,
                                                                lab.headers["Idempotency-Key"]))
        lab.actor.id = "another-root"
        assert (await api.post(LOOKUP, headers=lab.headers)).status_code == 404
        assert (await api.post(SEND, headers=lab.headers, json=lab.payload)).status_code == 409


async def test_operation_rejects_invalid_inputs_before_any_effect(lab):
    async with client(lab) as api:
        for headers, status in [
            ({"Idempotency-Key": "not-versioned"}, 400),
            ({"Idempotency-Key": f"v1.{lab.now - 86401}.{uuid4().hex}"}, 410),
            ({"Idempotency-Key": f"v1.{lab.now + 350}.{uuid4().hex}"}, 400),
            (list(lab.headers.items()) * 2, 400),
        ]:
            assert (await api.post(SEND, headers=headers, json=lab.payload)).status_code == status
        assert (await api.post(LOOKUP)).status_code == 400
        for change in ({"provider_idempotency_key": "caller-key"}, {"variables": {"unknown": "x"}},
                       {"variables": {"status_summary": 3}}, {"variables": {"app_name": "Other"}}):
            result = await api.post(SEND, headers=lab.headers, json={**lab.payload, **change})
            assert result.status_code == 422
        assert not lab.query("SELECT id FROM email_messages WHERE recipient_email=%s", (lab.address,))


async def test_rollback_and_expired_reconciliation(lab, monkeypatch):
    async with client(lab) as api:
        # An invalid revision fails the insertion after the unique receipt reservation.
        original = db_email.enqueue_template_delivery_email
        with monkeypatch.context() as scope:
            scope.setattr(db_email, "enqueue_template_delivery_email",
                          lambda **kw: original(**{**kw, "expected_revision": 999999}))
            assert (await api.post(SEND, headers=lab.headers, json=lab.payload)).status_code == 503
        assert (await api.post(LOOKUP, headers=lab.headers)).status_code == 404
        result = await api.post(SEND, headers=lab.headers, json=lab.payload)
        assert result.status_code == 202
        mid = result.json()["email_message_id"]
        connect = db_email.get_connection

        def next_day():
            conn = connect()
            with conn.cursor() as cur:
                cur.execute("SET SESSION timestamp=%s", (lab.now + 86401,))
            return conn

        # The one-day gate applies to the first admission, never to a replay.
        monkeypatch.setattr(db_email, "get_connection", next_day)
        assert (await api.post(SEND, headers=lab.headers, json=lab.payload)).json() == result.json()
        lab.query("UPDATE email_internal_receipts SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 DAY "
                  "WHERE email_message_id=%s", (mid,))
        assert (await api.post(LOOKUP, headers=lab.headers)).status_code == 200
        lab.query("UPDATE email_messages SET status='cancelled',terminal_at=UTC_TIMESTAMP() WHERE id=%s", (mid,))
        assert (await api.post(LOOKUP, headers=lab.headers)).status_code == 410
        assert (await api.post(SEND, headers=lab.headers, json=lab.payload)).status_code == 410
        db_email.run_email_retention_purge()
        assert not lab.query("SELECT 1 FROM email_internal_receipts WHERE email_message_id=%s", (mid,))
        assert (await api.post(SEND, headers=lab.headers, json=lab.payload)).status_code == 410
        assert lab.query("SELECT COUNT(*) FROM email_messages WHERE recipient_email=%s", (lab.address,))[0][0] == 1


async def test_receipt_survives_later_suppression_but_new_admission_is_refused(lab):
    async with client(lab) as api:
        original = await api.post(SEND, headers=lab.headers, json=lab.payload)
        assert original.status_code == 202
        mid = original.json()["email_message_id"]
        sid = uuid4().hex
        lab.query("INSERT INTO email_suppressions (id,email_hash,reason,source) "
                  "SELECT %s,recipient_hash,'manual','test' FROM email_messages WHERE id=%s", (sid, mid))
        try:
            assert (await api.post(SEND, headers=lab.headers, json=lab.payload)).json() == original.json()
            fresh = {"Idempotency-Key": f"v1.{lab.now}.{uuid4().hex}"}
            blocked = await api.post(SEND, headers=fresh, json=lab.payload)
            assert blocked.status_code == 422 and blocked.json()["error"]["code"] == "EMAIL_RECIPIENT_BLOCKED"
            assert (await api.post(LOOKUP, headers=fresh)).status_code == 404
            assert lab.query("SELECT COUNT(*) FROM email_messages WHERE recipient_email=%s", (lab.address,))[0][0] == 1
        finally:
            lab.query("DELETE FROM email_suppressions WHERE id=%s", (sid,))


async def test_batched_credit_status_has_only_credit_rows_and_monotonic_revisions(lab):
    path = "/internal/email/message-status/batch"
    credit = dict(lab.payload, template_code="email_credit_grant_notification",
                  variables={"credits": "12", "expires_at": "No expiration", "action_url": "https://app.example.test/"})
    async with client(lab) as api:
        assert (await api.post(SEND, json=credit)).status_code == 422
        lab.app.state.email_grants_ready = False
        assert (await api.post(SEND, headers=lab.headers, json=credit)).status_code == 503
        assert (await api.post(LOOKUP, headers=lab.headers)).status_code == 404
        lab.app.state.email_grants_ready = True
        first = (await api.post(SEND, headers=lab.headers, json=lab.payload)).json()["email_message_id"]
        mid = (await api.post(SEND, headers={"Idempotency-Key": f"v1.{lab.now}.{uuid4().hex}"},
                              json=credit)).json()["email_message_id"]

        async def read(ids):
            return await api.post(path, json={"email_message_ids": ids})

        for bad in ([], [mid, mid], [f"em-{i}" for i in range(201)], [" " + mid], [True]):
            assert (await read(bad)).status_code == 422
        assert (await read([mid.upper()])).json() == {"items": []}
        sample = [first, mid, *(f"unknown-{i}" for i in range(198))]
        base = dict(email_message_id=mid, purpose="delivery_operation", template_code=credit["template_code"])

        async def expect(state, revision, uncertain=False):
            result = await read(sample)
            assert result.headers["Cache-Control"] == "no-store"
            assert result.json() == {"items": [dict(base, status=state, revision=revision, uncertain=uncertain)]}

        await expect("pending", 1)
        lab.query("UPDATE email_messages SET status_revision=876,status_uncertain=1 WHERE id=%s", (mid,))
        await expect("pending", 1)
        for n, status in enumerate(["processing", "retry", "processing"], 2):
            lab.query("UPDATE email_messages SET status=%s WHERE id=%s", (status, mid))
            await expect(status, n)
        lab.query("UPDATE email_messages SET delivery_phase='uncertain' WHERE id=%s", (mid,))
        await expect("processing", 5, True)
        lab.query("UPDATE email_messages SET last_error_code='EMAIL_DELIVERY_UNCERTAIN' WHERE id=%s", (mid,))
        await expect("processing", 5, True)
        lab.query("UPDATE email_messages SET status='dead',last_error_code='EMAIL_RECONCILIATION_EXPIRED' "
                  "WHERE id=%s", (mid,))
        await expect("dead", 6, True)
        lab.query("UPDATE email_messages SET last_error_code=NULL,status_uncertain=0 WHERE id=%s", (mid,))
        await expect("dead", 6, True)


async def test_two_template_editors_cannot_publish_from_the_same_revision(lab):
    from threading import Barrier

    code = "sample_" + uuid4().hex
    parts = dict(template_code=code, html_template="<p>$notice</p>", text_template="$notice")
    start = Barrier(2)

    def publish(subject):
        start.wait(timeout=5)
        return db_email_templates.save_and_activate_template(
            template_id="emt-" + uuid4().hex, subject_template=subject, expected_revision=1, **parts,
        )

    try:
        original = db_email_templates.create_dynamic_template(
            template_id="emt-" + uuid4().hex, purpose="delivery_operation", subject_template="Original",
            allowed_variables=("notice",), required_variables=("notice",), **parts,
        )
        assert original["revision"] == 1
        results = await asyncio.gather(*(asyncio.to_thread(publish, subject) for subject in ("First", "Second")))
        assert sum(row.get("request_status") == "revision_conflict" for row in results) == 1
        assert sum(row.get("version") == row.get("revision") == 2 for row in results) == 1
        assert db_email_templates.get_active_template(code)["revision"] == 2
        assert lab.query("SELECT version, is_active FROM email_templates WHERE template_code=%s "
                         "ORDER BY version", (code,)) == ((1, 0), (2, 1))
    finally:
        lab.query("DELETE FROM email_templates WHERE template_code=%s", (code,))
        lab.query("DELETE FROM email_template_catalog WHERE template_code=%s", (code,))
