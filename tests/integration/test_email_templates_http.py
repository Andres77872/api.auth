"""HTTP-level regression tests for the ROOT email-template admin router.

``src/routes/email_templates.py`` uses ``from __future__ import annotations`` and
wraps every handler in ``log_and_handle_errors``. FastAPI used to resolve the
string annotations against the decorator module, so the request models became
unresolved ForwardRefs: bodies were parsed as query params and ``/openapi.json``
crashed. These tests drive the router over HTTP with the documented flat JSON
bodies (docs/USAGE/email/reference.md) and build the full app's OpenAPI schema.
"""

from __future__ import annotations

from contextlib import ExitStack
from typing import AsyncIterator
from unittest.mock import patch

import httpx
import pytest
from fastapi import FastAPI

from src.Util.email.templates import TEMPLATES
from src.middleware.error_handler import register_exception_handlers
from src.routes import email_templates


AUTH_HEADERS = {"Authorization": "Bearer test-root-session"}


class _Session:
    user_id = "root-user"
    user_hash = "usr-root"
    username = "root"


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(email_templates.router)

    with ExitStack() as stack:
        stack.enter_context(patch("src.Util.decorators.validate_session", return_value=_Session()))
        stack.enter_context(patch.object(email_templates, "is_root_user", lambda user_id: True))
        stack.enter_context(patch.object(email_templates, "_audit", lambda *args, **kwargs: None))
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
            base_url="http://test",
        ) as test_client:
            yield test_client


@pytest.mark.asyncio
async def test_create_accepts_flat_json_body(client, monkeypatch):
    captured = {}

    def create_dynamic_template(**kwargs):
        captured.update(kwargs)
        return {"version": 1, "revision": 1}

    monkeypatch.setattr(email_templates.db_email_templates, "create_dynamic_template", create_dynamic_template)

    resp = await client.post(
        "/admin/email-templates",
        headers=AUTH_HEADERS,
        json={
            "template_code": "ops_incident_notice",
            "purpose": "delivery_operation",
            "allowed_variables": ["notice", "ticket_id"],
            "required_variables": ["notice"],
            "subject_template": "Notice $ticket_id",
            "html_template": "<p>$notice</p>",
            "text_template": "$notice",
        },
    )

    assert resp.status_code == 200, resp.text
    assert resp.json()["template_code"] == "ops_incident_notice"
    assert captured["template_code"] == "ops_incident_notice"
    assert captured["allowed_variables"] == ("notice", "ticket_id")


@pytest.mark.asyncio
async def test_preview_accepts_flat_draft_and_empty_body(client, monkeypatch):
    monkeypatch.setattr(
        email_templates,
        "_load_template",
        lambda code, allow_disabled=False: TEMPLATES["email_activation"],
    )

    draft = await client.post(
        "/admin/email-templates/email_activation/preview",
        headers=AUTH_HEADERS,
        json={
            "subject_template": "Draft subject",
            "html_template": '<p><a href="$activation_link">Activate</a></p>',
            "text_template": "Activate: $activation_link",
        },
    )
    assert draft.status_code == 200, draft.text
    assert draft.json()["subject"] == "Draft subject"

    active = await client.post("/admin/email-templates/email_activation/preview", headers=AUTH_HEADERS)
    assert active.status_code == 200, active.text
    assert active.json()["subject"] != "Draft subject"


def test_app_openapi_uses_flat_email_template_bodies(app):
    app.openapi_schema = None
    schema = app.openapi()

    create = schema["paths"]["/admin/email-templates"]["post"]
    assert "parameters" not in create
    body_schema = create["requestBody"]["content"]["application/json"]["schema"]
    assert body_schema == {"$ref": "#/components/schemas/TemplateCreateRequest"}

    for path, operations in schema["paths"].items():
        if path.startswith("/admin/email-templates"):
            for operation in operations.values():
                assert "log_context" not in str(operation.get("requestBody", {}))
                assert all(param["in"] == "path" for param in operation.get("parameters", []))


@pytest.mark.parametrize("subject,html,text,status", [
    ("$activation_link", "<p>Activate</p>", "Activate", 400),
    ("Activate", '<a href="$activation_link">Open</a>', "Activate", 400),
    ("Activate", '<a href="$activation_link">Open</a>', "Open $activation_link", 200),
])
async def test_audited_activation_drafts(client, monkeypatch, subject, html, text, status):
    monkeypatch.setattr(email_templates, "_load_template", lambda code, **_: TEMPLATES[code])
    result = await client.post(
        "/admin/email-templates/email_activation/preview", headers=AUTH_HEADERS,
        json=dict(subject_template=subject, html_template=html, text_template=text),
    )
    assert result.status_code == status


@pytest.mark.parametrize("operation", ["preview", "send-test"])
@pytest.mark.parametrize("body", [
    {"subject_template": ""}, {"text_template": None}, {"html_template": " "},
    {"html_template": "", "text_template": "", "subject_template": ""},
    {"html_template": "<p>Example</p>"}, {"recipient_email": "unrelated@example.test"},
])
async def test_explicit_draft_never_falls_back_to_saved_content(client, monkeypatch, operation, body):
    monkeypatch.setattr(email_templates, "_load_template", lambda code, **_: TEMPLATES[code])
    monkeypatch.setattr(email_templates, "_test_address", lambda *_: pytest.fail("attempted send"))
    result = await client.post("/admin/email-templates/email_activation/" + operation, headers=AUTH_HEADERS, json=body)
    assert result.status_code in (400, 422)
    assert "subject" not in result.json()


@pytest.mark.parametrize("code", sorted(TEMPLATES))
async def test_active_preview_and_detail_return_placement_rules(client, monkeypatch, code):
    from dataclasses import replace

    template = replace(TEMPLATES[code], revision=7, is_enabled=False)
    monkeypatch.setattr(email_templates, "_load_template", lambda code, **_: template)
    monkeypatch.setattr(email_templates.db_email_templates, "list_template_versions", lambda _: [])
    path = f"/admin/email-templates/{code}"
    detail = (await client.get(path, headers=AUTH_HEADERS)).json()
    assert detail["test_delivery"] == "disabled"
    rules = detail["field_rules"]
    assert set(rules["both_bodies"]) | set(filter(None, [rules["direct_link"]])) == set(template.required_variables)
    assert "lookup_id" not in rules["subject_variables"]
    assert set(rules["standalone_text"]) <= set(template.required_variables)
    preview = await client.post(path + "/preview", headers=AUTH_HEADERS, json={"expected_revision": 7})
    assert preview.status_code == 200 and preview.json()["revision"] == 7
    assert all(preview.json()[k] for k in ("html", "text", "subject"))


async def test_create_preview_is_synthetic_and_never_saves(client, monkeypatch):
    monkeypatch.setattr(email_templates.db_email_templates, "create_dynamic_template", lambda **_: pytest.fail("saved"))
    path = "/admin/email-templates/preview-new"
    body = dict(template_code="ops_preview", purpose="security_notification",
                allowed_variables=["notice"], required_variables=["notice"], subject_template="Notice",
                html_template="<p>$notice</p>", text_template="$notice")
    rendered = await client.post(path, headers=AUTH_HEADERS, json=body)
    assert rendered.status_code == 200 and rendered.json()["revision"] is None
    assert rendered.json()["text"] == rendered.json()["sample_variables"]["notice"]
    linked = {**body, "allowed_variables": ["notice", "details_url"],
              "html_template": '<a href="$details_url">$notice</a>'}
    resolved = await client.post(path, headers=AUTH_HEADERS, json=linked)
    assert resolved.status_code == 200 and "https://example.test/preview" in resolved.json()["html"]
    for change in ({"purpose": "password_reset"}, {"text_template": "Missing notice"},
                   {"html_template": '<a href="/help">$notice</a>'}, {"allowed_variables": ["notice", "token"]}):
        assert (await client.post(path, headers=AUTH_HEADERS, json={**body, **change})).status_code == 400
    monkeypatch.setattr(email_templates, "is_root_user", lambda _: False)
    assert (await client.post(path, headers=AUTH_HEADERS, json=body)).status_code == 403


@pytest.mark.parametrize("operation", ["preview", "send-test", "update", "race"])
async def test_catalog_change_requires_comparison(client, monkeypatch, operation):
    from dataclasses import replace
    from unittest.mock import Mock

    template = replace(TEMPLATES["delivery_operation"], revision=5)
    monkeypatch.setattr(email_templates, "_load_template", lambda code, **_: template)
    monkeypatch.setattr(email_templates, "_test_address", lambda *_: pytest.fail("attempted send"))
    save = Mock(return_value={"request_status": "revision_conflict"})
    monkeypatch.setattr(email_templates.db_email_templates, "save_and_activate_template", save)
    body = dict(expected_revision=5 if operation == "race" else 4, subject_template="Example",
                html_template="<p>$status_summary</p>", text_template="$status_summary")
    path = "/admin/email-templates/delivery_operation"
    if operation in ("race", "update"):
        response = await client.put(path, headers=AUTH_HEADERS, json=body)
    else:
        response = await client.post(path + "/" + operation, headers=AUTH_HEADERS, json=body)
    assert response.status_code == 409
    if operation == "race":
        assert save.call_args.kwargs["expected_revision"] == 5
    else:
        save.assert_not_called()


@pytest.mark.parametrize("reason,capability,status", [
    ("disabled", "disabled", 400), ("external", "capture_unavailable", 503),
    ("missing", "no_verified_address", 400), ("suppressed", "blocked", 400),
    ("quota", "available", 400), ("lost_authority", "available", 400),
])
async def test_test_delivery_checks_are_repeated_before_any_provider_call(
    client, monkeypatch, reason, capability, status,
):
    from dataclasses import replace
    from unittest.mock import Mock

    monkeypatch.setenv("EMAIL_DELIVERY_ENABLED", "true")
    monkeypatch.setenv("EMAIL_PROVIDER", "fake")
    template = replace(TEMPLATES["delivery_operation"], revision=7, is_enabled=reason != "disabled")
    monkeypatch.setattr(email_templates, "_load_template", lambda code, **_: template)
    monkeypatch.setattr(email_templates.db_email_templates, "list_template_versions", lambda _: [])
    monkeypatch.setattr(email_templates, "list_user_emails", lambda _: [] if reason == "missing" else [
        {"status": "activated", "email_normalized": "me@example.test"},
    ])
    if reason == "external":
        config = replace(email_templates.load_email_config(), provider="resend")
        monkeypatch.setattr(email_templates, "load_email_config", lambda **_: config)
    monkeypatch.setattr(email_templates.db_email, "is_recipient_suppressed", lambda _: reason == "suppressed")
    monkeypatch.setattr(email_templates.db_email, "authorize_email_test", lambda **_: reason != "lost_authority")
    limiter, provider = Mock(), Mock()
    if reason == "quota":
        limiter.check_send_request.side_effect = email_templates.RateLimitExceeded(bucket="user", retry_after=60, limit=1)
    monkeypatch.setattr(email_templates, "EmailRateLimiter", lambda: limiter)
    monkeypatch.setattr(email_templates, "_provider_from_config", provider)
    path = "/admin/email-templates/delivery_operation"
    detail = await client.get(path, headers=AUTH_HEADERS)
    assert detail.json()["test_delivery"] == capability and "me@example.test" not in detail.text
    limiter.check_send_request.assert_not_called()
    sent = await client.post(path + "/send-test", headers=AUTH_HEADERS, json={"expected_revision": 7})
    assert sent.status_code == status
    if reason == "quota":
        assert "INT_7005" in sent.text
    provider.assert_not_called()
