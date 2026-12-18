"""`GET /admin/email-templates` reads the catalog once, whatever the number of codes.

It used to read the catalog list, then each code's active version again (one query per
code). Now one query returns every code with its active version and bodies, and each
summary still gets the checks `GET /admin/email-templates/{template_code}` applies.
"""

from __future__ import annotations

from contextlib import ExitStack
from typing import AsyncIterator
from unittest.mock import MagicMock, patch

import httpx
import pytest
from fastapi import FastAPI

from src.Util.db import db_email_templates
from src.Util.email.templates import TEMPLATES
from src.Util.error_handler import DatabaseError
from src.middleware.error_handler import register_exception_handlers
from src.routes import email_templates
from tests.email_fixtures import catalog_row


AUTH_HEADERS = {"Authorization": "Bearer test-root-session"}
DYNAMIC = {
    "template_code": "ops_incident_notice", "purpose": "delivery_operation",
    "allowed_variables": ["notice", "ticket_id"], "required_variables": ["notice"],
    "is_builtin": False, "is_enabled": True, "revision": 2, "version": 2,
    "subject_template": "Notice $ticket_id", "html_template": "<p>$notice</p>", "text_template": "$notice",
    "is_active": 1,
}


class _Session:
    user_id = "root-user"
    user_hash = "usr-root"
    username = "root"


def _catalog(*overrides: dict) -> list[dict]:
    rows = {code: catalog_row(code) for code in TEMPLATES}
    rows[DYNAMIC["template_code"]] = dict(DYNAMIC)
    for override in overrides:
        rows[override["template_code"]] = {**rows.get(override["template_code"], {}), **override}
    return list(rows.values())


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


@pytest.fixture
def catalog(monkeypatch):
    """The catalog the list reads in one query; the per-code reads must not run."""

    batch = MagicMock(side_effect=lambda: _catalog())
    monkeypatch.setattr(db_email_templates, "list_active_templates_with_bodies", batch)
    monkeypatch.setattr(db_email_templates, "get_active_template", lambda code: pytest.fail(f"read {code} again"))
    monkeypatch.setattr(db_email_templates, "list_active_templates", lambda: pytest.fail("read the list twice"))
    return batch


def _per_code_summaries(monkeypatch, rows: list[dict]) -> list[dict]:
    """What the list returned before: every code resolved with its own catalog read."""

    by_code = {row["template_code"]: row for row in rows}
    monkeypatch.setattr(db_email_templates, "get_active_template", lambda code: by_code.get(code))
    codes = sorted(set(TEMPLATES) | set(by_code))
    return [email_templates._summary(code) for code in codes]


@pytest.mark.asyncio
async def test_list_reads_the_catalog_once_for_every_code(client, catalog):
    response = await client.get("/admin/email-templates", headers=AUTH_HEADERS)

    assert response.status_code == 200, response.text
    codes = [entry["template_code"] for entry in response.json()["templates"]]
    assert codes == sorted(set(TEMPLATES) | {DYNAMIC["template_code"]})
    catalog.assert_called_once_with()


@pytest.mark.asyncio
async def test_list_matches_reading_each_code_on_its_own(client, catalog, monkeypatch):
    response = await client.get("/admin/email-templates", headers=AUTH_HEADERS)

    expected = _per_code_summaries(monkeypatch, _catalog())
    assert response.status_code == 200, response.text
    assert response.json()["templates"] == expected


@pytest.mark.asyncio
async def test_list_reports_unavailable_state_instead_of_guessing(client, catalog):
    catalog.side_effect = DatabaseError("Database operation failed")

    response = await client.get("/admin/email-templates", headers=AUTH_HEADERS)

    assert response.status_code == 400, response.text
    assert response.json()["error"]["message"] == "Email template state is unavailable"


@pytest.mark.asyncio
@pytest.mark.parametrize("broken, code", [
    # A built-in code with no catalog row.
    ({"template_code": "password_reset", "_drop": True}, "password_reset"),
    # A stored code that differs from its normalized form.
    ({"template_code": "Ops_Mixed", "purpose": "delivery_operation", "allowed_variables": ["notice"],
      "required_variables": ["notice"], "is_builtin": False, "is_enabled": True, "revision": 1, "version": None,
      "subject_template": None, "html_template": None, "text_template": None, "is_active": None}, "ops_mixed"),
    # An enabled version whose body breaks the layout rules.
    ({"template_code": "ops_incident_notice", "html_template": "<p>no notice</p>"}, "ops_incident_notice"),
])
async def test_list_applies_the_detail_checks_to_each_code(client, catalog, monkeypatch, broken, code):
    rows = [row for row in _catalog(broken) if not row.get("_drop")]
    catalog.side_effect = lambda: rows

    listed = await client.get("/admin/email-templates", headers=AUTH_HEADERS)
    by_code = {str(row["template_code"]).strip().lower(): row for row in rows}
    monkeypatch.setattr(db_email_templates, "get_active_template", lambda wanted: by_code.get(wanted))
    detail = await client.get(f"/admin/email-templates/{code}", headers=AUTH_HEADERS)

    assert listed.status_code == 404, listed.text
    assert detail.status_code == 404, detail.text
    assert listed.json()["error"]["message"] == f"Unknown email template: {code}"
