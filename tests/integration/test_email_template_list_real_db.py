"""Every active email template in one query, against real MySQL.

`GET /admin/email-templates` used to call `sp_email_template_get_active` once per code;
`db_email_templates.list_active_templates_with_bodies` reads them all at once. This proves it
returns, for every catalog code, the row that procedure returns.

Needs the disposable MySQL from ``docker-compose.test.yml``; skipped otherwise.
"""

from __future__ import annotations

import json
import secrets
from contextlib import contextmanager
from unittest.mock import patch

import pytest

from src.Util.db import db_email_templates
from src.Util.email.templates import load_template_controls
from tests.integration.test_billing_real_db import _tuple_connection


pytestmark = pytest.mark.real_db


@contextmanager
def _real_db():
    with patch("src.Util.db.db_email_templates.get_connection", _tuple_connection):
        yield


@pytest.fixture
def codes(real_db_conn):
    """A dynamic code with an old and an active version, and a disabled one with no active version."""

    tag = secrets.token_hex(4)
    active, inactive_only = f"ops_list_{tag}", f"ops_list_off_{tag}"
    variables = json.dumps(["notice"])
    with real_db_conn.cursor() as cur:
        cur.execute(
            "INSERT INTO email_template_catalog (template_code, purpose, allowed_variables, required_variables,"
            " is_builtin, is_enabled, revision) VALUES (%s, 'delivery_operation', %s, %s, 0, 1, 2),"
            " (%s, 'security_notification', %s, %s, 0, 0, 1)",
            (active, variables, variables, inactive_only, variables, variables),
        )
        cur.execute(
            "INSERT INTO email_templates (id, template_code, version, subject_template, html_template, text_template,"
            " is_active) VALUES (%s, %s, 1, 'Old', '<p>$notice</p>', '$notice', 0),"
            " (%s, %s, 2, 'Notice', '<p>$notice</p>', '$notice', 1),"
            " (%s, %s, 1, 'Off', '<p>$notice</p>', '$notice', 0)",
            (f"et-{tag}-1", active, f"et-{tag}-2", active, f"et-{tag}-3", inactive_only),
        )
    real_db_conn.commit()
    yield active, inactive_only
    with real_db_conn.cursor() as cur:
        cur.execute("DELETE FROM email_templates WHERE template_code IN (%s, %s)", (active, inactive_only))
        cur.execute("DELETE FROM email_template_catalog WHERE template_code IN (%s, %s)", (active, inactive_only))
    real_db_conn.commit()


def test_one_query_returns_what_the_procedure_returns_for_each_code(codes, real_db_conn):
    active, inactive_only = codes
    with real_db_conn.cursor() as cur:
        cur.execute("SELECT template_code FROM email_template_catalog ORDER BY template_code")
        catalog = [row["template_code"] for row in cur.fetchall()]

    with _real_db():
        rows = db_email_templates.list_active_templates_with_bodies()
        expected = [db_email_templates.get_active_template(code) for code in catalog]
        controls = load_template_controls()

    assert rows == expected
    by_code = {row["template_code"]: row for row in rows}
    assert (by_code[active]["version"], by_code[active]["subject_template"]) == (2, "Notice")
    assert by_code[active]["has_versions"] == 1
    assert by_code[inactive_only]["version"] is None and by_code[inactive_only]["has_versions"] == 1
    assert controls[active] == by_code[active]
