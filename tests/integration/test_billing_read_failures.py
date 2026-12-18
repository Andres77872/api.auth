"""Billing admin reads report a database failure instead of reading it as "nothing there".

AA-25: the admin scope check read a failed project lookup as an empty group, which admits the
group's creator even when the group is shared with another admin's project. AA-26: the list,
metrics and detail routes presented the same failures as an empty list, zero counts or an
empty catalog.
"""

from __future__ import annotations

import pymysql
import pytest

from src.Util.db import db_billing
from src.Util.db.db_billing import (
    billing_metrics as REAL_METRICS,
    list_billing_group_projects as REAL_LIST_GROUP_PROJECTS,
    list_billing_groups as REAL_LIST_GROUPS,
    list_catalog_for_group as REAL_LIST_CATALOG,
    list_owned_billing_groups as REAL_LIST_OWNED_GROUPS,
)
from tests.integration.admin_scope_support import ADMIN, AUTH, ROOT, directory, router_client, session_for
from tests.integration.test_admin_scope_billing import BILLING, billing_db  # noqa: F401  (fixture)


pytestmark = pytest.mark.usefixtures("patched_db_error_logger")


def _database_down(monkeypatch, *names):
    """Put the real wrappers ``names`` back over the fakes, on a connection that fails."""

    real = {
        "billing_metrics": REAL_METRICS,
        "list_billing_group_projects": REAL_LIST_GROUP_PROJECTS,
        "list_billing_groups": REAL_LIST_GROUPS,
        "list_catalog_for_group": REAL_LIST_CATALOG,
        "list_owned_billing_groups": REAL_LIST_OWNED_GROUPS,
    }
    for name in names:
        monkeypatch.setattr(db_billing, name, real[name])

    def refuse():
        raise pymysql.err.OperationalError(2003, "Can't connect to MySQL server")

    monkeypatch.setattr(db_billing, "get_connection", refuse)


def _database_error(response):
    assert response.status_code == 500, response.text
    assert response.json()["error"]["code"].startswith("DB_60")  # DB_6001 query, DB_6002 connection


@pytest.mark.asyncio
async def test_scope_check_fails_closed_when_the_group_projects_cannot_be_read(billing_db, monkeypatch):
    # BG-AB was created by ADMIN but also holds PROJECT_B, which ADMIN does not administer.
    _database_down(monkeypatch, "list_billing_group_projects")
    with directory(session_for(ADMIN)):
        async with router_client(BILLING) as client:
            read = await client.get("/admin/billing/BG-AB", headers=AUTH)
            update = await client.put("/admin/billing/BG-AB", headers=AUTH, data={"group_name": "mine now"})

    _database_error(read)
    _database_error(update)
    assert "billing_group" not in read.json()  # no group data, only the error
    billing_db.update_billing_group.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("caller", [ROOT, ADMIN])
async def test_group_list_reports_a_failure_instead_of_an_empty_list(billing_db, monkeypatch, caller):
    _database_down(monkeypatch, "list_billing_groups", "list_owned_billing_groups")
    with directory(session_for(caller)):
        async with router_client(BILLING) as client:
            listed = await client.get("/admin/billing", headers=AUTH)

    _database_error(listed)


@pytest.mark.asyncio
@pytest.mark.parametrize("caller", [ROOT, ADMIN])
async def test_metrics_report_a_failure_instead_of_zero_counts(billing_db, monkeypatch, caller):
    _database_down(monkeypatch, "billing_metrics")
    with directory(session_for(caller)):
        async with router_client(BILLING) as client:
            metrics = await client.get("/admin/billing/metrics", headers=AUTH)

    _database_error(metrics)
    assert "metrics" not in metrics.json()


@pytest.mark.asyncio
async def test_group_details_and_catalog_report_a_failed_catalog_read(billing_db, monkeypatch):
    _database_down(monkeypatch, "list_catalog_for_group")
    with directory(session_for(ROOT)):
        async with router_client(BILLING) as client:
            details = await client.get("/admin/billing/BG-A", headers=AUTH)
            catalog = await client.get("/admin/billing/BG-A/catalog", headers=AUTH)

    _database_error(details)
    _database_error(catalog)


@pytest.mark.asyncio
async def test_group_projects_report_a_failed_read(billing_db, monkeypatch):
    _database_down(monkeypatch, "list_billing_group_projects")
    with directory(session_for(ROOT)):
        async with router_client(BILLING) as client:
            projects = await client.get("/admin/billing/BG-A/projects", headers=AUTH)

    _database_error(projects)
