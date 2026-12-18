"""The admin billing list and metrics, applied in SQL, against real MySQL.

`db_billing.list_owned_billing_groups` and `db_billing.billing_metrics` replaced a walk over
every billing group with one `_group_in_scope` query per group, plus two queries per owned
group for the metrics. These compare the SQL with that walk, and the root metrics with
`sp_billing_admin_metrics`.

Needs the disposable MySQL from ``docker-compose.test.yml``; skipped otherwise.
"""

from __future__ import annotations

import hashlib
import secrets
from types import SimpleNamespace

import pytest

from src.Util.admin_scope import AdminScope
from src.Util.db import db_billing
from src.Util.Models import BillingAdminMetrics
from src.routes.admin_billing import _group_in_scope
from tests.integration.test_billing_real_db import _real_db


pytestmark = pytest.mark.real_db

TIE = "2026-03-01 10:00:00"


@pytest.fixture
def world(real_factory, real_db_conn):
    """An admin with four projects, three foreign projects and groups in every ownership case."""

    tag = secrets.token_hex(4)
    admin = real_factory.create_user(user_type="admin")
    other = real_factory.create_user(user_type="admin")
    mine = [real_factory.create_project(project_name=f"Mine {tag} {n}")["id"] for n in range(4)]
    foreign = [real_factory.create_project(project_name=f"Foreign {tag} {n}")["id"] for n in range(3)]
    groups: list[str] = []
    secret = iter(range(1, 100))

    def group(name, *, owner, status="active", cred="absent", webhooks=False, webhook_secret=False, sync="never",
              created=TIE, attached=(), removed=(), catalog=()):
        group_id = f"bg-{tag}-{len(groups):02d}"
        row = {"id": group_id, "billing_group_hash": f"BGH-{tag}-{len(groups):02d}".upper(), "name": f"{name} {tag}",
               "owner_id": owner, "status": status, "credential_status": cred, "catalog_sync_status": sync,
               "created_at": created, "webhooks_enabled": int(webhooks)}
        if cred in ("active", "rotating"):
            row.update(stripe_secret_key_ciphertext=b"ct", credential_key_id="k1",
                       stripe_secret_key_hmac=hashlib.sha256(f"{tag}sk{next(secret)}".encode()).digest())
        if webhook_secret:
            row.update(stripe_webhook_secret_ciphertext=b"wh",
                       stripe_webhook_secret_hmac=hashlib.sha256(f"{tag}wh{next(secret)}".encode()).digest())
        with real_db_conn.cursor() as cur:
            cur.execute(f"INSERT INTO billing_groups ({', '.join(row)}) VALUES ({', '.join(['%s'] * len(row))})",
                        list(row.values()))
            for project_id, status_ in [*((p, "active") for p in attached), *((p, "removed") for p in removed)]:
                cur.execute("INSERT INTO billing_group_projects (id, billing_group_id, project_id, status)"
                            " VALUES (%s, %s, %s, %s)", (f"bgp-{secrets.token_hex(8)}", group_id, project_id, status_))
            for item_type, provisioning_status in catalog:
                n = secrets.token_hex(6)
                cur.execute(
                    "INSERT INTO billing_catalog_items (id, catalog_item_hash, billing_group_id, item_type, plan_code,"
                    " display_name, provisioning_status, active) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                    (f"bci-{n}", f"CIH-{n}", group_id, item_type, f"plan-{n}", f"Item {n}", provisioning_status,
                     int(provisioning_status in ("pending", "active"))),
                )
        real_db_conn.commit()
        groups.append(group_id)
        return group_id

    with real_db_conn.cursor() as cur:
        cur.execute("INSERT IGNORE INTO billing_providers (id, provider_code, display_name)"
                    " VALUES ('bprov-stripe', 'stripe', 'Stripe')")
    real_db_conn.commit()
    owned = {
        group("Own project", owner=admin["id"], cred="active", sync="ok", attached=[mine[0]],
              catalog=[("subscription_plan", "active"), ("credit_package", "pending"), ("subscription_plan", "archived")]),
        group("Root group on my projects", owner=None, sync="drift", attached=[mine[1], mine[2]],
              catalog=[("subscription_plan", "failed")]),
        group("Projectless mine", owner=admin["id"], status="suspended", sync="error"),
        group("Removed foreign only", owner=admin["id"], cred="revoked", removed=[foreign[0]]),
        group("Mine with removed foreign", owner=other["id"], cred="rotating", sync="drift", attached=[mine[3]],
              removed=[foreign[1]], catalog=[("credit_package", "archived")]),
        group("Missing webhook", owner=admin["id"], cred="active", webhooks=True, sync="error",
              created="2026-03-02 09:00:00"),
        group("With webhook", owner=admin["id"], cred="active", webhooks=True, webhook_secret=True, status="active"),
        group("Archived drift", owner=admin["id"], status="archived", sync="drift", created="2026-02-01 00:00:00"),
    }
    group("Shared with a foreign project", owner=admin["id"], attached=[foreign[2]], sync="drift",
          catalog=[("subscription_plan", "active")])
    group("Projectless other", owner=other["id"], sync="error")
    group("Projectless nobody", owner=None)
    yield SimpleNamespace(tag=tag, scope=AdminScope(admin["id"], "admin", frozenset(mine)), owned=owned,
                          other=AdminScope(other["id"], "admin", frozenset()))
    with real_db_conn.cursor() as cur:
        for group_id in groups:
            cur.execute("DELETE FROM billing_groups WHERE id = %s", (group_id,))
    real_db_conn.commit()


def _owned_page(scope, **page):
    return db_billing.list_owned_billing_groups(owner_id=scope.user_id, project_ids=scope.project_ids, **page)


def _walk(scope, search):
    """The removed route walk: every group matching ``search``, kept when the scope owns it."""
    rows, _ = db_billing.list_billing_groups(search=search, limit=1000, offset=0)
    return [row for row in rows if _group_in_scope(row, scope)]


def test_the_sql_lists_exactly_the_groups_the_single_group_check_admits(world):
    with _real_db():
        expected = _walk(world.scope, world.tag)
        # Every fixture group name ends in " <tag>"; nothing outside the fixture is owned by this admin.
        for search in (world.tag, world.tag.upper(), f" {world.tag}", None):
            assert _owned_page(world.scope, search=search, limit=1000, offset=0) == (expected, len(expected)), search
        assert _owned_page(world.scope, search="no such group " + world.tag, limit=10, offset=0) == ([], 0)
        for limit, offset in ((1, 0), (2, 1), (3, 3), (4, 6), (5, 100)):
            assert _owned_page(world.scope, search=world.tag, limit=limit, offset=offset) == (
                expected[offset:offset + limit], len(expected))
        other_rows, other_total = _owned_page(world.other, search=world.tag, limit=1000, offset=0)
        assert (other_rows, other_total) == (_walk(world.other, world.tag), 1)

    assert {row["id"] for row in expected} == world.owned
    created = [(row["created_at"], row["id"]) for row in expected]
    assert created == sorted(created, reverse=True), "newest first, ties by group id"


def _walked_metrics(groups):
    """The counts the removed route computed with two more queries per group."""

    counts = dict.fromkeys(BillingAdminMetrics.model_fields, 0)
    for group in groups:
        status, credential_status = group["status"], group["credential_status"]
        counts["groups_total"] += 1
        counts[f"groups_{status}"] += 1
        counts[f"credentials_{credential_status}"] += 1
        counts["groups_with_webhook_secret"] += credential_status == "active" and bool(group["has_webhook_secret"])
        counts["webhook_secret_missing_active_groups"] += (
            status == "active" and credential_status == "active" and bool(group["webhooks_enabled"])
            and not group["has_webhook_secret"])
        counts["catalog_sync_issue_groups"] += status != "archived" and group["catalog_sync_status"] in ("drift", "error")
        counts["projects_mapped"] += len(db_billing.list_billing_group_projects(billing_group_id=group["id"]))
        for item in db_billing.list_catalog_for_group(billing_group_id=group["id"], include_archived=True):
            counts[f"catalog_{item['provisioning_status']}"] += 1
            if item["provisioning_status"] != "archived":
                counts["subscription_plans" if item["item_type"] == "subscription_plan" else "credit_packages"] += 1
    return counts


def test_admin_metrics_count_what_the_list_shows(world):
    with _real_db():
        expected = _walked_metrics(_walk(world.scope, world.tag))
        metrics = db_billing.billing_metrics(owner_id=world.scope.user_id, project_ids=world.scope.project_ids)
        other = db_billing.billing_metrics(owner_id=world.other.user_id, project_ids=world.other.project_ids)
        expected_other = _walked_metrics(_walk(world.other, world.tag))

    assert metrics == expected
    assert other == expected_other
    assert metrics["catalog_sync_issue_groups"] == 4  # drift, error, error, drift; the archived one is retired


def test_root_metrics_match_the_procedure_and_count_sync_issues(world):
    with _real_db():
        procedure = db_billing.get_billing_admin_metrics()
        metrics = db_billing.billing_metrics()
        rows, offset = [], 0
        while True:
            page, total = db_billing.list_billing_groups(search=None, limit=1000, offset=offset)
            rows.extend(page)
            offset += 1000
            if offset >= total:
                break

    sync = metrics.pop("catalog_sync_issue_groups")
    assert metrics == {name: int(value or 0) for name, value in procedure.items()}
    assert sync == sum(row["status"] != "archived" and row["catalog_sync_status"] in ("drift", "error") for row in rows)
