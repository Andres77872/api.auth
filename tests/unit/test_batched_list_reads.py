"""List reads that cost one query per row now cost a fixed number of queries (AA-27, phase 2).

These pin what needs no MySQL: which statements run, their parameters, the paging shortcut and
that a failure raises. The real-database tests compare the rows with the procedures they
replace: tests/integration/test_billing_owned_groups_real_db.py,
tests/integration/test_oauth_binding_reads_real_db.py and
tests/integration/test_email_template_list_real_db.py.
"""

from __future__ import annotations

import pymysql
import pytest

from src.Util.db import db_billing, db_email_templates, db_oauth_connections
from src.Util.email import templates
from src.Util.error_handler import DatabaseError


class ScriptedCursor:
    """Answers each ``execute`` with the next scripted ``(columns, rows)``; records the statements."""

    def __init__(self, results):
        self.results = list(results)
        self.executed: list[tuple[str, list]] = []
        self.description = None
        self._rows: list = []

    def execute(self, sql, params=None):
        self.executed.append((" ".join(sql.split()), list(params or [])))
        columns, rows = self.results.pop(0)
        self.description = [(name,) for name in columns]
        self._rows = list(rows)
        return len(self._rows)

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)

    def callproc(self, *_args):
        raise AssertionError("these reads run plain statements, not procedures")

    def nextset(self):
        return None


class ScriptedConnection:
    def __init__(self, cursor):
        self._cursor = cursor

    def cursor(self):
        return self._cursor

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


@pytest.fixture
def scripted(monkeypatch):
    def install(module, *results):
        cursor = ScriptedCursor(results)
        monkeypatch.setattr(module, "get_connection", lambda: ScriptedConnection(cursor))
        return cursor

    return install


@pytest.fixture
def database_down(monkeypatch):
    def install(module):
        def refuse():
            raise pymysql.err.OperationalError(2003, "Can't connect to MySQL server")

        monkeypatch.setattr(module, "get_connection", refuse)

    return install


# ── billing ──────────────────────────────────────────────────────────────────

def test_owned_groups_need_every_active_project_assigned_or_no_project_and_the_creator():
    sql, params = db_billing._owned_groups_predicate("u-1", ["p2", "p1", "p1"])

    assert params == [("p1", "p2"), "u-1"]
    assert sql.count("bgp.project_id NOT IN %s") == 1
    assert sql.count("bg.owner_id = %s") == 1
    assert sql.count("bgp.status = 'active'") == 3


def test_an_admin_without_projects_owns_only_the_empty_groups_it_created():
    sql, params = db_billing._owned_groups_predicate("u-1", [])

    assert params == ["u-1"]
    # "Has an active project and none outside the (empty) set" can never hold.
    assert "NOT IN" not in sql
    assert sql.startswith("((EXISTS (") and "AND NOT EXISTS (" in sql


@pytest.mark.parametrize("search", [None, "", " ", "   "])
def test_an_empty_or_blank_search_lists_every_group_like_the_procedure(search):
    assert db_billing._group_search_predicate(search) == ("TRUE", [])


@pytest.mark.parametrize("search", ["al", " al ", "\t", "%", "_"])
def test_a_search_matches_name_or_hash_as_a_substring(search):
    sql, params = db_billing._group_search_predicate(search)

    assert sql == "(bg.name LIKE %s OR bg.billing_group_hash LIKE %s)"
    assert params == [f"%{search}%", f"%{search}%"]


def test_owned_group_page_counts_then_reads_one_page(scripted):
    cursor = scripted(
        db_billing,
        (["COUNT(*)"], [(3,)]),
        (["id", "billing_group_hash", "has_secret_key"], [("g2", "H2", 0), ("g1", "H1", 1)]),
    )

    rows, total = db_billing.list_owned_billing_groups(
        owner_id="u-1", project_ids={"p1"}, search="shop", limit=2, offset=1,
    )

    assert total == 3
    assert rows == [{"id": "g2", "billing_group_hash": "H2", "has_secret_key": 0},
                    {"id": "g1", "billing_group_hash": "H1", "has_secret_key": 1}]
    (count_sql, count_params), (page_sql, page_params) = cursor.executed
    assert count_sql.startswith("SELECT COUNT(*) FROM billing_groups bg WHERE (bg.name LIKE %s")
    assert count_params == ["%shop%", "%shop%", ("p1",), "u-1"]
    assert page_sql.endswith("ORDER BY bg.created_at DESC, bg.id DESC LIMIT %s OFFSET %s")
    assert page_params == [*count_params, 2, 1]


def test_owned_group_page_past_the_end_skips_the_page_query(scripted):
    cursor = scripted(db_billing, (["COUNT(*)"], [(2,)]))

    assert db_billing.list_owned_billing_groups(
        owner_id="u-1", project_ids=(), search=None, limit=50, offset=2,
    ) == ([], 2)
    assert len(cursor.executed) == 1


def test_metrics_are_one_query_over_every_group_for_root(scripted):
    columns = ["groups_total", "groups_active", "catalog_sync_issue_groups", "subscription_plans", "projects_mapped"]
    cursor = scripted(db_billing, (columns, [(4, 3, 1, None, 0)]))

    metrics = db_billing.billing_metrics()

    assert metrics == {"groups_total": 4, "groups_active": 3, "catalog_sync_issue_groups": 1,
                       "subscription_plans": 0, "projects_mapped": 0}
    (sql, params), = cursor.executed
    assert params == [] and "WHERE TRUE" in sql
    assert db_billing.CATALOG_SYNC_ISSUE_SQL in sql


def test_admin_metrics_use_the_list_rule(scripted):
    cursor = scripted(db_billing, (["groups_total"], [(2,)]))

    assert db_billing.billing_metrics(owner_id="u-1", project_ids=["p1"]) == {"groups_total": 2}
    (sql, params), = cursor.executed
    rule, rule_params = db_billing._owned_groups_predicate("u-1", ["p1"])
    assert rule in sql and params == rule_params


@pytest.mark.parametrize("read", [
    lambda: db_billing.list_owned_billing_groups(owner_id="u-1", project_ids=(), search=None, limit=5, offset=0),
    lambda: db_billing.billing_metrics(),
    lambda: db_billing.billing_metrics(owner_id="u-1", project_ids=["p1"]),
])
def test_billing_list_reads_raise_on_a_database_failure(database_down, read):
    database_down(db_billing)
    with pytest.raises(DatabaseError):
        read()


# ── OAuth ────────────────────────────────────────────────────────────────────

def test_binding_urls_of_many_bindings_are_one_query_grouped_by_binding(scripted):
    columns = ["id", "binding_id", "kind", "url", "created_at"]
    cursor = scripted(db_oauth_connections, (columns, [
        ("u1", "b1", "redirect_uri", "https://a.example/cb", None),
        ("u2", "b1", "return_origin", "https://a.example", None),
        ("u3", "b3", "redirect_uri", "https://c.example/cb", None),
    ]))

    grouped = db_oauth_connections.list_binding_urls_for_bindings(binding_ids=["b3", "b1", "b2", "b1"])

    assert [row["id"] for row in grouped["b1"]] == ["u1", "u2"]
    assert grouped["b2"] == [] and [row["id"] for row in grouped["b3"]] == ["u3"]
    (sql, params), = cursor.executed
    assert params == [("b1", "b2", "b3")]
    assert sql.endswith("WHERE binding_id IN %s ORDER BY binding_id, kind, created_at, id")


def test_no_bindings_need_no_url_query(scripted):
    cursor = scripted(db_oauth_connections)

    assert db_oauth_connections.list_binding_urls_for_bindings(binding_ids=[]) == {}
    assert cursor.executed == []


@pytest.mark.parametrize("read, where, order", [
    (lambda: db_oauth_connections.list_bindings_for_project(project_hash="PH-1"),
     "WHERE p.project_hash = %s", "ORDER BY b.connection_key"),
    (lambda: db_oauth_connections.list_bindings_for_connection(connection_id="oac-1"),
     "WHERE b.connection_id = %s", "ORDER BY p.project_name, b.id"),
])
def test_binding_lists_are_one_query_of_fully_resolved_rows(scripted, read, where, order):
    cursor = scripted(db_oauth_connections, (["binding_id", "redirect_uris"], [("b1", '["https://a.example/cb"]')]))

    rows = read()

    assert [row["binding_id"] for row in rows] == ["b1"]
    (sql, params), = cursor.executed
    assert sql.endswith(f"{where} {order}") and len(params) == 1
    assert "LEFT JOIN user_groups ug ON ug.id = b.default_user_group_id" in sql


def test_admin_connection_list_filters_visibility_before_paging(scripted):
    cursor = scripted(
        db_oauth_connections,
        (["COUNT(*)"], [(3,)]),
        (["id", "connection_hash"], [("oac-1", "H1")]),
    )

    rows, total = db_oauth_connections.list_connections(
        provider_type=" ", status="active", search="al", limit=1, offset=2, owner_project_ids={"p2", "p1"},
    )

    assert (rows, total) == ([{"id": "oac-1", "connection_hash": "H1"}], 3)
    (count_sql, count_params), (page_sql, page_params) = cursor.executed
    assert count_sql == ("SELECT COUNT(*) FROM oauth_connections oc WHERE (oc.owner_project_id IS NULL"
                         " OR oc.owner_project_id IN %s) AND oc.status = %s AND oc.display_name LIKE %s")
    assert count_params == [("p1", "p2"), "active", "%al%"]
    assert page_sql.endswith("ORDER BY oc.display_name, oc.created_at, oc.id LIMIT %s OFFSET %s")
    assert page_params == [*count_params, 1, 2]


def test_an_admin_without_projects_sees_shared_connections_only(scripted):
    cursor = scripted(db_oauth_connections, (["COUNT(*)"], [(0,)]))

    assert db_oauth_connections.list_connections(owner_project_ids=frozenset()) == ([], 0)
    (sql, params), = cursor.executed
    assert sql.endswith("WHERE oc.owner_project_id IS NULL") and params == []


@pytest.mark.parametrize("read", [
    lambda: db_oauth_connections.list_bindings_for_project(project_hash="PH-1"),
    lambda: db_oauth_connections.list_binding_urls_for_bindings(binding_ids=["b1"]),
    lambda: db_oauth_connections.list_connections(owner_project_ids={"p1"}),
])
def test_oauth_list_reads_raise_on_a_database_failure(database_down, read):
    database_down(db_oauth_connections)
    with pytest.raises(DatabaseError):
        read()


# ── email templates ──────────────────────────────────────────────────────────

def test_every_active_template_is_one_query_with_decoded_variables(scripted):
    cursor = scripted(db_email_templates, (
        ["template_code", "allowed_variables", "required_variables", "html_template"],
        [("ops_notice", '["notice"]', '["notice"]', "<p>$notice</p>")],
    ))

    rows = db_email_templates.list_active_templates_with_bodies()

    assert rows == [{"template_code": "ops_notice", "allowed_variables": ["notice"],
                     "required_variables": ["notice"], "html_template": "<p>$notice</p>"}]
    (sql, _), = cursor.executed
    assert sql.endswith("ORDER BY c.template_code ASC")


@pytest.mark.parametrize("read", [
    db_email_templates.list_active_templates_with_bodies,
    db_email_templates.list_active_templates,
])
def test_template_list_reads_raise_instead_of_returning_no_templates(database_down, read):
    database_down(db_email_templates)
    with pytest.raises(DatabaseError):
        read()


def test_template_controls_are_keyed_by_normalized_code(monkeypatch):
    monkeypatch.setattr(db_email_templates, "list_active_templates_with_bodies", lambda: [
        {"template_code": " Ops_Notice "}, {"template_code": "password_reset"},
    ])

    assert set(templates.load_template_controls()) == {"ops_notice", "password_reset"}


def test_unreadable_template_controls_are_a_lookup_error(database_down):
    database_down(db_email_templates)
    with pytest.raises(templates.EmailTemplateLookupError):
        templates.load_template_controls()
