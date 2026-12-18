"""OAuth binding, allow-list and admin connection lists in one query each, against real MySQL.

The binding lists used to read ids with a procedure and then `sp_oauth_binding_select` once
per id; the allow-list was one `sp_oauth_binding_urls` call per binding; an admin user's
connection list read every connection and checked each owner project. These compare the
single queries with those procedures.

Needs the disposable MySQL from ``docker-compose.test.yml``; skipped otherwise.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from types import SimpleNamespace

import pytest

from src.Util.db import db_oauth_connections
from tests.integration.test_oauth_real_db import _bind, _connection, _real_db, cleanup  # noqa: F401  (fixture)


pytestmark = pytest.mark.real_db

KIND_ORDER = {"redirect_uri": 0, "return_origin": 1, "return_to": 2}


@pytest.fixture
def bound(real_factory, cleanup):
    """Two projects sharing a name, a third project, shared and owned connections, bindings and URLs."""

    tag = secrets.token_hex(4)
    same_a = real_factory.create_project(project_name=f"Same {tag}")
    same_b = real_factory.create_project(project_name=f"Same {tag}")
    other = real_factory.create_project(project_name=f"Other {tag}")
    with _real_db():
        shared, _ = _connection(cleanup, display_name=f"{tag} alpha")
        owned, _ = _connection(cleanup, display_name=f"{tag} Alpha", owner_project_id=same_a["id"])
        foreign, _ = _connection(cleanup, display_name=f"{tag} foreign", owner_project_id=other["id"],
                                 provider_type="github", namespace="github")
        bindings = {
            "a_shared": _bind(same_a["id"], shared, group_id=None, mode="disabled")["binding_id"],
            "b_shared": _bind(same_b["id"], shared, group_id=None, mode="disabled")["binding_id"],
            "other_shared": _bind(other["id"], shared, group_id=None, mode="disabled")["binding_id"],
            "a_owned": _bind(same_a["id"], owned, group_id=None, mode="disabled", key="acme")["binding_id"],
            "other_foreign": _bind(other["id"], foreign, group_id=None, mode="disabled", key="gh")["binding_id"],
        }
        for binding_id, urls in (
            (bindings["a_shared"], [("return_origin", "https://a.example"), ("redirect_uri", "https://a.example/cb"),
                                    ("redirect_uri", "https://a.example/cb2"), ("return_to", "https://a.example/x")]),
            (bindings["b_shared"], [("redirect_uri", "https://b.example/cb")]),
        ):
            for kind, url in urls:
                db_oauth_connections.add_binding_url(
                    id=f"pau-{secrets.token_hex(12)}", binding_id=binding_id, kind=kind, url=url,
                    url_hash=hashlib.sha256(url.encode()).digest(), created_by=None,
                )
    return SimpleNamespace(tag=tag, projects=[same_a, same_b, other], connections=[shared, owned, foreign],
                           bindings=bindings, same_a=same_a, other=other)


def _procedure_ids(procedure, argument):
    return [row["binding_id"] for row in db_oauth_connections._callproc_all(procedure, [argument], context="test")]


def _comparable(rows):
    """``rows`` with their URL arrays sorted.

    `JSON_ARRAYAGG` has no defined order, in the procedure as in the batch query: the array
    follows whichever index MySQL reads, so on a fresh table the two can differ. Callers
    only test membership, so the order carries no meaning.
    """

    def _sorted(value):
        if value is None:
            return None
        return sorted(json.loads(value) if isinstance(value, (str, bytes)) else value)

    return [
        {**row, "redirect_uris": _sorted(row.get("redirect_uris")),
         "return_origins": _sorted(row.get("return_origins"))}
        for row in rows
    ]


def test_project_bindings_are_the_rows_the_procedures_resolve_one_by_one(bound):
    with _real_db():
        for project in bound.projects:
            ids = _procedure_ids("sp_oauth_binding_list_for_project", project["project_hash"])
            expected = [db_oauth_connections.get_binding_by_id(binding_id=binding_id) for binding_id in ids]
            rows = db_oauth_connections.list_bindings_for_project(project_hash=project["project_hash"])
            assert _comparable(rows) == _comparable(expected)
            assert expected, "every fixture project has a binding"


def test_connection_bindings_match_the_procedures_with_ties_broken_by_binding(bound):
    with _real_db():
        for connection_id in bound.connections:
            ids = _procedure_ids("sp_oauth_binding_list_for_connection", connection_id)
            resolved = [db_oauth_connections.get_binding_by_id(binding_id=binding_id) for binding_id in ids]
            rows = db_oauth_connections.list_bindings_for_connection(connection_id=connection_id)
            assert _comparable(sorted(rows, key=lambda row: row["binding_id"])) == _comparable(
                sorted(resolved, key=lambda row: row["binding_id"]))
            assert [row["project_name"] for row in rows] == [row["project_name"] for row in resolved]
            assert rows == sorted(rows, key=lambda row: (row["project_name"], row["binding_id"]))
        # The shared connection's first two bindings belong to projects with the same name.
        assert len(db_oauth_connections.list_bindings_for_connection(connection_id=bound.connections[0])) == 3


def test_urls_of_many_bindings_match_one_call_per_binding(bound):
    ids = list(bound.bindings.values())
    with _real_db():
        grouped = db_oauth_connections.list_binding_urls_for_bindings(binding_ids=ids)
        for binding_id in ids:
            single = db_oauth_connections.list_binding_urls(binding_id=binding_id)
            rows = grouped[binding_id]
            assert sorted(rows, key=lambda row: row["id"]) == sorted(single, key=lambda row: row["id"])
            assert [(row["kind"], row["created_at"]) for row in rows] == [(row["kind"], row["created_at"]) for row in single]
            assert rows == sorted(rows, key=lambda row: (KIND_ORDER[row["kind"]], row["created_at"], row["id"]))
    assert len(grouped[bound.bindings["a_shared"]]) == 4 and grouped[bound.bindings["a_owned"]] == []


def test_admin_connection_list_is_the_procedure_list_without_other_projects_connections(bound):
    pages = ((50, 0), (1, 0), (1, 1), (2, 1), (5, 50))
    with _real_db():
        for owner_ids in (frozenset({bound.same_a["id"]}), frozenset(), frozenset({bound.same_a["id"], bound.other["id"]})):
            for search in (bound.tag, bound.tag.upper()):
                every, _ = db_oauth_connections.list_connections(search=search, limit=200, offset=0)
                visible = [row for row in every if not row["owner_project_id"] or row["owner_project_id"] in owner_ids]
                for limit, offset in pages:
                    assert db_oauth_connections.list_connections(
                        search=search, limit=limit, offset=offset, owner_project_ids=owner_ids,
                    ) == (visible[offset:offset + limit], len(visible)), (sorted(owner_ids), search, limit, offset)
                assert len(every) == 3
            filtered, total = db_oauth_connections.list_connections(
                provider_type="github", search=bound.tag, owner_project_ids=owner_ids)
            assert total == (1 if bound.other["id"] in owner_ids else 0) == len(filtered)
