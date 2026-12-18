"""project_page and groups_in_scope: the SQL behind `GET /projects` and project user groups.

`GET /projects` reads one page of the projects a caller can see from `project_page`. Its contract:
every search word must match the project's name, description or hash, with LIKE wildcards taken
literally; the visible projects are passed in (``None`` for root); every order ends with the project
id so pages never overlap; and the count uses the page's own predicate and parameters.
`groups_in_scope` answers `group_in_scope` for a whole list of groups with one footprint query.
"""

from datetime import datetime
from unittest.mock import patch

import pytest

from src.Util import admin_group_scope as group_scope
from src.Util.admin_group_scope import groups_in_scope
from src.Util.admin_scope import ADMIN_USER_TYPE, ROOT_USER_TYPE, AdminScope
from src.Util.db import db_projects
from src.Util.db.db_projects import project_page
from tests.support import make_db_connection_mock, make_db_cursor_mock

pytestmark = pytest.mark.unit

SEARCH_PREDICATE = "(p.project_name LIKE %s OR p.project_description LIKE %s OR p.project_hash LIKE %s)"
ROW = ("prj-1", "hash-1", "Shop", "Storefront", datetime(2026, 1, 2), None, "owner", 0, 1)


def _run(*args, rows=(ROW,), total=1, **kwargs):
    """Run project_page and return (result, executed (sql, params) pairs)."""
    cursor = make_db_cursor_mock(fetchone=(total,), fetchall=list(rows))
    with patch.object(db_projects, "get_connection", return_value=make_db_connection_mock(cursor)):
        result = project_page(*args, **kwargs)
    return result, [call.args for call in cursor.execute.call_args_list]


def test_every_search_word_must_match_the_name_description_or_hash():
    (projects, total), [(count_sql, count_params), (page_sql, page_params)] = _run(
        None, 25, 0, "name", "asc", "Shop 50%_off",
    )

    assert count_sql.count(SEARCH_PREDICATE) == 2
    assert count_params == ["%shop%"] * 3 + [r"%50\%\_off%"] * 3
    assert page_params == [*count_params, 25, 0]
    assert "p.is_active = 1 AND (p.archived = FALSE OR p.archived IS NULL)" in count_sql
    # Root sees every project.
    assert "p.id IN" not in count_sql
    assert total == 1
    assert [project.project_hash for project in projects] == ["hash-1"]
    assert projects[0].project_created == datetime(2026, 1, 2)


def test_the_count_and_the_page_share_one_predicate_and_its_parameters():
    _, [(count_sql, count_params), (page_sql, page_params)] = _run(
        ["prj-b", "prj-a", "prj-a"], 10, 20, "created_at", "DESC", "shop", total=30,
    )

    assert count_sql.startswith("SELECT COUNT(*) FROM projects p WHERE ")
    source = count_sql.removeprefix("SELECT COUNT(*) ")
    assert source in page_sql
    assert "p.id IN (%s,%s)" in source
    assert count_params == ["prj-a", "prj-b", "%shop%", "%shop%", "%shop%"]
    assert page_params == [*count_params, 10, 20]
    assert page_sql.endswith("ORDER BY p.project_created DESC, p.id DESC LIMIT %s OFFSET %s")


@pytest.mark.parametrize(
    "sort_by, sort_order, order",
    [
        ("name", "asc", "p.project_name ASC, p.id ASC"),
        ("name", "Desc", "p.project_name DESC, p.id DESC"),
        ("created_at", "anything", "p.project_created ASC, p.id ASC"),
    ],
)
def test_every_order_ends_with_the_project_id_in_the_same_direction(sort_by, sort_order, order):
    _, [_, (page_sql, _)] = _run(None, 10, 0, sort_by, sort_order, None)

    assert f"ORDER BY {order} LIMIT" in page_sql


def test_no_visible_projects_reads_nothing():
    (projects, total), executed = _run(frozenset(), 10, 0, "name", "asc", "shop")

    assert (projects, total, executed) == ([], 0, [])


def test_an_offset_past_the_matches_skips_the_page_query():
    (projects, total), executed = _run(None, 10, 40, "name", "asc", None, total=40)

    assert (projects, total) == ([], 40)
    assert len(executed) == 1


def test_a_blank_search_filters_nothing():
    _, [(count_sql, count_params), _] = _run(None, 10, 0, "name", "asc", "   ")

    assert "LIKE" not in count_sql
    assert count_params == []


def test_an_unknown_sort_field_is_a_programming_error():
    with pytest.raises(ValueError):
        project_page(None, 10, 0, "project_name", "asc", None)


# ── groups_in_scope ─────────────────────────────────────────────────────────────

ADMIN = AdminScope("admin-id", ADMIN_USER_TYPE, frozenset({"proj-a"}))
ROOT = AdminScope("root-id", ROOT_USER_TYPE)


def _in_scope(scope, group_ids, rows=()):
    cursor = make_db_cursor_mock(fetchall=list(rows))
    with patch.object(group_scope, "get_connection", return_value=make_db_connection_mock(cursor)):
        result = groups_in_scope(scope, "user", group_ids)
    return result, [call.args for call in cursor.execute.call_args_list]


def test_root_administers_every_group_without_a_query():
    assert _in_scope(ROOT, ["g2", 1, "g2"]) == (frozenset({"1", "g2"}), [])


def test_admins_get_only_groups_whose_whole_footprint_is_theirs_from_one_query():
    rows = [("g-own", "proj-a"), ("g-shared", "proj-a"), ("g-shared", "proj-b"), ("g-foreign", "proj-b")]

    result, [(sql, params)] = _in_scope(ADMIN, ["g-own", "g-shared", "g-foreign", "g-empty"], rows)

    # A group with no footprint (g-empty) is outside every admin's scope, as in group_in_scope.
    assert result == frozenset({"g-own"})
    assert "WHERE group_id IN (%s,%s,%s,%s)" in sql
    assert params == ["g-empty", "g-foreign", "g-own", "g-shared"]


def test_no_groups_reads_nothing():
    assert _in_scope(ADMIN, []) == (frozenset(), [])
