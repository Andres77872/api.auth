"""scoped_group_page: one SQL page of the groups a caller may administer.

The group lists (`GET /admin/user-groups`, `GET /admin/project-groups` and the user groups granted
a project group) all read this query. Its contract: every search word must match the group's
name, its description or its project's name, with LIKE wildcards taken literally; default groups
can be left out or listed alone; `name` sorts in display order; every order ends with the group
id so pages never overlap; and the count uses the page's own predicate and parameters.
"""

import re
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.Util import admin_group_scope as group_scope
from src.Util.admin_group_scope import scoped_group_page
from src.Util.admin_scope import ADMIN_USER_TYPE, ROOT_USER_TYPE, AdminScope
from tests.support import make_db_connection_mock, make_db_cursor_mock

pytestmark = pytest.mark.unit

ROOT = AdminScope("root-id", ROOT_USER_TYPE)
ADMIN = AdminScope("admin-id", ADMIN_USER_TYPE, frozenset({"proj-b", "proj-a"}))
SEARCH_PREDICATE = "(g.group_name LIKE %s OR g.group_description LIKE %s OR p.project_name LIKE %s)"


def _page(kind, scope, *args, rows=(), total=0, **kwargs):
    """Run one page query and return (result, count SQL, count params, page SQL, page params)."""
    cursor = make_db_cursor_mock(fetchone=(total,), fetchall=list(rows))
    with patch.object(group_scope, "get_connection", return_value=make_db_connection_mock(cursor)):
        result = scoped_group_page(kind, scope, *args, **kwargs)
    (count_sql, count_params), (page_sql, page_params) = (
        call.args for call in cursor.execute.call_args_list
    )
    return result, count_sql, count_params, page_sql, page_params


def _order(page_sql):
    return page_sql.split(" ORDER BY ", 1)[1]


def test_every_search_word_must_match_the_name_description_or_project_name():
    _, count_sql, count_params, page_sql, page_params = _page(
        "user", ROOT, 10, 20, "group_name", "asc", "Shop · admin",
    )

    assert re.search(r"LEFT JOIN projects p ON p.id = COALESCE\(\s*g.scope_project_id", count_sql)
    assert count_sql.count(SEARCH_PREDICATE) == 2
    assert count_params == ["%shop%"] * 3 + ["%admin%"] * 3
    # Root sees every project named, so the join is not restricted.
    assert "p.id IN" not in count_sql
    assert "g.is_active = 1" in count_sql


def test_the_count_and_the_page_share_one_source_and_its_parameters():
    _, count_sql, count_params, page_sql, page_params = _page(
        "project", ADMIN, 10, 20, "name", "desc", "shop", default_groups="exclude",
    )

    source = count_sql.removeprefix("SELECT COUNT(*) ")
    assert count_sql.startswith("SELECT COUNT(*) FROM project_groups g ")
    assert f" {source} ORDER BY " in page_sql
    assert page_params == [*count_params, 10, 20]
    assert page_sql.count("%s") == len(page_params)


def test_admin_parameters_follow_their_placeholders():
    _, count_sql, count_params, _, _ = _page(
        "user", ADMIN, 5, 0, "group_name", "desc", "x", granted_project_group_id="pg-9",
    )

    join, where = count_sql.split(" WHERE ", 1)
    # Projects are named only inside the caller's scope: the join comes first in the SQL.
    assert join.endswith("AND p.id IN (%s,%s)")
    assert "f.project_id NOT IN (%s,%s)" in where
    assert "link.project_group_id = %s AND link.is_active = 1" in where
    assert count_params == ["proj-a", "proj-b", "proj-a", "proj-b", "pg-9", "%x%", "%x%", "%x%"]
    assert count_sql.count("%s") == len(count_params)


@pytest.mark.parametrize("kind, marker", [
    ("user", "CONCAT('admin_', p.id)"),
    ("project", "CONCAT('default_', p.id)"),
])
def test_default_groups_can_be_left_out_or_listed_alone(kind, marker):
    def where(default_groups):
        _, count_sql, _, _, _ = _page(kind, ROOT, 50, 0, "group_name", "asc", None,
                                      default_groups=default_groups)
        return count_sql.split(" WHERE ", 1)[1]

    included, excluded, only = where("include"), where("exclude"), where("only")

    assert "p.id IS NOT NULL" not in included
    assert " AND NOT (p.id IS NOT NULL AND " in excluded and marker in excluded
    assert " AND (p.id IS NOT NULL AND " in only and marker in only
    assert " AND NOT (" not in only


def test_name_sort_lists_default_user_groups_under_their_project_in_role_order():
    _, _, _, page_sql, _ = _page("user", ROOT, 50, 0, "name", "desc", None)

    order = _order(page_sql)
    assert order.startswith("CASE WHEN (p.id IS NOT NULL AND ")
    assert "THEN p.project_name ELSE g.group_name END DESC" in order
    assert "WHEN g.group_name = CONCAT('admin_', p.id) THEN 1" in order
    assert "WHEN g.group_name = CONCAT('readonly_', p.id) THEN 3" in order
    assert order.endswith("g.group_name DESC, g.id DESC LIMIT %s OFFSET %s")


def test_name_sort_of_project_groups_has_no_role_rank():
    _, _, _, page_sql, _ = _page("project", ROOT, 50, 0, "NAME", "asc", None)

    order = _order(page_sql)
    assert "THEN p.project_name ELSE g.group_name END ASC" in order
    assert "THEN 1" not in order
    # A bare number in ORDER BY would be read as a column position.
    assert re.search(r"(^|,)\s*\d+\s+(ASC|DESC)", order) is None
    assert order.endswith("g.group_name ASC, g.id ASC LIMIT %s OFFSET %s")


@pytest.mark.parametrize("sort_by, column", [
    ("created_at", "g.created_at"),
    ("Updated_At", "g.updated_at"),
    ("group_name", "g.group_name"),
    ("password_hash; DROP TABLE users", "g.group_name"),
    (None, "g.group_name"),
])
def test_column_sorts_end_with_the_group_id(sort_by, column):
    _, _, _, page_sql, _ = _page("user", ROOT, 50, 0, sort_by, "DESC", None)

    assert _order(page_sql) == f"{column} DESC, g.id DESC LIMIT %s OFFSET %s"


def test_rows_become_groups_and_the_total_is_the_count():
    created = datetime(2026, 12, 1, tzinfo=timezone.utc)
    (groups, total), *_ = _page(
        "user", ROOT, 1, 0, "name", "asc", None,
        rows=[("ug-1", "GH-1", "team", "Support team", created, None)], total=7,
    )

    assert total == 7
    assert [(group.id, group.group_hash, group.group_name, group.group_description)
            for group in groups] == [("ug-1", "GH-1", "team", "Support team")]
    assert groups[0].created_at == created


@pytest.mark.parametrize("kind, kwargs", [
    ("user", {"default_groups": "all"}),
    ("project", {"granted_project_group_id": "pg-1"}),
])
def test_invalid_filters_are_refused_before_querying(kind, kwargs):
    connect = MagicMock()
    with patch.object(group_scope, "get_connection", connect), pytest.raises(ValueError):
        scoped_group_page(kind, ROOT, 50, 0, "name", "asc", None, **kwargs)

    connect.assert_not_called()


def test_an_admin_without_projects_gets_an_empty_page_without_querying():
    connect = MagicMock()
    with patch.object(group_scope, "get_connection", connect):
        page = scoped_group_page("user", AdminScope("a", ADMIN_USER_TYPE), 50, 0, "name", "asc", "shop")

    assert page == ([], 0)
    connect.assert_not_called()
