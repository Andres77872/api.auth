"""db_group_projects: the project each group belongs to, in one query per response.

Default group names carry the internal project id (`admin_<project id>`), so responses also
name the group's project by hash and name. These tests pin the lookup's contract: one
deduplicated query, never the internal id in the result, projects the caller may not see left
out, and a failed lookup that leaves groups unnamed instead of failing the request.
"""

from unittest.mock import patch

import pytest
from pymysql.cursors import DictCursor

from src.Util.admin_scope import AdminScope
from src.Util.db import db_group_projects as group_projects
from src.Util.db.db_user_directory import directory_page
from tests.support import make_db_connection_mock, make_db_cursor_mock

pytestmark = pytest.mark.unit


def _row(group_id, project_id, name, **flags):
    return {
        "group_id": group_id, "project_id": project_id, "project_hash": f"PH-{name.upper()}",
        "project_name": name, "project_description": f"{name} description", **flags,
    }


SHOP = {"project_hash": "PH-SHOP", "project_name": "Shop", "project_description": "Shop description"}


def test_user_groups_get_their_project_and_default_role_from_one_query():
    cursor = make_db_cursor_mock(fetchall=[
        _row("ug-1", "proj-a", "Shop", default_role="admin"),
        _row("ug-2", "proj-b", "Blog", default_role=None),
    ])

    found = group_projects.read_user_group_projects(cursor, ["ug-1", "ug-2", "ug-1"])

    cursor.execute.assert_called_once()
    sql, params = cursor.execute.call_args.args
    assert "FROM user_groups g" in sql
    assert params == (("ug-1", "ug-2"),)
    assert found["ug-1"] == {"scope_project": SHOP, "default_role": "admin"}
    assert found["ug-2"]["scope_project"]["project_name"] == "Blog"
    assert found["ug-2"]["default_role"] is None
    assert "proj-a" not in repr(found)  # never the internal project id


def test_project_groups_say_whether_they_are_the_project_default():
    cursor = make_db_cursor_mock(fetchall=[
        _row("pg-1", "proj-a", "Shop", is_project_default=1),
        _row("pg-2", "proj-a", "Shop", is_project_default=0),
    ])

    found = group_projects.read_project_group_projects(cursor, ["pg-1", "pg-2"])

    assert "FROM project_groups g" in cursor.execute.call_args.args[0]
    assert found["pg-1"] == {"scope_project": SHOP, "is_project_default": True}
    assert found["pg-2"]["is_project_default"] is False


def test_projects_the_caller_does_not_administer_are_left_out():
    cursor = make_db_cursor_mock(fetchall=[
        _row("ug-1", "proj-a", "Shop", default_role="admin"),
        _row("ug-2", "proj-b", "Blog", default_role=None),
    ])
    admin = AdminScope("u-admin", "admin", frozenset({"proj-a"}))

    found = group_projects.read_user_group_projects(
        cursor, ["ug-1", "ug-2"], group_projects.scope_visibility(admin)
    )

    assert list(found) == ["ug-1"]


def test_root_sees_every_project():
    assert group_projects.scope_visibility(AdminScope("u-root", "root")) is None


def test_no_groups_means_no_query():
    cursor = make_db_cursor_mock()

    assert group_projects.read_user_group_projects(cursor, []) == {}
    assert group_projects.read_project_group_projects(cursor, [None, ""]) == {}
    cursor.execute.assert_not_called()


def test_default_groups_are_matched_by_name_in_sql_like_the_admin_grant():
    # sp_get_admin_assigned_projects grants admin scope through `ug.group_name = CONCAT('admin_', p.id)`;
    # comparing in MySQL keeps the same collation. Unbound default groups fall back to that name.
    user_sql = group_projects._USER_GROUP_PROJECTS
    assert "g.group_name = CONCAT('admin_', p.id)" in user_sql
    assert "COALESCE(" in user_sql and "g.scope_project_id" in user_sql
    assert "g.group_name = CONCAT('default_', p.id)" in group_projects._PROJECT_GROUP_PROJECTS


def test_the_lookup_reads_through_a_dict_cursor_on_the_shared_connection():
    cursor = make_db_cursor_mock(fetchall=[_row("ug-1", "proj-a", "Shop", default_role="admin")])
    connection = make_db_connection_mock(cursor)

    with patch("src.Util.db_config.get_connection", return_value=connection):
        found = group_projects.user_group_projects(["ug-1"])

    connection.cursor.assert_called_once_with(DictCursor)
    assert found["ug-1"]["default_role"] == "admin"


def test_a_failed_lookup_leaves_groups_unnamed(caplog):
    with patch("src.Util.db_config.get_connection", side_effect=RuntimeError("database unavailable")):
        assert group_projects.user_group_projects(["ug-1"]) == {}
        assert group_projects.project_group_projects(["pg-1"]) == {}

    assert "Group project lookup failed" in caplog.text


def test_user_directory_groups_carry_their_project():
    cursor = make_db_cursor_mock(fetchone={"total": 1})
    cursor.fetchall.side_effect = [
        [{"id": "u-1", "user_hash": "USR-1", "username": "ana", "email": None, "user_type": "consumer",
          "created_at": None, "last_login": None, "is_active": 1}],
        [{"user_id": "u-1", "group_id": "ug-1", "group_hash": "GH-1", "group_name": "admin_proj-a",
          "group_description": "Project administrators", "assigned_at": None}],
        [_row("ug-1", "proj-a", "Shop", default_role="admin")],
    ]
    connection = make_db_connection_mock(cursor)

    with patch("src.Util.db.db_user_directory.get_connection", return_value=connection):
        rows, total = directory_page(AdminScope("u-root", "root"), limit=10, groups=True)

    assert total == 1
    group = rows[0]["groups"][0]
    assert group["scope_project"] == SHOP
    assert group["default_role"] == "admin"
    assert "group_id" not in group and "user_id" not in group


def test_user_directory_lists_groups_unnamed_when_the_lookup_fails():
    cursor = make_db_cursor_mock(fetchone={"total": 1})
    cursor.fetchall.side_effect = [
        [{"id": "u-1", "user_hash": "USR-1", "username": "ana", "email": None, "user_type": "consumer",
          "created_at": None, "last_login": None, "is_active": 1}],
        [{"user_id": "u-1", "group_id": "ug-1", "group_hash": "GH-1", "group_name": "team",
          "group_description": None, "assigned_at": None}],
    ]
    def execute(sql, params=None):
        if "COALESCE(" in sql:
            raise RuntimeError("Unknown column 'g.scope_project_id'")

    cursor.execute.side_effect = execute
    connection = make_db_connection_mock(cursor)

    with patch("src.Util.db.db_user_directory.get_connection", return_value=connection):
        rows, _ = directory_page(AdminScope("u-root", "root"), limit=10, groups=True)

    assert rows[0]["groups"] == [{
        "group_hash": "GH-1", "group_name": "team", "group_description": None, "assigned_at": None,
        "scope_project": None, "default_role": None,
    }]
