"""Any authenticated user may read a project's catalogs, so they carry only public fields.

``sp_global_get_project_cataloged_roles`` and ``sp_get_project_cataloged_permission_groups``
also return internal ids and who added each entry; the database layer drops them.
"""

from __future__ import annotations

from datetime import datetime
from unittest.mock import patch

from src.Util.db import db_global_roles, db_permission_assignments
from tests.support import make_db_connection_mock, make_db_cursor_mock


ADDED_AT = datetime(2026, 1, 2, 3, 4, 5)
INTERNAL = {"id", "added_by", "added_by_username"}


def _read(module, function, row):
    connection = make_db_connection_mock(make_db_cursor_mock(fetchall=[row]))
    with patch.object(module, "get_connection", return_value=connection):
        return getattr(module, function)("prj-A")


def test_role_catalog_returns_only_public_fields():
    row = {
        "id": "role-1", "role_hash": "rh-1", "role_name": "editor", "role_display_name": "Editor",
        "role_description": "Edits content", "role_priority": 10, "is_system_role": 0,
        "catalog_purpose": "default", "notes": "suggested", "added_at": ADDED_AT,
        "added_by": "u-admin", "added_by_username": "admin",
    }

    rows = _read(db_global_roles, "get_project_cataloged_roles", row)

    assert rows == [{field: row[field] for field in db_global_roles.CATALOGED_ROLE_FIELDS}]
    assert not INTERNAL & rows[0].keys()


def test_permission_group_catalog_returns_only_public_fields():
    row = {
        "id": "pg-1", "group_hash": "pgh-1", "group_name": "billing", "group_display_name": "Billing",
        "group_description": "Billing access", "group_category": "finance",
        "catalog_purpose": "default", "notes": "suggested", "added_at": ADDED_AT, "added_by": "u-admin",
    }

    rows = _read(db_permission_assignments, "get_project_cataloged_permission_groups", row)

    assert rows == [
        {field: row[field] for field in db_permission_assignments.CATALOGED_PERMISSION_GROUP_FIELDS}
    ]
    assert not INTERNAL & rows[0].keys()
