"""AA-21: the /permissions routes that read or change user groups use the scope of /admin/user-groups.

Root sees every user group and every cataloged project. An admin assigned to project A sees only
the user groups whose every administrative project is A, and only project A in the catalog reverse
lookup; it may not change an ``admin_*`` group. Consumers, those holding ``manage_roles`` included,
are refused before any lookup. No response carries an internal id.
"""

import json
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from tests.integration.admin_scope_support import (
    ADMIN, AUTH, CONSUMER_ADMIN, MEMBER_A, PROJECT_A, PROJECT_B, ROOT, USERS,
    directory, router_client, session_for,
)

pytestmark = pytest.mark.usefixtures("patched_db_error_logger")

PERMS = "src.routes.permission_assignments"
ASSIGNED_AT = datetime(2026, 12, 1, tzinfo=timezone.utc)
INTERNAL_KEYS = {"id", "assigned_by", "added_by", "removed_by", "role_id"}


def _group(key, name):
    """Internal ids differ from hashes, so a leaked id is recognizable in the body."""
    return SimpleNamespace(id=f"ug-id-{key}", group_hash=f"ugh-{key}", group_name=name,
                           group_description=f"{name} team")


UA = _group("A", "team-a")                    # project A only
UB = _group("B", "team-b")                    # project B only
UM = _group("mixed", "team-mixed")            # projects A and B
UE = _group("empty", "team-empty")            # no project: root's to administer
ADMINS_A = _group("admins-A", "admin_prj-A")  # makes the admins of project A
USER_GROUPS = (UA, UB, UM, UE, ADMINS_A)
FOOTPRINTS = {UA.id: {PROJECT_A.id}, UB.id: {PROJECT_B.id}, UM.id: {PROJECT_A.id, PROJECT_B.id},
              UE.id: set(), ADMINS_A.id: {PROJECT_A.id}}
SCOPE_PROJECTS = {UA.id: PROJECT_A, UB.id: PROJECT_B, ADMINS_A.id: PROJECT_A}

PERMISSION_GROUP = {"id": "pg-id-reporting", "group_hash": "pgh-reporting", "group_name": "reporting"}
GRANTER_ID = ROOT.id  # `assigned_by` / `added_by`: an internal user id
LEAK_MARKERS = {PERMISSION_GROUP["id"], GRANTER_ID, *(group.id for group in USER_GROUPS)}

WRITERS = ("assign_permission_group_to_user_group", "remove_permission_group_from_user_group")


def _user_group_row(group):
    """A row of sp_get_user_groups_with_permission_group."""
    return {"id": group.id, "group_hash": group.group_hash, "group_name": group.group_name,
            "group_description": group.group_description, "assigned_at": ASSIGNED_AT,
            "assigned_by": GRANTER_ID}


def _assigned_permission_group_row():
    """A row of sp_get_user_group_permission_groups."""
    return {"id": PERMISSION_GROUP["id"], "group_hash": PERMISSION_GROUP["group_hash"],
            "group_name": PERMISSION_GROUP["group_name"], "group_display_name": "Reporting",
            "group_description": "Read reports", "group_category": "reports",
            "assigned_at": ASSIGNED_AT, "assigned_by": GRANTER_ID}


def _catalog_row(project):
    """A row of sp_get_permission_group_cataloged_projects."""
    return {"id": project.id, "project_hash": project.project_hash, "project_name": project.project_name,
            "project_description": project.project_description, "catalog_purpose": "reports",
            "notes": "suggested", "added_at": ASSIGNED_AT, "added_by": GRANTER_ID}


def _scope_project(project):
    return {"project_hash": project.project_hash, "project_name": project.project_name,
            "project_description": project.project_description}


class Seams:
    """Database doubles for the route module, recording what the routes reached."""

    def __init__(self, caller):
        self.session = session_for(caller)
        self.writers = {name: MagicMock(return_value=True) for name in WRITERS}
        self.roles = MagicMock()
        self.roles.get_permission_group_by_hash.side_effect = {PERMISSION_GROUP["group_hash"]: PERMISSION_GROUP}.get
        self.roles.get_permission_group_permissions.return_value = [{"permission_name": "read_reports"}]
        self.group_lookup = MagicMock(side_effect={group.group_hash: group for group in USER_GROUPS}.get)
        self.reads = {
            "get_user_groups_with_permission_group":
                MagicMock(return_value=[_user_group_row(group) for group in USER_GROUPS]),
            "get_user_group_permission_groups": MagicMock(return_value=[_assigned_permission_group_row()]),
            "get_permission_group_cataloged_projects":
                MagicMock(return_value=[_catalog_row(PROJECT_A), _catalog_row(PROJECT_B)]),
        }
        self.visibility = []

    def user_group_projects(self, group_ids, visible=None):
        """The contract of db_group_projects.user_group_projects: hidden projects are left out."""
        self.visibility.append(visible)
        found = {}
        for group_id in group_ids:
            project = SCOPE_PROJECTS.get(group_id)
            if project is not None and (visible is None or visible(project.id)):
                found[group_id] = {"scope_project": _scope_project(project),
                                   "default_role": "admin" if group_id == ADMINS_A.id else None}
        return found

    def patches(self):
        return [
            (f"{PERMS}.validate_session", MagicMock(return_value=self.session)),
            (f"{PERMS}.get_user_by_hash", MagicMock(side_effect=lambda user_hash, *a, **k: USERS.get(user_hash))),
            (f"{PERMS}.get_user_group_by_hash", self.group_lookup),
            (f"{PERMS}.global_roles", self.roles),
            (f"{PERMS}.user_group_projects", self.user_group_projects),
            # The extended check would admit CONSUMER_ADMIN; these routes must not consult it.
            (f"{PERMS}.check_user_has_permission_extended", MagicMock(return_value=True)),
            ("src.Util.admin_group_scope.group_project_ids",
             MagicMock(side_effect=lambda kind, group_id: frozenset(FOOTPRINTS[group_id]))),
            *((f"{PERMS}.{name}", mock) for name, mock in {**self.writers, **self.reads}.items()),
        ]

    def written(self):
        return {name for name, writer in self.writers.items() if writer.called}


async def _call(caller, method, path, **kwargs):
    seams = Seams(caller)
    with directory(seams.session, extra=seams.patches()):
        async with router_client(PERMS) as client:
            response = await client.request(method, path, headers=AUTH, **kwargs)
    return response, seams


def _assert_no_internal_ids(body):
    def walk(value):
        if isinstance(value, dict):
            assert not INTERNAL_KEYS & value.keys(), value
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(body)
    text = json.dumps(body)
    assert not [marker for marker in LEAK_MARKERS if marker in text], text


USAGE = f"/permissions/permissions/groups/{PERMISSION_GROUP['group_hash']}/user-groups"
CATALOG = f"/permissions/permissions/groups/{PERMISSION_GROUP['group_hash']}/project-catalog"


def _assignments(group):
    return f"/permissions/admin/user-groups/{group.group_hash}/permission-groups"


def _writes(group):
    """(method, path, kwargs, writer) for the three user-group writes."""
    path = _assignments(group)
    return [
        ("POST", path, {"data": {"permission_group_hash": PERMISSION_GROUP["group_hash"]}},
         "assign_permission_group_to_user_group"),
        ("DELETE", f"{path}/{PERMISSION_GROUP['group_hash']}", {}, "remove_permission_group_from_user_group"),
        ("POST", f"{path}/bulk", {"data": {"permission_group_hashes": [PERMISSION_GROUP["group_hash"]]}},
         "assign_permission_group_to_user_group"),
    ]


WRITE_IDS = ["assign", "remove", "bulk"]


# ── GET /permissions/permissions/groups/{pg_hash}/user-groups ────────────────

async def test_admin_lists_only_the_user_groups_of_its_projects():
    response, seams = await _call(ADMIN, "GET", USAGE)

    assert response.status_code == 200, response.text
    body = response.json()
    assert [group["group_hash"] for group in body["user_groups"]] == [UA.group_hash, ADMINS_A.group_hash]
    assert body["count"] == 2
    first = dict(body["user_groups"][0])
    assert first.pop("assigned_at").startswith("2026-12-01")
    assert first == {
        "group_hash": UA.group_hash, "group_name": UA.group_name, "group_description": UA.group_description,
        "scope_project": _scope_project(PROJECT_A), "default_role": None,
    }
    assert body["user_groups"][1]["default_role"] == "admin"
    _assert_no_internal_ids(body)
    for foreign in (UB, UM, UE):
        assert foreign.group_hash not in response.text
    assert PROJECT_B.project_hash not in response.text and PROJECT_B.id not in response.text
    [visible] = seams.visibility
    assert visible(PROJECT_A.id) and not visible(PROJECT_B.id)


async def test_root_lists_every_user_group():
    response, seams = await _call(ROOT, "GET", USAGE)

    assert response.status_code == 200, response.text
    body = response.json()
    assert [group["group_hash"] for group in body["user_groups"]] == [group.group_hash for group in USER_GROUPS]
    assert body["count"] == len(USER_GROUPS)
    by_hash = {group["group_hash"]: group for group in body["user_groups"]}
    assert by_hash[UB.group_hash]["scope_project"] == _scope_project(PROJECT_B)
    assert by_hash[UM.group_hash]["scope_project"] is None
    _assert_no_internal_ids(body)
    assert seams.visibility == [None]


async def test_admin_without_projects_sees_no_user_group():
    seams = Seams(ADMIN)
    extra = [*seams.patches(), ("src.Util.db.get_admin_assigned_projects", MagicMock(return_value=[]))]
    with directory(seams.session, extra=extra):
        async with router_client(PERMS) as client:
            response = await client.get(USAGE, headers=AUTH)

    assert response.status_code == 200, response.text
    assert response.json()["user_groups"] == [] and response.json()["count"] == 0


@pytest.mark.parametrize("caller", [ADMIN, ROOT], ids=["admin", "root"])
async def test_unknown_permission_group_is_404(caller):
    response, seams = await _call(caller, "GET", "/permissions/permissions/groups/pgh-missing/user-groups")

    assert response.status_code == 404, response.text
    assert response.json()["error"]["code"] == "NF_4011"
    seams.reads["get_user_groups_with_permission_group"].assert_not_called()


# ── GET /permissions/admin/user-groups/{group_hash}/permission-groups ────────

@pytest.mark.parametrize("group, status, code", [
    (UA, 200, None),
    (ADMINS_A, 200, None),
    (UB, 403, "AUTHZ_2003"),
    (UM, 403, "AUTHZ_2003"),
    (UE, 403, "AUTHZ_2003"),
    (SimpleNamespace(group_hash="ugh-missing"), 404, "NF_4003"),
], ids=["own", "own-admin-group", "foreign", "mixed", "no-project", "unknown"])
async def test_admin_reads_permission_groups_only_of_groups_in_scope(group, status, code):
    response, seams = await _call(ADMIN, "GET", _assignments(group))

    assert response.status_code == status, response.text
    if code:
        assert response.json()["error"]["code"] == code
        seams.reads["get_user_group_permission_groups"].assert_not_called()
        return
    body = response.json()
    assert body["user_group"] == {"hash": group.group_hash, "name": group.group_name}
    assert body["count"] == 1
    assert set(body["permission_groups"][0]) == {
        "group_hash", "group_name", "group_display_name", "group_description", "group_category", "assigned_at",
    }
    _assert_no_internal_ids(body)


async def test_root_reads_permission_groups_of_any_group():
    for group in (UB, UM, UE):
        response, _ = await _call(ROOT, "GET", _assignments(group))
        assert response.status_code == 200, response.text
        _assert_no_internal_ids(response.json())


# ── POST, DELETE and bulk on /permissions/admin/user-groups/{group_hash}/permission-groups ──

@pytest.mark.parametrize("method, path, kwargs, writer", _writes(UA), ids=WRITE_IDS)
async def test_admin_changes_permission_groups_of_its_own_groups(method, path, kwargs, writer):
    response, seams = await _call(ADMIN, method, path, **kwargs)

    assert response.status_code == 200, response.text
    assert seams.written() == {writer}
    _assert_no_internal_ids(response.json())


@pytest.mark.parametrize("group", [UB, UM, UE], ids=["foreign", "mixed", "no-project"])
@pytest.mark.parametrize("write", range(len(WRITE_IDS)), ids=WRITE_IDS)
async def test_admin_cannot_change_permission_groups_of_groups_out_of_scope(group, write):
    method, path, kwargs, _ = _writes(group)[write]
    response, seams = await _call(ADMIN, method, path, **kwargs)

    assert response.status_code == 403, response.text
    assert response.json()["error"]["code"] == "AUTHZ_2003"
    assert not seams.written()
    seams.roles.get_permission_group_by_hash.assert_not_called()


@pytest.mark.parametrize("method, path, kwargs, writer", _writes(ADMINS_A), ids=WRITE_IDS)
async def test_only_root_changes_permission_groups_of_admin_groups(method, path, kwargs, writer):
    denied, by_admin = await _call(ADMIN, method, path, **kwargs)
    allowed, by_root = await _call(ROOT, method, path, **kwargs)

    assert denied.status_code == 403, denied.text
    assert denied.json()["error"]["code"] == "AUTHZ_2002"
    assert not by_admin.written()
    assert allowed.status_code == 200, allowed.text
    assert by_root.written() == {writer}


@pytest.mark.parametrize("method, path, kwargs, writer", _writes(UB), ids=WRITE_IDS)
async def test_root_changes_permission_groups_of_any_group(method, path, kwargs, writer):
    response, seams = await _call(ROOT, method, path, **kwargs)

    assert response.status_code == 200, response.text
    assert seams.written() == {writer}


# ── Consumers, manage_roles holders included ─────────────────────────────────

@pytest.mark.parametrize("caller", [CONSUMER_ADMIN, MEMBER_A], ids=["consumer-with-manage_roles", "member"])
@pytest.mark.parametrize("method, path, kwargs", [
    ("GET", USAGE, {}),
    ("GET", CATALOG, {}),
    ("GET", _assignments(UA), {}),
    *((method, path, kwargs) for method, path, kwargs, _ in _writes(UA)),
], ids=["usage", "catalog", "read", *WRITE_IDS])
async def test_consumers_are_refused_before_any_lookup(caller, method, path, kwargs):
    response, seams = await _call(caller, method, path, **kwargs)

    assert response.status_code == 403, response.text
    assert response.json()["error"]["code"] == "AUTHZ_2002"
    seams.group_lookup.assert_not_called()
    seams.roles.get_permission_group_by_hash.assert_not_called()
    assert not seams.written()
    assert not any(read.called for read in seams.reads.values())


# ── GET /permissions/permissions/groups/{pg_hash}/project-catalog ────────────

@pytest.mark.parametrize("caller, projects", [
    (ADMIN, [PROJECT_A]),
    (ROOT, [PROJECT_A, PROJECT_B]),
], ids=["admin", "root"])
async def test_catalog_reverse_lookup_lists_only_projects_in_scope(caller, projects):
    response, _ = await _call(caller, "GET", CATALOG)

    assert response.status_code == 200, response.text
    body = response.json()
    assert [project["project_hash"] for project in body["cataloged_in_projects"]] == [
        project.project_hash for project in projects
    ]
    assert body["count"] == len(projects)
    assert set(body["cataloged_in_projects"][0]) == {
        "project_hash", "project_name", "project_description", "catalog_purpose", "notes", "added_at",
    }
    _assert_no_internal_ids(body)
    for project in (PROJECT_A, PROJECT_B):
        assert project.id not in response.text
