"""Group member and count reads: one query per page instead of one per row.

The mock tests pin the SQL scope shapes, the batch scope check and the 500 a failed read
returns. The ``real_db`` tests seed a group graph in MySQL and compare, for root, admin and
consumer callers, each batch read and each route with the per-row reads it replaced: the same
rows in the same order with the same counts, in a number of queries that does not grow with the
rows.
"""
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
import sys
import uuid

import pymysql
import pytest

# Loaded before ``live_db`` patches get_connection, so their imported names are patched too.
import src.routes.admin_project_groups  # noqa: F401
import src.routes.admin_user_groups  # noqa: F401
import src.routes.projects  # noqa: F401
from src.Util import admin_group_scope, db_config
from src.Util.admin_group_scope import (
    group_in_scope, groups_in_scope, visible_groups, visible_project_group_links, visible_users,
)
from src.Util.admin_scope import AdminScope, resolve_admin_scope, user_in_scope, users_in_scope
from src.Util.db.db_group_members import (
    project_group_project_counts, user_group_member_counts, user_group_members_page,
    user_groups_of_users, user_scope_predicate, users_reaching_projects,
)
from src.Util.db.db_project_groups import get_projects_in_group
from src.Util.db.db_user_groups import (
    get_project_groups_for_user_group, get_user_groups_for_user, get_users_in_group,
)
from src.Util.db_transaction import current_connection, group_transaction
from src.Util.error_handler import DatabaseError
from tests.integration.admin_scope_support import AUTH, PROJECT_A, ROOT, directory, router_client, session_for
from tests.integration.conftest import _REAL_DB_CONFIG
from tests.support import make_db_connection_mock, make_db_cursor_mock

UG, PG, PROJ = "src.routes.admin_user_groups", "src.routes.admin_project_groups", "src.routes.projects"
READS = "src.Util.db.db_group_members"


def _scope(user_type, projects=()):
    return AdminScope(user_id="u-caller", user_type=user_type, project_ids=frozenset(projects))


# ── scope SQL and the batch scope check ───────────────────────────────────────

def test_scope_predicate_follows_the_caller_type():
    assert user_scope_predicate(_scope("root")) == ("TRUE", [])
    assert user_scope_predicate(_scope("consumer", ["p-1"])) == ("FALSE", [])
    sql, params = user_scope_predicate(_scope("admin", ["p-2", "p-1"]), "x")
    assert sql.startswith("(x.id = %s OR (x.user_type <> 'root' AND EXISTS (")
    assert "WHERE rm.user_id = x.id AND rm.is_active = 1 AND rp.id IN %s" in sql
    assert params == ["u-caller", ("p-1", "p-2")]
    # IN (NULL) matches nothing: an admin without projects sees only itself.
    assert user_scope_predicate(_scope("admin"))[1] == ["u-caller", (None,)]


def test_users_in_scope_checks_typed_users_in_one_query():
    reach = MagicMock(return_value=frozenset({"u-a"}))
    single = MagicMock(side_effect=lambda scope, user_id, user_type=None: user_id == "u-untyped-in")
    users = [("u-caller", "admin"), ("u-root", "root"), ("u-a", "consumer"), ("u-b", "admin"),
             ("u-untyped-in", None), ("u-untyped-out", None), (None, "consumer"), ("u-a", "consumer")]
    with patch(READS + ".users_reaching_projects", reach), patch("src.Util.admin_scope.user_in_scope", single):
        allowed = users_in_scope(_scope("admin", ["p-1"]), users)
    assert allowed == {"u-caller", "u-a", "u-untyped-in"}
    reach.assert_called_once_with({"u-a", "u-b"}, frozenset({"p-1"}))
    # A user without a type is looked up on its own, as user_in_scope does.
    assert sorted(call.args[1] for call in single.call_args_list) == ["u-untyped-in", "u-untyped-out"]


@pytest.mark.parametrize("scope,expected", [
    (_scope("root"), {"u-caller", "u-a", "u-b", "u-root"}),
    (_scope("consumer", ["p-1"]), set()),
    (_scope("admin"), {"u-caller"}),
], ids=["root", "consumer", "admin-without-projects"])
def test_users_in_scope_reads_nothing_it_does_not_need(scope, expected):
    reach = MagicMock(side_effect=AssertionError("no query expected"))
    single = MagicMock(side_effect=AssertionError("no lookup expected"))
    users = [("u-caller", "admin"), ("u-a", "consumer"), ("u-b", "admin"), ("u-root", "root"), (None, "consumer")]
    with patch(READS + ".users_reaching_projects", reach), patch("src.Util.admin_scope.user_in_scope", single):
        assert users_in_scope(scope, users) == expected


# ── failures raise; they never read as empty ──────────────────────────────────

ADMIN_SCOPE = AdminScope(user_id="u-admin", user_type="admin", project_ids=frozenset({"p-1"}))
BATCH_READS = {
    "users_reaching_projects": lambda: users_reaching_projects(["u-1"], ["p-1"]),
    "user_group_member_counts": lambda: user_group_member_counts(["g-1"], ADMIN_SCOPE),
    "user_group_members_page": lambda: user_group_members_page("g-1", ADMIN_SCOPE, limit=10),
    "project_group_project_counts": lambda: project_group_project_counts(["g-1"]),
    "user_groups_of_users": lambda: user_groups_of_users(["u-1"]),
}


def _failing_connection():
    cursor = make_db_cursor_mock()
    cursor.execute.side_effect = pymysql.err.OperationalError(2013, "Lost connection to MySQL server during query")
    return make_db_connection_mock(cursor)


@pytest.mark.parametrize("read", list(BATCH_READS.values()), ids=list(BATCH_READS))
def test_batch_reads_raise_when_the_database_fails(read):
    with patch("src.Util.db_config.get_connection", return_value=_failing_connection()):
        with pytest.raises(DatabaseError):
            read()


def test_batch_reads_of_an_empty_page_query_nothing():
    with patch("src.Util.db_config.get_connection", side_effect=AssertionError("no query expected")):
        assert users_reaching_projects([], ["p-1"]) == frozenset()
        assert user_group_member_counts([], ADMIN_SCOPE) == {}
        assert project_group_project_counts([None]) == {}
        assert user_groups_of_users([]) == {}


GROUP = SimpleNamespace(id="ug-1", group_hash="ugh-1", group_name="support", group_description=None,
                        created_at=None, updated_at=None, scope_project_id=None, is_active=True)
PROJECT_GROUP = SimpleNamespace(id="pg-1", group_hash="pgh-1", group_name="apps", group_description=None,
                                created_at=None, updated_at=None, scope_project_id=None, is_active=True)
MEMBER_ROW = {"user_id": "u-member", "user_hash": "uh-member", "username": "member", "email": None,
              "user_type": "consumer", "is_active": True, "created_at": None, "granted_at": None,
              "granted_by": None}
# Route -> the reads stubbed so that the request reaches its batch read.
FAILING_READS = {
    "user-group-list": lambda: ("/admin/user-groups", [
        (UG + ".scoped_group_page", MagicMock(return_value=([GROUP], 1))),
        (UG + ".user_group_projects", MagicMock(return_value={})),
    ]),
    "user-group-members": lambda: ("/admin/user-groups/ugh-1/members", [
        (UG + ".get_user_group_by_hash", MagicMock(return_value=GROUP)),
    ]),
    "project-group-list": lambda: ("/admin/project-groups", [
        (PG + ".scoped_group_page", MagicMock(return_value=([PROJECT_GROUP], 1))),
        (PG + ".project_group_projects", MagicMock(return_value={})),
    ]),
    "project-group-user-groups": lambda: ("/admin/project-groups/pgh-1/user-groups", [
        (PG + ".get_project_group_by_hash", MagicMock(return_value=PROJECT_GROUP)),
        (PG + ".scoped_group_page", MagicMock(return_value=([GROUP], 1))),
        (PG + ".user_group_projects", MagicMock(return_value={})),
        (PG + ".get_user_group_grant_times", MagicMock(return_value={})),
    ]),
    "project-members": lambda: (f"/projects/{PROJECT_A.project_hash}/members", [
        (PROJ + ".get_project_members_page", MagicMock(return_value=([MEMBER_ROW], 1))),
    ]),
}


@pytest.mark.usefixtures("patched_db_error_logger")
@pytest.mark.parametrize("case", list(FAILING_READS))
async def test_routes_answer_500_when_a_batch_read_fails(case):
    path, stubs = FAILING_READS[case]()
    failing = MagicMock(return_value=_failing_connection())
    with directory(session_for(ROOT), extra=[("src.Util.db_config.get_connection", failing), *stubs]):
        async with router_client(UG, PG, PROJ) as client:
            response = await client.get(path, headers=AUTH)
    assert response.status_code == 500, response.text
    assert response.json()["error"]["code"].startswith("DB_")


# ── the per-row reads on a real MySQL ─────────────────────────────────────────

def _connect():
    config = dict(_REAL_DB_CONFIG)
    config.pop("cursorclass", None)
    return pymysql.connect(**config)


@pytest.fixture
def live_db(monkeypatch):
    """Production reads on the test MySQL: the borrowed connection in a group transaction, else a fresh one."""
    opened = []

    def provide():
        borrowed = current_connection()
        if borrowed is not None:
            return borrowed
        connection = _connect()
        opened.append(connection)
        return connection

    original = db_config.get_connection
    monkeypatch.setattr(db_config, "get_connection", provide)
    for name, module in list(sys.modules.items()):
        if name.startswith("src.") and getattr(module, "get_connection", None) is original:
            monkeypatch.setattr(module, "get_connection", provide)
    yield
    for connection in opened:
        if connection.open:
            connection.close()


@pytest.fixture
def statements(monkeypatch):
    """Every statement and procedure call sent to MySQL."""
    log = []
    execute, callproc = pymysql.cursors.Cursor.execute, pymysql.cursors.Cursor.callproc

    def counted_execute(self, query, args=None):
        log.append(query)
        return execute(self, query, args)

    def counted_callproc(self, procname, args=()):
        log.append("CALL " + procname)
        return callproc(self, procname, args)

    monkeypatch.setattr(pymysql.cursors.Cursor, "execute", counted_execute)
    monkeypatch.setattr(pymysql.cursors.Cursor, "callproc", counted_callproc)
    return log


PROJECT_GROUPS = {  # project group -> its projects (C archived, D inactive)
    "PA": "A", "PA2": "A", "PB": "B", "PAB": "AB", "PC": "C", "PD": "D", "PX": "AB", "PE": "", "PI": "A",
}
GRANTS = {  # user group -> project groups granted
    "ADMIN_A": ["PA"], "ADMIN_B": ["PB"], "UA": ["PA", "PE"], "UB": ["PB"], "UAB": ["PAB"], "UC": ["PC"],
    "UN": [], "UL": ["PA"], "UD": ["PD"], "UPI": ["PI"], "UX": ["PX"], "UBOUND": [],
    "UMULTI": ["PA", "PB", "PAB", "PX", "PE"], "BIG": ["PA"], "SMALL": ["PA"], "UI": ["PA"],
}
BIG_MEMBERS = [f"big{index:02d}" for index in range(25)]
MEMBERS = {
    "ADMIN_A": ["admin1", "admin2"], "ADMIN_B": ["admin2"],
    "UA": ["c1", "c2", "r2", "c_inactive", "c_left"], "UB": ["c3", "c4"], "UAB": ["c1", "c3", "c5"],
    "UC": ["c6"], "UN": ["c7", "c1", "admin3"], "UL": ["c9"], "UD": ["c10"], "UPI": ["c11", "c1"],
    "UX": ["c12"], "UBOUND": ["c12", "c1"], "UMULTI": ["c2", "c4"], "BIG": [*BIG_MEMBERS, "r2"],
    "SMALL": ["s1", "s2"], "UI": ["c8"],
}
# Usernames mix case and accents so the collation decides the order.
USERS = {
    "r1": ("Root1", "root"), "r2": ("root2", "root"),
    "admin1": ("Adm1", "admin"), "admin2": ("adm2", "admin"), "admin3": ("ADM3", "admin"),
    "c1": ("Carla", "consumer"), "c2": ("carlos", "consumer"), "c3": ("Émile", "consumer"),
    "c4": ("eve", "consumer"), "c5": ("Zoë", "consumer"), "c6": ("zack", "consumer"),
    "c7": ("Bob", "consumer"), "c8": ("bea", "consumer"), "c9": ("Ana", "consumer"),
    "c10": ("ana", "consumer"), "c11": ("_under", "consumer"), "c12": ("omar", "consumer"),
    "c_inactive": ("Inactive", "consumer"), "c_left": ("left", "consumer"),
    "s1": ("small1", "consumer"), "s2": ("Small2", "consumer"),
    **{key: (("Big" if index % 2 == 0 else "big") + key[3:], "consumer") for index, key in enumerate(BIG_MEMBERS)},
}
CALLERS = {"root": "r1", "admin1": "admin1", "admin2": "admin2", "admin3": "admin3", "consumer": "c1"}


@pytest.fixture
def graph(real_factory, real_db_conn):
    """Projects, project groups, user groups and users covering every way a member is (not) visible.

    - admin1 administers A, admin2 A and B, admin3 nothing (``admin_<project id>`` groups).
    - C is archived, D inactive; PX holds A through an inactive membership; PI is inactive.
    - UL's grant and c_left's UA membership are inactive; UI is an inactive group;
      c_inactive is an inactive user; r2 is a root member; UBOUND reaches no project but is
      bound to A, so admin1 administers it while c12 in it reaches only B.
    """
    tag = "gm" + uuid.uuid4().hex[:12]

    def run(sql, *args):
        with real_db_conn.cursor() as cursor:
            cursor.execute(sql, args)
        real_db_conn.commit()

    projects = {key: real_factory.create_project(project_name=f"{tag} {key}") for key in "ABCD"}
    run("UPDATE projects SET archived = 1 WHERE id = %s", projects["C"]["id"])
    run("UPDATE projects SET is_active = 0 WHERE id = %s", projects["D"]["id"])
    pgs = {key: real_factory.create_project_group(group_name=f"{tag}_{key}", group_description=f"{tag} {key}")
           for key in PROJECT_GROUPS}
    for key, project_keys in PROJECT_GROUPS.items():
        for project_key in project_keys:
            real_factory.link_project_to_group(projects[project_key]["id"], pgs[key]["id"])
    run("UPDATE project_group_members SET is_active = 0 WHERE project_group_id = %s AND project_id = %s",
        pgs["PX"]["id"], projects["A"]["id"])
    run("UPDATE project_groups SET is_active = 0 WHERE id = %s", pgs["PI"]["id"])

    users = {key: real_factory.create_user(username=name, user_type=user_type)
             for key, (name, user_type) in USERS.items()}
    ugs = {key: real_factory.create_user_group(group_name=f"{tag}_{key}", group_description=f"{tag} {key}")
           for key in GRANTS}
    for key, granted in GRANTS.items():
        for project_group in granted:
            real_factory.link_user_group_to_project_group(ugs[key]["id"], pgs[project_group]["id"])
        for user_key in MEMBERS[key]:
            real_factory.link_user_to_group(users[user_key]["id"], ugs[key]["id"])
    for key, project in (("ADMIN_A", "A"), ("ADMIN_B", "B")):
        run("UPDATE user_groups SET group_name = %s WHERE id = %s", "admin_" + projects[project]["id"], ugs[key]["id"])
        ugs[key]["group_name"] = "admin_" + projects[project]["id"]
    run("UPDATE user_groups SET scope_project_id = %s WHERE id = %s", projects["A"]["id"], ugs["UBOUND"]["id"])
    run("UPDATE user_group_project_groups SET is_active = 0 WHERE user_group_id = %s", ugs["UL"]["id"])
    run("UPDATE user_group_members SET is_active = 0 WHERE user_group_id = %s AND user_id = %s",
        ugs["UA"]["id"], users["c_left"]["id"])
    run("UPDATE user_groups SET is_active = 0 WHERE id = %s", ugs["UI"]["id"])
    run("UPDATE users SET is_active = 0 WHERE id = %s", users["c_inactive"]["id"])

    return SimpleNamespace(
        tag=tag, projects=projects, pgs=pgs, ugs=ugs, users=users,
        ug_by_hash={group["group_hash"]: group["id"] for group in ugs.values()},
        pg_by_hash={group["group_hash"]: group["id"] for group in pgs.values()},
        user_by_hash={user["user_hash"]: user["id"] for user in users.values()},
        active_ugs=[group["id"] for key, group in ugs.items() if key != "UI"],
        active_pgs=[group["id"] for key, group in pgs.items() if key != "PI"],
        active_users=[user for key, user in users.items() if key != "c_inactive"],
    )


def _old_visible(scope, users):
    """visible_users as it was: user_in_scope for each user."""
    return [user for user in users if user_in_scope(scope, user.id, getattr(user, "user_type", None))]


def _per_row_reads(graph, scope):
    """What the routes read before, one group, member or user at a time."""
    group_ids = [group["id"] for group in graph.ugs.values()]
    project_group_ids = [group["id"] for group in graph.pgs.values()]
    users = list(graph.users.values())
    return SimpleNamespace(
        members={group_id: _old_visible(scope, get_users_in_group(group_id)) for group_id in group_ids},
        group_access={group_id: group_in_scope(scope, "user", group_id) for group_id in group_ids},
        project_group_access={group_id: group_in_scope(scope, "project", group_id) for group_id in project_group_ids},
        project_counts={group_id: len(get_projects_in_group(group_id)) for group_id in project_group_ids},
        links={
            group_id: [link["group_hash"] for link in get_project_groups_for_user_group(group_id)
                       if group_in_scope(scope, "project", link["group_id"])]
            for group_id in group_ids
        },
        user_access={user["id"]: user_in_scope(scope, user["id"], user["user_type"]) for user in users},
        user_groups={
            user["id"]: [group for group in get_user_groups_for_user(user["id"])
                         if group_in_scope(scope, "user", group.id)]
            for user in users
        },
    )


def _member_rows(users):
    return [(str(user.id), user.user_hash, user.username, user.email, user.user_type, bool(user.is_active),
             user.created_at, user.updated_at, getattr(user, "assigned_at", None)) for user in users]


@contextmanager
def _caller_scope(scope):
    token = admin_group_scope._scope.set(scope)
    try:
        yield
    finally:
        admin_group_scope._scope.reset(token)


@pytest.mark.real_db
@pytest.mark.parametrize("caller", list(CALLERS))
def test_batch_reads_match_the_per_row_reads(graph, live_db, caller):
    user_ids = [user["id"] for user in graph.users.values()]
    group_ids = [group["id"] for group in graph.ugs.values()]
    project_group_ids = [group["id"] for group in graph.pgs.values()]
    project = {key: graph.projects[key]["id"] for key in "AB"}
    with group_transaction():
        scope = resolve_admin_scope(graph.users[CALLERS[caller]]["id"])
        assert scope.project_ids == {"admin1": {project["A"]}, "admin2": {project["A"], project["B"]}}.get(caller, set())

        # member_count: len(visible_users(get_users_in_group(group))) for each group
        old_counts = {group_id: len(_old_visible(scope, get_users_in_group(group_id))) for group_id in group_ids}
        assert user_group_member_counts(group_ids, scope) == {key: value for key, value in old_counts.items() if value}
        # The seed hides r2 (root), c11 (no project) and c12 (B only) from admin1.
        seen = {key: old_counts[graph.ugs[key]["id"]] for key in ("UA", "UPI", "UBOUND", "BIG")}
        assert seen == {
            "root": {"UA": 3, "UPI": 2, "UBOUND": 2, "BIG": 26},
            "admin1": {"UA": 2, "UPI": 1, "UBOUND": 1, "BIG": 25},
            "admin2": {"UA": 2, "UPI": 1, "UBOUND": 2, "BIG": 25},
        }.get(caller, dict.fromkeys(seen, 0))

        # member pages: the old full list cut at [offset:offset + limit], walked to past the end
        for group_id in group_ids:
            members = _member_rows(_old_visible(scope, get_users_in_group(group_id)))
            for limit in (1, 2, 3, 100):
                for offset in range(0, len(members) + limit, limit):
                    page, total = user_group_members_page(group_id, scope, limit=limit, offset=offset)
                    assert (total, _member_rows(page)) == (len(members), members[offset:offset + limit])

        # project_count: len(get_projects_in_group(group)) for each project group
        old_projects = {group_id: len(get_projects_in_group(group_id)) for group_id in project_group_ids}
        assert project_group_project_counts(project_group_ids) == {key: value for key, value in old_projects.items() if value}

        # scope checks: users_in_scope / groups_in_scope against one check per user or group
        pairs = [(user["id"], user["user_type"]) for user in graph.users.values()]
        pairs += [(graph.users["c4"]["id"], None), (graph.users["r2"]["id"], None), ("usr-missing", None),
                  ("usr-missing", "consumer"), (None, "consumer")]
        # A user without an id is never in the result (user_in_scope lets root through anything).
        assert users_in_scope(scope, pairs) == {str(user_id) for user_id, user_type in pairs
                                                if user_id is not None and user_in_scope(scope, user_id, user_type)}
        for kind, ids in (("user", group_ids), ("project", project_group_ids)):
            assert groups_in_scope(scope, kind, ids) == {str(group_id) for group_id in ids
                                                          if group_in_scope(scope, kind, group_id)}

        # project members' groups: get_user_groups_for_user for each user
        old_groups = {str(user_id): [(str(group.id), group.group_name) for group in get_user_groups_for_user(user_id)]
                      for user_id in user_ids}
        assert user_groups_of_users(user_ids) == {key: value for key, value in old_groups.items() if value}

        # visible_users / visible_groups / visible_project_group_links keep the old filter and order
        with _caller_scope(scope):
            for group_id in group_ids:
                members = get_users_in_group(group_id)
                assert [user.id for user in visible_users(members)] == [user.id for user in _old_visible(scope, members)]
                links = get_project_groups_for_user_group(group_id)
                assert visible_project_group_links(links) == [
                    link for link in links if group_in_scope(scope, "project", link["group_id"])]
            for user_id in user_ids:
                groups = get_user_groups_for_user(user_id)
                assert [group.id for group in visible_groups(groups)] == [
                    group.id for group in groups if group_in_scope(scope, "user", group.id)]


@contextmanager
def _signed_in(user):
    session = SimpleNamespace(user_id=user["id"], user_hash=user["user_hash"], username=user["username"],
                              user_type=user["user_type"], permissions=["admin", "manage_users", "manage_groups"],
                              project_id=None)
    with patch(UG + ".validate_session", return_value=session), patch(PG + ".validate_session", return_value=session), \
         patch(PROJ + ".validate_session", return_value=session):
        yield


def _member_json(user):
    return {"user_hash": user.user_hash, "username": user.username, "email": user.email,
            "user_type": user.user_type, "is_active": bool(user.is_active),
            "joined_at": user.assigned_at.isoformat() + "Z" if user.assigned_at else None}


@pytest.mark.real_db
@pytest.mark.usefixtures("patched_db_error_logger")
@pytest.mark.parametrize("caller", ["root", "admin1", "admin2", "admin3"])
async def test_routes_match_the_per_row_reads(graph, live_db, caller):
    user = graph.users[CALLERS[caller]]
    with group_transaction():
        scope = resolve_admin_scope(user["id"])
        old = _per_row_reads(graph, scope)
    administered = {group_id for group_id in graph.active_ugs if old.group_access[group_id]}
    administered_project_groups = {group_id for group_id in graph.active_pgs if old.project_group_access[group_id]}
    if caller != "admin3":
        assert graph.ugs["BIG"]["id"] in administered and graph.pgs["PA"]["id"] in administered_project_groups

    with _signed_in(user):
        async with router_client(UG, PG, PROJ) as client:
            async def get(path, status=200, **params):
                response = await client.get(path, params=params, headers=AUTH)
                assert response.status_code == status, (path, params, response.text)
                return response.json()

            # GET /admin/user-groups: member_count of every listed group
            body = await get("/admin/user-groups", search=graph.tag, limit=1000)
            counts = {graph.ug_by_hash[item["group_hash"]]: item["member_count"] for item in body["user_groups"]}
            assert set(counts) == administered
            assert counts == {group_id: len(old.members[group_id]) for group_id in counts}

            for group_id in graph.active_ugs:
                group_hash = next(group["group_hash"] for group in graph.ugs.values() if group["id"] == group_id)
                if group_id not in administered:
                    await get(f"/admin/user-groups/{group_hash}/members", status=403)
                    await get(f"/admin/user-groups/{group_hash}", status=403)
                    continue
                # GET /{group}/members: every page, at several page sizes
                members = [_member_json(member) for member in old.members[group_id]]
                for limit in (1, 2, 3, 100):
                    for offset in range(0, len(members) + limit, limit):
                        body = await get(f"/admin/user-groups/{group_hash}/members", limit=limit, offset=offset)
                        shown = members[offset:offset + limit]
                        assert body["members"] == shown
                        assert body["pagination"]["total"] == len(members)
                        assert body["pagination"]["has_more"] == (offset + limit < len(members))
                        assert body["statistics"] == {"total_members": len(members), "members_shown": len(shown)}
                # GET /{group}: every visible member, with email
                body = await get(f"/admin/user-groups/{group_hash}")
                assert [{key: member[key] for key in ("user_hash", "username", "email")} for member in body["members"]] == [
                    {"user_hash": member.user_hash, "username": member.username, "email": member.email}
                    for member in old.members[group_id]]
                assert body["statistics"]["total_members"] == len(old.members[group_id])
                # GET /{group}/project-groups: the visible grants
                body = await get(f"/admin/user-groups/{group_hash}/project-groups")
                assert [link["group_hash"] for link in body["project_groups"]] == old.links[group_id]

            # GET /admin/user-groups/users/{user}/groups: the visible groups of each user
            for member in graph.active_users:
                if not old.user_access[member["id"]]:
                    await get(f"/admin/user-groups/users/{member['user_hash']}/groups", status=403)
                    continue
                body = await get(f"/admin/user-groups/users/{member['user_hash']}/groups")
                assert [group["group_hash"] for group in body["groups"]] == [
                    group.group_hash for group in old.user_groups[member["id"]]]

            # GET /admin/project-groups: project_count of every listed group
            body = await get("/admin/project-groups", search=graph.tag, limit=1000)
            project_counts = {graph.pg_by_hash[item["group_hash"]]: item["project_count"] for item in body["project_groups"]}
            assert set(project_counts) == administered_project_groups
            assert project_counts == {group_id: old.project_counts[group_id] for group_id in project_counts}

            # GET /admin/project-groups/{group}/user-groups: member_count of each granted user group
            for group in graph.pgs.values():
                if group["id"] not in administered_project_groups:
                    continue
                body = await get(f"/admin/project-groups/{group['group_hash']}/user-groups", limit=1000)
                granted = {graph.ug_by_hash[item["group_hash"]]: item["member_count"] for item in body["user_groups"]}
                assert granted == {group_id: len(old.members[group_id]) for group_id in granted}
                if group["id"] == graph.pgs["PA"]["id"]:
                    assert graph.ugs["BIG"]["id"] in granted

            # GET /projects/{project}/members: each consumer's visible groups, on every page
            for key in "AB":
                project = graph.projects[key]
                path = f"/projects/{project['project_hash']}/members"
                if not scope.allows_project(project["id"]):
                    await get(path, status=403)
                    continue
                rows, offset = [], 0
                while True:
                    body = await get(path, limit=100, offset=offset)
                    rows += body["members"]
                    if not body["pagination"]["has_more"]:
                        break
                    offset += 100
                # Consumers who reach the project only through groups the caller does not
                # administer (UAB for admin1) list no group.
                assert any(row["groups"] for row in rows if row["user_type"] == "consumer")
                for row in rows:
                    expected = [group.group_name for group in old.user_groups[graph.user_by_hash[row["user_hash"]]]] \
                        if row["user_type"] == "consumer" else []
                    assert row["groups"] == expected


@pytest.mark.real_db
@pytest.mark.usefixtures("patched_db_error_logger")
async def test_consumers_read_no_group_or_member(graph, live_db):
    paths = [
        "/admin/user-groups", f"/admin/user-groups/{graph.ugs['UA']['group_hash']}/members",
        f"/admin/user-groups/{graph.ugs['UA']['group_hash']}", "/admin/project-groups",
        f"/admin/project-groups/{graph.pgs['PA']['group_hash']}/user-groups",
        f"/projects/{graph.projects['A']['project_hash']}/members",
    ]
    with _signed_in(graph.users["c1"]):
        async with router_client(UG, PG, PROJ) as client:
            for path in paths:
                response = await client.get(path, headers=AUTH)
                assert response.status_code == 403, (path, response.text)


@pytest.mark.real_db
@pytest.mark.usefixtures("patched_db_error_logger")
@pytest.mark.parametrize("caller", ["root", "admin1", "admin2"])
async def test_query_counts_do_not_grow_with_rows(graph, live_db, statements, caller):
    user = graph.users[CALLERS[caller]]
    big, small = graph.ugs["BIG"]["group_hash"], graph.ugs["SMALL"]["group_hash"]
    project_group = graph.pgs["PA"]["group_hash"]

    # The reads the routes replaced, on the same rows: per-row before, per-page now.
    def queries(read):
        statements.clear()
        read()
        return len(statements)

    with group_transaction():
        scope = resolve_admin_scope(user["id"])
        group_ids = [group_id for group_id in graph.active_ugs if group_in_scope(scope, "user", group_id)]
        project_group_ids = [group_id for group_id in graph.active_pgs if group_in_scope(scope, "project", group_id)]
        consumer_ids = [graph.users[key]["id"] for key in ("c1", "c2", "c3", "c5", *BIG_MEMBERS)]
        big_members = get_users_in_group(graph.ugs["BIG"]["id"])
        c1_groups = get_user_groups_for_user(graph.users["c1"]["id"])
        links = get_project_groups_for_user_group(graph.ugs["UA"]["id"])
        with _caller_scope(scope):
            measured = {
                "member_count": (
                    queries(lambda: [len(_old_visible(scope, get_users_in_group(group_id))) for group_id in group_ids]),
                    queries(lambda: user_group_member_counts(group_ids, scope))),
                "members page": (
                    queries(lambda: _old_visible(scope, get_users_in_group(graph.ugs["BIG"]["id"]))[:100]),
                    queries(lambda: user_group_members_page(graph.ugs["BIG"]["id"], scope, limit=100))),
                "project_count": (
                    queries(lambda: [len(get_projects_in_group(group_id)) for group_id in project_group_ids]),
                    queries(lambda: project_group_project_counts(project_group_ids))),
                "project member groups": (
                    queries(lambda: [[group.group_name for group in get_user_groups_for_user(user_id)
                                      if group_in_scope(scope, "user", group.id)] for user_id in consumer_ids]),
                    queries(lambda: groups_in_scope(scope, "user", [
                        group_id for groups in user_groups_of_users(consumer_ids).values() for group_id, _ in groups]))),
                "visible_users": (queries(lambda: _old_visible(scope, big_members)),
                                  queries(lambda: visible_users(big_members))),
                "visible_groups": (queries(lambda: [group for group in c1_groups if group_in_scope(scope, "user", group.id)]),
                                   queries(lambda: visible_groups(c1_groups))),
                "visible_project_group_links": (
                    queries(lambda: [link for link in links if group_in_scope(scope, "project", link["group_id"])]),
                    queries(lambda: visible_project_group_links(links))),
            }
    for read, (before, after) in measured.items():
        print(f"{caller}: {read}: {before} -> {after} queries")
    assert measured["member_count"][1] == 1 and measured["members page"][1] == 2
    assert measured["project_count"][1] == 1 and measured["project member groups"][1] == (1 if scope.is_root else 2)
    assert {read: after for read, (_, after) in measured.items() if read.startswith("visible")} == {
        "visible_users": 0 if scope.is_root else 1, "visible_groups": 0 if scope.is_root else 1,
        "visible_project_group_links": 0 if scope.is_root else 1}

    per_request = {}
    with _signed_in(user):
        async with router_client(UG, PG, PROJ) as client:
            async def count(label, path, **params):
                statements.clear()
                response = await client.get(path, params=params, headers=AUTH)
                assert response.status_code == 200, (path, params, response.text)
                per_request.setdefault(label, set()).add(len(statements))
                return response.json()

            # One row or every row of a list costs the same.
            for label, path, params in (
                    ("GET /admin/user-groups", "/admin/user-groups", {"search": graph.tag}),
                    ("GET /admin/project-groups", "/admin/project-groups", {"search": graph.tag}),
                    ("GET /admin/project-groups/{group}/user-groups",
                     f"/admin/project-groups/{project_group}/user-groups", {})):
                body = await count(label, path, limit=1, **params)
                await count(label, path, limit=1000, **params)
                assert body["pagination"]["total"] > 1, path

            # A page of 2 members costs what a page of 25 does, and the group detail what it lists.
            members = "GET /admin/user-groups/{group}/members"
            await count(members, f"/admin/user-groups/{small}/members", limit=100)
            body = await count(members, f"/admin/user-groups/{big}/members", limit=100)
            assert len(body["members"]) >= 25
            await count(members, f"/admin/user-groups/{big}/members", limit=1)
            await count("GET /admin/user-groups/{group}", f"/admin/user-groups/{small}")
            await count("GET /admin/user-groups/{group}", f"/admin/user-groups/{big}")

            # A user in one group or in several, a group with one grant or several.
            groups = "GET /admin/user-groups/users/{user}/groups"
            body = await count(groups, f"/admin/user-groups/users/{graph.users['c1']['user_hash']}/groups")
            assert len(body["groups"]) > 1
            await count(groups, f"/admin/user-groups/users/{graph.users['s1']['user_hash']}/groups")
            links = "GET /admin/user-groups/{group}/project-groups"
            await count(links, f"/admin/user-groups/{graph.ugs['UA']['group_hash']}/project-groups")
            await count(links, f"/admin/user-groups/{big}/project-groups")

            # Project members: a page holding one consumer costs what a page of every consumer does.
            label, path = "GET /projects/{project}/members", f"/projects/{graph.projects['A']['project_hash']}/members"
            await count(label, path, limit=1, user_type="consumer")
            body = await count(label, path, limit=100, user_type="consumer")
            assert len([row for row in body["members"] if row["groups"]]) >= 25

    for label, counts in per_request.items():
        print(f"{caller}: {label}: {sorted(counts)} queries per request")
    # Each route costs the same whatever the number of rows.
    assert {label: len(counts) for label, counts in per_request.items()} == dict.fromkeys(per_request, 1)
