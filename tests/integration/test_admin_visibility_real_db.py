"""Audit ownership and account administration using the production MySQL readers."""
import csv
import io
import json
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pymysql
import pytest
from fastapi import FastAPI

from src.Util.activity_logger import ActivityLogger
from src.Util.api_audit_logger import APIAuditLogger
from src.Util.admin_scope import resolve_admin_scope
from src.Util.db.db_user_directory import directory_page
from src.middleware.api_audit import APIAuditMiddleware
from src.middleware.error_handler import register_exception_handlers
from src.routes import admin_dashboard, projects
from tests.integration.admin_scope_support import AUTH, router_client, session_for
from tests.integration.conftest import _REAL_DB_CONFIG

pytestmark = [pytest.mark.real_db, pytest.mark.usefixtures("patched_db_error_logger")]


@pytest.fixture
def graph(real_factory, real_db_conn, monkeypatch):
    def connect():
        return pymysql.connect(**dict(_REAL_DB_CONFIG, cursorclass=pymysql.cursors.Cursor))

    for module in ("activity_logger", "api_audit_logger", "admin_group_scope", "db.db_user_directory",
                   "db.db_user_access", "db.db_audit_analytics", "db.db_users", "db.db_user_groups", "db.db_projects",
                   "db.db_global_roles", "db.db_permission_assignments", "db.db_api_keys", "db.db_oauth_connections",
                   "db.db_project_groups", "db.db_session_analytics",
                   "bulk_operations", "db_config"):
        monkeypatch.setattr(f"src.Util.{module}.get_connection", connect)
    a = real_factory.create_full_chain()
    b = real_factory.create_full_chain()
    admin = real_factory.create_user(user_type="admin")
    root = real_factory.create_user(user_type="root")
    shared = a["user"]
    real_factory.link_user_to_group(shared["id"], b["user_group"]["id"])
    real_factory.link_user_to_group(admin["id"], b["user_group"]["id"])
    assignment = real_factory.create_user_group()
    with real_db_conn.cursor() as cur:
        cur.execute("UPDATE user_groups SET group_name=%s WHERE id=%s",
                    ("admin_" + a["project"]["id"], assignment["id"]))
    real_db_conn.commit()
    real_factory.link_user_group_to_project_group(assignment["id"], a["project_group"]["id"])
    link = real_factory.link_user_to_group(admin["id"], assignment["id"])
    return SimpleNamespace(a=a, b=b, admin=admin, root=root, shared=shared, assignment=link)


def authenticate(monkeypatch, user, project):
    session = session_for(SimpleNamespace(**user), project=SimpleNamespace(**project))
    for module in ("src.Util.decorators", "src.routes.projects", "src.routes.bulk_operations",
                   "src.routes.global_roles", "src.routes.user_types_auth", "src.routes.system"):
        monkeypatch.setattr(module + ".validate_session", lambda token: session)


@pytest.mark.parametrize(("table", "timestamp"), [
    ("api_audit_log", "request_timestamp"), ("activity_logs", "created_at"),
])
def test_nullable_ownership_and_descending_time_index(real_db_conn, table, timestamp):
    with real_db_conn.cursor() as cur:
        cur.execute("SELECT COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT FROM information_schema.COLUMNS "
                    "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s AND COLUMN_NAME='affected_project_id'", (table,))
        assert cur.fetchone() == {"COLUMN_TYPE": "varchar(64)", "IS_NULLABLE": "YES", "COLUMN_DEFAULT": None}
        cur.execute("SELECT COLUMN_NAME, COLLATION FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() "
                    "AND TABLE_NAME=%s AND INDEX_NAME='idx_affected_project_time' ORDER BY SEQ_IN_INDEX", (table,))
        assert [(r["COLUMN_NAME"], r["COLLATION"]) for r in cur.fetchall()] == [
            ("affected_project_id", "A"), (timestamp, "D"),
        ]


async def test_directory_intersects_filters_before_pagination(graph, monkeypatch):
    g = graph
    scope = resolve_admin_scope(g.admin["id"])
    assert scope.project_ids == {g.a["project"]["id"]}
    kwargs = dict(user_type="consumer", groups=True, projects=True)
    rows, total = directory_page(scope, limit=1, **kwargs)
    assert total == 1
    assert [u["id"] for u in rows] == [g.shared["id"]]
    assert [p["project_hash"] for p in rows[0]["projects"]] == [g.a["project"]["project_hash"]]
    assert [group["group_hash"] for group in rows[0]["groups"]] == [g.a["user_group"]["group_hash"]]
    assert directory_page(scope, limit=1, offset=1, **kwargs) == ([], 1)
    assert directory_page(scope, limit=1, search=g.b["user"]["username"], **kwargs) == ([], 0)
    assert directory_page(scope, limit=1, project_filter=g.b["project"]["project_hash"], **kwargs) == ([], 0)
    assert directory_page(scope, limit=1, group_filter=g.b["user_group"]["group_hash"], **kwargs) == ([], 0)
    root = resolve_admin_scope(g.root["id"])
    rows, total = directory_page(root, limit=1, search=g.shared["username"], **kwargs)
    assert total == 1
    assert {p["project_hash"] for p in rows[0]["projects"]} == {g.a["project"]["project_hash"], g.b["project"]["project_hash"]}

    authenticate(monkeypatch, g.admin, g.b["project"])
    async with router_client("src.routes.users", "src.routes.user_types_auth") as client:
        result = await client.get("/users/list", headers=AUTH, params={"user_type_filter": "consumer", "limit": 1})
        assert result.status_code == 200, result.text
        assert result.json()["pagination"]["total"] == 1
        assert g.b["project"]["project_hash"] not in result.text
        assert g.b["user_group"]["group_name"] not in result.text
        detail = await client.get("/users/" + g.shared["user_hash"], headers=AUTH)
        assert detail.status_code == 200, detail.text
        assert g.a["project"]["project_hash"] in detail.text
        assert g.b["project"]["project_hash"] not in detail.text
        assert g.b["user_group"]["group_name"] not in detail.text
        search = await client.get("/users/search/query", params={"q": g.b["user"]["username"]}, headers=AUTH)
        assert search.status_code == 200 and search.json()["total_results"] == 0
        typed = await client.get("/user-types/users/consumer", headers=AUTH)
        assert typed.status_code == 200 and typed.json()["pagination"]["total"] == 1, typed.text
        stats = await client.get("/user-types/stats", headers=AUTH)
        assert stats.status_code == 200 and stats.json()["statistics"]["user_types"]["consumer"]["count"] == 1


async def test_history_uses_verified_ownership_across_readers(graph, real_db_conn, monkeypatch):
    g = graph
    a, b = g.a["project"], g.b["project"]
    user_id = g.shared["id"]
    api_ids, activity_ids = [], []
    with real_db_conn.cursor() as cur:
        for context, affected in ((b["id"], a["id"]), (a["id"], b["id"]), (a["id"], None)):
            api_id = "audit-" + uuid4().hex
            api_ids.append(api_id)
            assert APIAuditLogger.log_request(
                api_id, uuid4().hex, "GET", "/scope-test", None, user_id, "consumer", None,
                None, None, None, 0, None, None, None, context, None,
            )
            assert APIAuditLogger.log_response(api_id, 200, None, None, 0, None, None, None, None,
                                               None, True, affected_project_id=affected)
            assert ActivityLogger.log_activity(user_id, "project_delete", api_id, project_id=context,
                                               affected_project_id=affected)
            real_db_conn.commit()
            cur.execute("SELECT id FROM activity_logs WHERE user_id=%s AND details=%s", (user_id, api_id))
            activity_ids.append(cur.fetchone()["id"])
        cur.execute("SELECT id FROM activity_logs WHERE affected_project_id=%s AND activity_type='project_creation'", (a["id"],))
        trigger_id = cur.fetchone()["id"]
        real_db_conn.commit()

    async with router_client("src.routes.audit_logs", "src.routes.admin_dashboard", "src.routes.projects") as client:
        async def get(path, **params):
            response = await client.get(path, params=params, headers=AUTH)
            assert response.status_code == 200, response.text
            return response.json()

        authenticate(monkeypatch, g.admin, b)
        listing = await get("/admin/audit/logs", user_id=user_id, limit=1)
        assert listing["pagination"]["total"] == 1
        assert [(r["id"], r["project_id"]) for r in listing["logs"]] == [(api_ids[0], a["id"])]
        assert (await get("/admin/audit/logs", project_id=b["id"]))["pagination"]["total"] == 0
        assert (await get("/admin/audit/statistics"))["overview"]["total_requests"] == 1
        events = await get("/admin/audit/security-events")
        assert api_ids[0] in {r["id"] for r in events["events"]}
        assert not {r["id"] for r in events["events"]}.intersection(api_ids[1:] + activity_ids[1:])
        timeline = await get(f"/admin/users/{user_id}/activity")
        assert {r["id"] for r in timeline["timeline"]} == {api_ids[0], activity_ids[0]}
        assert timeline["summary"]["total_activities"] == 2
        feed = await get("/admin/activity", user_id=user_id)
        assert feed["pagination"]["total"] == 1
        assert (await get(f"/admin/activity/{trigger_id}"))["activity"]["id"] == trigger_id
        for invisible in activity_ids[1:]:
            assert (await client.get(f"/admin/activity/{invisible}", headers=AUTH)).status_code == 404
        for source, visible in (("api_audit", api_ids[0]), ("activity", activity_ids[0])):
            for fmt in ("json", "csv"):
                export = await client.post("/admin/audit/export", headers=AUTH, json={
                    "source": source, "format": fmt, "filters": {"user_id": user_id, "allowed_projects": [b["id"]]},
                })
                assert export.status_code == 200, export.text
                rows = export.json() if fmt == "json" else list(csv.DictReader(io.StringIO(export.text)))
                assert [row["id"] for row in rows] == [visible]
        for path in ("/admin/email/logs", "/admin/dashboard/stats", "/admin/health"):
            assert (await client.get(path, headers=AUTH)).status_code == 403

        authenticate(monkeypatch, g.shared, b)
        member_feed = await get(f"/projects/{a['project_hash']}/activity")
        assert trigger_id in {r["id"] for r in member_feed["activities"]}
        assert all(r["project_id"] == a["id"] and "ip_address" not in r for r in member_feed["activities"])

        authenticate(monkeypatch, g.admin, b)
        with real_db_conn.cursor() as cur:
            cur.execute("UPDATE user_group_members SET is_active=0 WHERE id=%s", (g.assignment,))
        real_db_conn.commit()
        assert (await get("/admin/audit/logs"))["pagination"]["total"] == 0
        assert (await get("/admin/activity"))["pagination"]["total"] == 0
        assert (await client.get(f"/admin/users/{user_id}/activity", headers=AUTH)).status_code == 404

        authenticate(monkeypatch, g.root, b)
        assert {r["id"] for r in (await get("/admin/audit/logs", user_id=user_id))["logs"]} == set(api_ids)
        assert (await get(f"/admin/activity/{activity_ids[-1]}"))["activity"]["id"] == activity_ids[-1]


async def test_routes_persist_only_a_verified_resource_project(graph, real_db_conn, monkeypatch):
    a, b = graph.a["project"], graph.b["project"]
    authenticate(monkeypatch, graph.admin, b)
    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(projects.router)
    app.include_router(admin_dashboard.router)
    app.add_middleware(APIAuditMiddleware)

    @app.middleware("http")
    async def session_context(request, call_next):
        request.state.user = SimpleNamespace(**graph.admin)
        request.state.project_id = b["id"]
        return await call_next(request)

    paths = [(f"/projects/{a['project_hash']}/activity", 200, a["id"]),
             ("/admin/activity/types", 200, None),
             (f"/projects/{b['project_hash']}/members", 403, None)]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        for path, status, expected_owner in paths:
            request_id = uuid4().hex
            result = await client.get(path, headers={**AUTH, "X-Request-ID": request_id})
            assert result.status_code == status, result.text
            real_db_conn.rollback()
            with real_db_conn.cursor() as cur:
                cur.execute("SELECT project_id, affected_project_id FROM api_audit_log WHERE request_id=%s", (request_id,))
                assert cur.fetchone() == {"project_id": b["id"], "affected_project_id": expected_owner}


async def test_system_views_keep_global_counters_and_diagnostics_private(graph, monkeypatch, fake_redis):
    async with router_client("src.routes.system") as client:
        for caller in (graph.admin, graph.shared):
            authenticate(monkeypatch, caller, graph.a["project"])
            info = await client.get("/system/info", headers=AUTH)
            assert info.status_code == 200
            assert info.json()["statistics"] == {"authentication_type": "group-based-jwt"}
            health = await client.get("/system/health", headers=AUTH)
            assert health.status_code == 200 and set(health.json()["components"]) == {"database", "redis"}
            assert (await client.get("/system/cache/stats", headers=AUTH)).status_code == 403
            assert (await client.get("/system/rate-limits", headers=AUTH)).status_code == 403
        authenticate(monkeypatch, graph.root, graph.b["project"])
        assert "total_users" in (await client.get("/system/info", headers=AUTH)).json()["statistics"]
        assert (await client.get("/system/cache/stats", headers=AUTH)).status_code == 200
        assert (await client.get("/system/rate-limits", headers=AUTH)).status_code == 200


async def test_global_account_mutations_require_live_root(graph, real_db_conn, fake_redis, monkeypatch):
    g = graph
    user_id, user_hash = g.shared["id"], g.shared["user_hash"]
    role = "role-" + uuid4().hex
    with real_db_conn.cursor() as cur:
        cur.execute("INSERT INTO roles (id, role_hash, role_name, role_display_name) VALUES (%s,%s,%s,%s)",
                    (role, role, role, "Visibility test"))
        real_db_conn.commit()
    jti, family = uuid4().hex, uuid4().hex
    fake_redis.sadd("user_sessions:" + user_id, jti)
    session_key, family_key = "session:" + jti, "refresh_family:" + family
    session = json.dumps({"user_id": user_id, "project_id": g.a["project"]["id"], "family_id": family})
    refresh = json.dumps({"user_id": user_id, "status": "active"})
    fake_redis.set(session_key, session)
    fake_redis.set(family_key, refresh)

    def snapshot():
        real_db_conn.rollback()
        with real_db_conn.cursor() as cur:
            cur.execute("SELECT username, user_type, is_active, role_id FROM users WHERE id=%s", (user_id,))
            user = cur.fetchone()
            cur.execute("SELECT id, is_active FROM user_group_members WHERE user_id=%s ORDER BY id", (user_id,))
            memberships = cur.fetchall()
            cur.execute("SELECT COUNT(*) AS n FROM email_messages")
            return user, memberships, cur.fetchone()["n"], fake_redis.get(session_key), fake_redis.get(family_key)

    path = "/users/" + user_hash
    role_path = f"/roles/users/{user_hash}/role"
    bulk_role = f"/admin/projects/{g.a['project']['project_hash']}/bulk-assign-roles"
    calls = [
        ("PUT", path, {"data": {"username": "new-" + uuid4().hex}}),
        ("PUT", path + "/status", {"params": {"is_active": "false"}}),
        ("PUT", path + "/status", {"params": {"is_active": "true"}}),
        ("DELETE", path, {}), ("POST", path + "/reset-password", {}),
        ("POST", path + "/emails/a-pending-address/resend", {}),
        ("PUT", role_path, {"data": {"role_hash": role}}), ("DELETE", role_path, {}),
        ("POST", "/admin/users/bulk-update", {"data": {"user_hashes": user_hash, "is_active": "false"}}),
        ("POST", "/admin/users/bulk-delete", {"data": {"user_hashes": user_hash, "confirm_deletion": "true"}}),
        ("POST", bulk_role, {"data": {"user_hashes": user_hash, "role_names": role}}),
    ]
    async with router_client("src.routes.users", "src.routes.global_roles", "src.routes.bulk_operations") as client:
        before = snapshot()
        for caller in (g.admin, g.b["user"]):
            # Simulate stale root claims while the authoritative type and assignments are read from MySQL.
            authenticate(monkeypatch, dict(caller, user_type="root"), g.b["project"])
            for method, url, options in calls:
                response = await client.request(method, url, headers=AUTH, **options)
                assert response.status_code == 403, (url, response.text)
        assert snapshot() == before

        authenticate(monkeypatch, g.root, g.a["project"])
        assert (await client.put(role_path, data={"role_hash": role}, headers=AUTH)).status_code == 200
        assert snapshot()[0]["role_id"] == role
        assert (await client.delete(role_path, headers=AUTH)).status_code == 200
        assert snapshot()[0]["role_id"] is None
        for active in (False, True):
            response = await client.put(path + "/status", params={"is_active": active}, headers=AUTH)
            assert response.status_code == 200, response.text
            assert bool(snapshot()[0]["is_active"]) == active
        for value in ("false", "true"):
            response = await client.post("/admin/users/bulk-update", data={"user_hashes": user_hash, "is_active": value},
                                         headers=AUTH)
            assert response.status_code == 200 and response.json()["summary"]["success_count"] == 1, response.text
            assert bool(snapshot()[0]["is_active"]) == (value == "true")
        assert (await client.delete(path, headers=AUTH)).status_code == 200
        user, memberships, *_ = snapshot()
        assert not user["is_active"] and all(not group["is_active"] for group in memberships)
