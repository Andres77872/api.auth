"""Authorization and Redis effects of the three administrative cache operations."""

from unittest.mock import patch

import pytest

from src.routes import system
from src.Util import auth_lifecycle
from src.Util.Models import EnhancedUserLogin
from src.Util.cache_manager import cache_manager
from tests.integration.admin_scope_support import (
    ADMIN, ASSIGNMENTS, AUTH, CONSUMER_ADMIN, MEMBER_B, PROJECT_A, PROJECT_B, ROOT,
    directory, router_client, session_for,
)

pytestmark = pytest.mark.usefixtures("patched_db_error_logger")

CLEAR = "/system/cache/clear"
USER = "/system/cache/invalidate/user/"
PROJECT = "/system/cache/invalidate/project/"


@pytest.fixture
async def client():
    async with router_client("src.routes.system") as http_client:
        yield http_client


@pytest.fixture
def sessions(fake_redis):
    pairs = {}
    for user, project in ((ROOT, None), (ROOT, PROJECT_A), (ROOT, PROJECT_B), (MEMBER_B, PROJECT_B)):
        if project is None:
            pair = auth_lifecycle.issue_platform_token_pair(user=user)
        else:
            pair = auth_lifecycle.issue_project_token_pair(user=user, project=project)
            assert cache_manager.set_access_check(user.id, project.id, {"allowed": True})
        project_id = project.id if project else None
        pairs[user.id, project_id] = pair
        assert cache_manager.set_session_full(pair.access_claims["jti"], EnhancedUserLogin(
            user_id=user.id, user_hash=user.user_hash, user_type=user.user_type, project_id=project_id,
            scope=pair.access_claims["scope"], session_length=pair.expires_in, access_token=pair.access_token,
        ))
    # Permissions belong to the account, even when their names contain a project ID.
    assert cache_manager.set_permission_check(ROOT.id, f"report_{PROJECT_A.id}_read", True)
    assert cache_manager.set_user_type(ROOT.id, ROOT.user_type)
    assert cache_manager.set_user_type(MEMBER_B.id, MEMBER_B.user_type)
    fake_redis.set(f"role:{ROOT.id}_{PROJECT_A.id}_editor", "legacy")
    return pairs


def _snapshot(redis):
    return {key: redis.dump(key) for key in redis.scan_iter()}


@pytest.mark.parametrize(("caller", "path"), [
    (ADMIN, CLEAR),
    (ADMIN, USER + ADMIN.user_hash),
    (ADMIN, USER + ROOT.user_hash),
    (ADMIN, USER + "unknown"),
    (ADMIN, PROJECT + PROJECT_B.id),
    (ADMIN, PROJECT + "unknown"),
    (CONSUMER_ADMIN, CLEAR),
    (CONSUMER_ADMIN, USER + MEMBER_B.user_hash),
    (CONSUMER_ADMIN, PROJECT + PROJECT_A.id),
])
async def test_denial_precedes_maintenance_and_user_lookup(caller, path, client, fake_redis, sessions):
    before = _snapshot(fake_redis)
    with (
        directory(session_for(caller)),
        patch("src.Util.db.get_user_by_hash") as target_lookup,
        patch.object(system, "cache_manager", wraps=cache_manager) as maintenance,
    ):
        response = await client.post(path, headers=AUTH)

    assert response.status_code == 403, response.text
    assert response.json()["error"]["code"] == "AUTHZ_2001"
    target_lookup.assert_not_called()
    assert maintenance.mock_calls == []
    assert _snapshot(fake_redis) == before


@pytest.mark.parametrize("target", [None, ROOT, MEMBER_B], ids=["global", "own-account", "other-account"])
async def test_root_ends_current_access_sessions_and_preserves_refresh(target, client, fake_redis, sessions):
    path = USER + target.user_hash if target else CLEAR
    with directory(session_for(ROOT)):
        response = await client.post(path, headers=AUTH)

    assert response.status_code == 200, response.text
    for (user_id, project_id), pair in sessions.items():
        keep_session = target is not None and user_id != target.id
        jti = pair.access_claims["jti"]
        assert bool(fake_redis.exists(f"session:{jti}")) == keep_session
        if target is not None:
            assert bool(fake_redis.exists(f"session_full:{jti}")) == keep_session
        if project_id is not None:
            assert (cache_manager.get_access_check(user_id, project_id) is not None) == keep_session
        assert (cache_manager.get_user_type(user_id) is not None) == keep_session
        assert fake_redis.exists(f"refresh_family:{pair.refresh_claims['family_id']}")
        assert fake_redis.exists(f"refresh_token:{pair.refresh_claims['jti']}")
    permission = cache_manager.get_permission_check(ROOT.id, f"report_{PROJECT_A.id}_read")
    expected_permission = True if target is MEMBER_B else None
    assert permission is expected_permission

    platform = sessions[ROOT.id, None]
    rotation = auth_lifecycle.rotate_refresh_family(platform.refresh_token, get_user_by_hash_fn=lambda _: ROOT)
    assert fake_redis.exists(f"session:{rotation.token_pair.access_claims['jti']}")


async def test_assigned_admin_clears_only_owned_project_entries(client, fake_redis, sessions):
    expected = _snapshot(fake_redis)
    del expected[f"access:{ROOT.id}_{PROJECT_A.id}".encode()]
    with directory(session_for(ADMIN)):
        response = await client.post(PROJECT + PROJECT_A.id, headers=AUTH)
        empty = await client.post(PROJECT + PROJECT_A.id, headers=AUTH)

    assert response.status_code == 200, response.text
    assert empty.status_code == 200, empty.text
    assert _snapshot(fake_redis) == expected


@pytest.mark.parametrize("change", ["assignment_removed", "admin_demoted"])
async def test_scope_is_read_again_for_the_same_session(change, monkeypatch, client, fake_redis, sessions):
    with directory(session_for(ADMIN)):
        allowed = await client.post(PROJECT + PROJECT_A.id, headers=AUTH)
        assert allowed.status_code == 200, allowed.text
        assert cache_manager.set_access_check(ROOT.id, PROJECT_A.id, {"allowed": True})
        if change == "assignment_removed":
            monkeypatch.delitem(ASSIGNMENTS, ADMIN.id)
        else:
            monkeypatch.setattr(ADMIN, "user_type", "consumer")
        before = _snapshot(fake_redis)
        with patch.object(system, "cache_manager", wraps=cache_manager) as maintenance:
            denied = await client.post(PROJECT + PROJECT_A.id, headers=AUTH)

    assert denied.status_code == 403, denied.text
    assert maintenance.mock_calls == []
    assert _snapshot(fake_redis) == before


@pytest.mark.parametrize("path", [CLEAR, USER + MEMBER_B.user_hash])
async def test_root_demotion_blocks_maintenance_on_the_existing_session(path, monkeypatch, client, fake_redis, sessions):
    before = _snapshot(fake_redis)
    with directory(session_for(ROOT)):
        monkeypatch.setattr(ROOT, "user_type", "admin")
        response = await client.post(path, headers=AUTH)
    assert response.status_code == 403, response.text
    assert _snapshot(fake_redis) == before


async def test_root_can_clean_up_legacy_entries_for_a_removed_project(client, fake_redis, sessions):
    expected = _snapshot(fake_redis)
    fake_redis.mset({"access:old_user_removed": "old", "permission:user_removed_read": "old",
                     "role:user_removed_editor": "old"})
    with directory(session_for(ROOT)):
        response = await client.post(PROJECT + "removed", headers=AUTH)
        empty = await client.post(PROJECT + "removed", headers=AUTH)
    assert response.status_code == 200, response.text
    assert empty.status_code == 200, empty.text
    assert _snapshot(fake_redis) == expected


@pytest.mark.parametrize(("path", "status"), [(USER + "missing", 404), (PROJECT + "invalid.id", 400)])
async def test_existing_input_errors_preserve_state(path, status, client, fake_redis, sessions):
    before = _snapshot(fake_redis)
    with directory(session_for(ROOT)):
        response = await client.post(path, headers=AUTH)
    assert response.status_code == status, response.text
    assert _snapshot(fake_redis) == before


async def test_partial_session_deletion_reports_failure_and_can_be_retried(client, fake_redis, sessions, monkeypatch):
    from redis.exceptions import ConnectionError as RedisConnectionError

    target = sessions[MEMBER_B.id, PROJECT_B.id]
    key = f"session:{target.access_claims['jti']}".encode()
    delete = fake_redis.delete
    with directory(session_for(ROOT)):
        with monkeypatch.context() as fault:
            def delete_except_target(*keys):
                if key in keys:
                    raise RedisConnectionError("session deletion unavailable")
                return delete(*keys)

            fault.setattr(fake_redis, "delete", delete_except_target)
            failed = await client.post(USER + MEMBER_B.user_hash, headers=AUTH)
        assert failed.status_code == 500
        assert fake_redis.exists(key)
        retry = await client.post(USER + MEMBER_B.user_hash, headers=AUTH)

    assert retry.status_code == 200
    assert not fake_redis.exists(key)
    assert fake_redis.exists(f"session:{sessions[ROOT.id, None].access_claims['jti']}")
