"""User list search: words over username, email and user hash, with bounded inputs.

`GET /users/list` and `GET /users/search/query` share one directory predicate. A search is split
into words; each must appear in the username, the primary email or the user hash, and LIKE
wildcards match themselves. The search route reports how many users matched beyond its limit.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from src.Util.admin_scope import ADMIN_USER_TYPE, ROOT_USER_TYPE, AdminScope
from src.Util.db.db_user_directory import user_directory_filter
from tests.integration.admin_scope_support import (
    ADMIN, AUTH, MEMBER_A, ROOT, directory, router_client, session_for,
)


pytestmark = pytest.mark.usefixtures("patched_db_error_logger")

USERS_ROUTES = "src.routes.users"
SEARCH_PREDICATE = "(u.username LIKE %s OR u.email LIKE %s OR u.user_hash LIKE %s)"


def test_every_search_word_must_match_the_username_email_or_hash():
    predicate, params = user_directory_filter(AdminScope("root", ROOT_USER_TYPE), search="Ann  100%_sure Ann")

    assert predicate.count(SEARCH_PREDICATE) == 2
    assert params == ["%ann%"] * 3 + [r"%100\%\_sure%"] * 3


def test_a_blank_search_filters_nothing():
    scope = AdminScope("admin", ADMIN_USER_TYPE, frozenset({"prj-A"}))

    assert user_directory_filter(scope, search="  ") == user_directory_filter(scope)


async def _get(caller, path, params, rows=(), total=0):
    query = MagicMock(return_value=([vars(user) for user in rows], total))
    extra = [(f"{USERS_ROUTES}.directory_page", query)]
    with directory(session_for(caller), extra=extra):
        async with router_client(USERS_ROUTES) as client:
            response = await client.get(path, params=params, headers=AUTH)
    return response, query


@pytest.mark.asyncio
async def test_search_reports_every_match_beyond_its_limit():
    response, query = await _get(ADMIN, "/users/search/query", {"q": "member", "limit": 1}, rows=[MEMBER_A], total=7)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["total_results"] == 1
    assert body["total_matches"] == 7
    assert query.call_args.kwargs["search"] == "member"
    assert query.call_args.kwargs["limit"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path, params",
    [
        ("/users/list", {"limit": 1001}),
        ("/users/list", {"search": "x" * 201}),
        ("/users/search/query", {"q": "x" * 201}),
    ],
    ids=["list-limit", "list-search", "search-q"],
)
async def test_oversized_list_inputs_are_rejected_before_any_query(path, params):
    response, query = await _get(ROOT, path, params)

    assert response.status_code == 400, response.text
    assert response.json()["error"]["code"] == "VAL_3001"
    query.assert_not_called()


@pytest.mark.asyncio
async def test_the_list_accepts_the_largest_page_and_a_full_length_search():
    response, query = await _get(ROOT, "/users/list", {"limit": 1000, "search": "x" * 200}, rows=[MEMBER_A], total=1)

    assert response.status_code == 200, response.text
    assert query.call_args.kwargs["limit"] == 1000
    assert response.json()["pagination"]["total"] == 1
