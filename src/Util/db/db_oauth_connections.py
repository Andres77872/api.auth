"""Database wrappers for provider-agnostic OAuth stored procedures.

Security posture (mirrors ``db_billing``):
- Writes and single-row reads call procedures from
  ``schemas/stored_procedures/19_oauth_connections.sql``. The list reads below are plain
  parameterized SELECTs that return the same rows, so a list costs one query, not one per row.
- Wrapper argument order mirrors SQL exactly; callers use keyword arguments.
- ``get_connection_operational_credentials`` returns
  ciphertext and key metadata for authorised server-side code only; nothing they
  return may reach a DTO, a log line or an error context.
- Error contexts name ids/hashes and field names, never secrets, client ids or URLs.
"""

from __future__ import annotations

import json
from typing import Any, Iterable, Mapping, Sequence

from src.Util.db_config import get_connection
from src.Util.db_error_wrapper import handle_db_operation


JsonParam = Mapping[str, Any] | Sequence[Any] | str | None

_JSON_RESULT_FIELDS = frozenset(
    {"capability_metadata", "restrictions", "provider_params", "rate_limit_overrides", "redirect_uris", "return_origins"}
)
_BOOL_RESULT_FIELDS = frozenset(
    {
        "login_enabled", "link_enabled", "tenant_endpoints_allowed", "has_client_secret", "has_signing_key",
        "catalog_login_enabled", "catalog_link_enabled", "enabled", "project_is_active",
        "project_archived", "default_user_group_is_active", "default_user_group_reaches_project",
    }
)


def _json_param(value: JsonParam) -> str | None:
    if value is None or isinstance(value, str):
        return value
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _decode_json_field(value: Any) -> Any:
    if isinstance(value, (dict, list)) or value is None:
        return value
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return None
    return None


def _row_to_dict(row: tuple[Any, ...] | None, description) -> dict[str, Any] | None:
    if row is None or not description:
        return None
    result = dict(zip([desc[0] for desc in description], row))
    for name in _JSON_RESULT_FIELDS & result.keys():
        result[name] = _decode_json_field(result[name])
    for name in _BOOL_RESULT_FIELDS & result.keys():
        if result[name] is not None:
            result[name] = bool(result[name])
    return result


def _advance_to_result_set(cur) -> bool:
    if cur.description:
        return True
    while cur.nextset():
        if cur.description:
            return True
    return False


def _drain_remaining_result_sets(cur) -> None:
    while cur.nextset():
        pass


def _callproc_one(proc_name: str, args: list[Any], *, context: str, commit: bool = False) -> dict[str, Any] | None:
    def _operation():
        with get_connection() as con:
            cur = con.cursor()
            cur.callproc(proc_name, args)
            result = None
            if _advance_to_result_set(cur):
                description = cur.description
                result = _row_to_dict(cur.fetchone(), description)
            _drain_remaining_result_sets(cur)
            if commit:
                con.commit()
            return result

    return handle_db_operation(_operation, error_context=context)


def _callproc_all(proc_name: str, args: list[Any], *, context: str) -> list[dict[str, Any]]:
    def _operation():
        with get_connection() as con:
            cur = con.cursor()
            cur.callproc(proc_name, args)
            rows: list[dict[str, Any]] = []
            if _advance_to_result_set(cur):
                description = cur.description
                rows = [item for item in (_row_to_dict(row, description) for row in cur.fetchall() or []) if item]
            _drain_remaining_result_sets(cur)
            return rows

    return handle_db_operation(_operation, error_context=context)


# ─────────────────────────────────────────────────────────────────────── catalog

def list_provider_catalog() -> list[dict[str, Any]]:
    return _callproc_all("sp_oauth_catalog_list", [], context="list_oauth_provider_catalog")


def get_provider_catalog_entry(*, provider_type: str) -> dict[str, Any] | None:
    return _callproc_one("sp_oauth_catalog_get", [provider_type], context=f"get_oauth_provider(provider_type={provider_type})")


def set_provider_catalog_status(
    *,
    provider_type: str,
    status: str | None,
    login_enabled: bool | None,
    link_enabled: bool | None,
    capability_metadata: JsonParam = None,
) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_oauth_catalog_set_status",
        [provider_type, status, login_enabled, link_enabled, _json_param(capability_metadata)],
        context=f"set_oauth_provider_status(provider_type={provider_type})",
        commit=True,
    )


# ─────────────────────────────────────────────────────────────────── connections

def create_connection(
    *,
    id: str,
    connection_hash: str,
    provider_type: str,
    owner_project_id: str | None,
    display_name: str,
    client_id: str,
    issuer: str | None,
    discovery_url: str | None,
    authorize_endpoint: str | None,
    token_endpoint: str | None,
    jwks_uri: str | None,
    userinfo_endpoint: str | None,
    scopes: str,
    restrictions: JsonParam,
    provider_params: JsonParam,
    identity_namespace: str,
    created_by: str | None,
) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_oauth_connection_create",
        [
            id, connection_hash, provider_type, owner_project_id, display_name, client_id, issuer,
            discovery_url, authorize_endpoint, token_endpoint, jwks_uri, userinfo_endpoint, scopes,
            _json_param(restrictions), _json_param(provider_params), identity_namespace, created_by,
        ],
        context=f"create_oauth_connection(provider_type={provider_type})",
        commit=True,
    )


def update_connection(
    *,
    id: str,
    display_name: str,
    client_id: str,
    issuer: str | None,
    discovery_url: str | None,
    authorize_endpoint: str | None,
    token_endpoint: str | None,
    jwks_uri: str | None,
    userinfo_endpoint: str | None,
    scopes: str,
    restrictions: JsonParam,
    provider_params: JsonParam,
    identity_namespace: str,
    updated_by: str | None,
) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_oauth_connection_update",
        [
            id, display_name, client_id, issuer, discovery_url, authorize_endpoint, token_endpoint,
            jwks_uri, userinfo_endpoint, scopes, _json_param(restrictions), _json_param(provider_params),
            identity_namespace, updated_by,
        ],
        context=f"update_oauth_connection(id={id})",
        commit=True,
    )


def set_connection_status(*, id: str, status: str, updated_by: str | None) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_oauth_connection_set_status", [id, status, updated_by], context=f"set_oauth_connection_status(id={id})", commit=True
    )


def set_connection_credentials(
    *,
    id: str,
    client_secret_ciphertext: bytes | None,
    client_secret_hmac: bytes | None,
    client_secret_fingerprint: str | None,
    signing_key_ciphertext: bytes | None,
    signing_key_hmac: bytes | None,
    signing_key_fingerprint: str | None,
    credential_key_id: str,
    set_by: str | None,
) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_oauth_connection_set_credentials",
        [
            id, client_secret_ciphertext, client_secret_hmac, client_secret_fingerprint,
            signing_key_ciphertext, signing_key_hmac, signing_key_fingerprint, credential_key_id, set_by,
        ],
        context=f"set_oauth_connection_credentials(id={id})",
        commit=True,
    )


def get_connection_by_hash(*, connection_hash: str) -> dict[str, Any] | None:
    return _callproc_one("sp_oauth_connection_get_by_hash", [connection_hash], context="get_oauth_connection_by_hash")


def get_connection_by_id(*, id: str) -> dict[str, Any] | None:
    return _callproc_one("sp_oauth_connection_get_by_id", [id], context=f"get_oauth_connection_by_id(id={id})")


def get_connection_operational_credentials(*, id: str) -> dict[str, Any] | None:
    """SERVER-ONLY: ciphertext + key metadata for the token exchange."""

    return _callproc_one(
        "sp_oauth_connection_get_operational_credentials", [id], context=f"get_oauth_connection_operational_credentials(id={id})"
    )


# The rows of `sp_oauth_connection_list`, for the admin-scoped list below.
_CONNECTION_LIST_SELECT = """
    SELECT oc.id, oc.connection_hash, oc.provider_type, oc.owner_project_id,
           op.project_hash AS owner_project_hash, op.project_name AS owner_project_name,
           oc.display_name, oc.status, oc.credential_status, oc.credentials_set_at,
           oc.client_secret_fingerprint, oc.identity_namespace, oc.scopes,
           oc.created_at, oc.updated_at,
           c.status AS catalog_status,
           (SELECT COUNT(*) FROM project_oauth_bindings b WHERE b.connection_id = oc.id) AS binding_count
    FROM oauth_connections oc
    JOIN oauth_provider_catalog c ON c.provider_type = oc.provider_type
    LEFT JOIN projects op ON op.id = oc.owner_project_id
"""


def _filled(value: str | None) -> bool:
    # The procedures test `p = ''`, which MySQL answers with trailing spaces ignored.
    return value is not None and bool(value.strip(" "))


def _list_visible_connections(
    *, owner_project_ids: Iterable[str], provider_type: str | None, status: str | None, search: str | None,
    limit: int, offset: int,
) -> tuple[list[dict[str, Any]], int]:
    """`sp_oauth_connection_list` restricted to shared connections and those owned by
    ``owner_project_ids``, filtered before paging. Two queries."""

    ids = sorted({str(project_id) for project_id in owner_project_ids})
    conditions = ["(oc.owner_project_id IS NULL OR oc.owner_project_id IN %s)" if ids else "oc.owner_project_id IS NULL"]
    params: list[Any] = [tuple(ids)] if ids else []
    if _filled(provider_type):
        conditions.append("oc.provider_type = %s")
        params.append(provider_type)
    if _filled(status):
        conditions.append("oc.status = %s")
        params.append(status)
    if _filled(search):
        conditions.append("oc.display_name LIKE %s")
        params.append(f"%{search}%")
    where = " AND ".join(conditions)

    def _operation() -> tuple[list[dict[str, Any]], int]:
        with get_connection() as con:
            cur = con.cursor()
            cur.execute(f"SELECT COUNT(*) FROM oauth_connections oc WHERE {where}", params)
            total = int(cur.fetchone()[0])
            if offset >= total:
                return [], total
            cur.execute(
                f"{_CONNECTION_LIST_SELECT} WHERE {where} ORDER BY oc.display_name, oc.created_at, oc.id"
                " LIMIT %s OFFSET %s",
                [*params, int(limit), int(offset)],
            )
            description = cur.description
            rows = [item for item in (_row_to_dict(row, description) for row in cur.fetchall() or []) if item]
            return rows, total

    return handle_db_operation(_operation, error_context="list_oauth_connections")


def list_connections(
    *, provider_type: str | None = None, status: str | None = None, search: str | None = None, limit: int = 50, offset: int = 0,
    owner_project_ids: Iterable[str] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """One page of connections, by display name, and the total.

    With ``owner_project_ids`` (an admin user's projects) only shared connections and those
    owned by one of those projects are listed and counted.
    """

    if owner_project_ids is not None:
        return _list_visible_connections(
            owner_project_ids=owner_project_ids, provider_type=provider_type, status=status, search=search,
            limit=limit, offset=offset,
        )

    def _operation() -> tuple[list[dict[str, Any]], int]:
        with get_connection() as con:
            cur = con.cursor()
            cur.callproc("sp_oauth_connection_list", [provider_type, status, search, int(limit), int(offset)])
            rows: list[dict[str, Any]] = []
            total = 0
            if _advance_to_result_set(cur):
                description = cur.description
                rows = [item for item in (_row_to_dict(row, description) for row in cur.fetchall() or []) if item]
            if cur.nextset() and cur.description:
                total_row = cur.fetchone()
                total = int(total_row[0]) if total_row else 0
            _drain_remaining_result_sets(cur)
            return rows, total

    return handle_db_operation(_operation, error_context="list_oauth_connections")


def delete_connection(*, id: str, deleted_by: str | None) -> dict[str, Any] | None:
    return _callproc_one("sp_oauth_connection_delete", [id, deleted_by], context=f"delete_oauth_connection(id={id})", commit=True)


# ────────────────────────────────────────────────────────────────────── bindings

def upsert_binding(
    *,
    id: str,
    project_id: str,
    connection_id: str,
    connection_key: str,
    enabled: bool | None,
    login_enabled: bool | None,
    link_enabled: bool | None,
    provisioning_mode: str | None,
    default_user_group_id: str | None,
    existing_user_policy: str | None,
    delivery_mode: str | None,
    state_ttl_seconds: int | None,
    rate_limit_overrides: JsonParam,
    actor: str | None,
) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_oauth_binding_upsert",
        [
            id, project_id, connection_id, connection_key, enabled, login_enabled, link_enabled,
            provisioning_mode, default_user_group_id, existing_user_policy, delivery_mode,
            state_ttl_seconds, _json_param(rate_limit_overrides), actor,
        ],
        context=f"upsert_oauth_binding(connection_key={connection_key})",
        commit=True,
    )


def get_binding(*, project_hash: str, connection_key: str) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_oauth_binding_get", [project_hash, connection_key], context=f"get_oauth_binding(connection_key={connection_key})"
    )


def get_binding_by_ids(*, connection_id: str, binding_id: str) -> dict[str, Any] | None:
    return _callproc_one("sp_oauth_binding_get_by_ids", [connection_id, binding_id], context="get_oauth_binding_by_ids")


def get_binding_by_id(*, binding_id: str) -> dict[str, Any] | None:
    return _callproc_one("sp_oauth_binding_select", [binding_id], context="get_oauth_binding_by_id")


# The rows of `sp_oauth_binding_select`, for many bindings in one query. Keep the two in step:
# tests/integration/test_oauth_binding_reads_real_db.py compares them on a real database.
_RESOLVED_BINDING_SELECT = """
    SELECT b.id AS binding_id, b.connection_key, b.enabled, b.login_enabled, b.link_enabled,
           b.provisioning_mode, b.existing_user_policy, b.delivery_mode,
           b.state_ttl_seconds, b.rate_limit_overrides,
           b.created_at AS binding_created_at, b.updated_at AS binding_updated_at,
           p.id AS project_id, p.project_hash, p.project_name,
           p.is_active AS project_is_active, p.archived AS project_archived,
           b.default_user_group_id, ug.group_hash AS default_user_group_hash,
           ug.group_name AS default_user_group_name, ug.is_active AS default_user_group_is_active,
           EXISTS (
               SELECT 1
               FROM user_group_project_groups ugpg
               JOIN project_groups pg ON pg.id = ugpg.project_group_id AND pg.is_active = 1
               JOIN project_group_members pgm ON pgm.project_group_id = pg.id AND pgm.is_active = 1
               WHERE ugpg.user_group_id = b.default_user_group_id
                 AND ugpg.is_active = 1
                 AND pgm.project_id = b.project_id
           ) AS default_user_group_reaches_project,
           oc.id AS connection_id, oc.connection_hash, oc.provider_type, oc.display_name,
           oc.status AS connection_status, oc.credential_status, oc.client_id,
           oc.issuer, oc.discovery_url, oc.authorize_endpoint, oc.token_endpoint, oc.jwks_uri,
           oc.userinfo_endpoint, oc.scopes, oc.restrictions, oc.provider_params,
           oc.identity_namespace, oc.owner_project_id,
           c.status AS catalog_status, c.login_enabled AS catalog_login_enabled,
           c.link_enabled AS catalog_link_enabled, c.tenant_endpoints_allowed,
           (SELECT JSON_ARRAYAGG(u.url) FROM project_oauth_allowed_urls u
             WHERE u.binding_id = b.id AND u.kind = 'redirect_uri') AS redirect_uris,
           (SELECT JSON_ARRAYAGG(u.url) FROM project_oauth_allowed_urls u
             WHERE u.binding_id = b.id AND u.kind = 'return_origin') AS return_origins
    FROM project_oauth_bindings b
    JOIN projects p ON p.id = b.project_id
    JOIN oauth_connections oc ON oc.id = b.connection_id
    JOIN oauth_provider_catalog c ON c.provider_type = oc.provider_type
    LEFT JOIN user_groups ug ON ug.id = b.default_user_group_id
"""


def _select_all(sql: str, params: list[Any], *, context: str) -> list[dict[str, Any]]:
    def _operation():
        with get_connection() as con:
            cur = con.cursor()
            cur.execute(sql, params)
            description = cur.description
            return [item for item in (_row_to_dict(row, description) for row in cur.fetchall() or []) if item]

    return handle_db_operation(_operation, error_context=context)


def list_bindings_for_project(*, project_hash: str) -> list[dict[str, Any]]:
    """A project's bindings, fully resolved like `get_binding_by_id`, by connection key. One query."""

    return _select_all(
        _RESOLVED_BINDING_SELECT + " WHERE p.project_hash = %s ORDER BY b.connection_key",
        [project_hash],
        context="list_oauth_bindings_for_project",
    )


def list_bindings_for_connection(*, connection_id: str) -> list[dict[str, Any]]:
    """The bindings that use a connection, fully resolved, by project name (ties by binding). One query."""

    return _select_all(
        _RESOLVED_BINDING_SELECT + " WHERE b.connection_id = %s ORDER BY p.project_name, b.id",
        [connection_id],
        context="list_oauth_bindings_for_connection",
    )


def delete_binding(*, binding_id: str) -> dict[str, Any] | None:
    return _callproc_one("sp_oauth_binding_delete", [binding_id], context="delete_oauth_binding", commit=True)


def add_binding_url(*, id: str, binding_id: str, kind: str, url: str, url_hash: bytes, created_by: str | None) -> dict[str, Any] | None:
    return _callproc_one(
        "sp_oauth_binding_url_add", [id, binding_id, kind, url, url_hash, created_by], context=f"add_oauth_binding_url(kind={kind})", commit=True
    )


def remove_binding_url(*, binding_id: str, url_id: str) -> dict[str, Any] | None:
    return _callproc_one("sp_oauth_binding_url_remove", [binding_id, url_id], context="remove_oauth_binding_url", commit=True)


def list_binding_urls(*, binding_id: str) -> list[dict[str, Any]]:
    return _callproc_all("sp_oauth_binding_urls", [binding_id], context="list_oauth_binding_urls")


def list_binding_urls_for_bindings(*, binding_ids: Iterable[str]) -> dict[str, list[dict[str, Any]]]:
    """The allow-list rows of many bindings in one query, keyed by binding id.

    Each list has the rows and order of `sp_oauth_binding_urls`: by kind, then creation, with
    ties broken by row id. A binding without URLs maps to an empty list.
    """

    ids = sorted({str(binding_id) for binding_id in binding_ids})
    if not ids:
        return {}
    rows = _select_all(
        "SELECT id, binding_id, kind, url, created_at FROM project_oauth_allowed_urls"
        " WHERE binding_id IN %s ORDER BY binding_id, kind, created_at, id",
        [tuple(ids)],
        context="list_oauth_binding_urls_for_bindings",
    )
    grouped: dict[str, list[dict[str, Any]]] = {binding_id: [] for binding_id in ids}
    for row in rows:
        grouped.setdefault(str(row["binding_id"]), []).append(row)
    return grouped


__all__ = [
    "add_binding_url",
    "create_connection",
    "delete_binding",
    "delete_connection",
    "get_binding",
    "get_binding_by_id",
    "get_binding_by_ids",
    "get_connection_by_hash",
    "get_connection_by_id",
    "get_connection_operational_credentials",
    "get_provider_catalog_entry",
    "list_binding_urls",
    "list_binding_urls_for_bindings",
    "list_bindings_for_connection",
    "list_bindings_for_project",
    "list_connections",
    "list_provider_catalog",
    "remove_binding_url",
    "set_connection_credentials",
    "set_connection_status",
    "set_provider_catalog_status",
    "update_connection",
    "upsert_binding",
]
