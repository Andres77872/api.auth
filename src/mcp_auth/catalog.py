"""Durable OAuth registrations and the separately administered local tool policies."""

import json
import secrets
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field

import pymysql

from src.assistant.catalog import SKILLS, ToolSpec
from src.mcp_auth.bindings import Binding, backfill, reconcile, security_generation
from src.mcp_auth.config import (
    ACCESS_SCOPE,
    INTERNAL_RESOURCE,
    PROJECT_SCOPE,
    OAuthClient,
    digest,
)
from src.Util.db.db_user_groups import get_user_accessible_projects
from src.Util.db.db_users import get_admin_project_assignments_with_details
from src.Util.db_config import get_connection

PROJECT_TOOL = "get_current_project"
PROJECT_DESCRIPTION = "Read the identifier and name of the authorized project."


class CatalogConflict(ValueError):
    """The record already exists or changed after the operator opened it."""


@dataclass(frozen=True)
class Resource:
    resource_id: str
    audience: str
    display_name: str
    project_hashes: tuple[str, ...] | None
    enabled: bool
    revision: int
    secret_digest: str | None = field(default=None, repr=False)
    admin_only: bool = False
    security_revision: int | None = None
    profiles: tuple[str, ...] = ()

    @property
    def scope(self):
        return PROJECT_SCOPE if self.resource_id == INTERNAL_RESOURCE else ACCESS_SCOPE

    def accepts_project(self, project):
        if not project or len(project) > 255:
            return False
        if self.project_hashes is None:
            return True
        return project in self.project_hashes


def public_info(item):
    info = asdict(item)
    info["has_secret"] = bool(info.pop("secret_digest"))
    info.pop("security_revision", None)
    if isinstance(item, OAuthClient):
        info["bindings"] = [dict(link.projection(), resource_id=link.resource_id)
                            for link in item.bindings or ()]
    return info


class Catalog:
    def __init__(self, operations: dict[str, ToolSpec] | None = None):
        self.operations = operations or {}

    def login_projects(self, user_id, user_type, resource):
        """Use the same live membership and admin assignments as project sign-in."""
        if user_type == "admin":
            rows = get_admin_project_assignments_with_details(user_id)
            projects = ((r["project_hash"], r["project_name"]) for r in rows)
        else:
            # The stored procedure returns all active, unarchived projects for root.
            projects = ((p.project_hash, p.project_name) for p in get_user_accessible_projects(user_id))
        return {key: name for key, name in projects if resource.accepts_project(key)}

    @contextmanager
    def cursor(self):
        db = get_connection()
        try:
            with db.cursor(pymysql.cursors.DictCursor) as cur:
                yield cur
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def bootstrap(self, config):
        """Initialize the built-in service without granting access or creating clients."""
        with self.cursor() as cur:
            cur.execute(
                """INSERT INTO mcp_oauth_resources
                (resource_id,audience,audience_digest,display_name,project_hashes,enabled)
                VALUES (%s,%s,UNHEX(SHA2(%s,256)),%s,JSON_ARRAY(),FALSE)
                ON DUPLICATE KEY UPDATE resource_id=resource_id""",
                (INTERNAL_RESOURCE, config.resource, config.resource, "api.auth"),
            )
            cur.execute("SELECT audience FROM mcp_oauth_resources WHERE resource_id=%s", (INTERNAL_RESOURCE,))
            row = cur.fetchone()
            if not row or row["audience"] != config.resource:
                raise ValueError("The registered api.auth MCP audience must match PUBLIC_API_BASE_URL + /mcp")
            backfill(cur)
            defaults = [(PROJECT_TOOL, True)]
            defaults.extend((tool.id, not tool.mutates) for tool in self.operations.values())
            cur.executemany(
                """INSERT INTO mcp_internal_tool_policies (tool_name,enabled,required_permissions)
                VALUES (%s,%s,JSON_ARRAY()) ON DUPLICATE KEY UPDATE tool_name=tool_name""",
                defaults,
            )
            cur.execute(
                """INSERT INTO mcp_internal_settings (singleton,client_ids,enabled_skills)
                VALUES (1,JSON_ARRAY(),%s) ON DUPLICATE KEY UPDATE singleton=singleton""",
                (json.dumps(list(SKILLS)),),
            )

    @staticmethod
    def _resource(row):
        projects = json.loads(row["project_hashes"])
        return Resource(
            row["resource_id"],
            row["audience"],
            row["display_name"],
            tuple(projects) if projects is not None else None,
            bool(row["enabled"]),
            row["revision"],
            row["secret_digest"],
            bool(row.get("admin_only", False)),
            security_generation(row),
            tuple(json.loads(row.get("profiles") or "[]")),
        )

    @staticmethod
    def _client(row, bindings):
        links = tuple(Binding.from_row(item) for item in bindings if item["enabled"])
        ids = tuple(json.loads(row["resource_ids"]))
        if row["non_revoking_edits"] is None or set(ids) != {item.resource_id for item in links}:
            raise pymysql.DatabaseError("MCP client and binding projection disagree")
        return OAuthClient(
            row["client_id"],
            tuple(json.loads(row["redirect_uris"])),
            row["display_name"],
            ids,
            row["secret_digest"],
            bool(row["enabled"]),
            row["revision"],
            security_generation(row),
            links,
        )

    def resource_for(self, audience):
        if not audience:
            return None
        with self.cursor() as cur:
            cur.execute(
                "SELECT * FROM mcp_oauth_resources WHERE audience_digest=UNHEX(SHA2(%s,256))", (audience,)
            )
            row = cur.fetchone()
        return self._resource(row) if row and row["audience"] == audience else None

    def resource_by_id(self, resource_id):
        with self.cursor() as cur:
            cur.execute("SELECT * FROM mcp_oauth_resources WHERE resource_id=%s", (resource_id,))
            row = cur.fetchone()
        return self._resource(row) if row else None

    def client(self, client_id):
        with self.cursor() as cur:
            cur.execute("SELECT * FROM mcp_oauth_clients WHERE client_id=%s", (client_id,))
            row = cur.fetchone()
            if not row or row["client_id"] != client_id:
                return None
            cur.execute("SELECT * FROM mcp_oauth_bindings WHERE client_id=%s ORDER BY resource_id", (client_id,))
            return self._client(row, cur.fetchall())

    def resource_bindings(self, resource):
        """Never expose another audience, a secret, a callback or any user information."""
        with self.cursor() as cur:
            cur.execute("""SELECT b.* FROM mcp_oauth_bindings b
                JOIN mcp_oauth_clients c ON c.client_id=b.client_id
                JOIN mcp_oauth_resources r ON r.resource_id=b.resource_id
                WHERE b.resource_id=%s AND r.enabled AND c.enabled AND b.enabled
                  AND b.profile IS NOT NULL AND r.revision=%s
                  AND JSON_CONTAINS(c.resource_ids, JSON_QUOTE(b.resource_id))
                ORDER BY b.client_id""", (resource.resource_id, resource.revision))
            return [dict(Binding.from_row(row).projection(), client_id=row["client_id"])
                    for row in cur.fetchall() if row["profile"] in resource.profiles]

    @staticmethod
    def _settings(cur):
        cur.execute("SELECT * FROM mcp_internal_settings WHERE singleton=1")
        record = cur.fetchone()
        if not record:
            raise pymysql.OperationalError("Missing internal MCP settings")
        return {
            "client_ids": json.loads(record["client_ids"]),
            "enabled_skills": json.loads(record["enabled_skills"]),
            "mutations_enabled": bool(record["mutations_enabled"]),
            "revision": record["revision"],
        }

    def settings(self):
        with self.cursor() as cur:
            return self._settings(cur)

    def save_settings(self, data):
        if set(data.enabled_skills) - SKILLS.keys():
            raise ValueError("Unknown assistant skill")
        with self.cursor() as cur:
            if data.client_ids:
                self._references(
                    cur,
                    """SELECT client_id FROM mcp_oauth_clients
                    WHERE JSON_CONTAINS(resource_ids, JSON_QUOTE('api-auth-mcp')) AND client_id""",
                    data.client_ids,
                    lock=True,
                )
            cur.execute(
                """UPDATE mcp_internal_settings SET client_ids=%s, enabled_skills=%s, mutations_enabled=%s,
                revision=revision+1 WHERE singleton=1 AND revision=%s""",
                (
                    json.dumps(list(dict.fromkeys(data.client_ids))),
                    json.dumps(list(dict.fromkeys(data.enabled_skills))),
                    data.mutations_enabled,
                    data.revision,
                ),
            )
            self._changed(cur)
        return {"id": INTERNAL_RESOURCE}

    def policies(self, *, tool_name=None, include_agent=True):
        """Read both gates in one snapshot, loading a single rule for a direct call."""
        with self.cursor() as cur:
            settings = self._settings(cur) if include_agent else None
            if not include_agent or tool_name:
                cur.execute(
                    "SELECT * FROM mcp_internal_tool_policies WHERE tool_name=%s",
                    (tool_name if include_agent else PROJECT_TOOL,),
                )
            else:
                cur.execute("SELECT * FROM mcp_internal_tool_policies ORDER BY tool_name")
            rules = {}
            for row in cur.fetchall():
                name = row["tool_name"]
                if name == PROJECT_TOOL or name in self.operations:
                    rules[name] = {
                        "tool_name": name,
                        "enabled": bool(row["enabled"]),
                        "required_permissions": json.loads(row["required_permissions"]),
                        "revision": row["revision"],
                    }
            return settings, rules

    def overview(self):
        with self.cursor() as cur:
            cur.execute("SELECT * FROM mcp_oauth_resources ORDER BY display_name,resource_id")
            resources = [public_info(self._resource(row)) for row in cur.fetchall()]
            cur.execute("SELECT * FROM mcp_oauth_clients ORDER BY display_name,client_id")
            registrations = cur.fetchall()
            cur.execute("SELECT * FROM mcp_oauth_bindings WHERE enabled=TRUE ORDER BY resource_id")
            links = {}
            for row in cur.fetchall():
                links.setdefault(row["client_id"], []).append(row)
            clients = [public_info(self._client(row, links.get(row["client_id"], ()))) for row in registrations]
            cur.execute(
                "SELECT project_hash,project_name FROM projects WHERE is_active=1 AND COALESCE(archived,0)=0 ORDER BY project_name"
            )
            projects = list(cur.fetchall())
            cur.execute(
                "SELECT permission_name FROM global_permissions WHERE is_active=1 ORDER BY permission_name"
            )
            permissions = [r["permission_name"] for r in cur.fetchall()]
        settings, rules = self.policies()
        tools = []
        for name, rule in rules.items():
            spec = self.operations.get(name)
            tools.append(
                {
                    **rule,
                    "description": spec.description if spec else PROJECT_DESCRIPTION,
                    "skill": spec.skill if spec else None,
                    "mutates": bool(spec and spec.mutates),
                    "method": spec.method if spec else None,
                    "path": spec.path if spec else None,
                }
            )
        return {
            "resources": resources,
            "clients": clients,
            "tools": tools,
            "internal": settings,
            "skills": [{"id": key, "name": info[0]} for key, info in SKILLS.items()],
            "projects": projects,
            "permissions": permissions,
        }

    @staticmethod
    def _references(cur, query, values, *, lock=False):
        if values:
            statement = query + " IN (" + ",".join(["%s"] * len(values)) + ")"
            cur.execute(statement + (" FOR UPDATE" if lock else ""), tuple(values))
            found = {next(iter(row.values())) for row in cur.fetchall()}
            if set(values) != found:
                raise ValueError("One or more selected records do not exist")

    @staticmethod
    def _changed(cur):
        if cur.rowcount != 1:
            raise CatalogConflict("The record changed or does not exist. Reload and try again.")

    def save_resource(self, data, resource_id=None):
        if not resource_id and self.client(data.audience):
            raise ValueError("A resource cannot use a client's identifier as its audience.")
        with self.cursor() as cur:
            self._references(cur, "SELECT project_hash FROM projects WHERE project_hash", data.project_hashes)
            if resource_id:
                cur.execute("SELECT * FROM mcp_oauth_resources WHERE resource_id=%s FOR UPDATE", (resource_id,))
                current = cur.fetchone()
                if not current:
                    raise CatalogConflict("The service is no longer available.")
                # Older dashboards omit the flag. A routine edit must never downgrade the resource.
                admin_only = (data.admin_only if "admin_only" in data.model_fields_set
                              else bool(current.get("admin_only")))
                if admin_only and (current["resource_id"] == INTERNAL_RESOURCE
                                   or not data.project_hashes or len(data.project_hashes) != 1):
                    raise ValueError("Select one project for an external administrative service.")
                if current["revision"] != data.revision:
                    raise CatalogConflict("Stale resource revision.")
                existing = self._resource(current)
                profiles = tuple(data.profiles) if "profiles" in data.model_fields_set else existing.profiles
                if resource_id == INTERNAL_RESOURCE and profiles:
                    raise ValueError("Internal tools have their own policies.")
                if set(existing.profiles) - set(profiles):
                    cur.execute("SELECT DISTINCT profile FROM mcp_oauth_bindings "
                                "WHERE resource_id=%s AND enabled AND profile IS NOT NULL", (resource_id,))
                    if any(row["profile"] not in profiles for row in cur.fetchall()):
                        raise ValueError("Change the active client assignments before removing a profile.")
                projects = None if data.project_hashes is None else sorted(data.project_hashes)
                old_projects = None if existing.project_hashes is None else sorted(existing.project_hashes)
                security_change = (data.enabled, projects, admin_only) != (
                    existing.enabled, old_projects, existing.admin_only)
                if not security_change and (data.display_name, profiles) == (existing.display_name, existing.profiles):
                    return {"id": resource_id}
                cur.execute(
                    """UPDATE mcp_oauth_resources SET display_name=%s,project_hashes=%s,enabled=%s,admin_only=%s,
                            profiles=%s,non_revoking_edits=non_revoking_edits+%s,revision=revision+1 WHERE resource_id=%s AND revision=%s""",
                    (data.display_name, json.dumps(data.project_hashes), data.enabled, admin_only,
                     json.dumps(profiles), int(not security_change), resource_id, data.revision),
                )
                self._changed(cur)
                return {"id": resource_id}
            resource_id, secret = "rs_" + secrets.token_hex(12), secrets.token_urlsafe(40)
            cur.execute(
                """INSERT INTO mcp_oauth_resources
                        (resource_id,audience,audience_digest,display_name,project_hashes,enabled,secret_digest,admin_only,
                         profiles,non_revoking_edits)
                        VALUES (%s,%s,UNHEX(SHA2(%s,256)),%s,%s,%s,%s,%s,%s,0)""",
                (
                    resource_id,
                    data.audience,
                    data.audience,
                    data.display_name,
                    json.dumps(data.project_hashes),
                    data.enabled,
                    digest(secret),
                    data.admin_only,
                    json.dumps(data.profiles),
                ),
            )
            return {"id": resource_id, "secret": secret}

    def save_published_client(self, data, client_id=None):
        """Only an administrator's document import can change the registered callback set."""
        if client_id is not None and client_id != data.client_metadata_url:
            raise ValueError("The registered client identifier cannot change.")
        if self.resource_for(data.client_metadata_url):
            raise ValueError("A client cannot use a resource audience as its identifier.")
        return self._write_client(data.registration(), client_id, published_id=data.client_metadata_url)

    def save_client(self, data, client_id=None):
        if client_id and client_id.startswith("https://"):
            previous = self.client(client_id)
            if not previous or previous.revision != data.revision:
                raise CatalogConflict("The record changed or does not exist. Reload and try again.")
            if set(data.redirect_uris) != set(previous.redirect_uris):
                raise ValueError("Reimport the published document to change callbacks.")
        return self._write_client(data, client_id)

    def _write_client(self, data, client_id, *, published_id=None):
        with self.cursor() as cur:
            self._references(cur, "SELECT resource_id FROM mcp_oauth_resources WHERE resource_id",
                             sorted(data.resource_ids), lock=True)
            values = (data.display_name, json.dumps(data.redirect_uris), json.dumps(data.resource_ids), data.enabled)
            if not client_id:
                client_id = published_id or "app_" + secrets.token_hex(12)
                secret = secrets.token_urlsafe(40) if data.confidential else None
                cur.execute(
                    """INSERT INTO mcp_oauth_clients
                        (display_name,redirect_uris,resource_ids,enabled,client_id,secret_digest,non_revoking_edits)
                        VALUES (%s,%s,%s,%s,%s,%s,0)""",
                    (*values, client_id, digest(secret) if secret else None),
                )
                reconcile(cur, client_id, data.resource_ids, data.bindings, {})
                return {"id": client_id, **({"secret": secret} if secret else {})}

            cur.execute("SELECT * FROM mcp_oauth_clients WHERE client_id=%s FOR UPDATE", (client_id,))
            row = cur.fetchone()
            if not row or row["client_id"] != client_id or row["revision"] != data.revision:
                raise CatalogConflict("Stale client revision.")
            cur.execute("SELECT * FROM mcp_oauth_bindings WHERE client_id=%s FOR UPDATE", (client_id,))
            previous = {r["resource_id"]: r for r in cur.fetchall()}
            old = self._client(row, previous.values())
            changes = reconcile(cur, client_id, data.resource_ids, data.bindings, previous)
            security_change = (set(data.redirect_uris), data.enabled) != (set(old.redirect_uris), old.enabled)
            if not changes and not security_change and old.display_name == data.display_name:
                return {"id": client_id}
            cur.execute(
                """UPDATE mcp_oauth_clients SET display_name=%s,redirect_uris=%s,resource_ids=%s,enabled=%s,
                    non_revoking_edits=non_revoking_edits+%s,revision=revision+1 WHERE client_id=%s AND revision=%s""",
                (*values, int(not security_change), client_id, data.revision),
            )
            self._changed(cur)
            # Re-linking the internal service never restores an earlier root opt-in.
            if INTERNAL_RESOURCE in old.resource_ids and INTERNAL_RESOURCE not in data.resource_ids:
                cur.execute("SELECT client_ids FROM mcp_internal_settings WHERE singleton=1 FOR UPDATE")
                clients = json.loads(cur.fetchone()["client_ids"])
                if client_id in clients:
                    clients.remove(client_id)
                    cur.execute("UPDATE mcp_internal_settings SET client_ids=%s,revision=revision+1 "
                                "WHERE singleton=1", (json.dumps(clients),))
            return {"id": client_id}

    def rotate(self, kind, identifier, revision):
        secret = secrets.token_urlsafe(40)
        with self.cursor() as cur:
            if kind == "client":
                cur.execute(
                    """UPDATE mcp_oauth_clients SET secret_digest=%s,revision=revision+1
                            WHERE client_id=%s AND revision=%s AND secret_digest IS NOT NULL""",
                    (digest(secret), identifier, revision),
                )
            else:
                cur.execute(
                    """UPDATE mcp_oauth_resources SET secret_digest=%s,revision=revision+1
                            WHERE resource_id=%s AND revision=%s""",
                    (digest(secret), identifier, revision),
                )
            self._changed(cur)
        return {"id": identifier, "secret": secret}

    def save_policy(self, name, data):
        if name != PROJECT_TOOL and name not in self.operations:
            raise ValueError("Unknown api.auth tool")
        with self.cursor() as cur:
            self._references(
                cur,
                "SELECT permission_name FROM global_permissions WHERE is_active=1 AND permission_name",
                data.required_permissions,
            )
            cur.execute(
                """UPDATE mcp_internal_tool_policies SET enabled=%s,required_permissions=%s,revision=revision+1
                        WHERE tool_name=%s AND revision=%s""",
                (data.enabled, json.dumps(data.required_permissions), name, data.revision),
            )
            self._changed(cur)
        return {"id": name}
