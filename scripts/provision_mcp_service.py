"""Preview or apply external resources and exact OAuth client bindings in the existing catalog."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def provision(*, project: str, audience: str, service: str, clients: list[tuple[str, str]],
              output: Path | None = None, profile: str | None = None, admin_only: bool = False) -> dict:
    from pymysql.cursors import Cursor
    from src.mcp_auth.admin import BindingSelection, ClientCreate, ResourceCreate
    from src.mcp_auth.catalog import Catalog
    from src.mcp_auth.config import INTERNAL_RESOURCE, Settings
    from src.Util.db_transaction import group_transaction

    settings = Settings.from_env()
    if not settings or audience == settings.resource:
        raise ValueError("Configure the issuer and a distinct external HTTPS audience.")
    resource = ResourceCreate(display_name=service, audience=audience, project_hashes=[project], enabled=True,
                              admin_only=admin_only, profiles=[profile] if profile else [])
    requested = [
        ClientCreate(display_name=name, redirect_uris=[callback], resource_ids=["pending"], enabled=True)
        for name, callback in clients
    ]
    if not requested or len({c.display_name for c in requested}) != len(requested):
        raise ValueError("Supply a distinct client name for each host.")
    catalog = Catalog()
    # The shared transaction lends its connection to the catalog's own validated
    # create methods. No existing registration or grant is ever changed.
    with group_transaction() as db:
        with db.cursor(Cursor) as cur:
            lock = " FOR UPDATE" if output is not None else ""
            cur.execute("SELECT project_hash FROM projects WHERE project_hash=%s "
                        "AND is_active=1 AND COALESCE(archived,0)=0" + lock, (project,))
            row = cur.fetchone()
            if not row or row[0] != project:
                raise ValueError("An exact active project is required.")
            cur.execute("SELECT audience FROM mcp_oauth_resources WHERE resource_id=%s", (INTERNAL_RESOURCE,))
            issuer = cur.fetchone()
            if not issuer or issuer[0] != settings.resource:
                raise ValueError("The database does not match the configured MCP issuer.")
            existing = catalog.resource_for(audience)
            if existing and (existing.project_hashes != (project,) or not existing.enabled
                             or existing.display_name != resource.display_name or not existing.secret_digest
                             or existing.admin_only != admin_only or (profile and profile not in existing.profiles)):
                raise ValueError("Existing resource has different settings. Check MCP management.")
            ids = {}
            for client in requested:
                cur.execute("SELECT client_id FROM mcp_oauth_clients WHERE display_name=%s",
                            (client.display_name,))
                found = cur.fetchall()
                if not found:
                    continue
                if len(found) != 1 or not existing:
                    raise ValueError("Choose a unique client name for this service.")
                saved = catalog.client(found[0][0])
                if (not saved or not saved.enabled or saved.secret_digest
                        or saved.redirect_uris != tuple(client.redirect_uris)
                        or saved.resource_ids != (existing.resource_id,)
                        or saved.binding(existing.resource_id).profile != profile):
                    raise ValueError("Client name is already in use with different settings.")
                ids[client.display_name] = saved.client_id

        plan = {"issuer": settings.issuer, "resource": audience, "resource_id": existing.resource_id if existing else None,
                "registered": ids, "missing": [c.display_name for c in requested if c.display_name not in ids]}
        if output is None or not plan["missing"]:
            return plan
        if existing:
            # No new secret is available for an already provisioned service.
            raise ValueError("Register additional clients for the existing service through MCP management.")

        saved = catalog.save_resource(resource)
        for client in requested:
            client.resource_ids = [saved["id"]]
            if profile:
                client.bindings = [BindingSelection(resource_id=saved["id"], profile=profile)]
            ids[client.display_name] = catalog.save_client(client)["id"]
        data = {
            "MCP_ISSUER": settings.issuer,
            "MCP_RESOURCE_URL": audience,
            "MCP_RESOURCE_ID": saved["id"],
            "MCP_RESOURCE_SECRET": saved["secret"],
        }
        # Exclusive creation prevents clobbering a previous secret. Flush before
        # committing so a filesystem failure rolls back both registrations.
        with os.fdopen(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as file:
            file.writelines(f"{key}={value}\n" for key, value in data.items())
            file.flush()
            os.fsync(file.fileno())
        return {**plan, "resource_id": saved["id"], "missing": [], "created": True}


def provision_gemini(manifest, *, apply=False):
    """Verify one Google-hosted CIMD and add only its approved external resource."""
    from pydantic import BaseModel, ConfigDict, Field

    from src.mcp_auth.admin import BindingSelection, Profile, PublishedClientCreate
    from src.mcp_auth.catalog import Catalog
    from src.mcp_auth.client_metadata import ClientDocument, MAX_CLIENT_ID_LENGTH
    from src.mcp_auth.config import INTERNAL_RESOURCE, Settings, digest
    from src.Util.db_transaction import group_transaction
    from src.Util.oauth.http import guarded_get_json

    class Plan(BaseModel):
        model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
        issuer: str
        audience: str
        profile: Profile
        client_id: str = Field(max_length=MAX_CLIENT_ID_LENGTH)

    plan = Plan.model_validate(manifest)
    settings = Settings.from_env()
    if not settings or plan.issuer != settings.issuer or plan.audience == settings.resource:
        raise ValueError("Expected an external MCP resource at the configured issuer.")

    # Only the operator command does a fetch. Never dereference arbitrary IDs
    # in authorize, exchange, introspection or the browser's management API.
    match = re.fullmatch(
        r"https://accountlinking\.google\.com/clientidmetadata/user_bound_provider/"
        r"(user_bound_custom-mcp-[A-Za-z0-9_-]+)", plan.client_id,
    )
    if not match:
        raise ValueError("Expected the exact Gemini Apps client metadata URL.")
    raw, _ = guarded_get_json(plan.client_id)
    document = ClientDocument.model_validate(raw)
    expected = {
        f"https://oauth-redirect{env}.googleusercontent.com/{path}/{match[1]}"
        for env in ("", "-sandbox", "-test") for path in ("r", "a")
    }
    if (document.client_id != plan.client_id or document.client_name != "Google"
            or set(document.redirect_uris) != expected or document.token_endpoint_auth_method != "none"
            or set(document.grant_types) != {"authorization_code", "refresh_token"}
            or set(document.response_types) != {"code"}):
        raise ValueError("Google's client identity, callbacks or grants changed. Review before registering.")

    catalog = Catalog()
    with group_transaction() as db:
        # Serialize a concurrent profile change with this exact registration.
        if apply:
            with db.cursor() as cur:
                cur.execute("SELECT resource_id FROM mcp_oauth_resources "
                            "WHERE audience_digest=UNHEX(SHA2(%s,256)) FOR UPDATE", (plan.audience,))
                if not cur.fetchone():
                    raise ValueError("Register the external resource before adding Gemini.")
        internal = catalog.resource_by_id(INTERNAL_RESOURCE)
        service = catalog.resource_for(plan.audience)
        if (not internal or internal.audience != settings.resource or not service or not service.enabled
                or service.admin_only or not service.secret_digest or plan.profile not in service.profiles
                or not service.project_hashes or len(service.project_hashes) != 1):
            raise ValueError("Check issuer, active resource, login project and profile in MCP management.")
        key = service.resource_id
        previous = catalog.client(plan.client_id)
        if previous:
            link = previous.binding(key)
            if (not previous.enabled or previous.secret_digest or previous.resource_ids != (key,)
                    or set(previous.redirect_uris) != expected or not link or link.profile != plan.profile):
                raise ValueError("Existing registration differs. Review it in MCP management.")
        elif apply:
            catalog.save_published_client(PublishedClientCreate(
                client_metadata_url=plan.client_id,
                document=document.model_copy(update={"client_name": "Gemini (Google)"}),
                resource_ids=[key], bindings=[BindingSelection(resource_id=key, profile=plan.profile)],
                enabled=True,
            ))
            if not catalog.client(plan.client_id):
                raise ValueError("Client ID did not round-trip. Check the catalog schema.")
        return {"issuer": plan.issuer, "audience": plan.audience, "profile": plan.profile,
                "client_fingerprint": digest(plan.client_id)[:12], "callbacks": len(expected),
                "action": "unchanged" if previous else "created" if apply else "create"}


def reconcile_bindings(manifest, *, apply=False):
    """Add or update only the specified pairs. Never rotate credentials or replace callbacks."""
    import hashlib
    from pydantic import BaseModel, ConfigDict, Field

    from src.mcp_auth.admin import BindingSelection, ClientUpdate, HistoricalRestriction, Profile, ResourceUpdate
    from src.mcp_auth.bindings import check_history
    from src.mcp_auth.catalog import Catalog
    from src.mcp_auth.client_metadata import MAX_CLIENT_ID_LENGTH
    from src.mcp_auth.config import INTERNAL_RESOURCE, Settings
    from src.Util.db_transaction import group_transaction

    class Assignment(HistoricalRestriction):
        model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
        client_id: str = Field(min_length=1, max_length=MAX_CLIENT_ID_LENGTH)
        revision: int = Field(ge=1)
        profile: Profile

    class Plan(BaseModel):
        model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
        issuer: str
        audience: str
        resource_id: str
        revision: int = Field(ge=1)
        project_hash: str
        admin_only: bool
        profiles: list[Profile] = Field(min_length=1, max_length=128)
        links: list[Assignment] = Field(min_length=1, max_length=256)

    config = Plan.model_validate(manifest)
    settings = Settings.from_env()
    if (not settings or settings.issuer != config.issuer or config.resource_id == INTERNAL_RESOURCE
            or len({row.client_id for row in config.links}) != len(config.links)):
        raise ValueError("Select an external audience at this issuer and distinct client identifiers.")
    catalog = Catalog()
    with group_transaction():
        internal = catalog.resource_by_id(INTERNAL_RESOURCE)
        service = catalog.resource_for(config.audience)
        if (not internal or internal.audience != config.issuer + "/mcp" or not service or not service.enabled
                or service.resource_id != config.resource_id or service.project_hashes != (config.project_hash,)
                or service.admin_only != config.admin_only or not service.secret_digest):
            raise ValueError("Resource identity or security settings do not match the manifest.")
        if not set(service.profiles) <= set(config.profiles):
            raise ValueError("Remove unused profiles explicitly in the administration console.")
        publish = set(service.profiles) != set(config.profiles)
        if publish and service.revision != config.revision:
            raise ValueError("Resource changed. Review the new revision.")
        resource = ResourceUpdate(display_name=service.display_name, project_hashes=list(service.project_hashes),
                                  enabled=True, admin_only=service.admin_only, profiles=config.profiles,
                                  revision=service.revision)
        changes, actions = [], []
        for row in sorted(config.links, key=lambda item: item.client_id):
            client = catalog.client(row.client_id)
            if not client or not client.enabled or row.profile not in config.profiles:
                raise ValueError("Unknown or disabled client, or unsupported profile.")
            old = client.binding(service.resource_id)
            selected = BindingSelection(resource_id=service.resource_id, profile=row.profile,
                                        legacy_key=row.legacy_key, legacy_shared=row.legacy_shared)
            check_history(old, selected)
            changed = not old or old.profile != row.profile or (row.legacy_key and not old.legacy_key)
            if changed and client.revision != row.revision:
                raise ValueError("Client changed. Review the new revision.")
            if changed:
                retained = [BindingSelection(resource_id=b.resource_id, profile=b.profile)
                            for b in client.bindings if b.resource_id != service.resource_id]
                bindings = [*retained, selected]
                update = ClientUpdate(display_name=client.display_name, enabled=True, revision=client.revision,
                                      redirect_uris=list(client.redirect_uris), bindings=bindings,
                                      resource_ids=[b.resource_id for b in bindings])
                actions.append((update, client.client_id))
            changes.append({"client_id": row.client_id, "revision": client.revision,
                            "callback_fingerprint": hashlib.sha256(json.dumps(sorted(client.redirect_uris)).encode()).hexdigest(),
                            "profile": row.profile, "previous_profile": old.profile if old else None,
                            "affected_grants": bool(old and changed), "other_resources": sorted(set(client.resource_ids) - {service.resource_id}),
                            "action": "add" if not old else "update" if changed else "unchanged"})
        if apply:
            if publish:
                catalog.save_resource(resource, service.resource_id)
            for update, client_id in actions:
                catalog.save_client(update, client_id)
        return {"resource_id": service.resource_id, "publish_profiles": publish, "changes": changes,
                "applied": bool(apply and (publish or actions))}


def main() -> None:
    from pymysql import MySQLError
    from pydantic import ValidationError

    from src.Util.env_loader import load_env_file

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--project-hash")
    parser.add_argument("--audience")
    parser.add_argument("--service-name")
    parser.add_argument("--profile")
    parser.add_argument("--admin-only", action="store_true")
    parser.add_argument("--client", nargs=2, action="append", metavar=("NAME", "CALLBACK"))
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--bindings", type=Path, help="Manifest for a registered resource and exact client IDs")
    modes.add_argument("--gemini", type=Path, help="Verify and register one Gemini Apps client from a private manifest")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--output", type=Path, help="Private credential export for a new resource only")
    args = parser.parse_args()
    if not load_env_file(args.env_file):
        parser.error("Missing api.auth configuration file.")
    try:
        if args.bindings or args.gemini:
            if args.output or args.client or args.audience or args.project_hash or args.service_name or args.profile or args.admin_only:
                parser.error("Use a manifest alone or with --apply.")
            if args.gemini:
                try:
                    result = provision_gemini(json.loads(args.gemini.read_text()), apply=args.apply)
                except ValidationError:
                    parser.error("Invalid Gemini manifest or client metadata. Check the source and public fields.")
                except MySQLError:
                    parser.error("Cannot register Gemini. Check the database and run schema_sync.py --mcp-only --verify.")
            else:
                result = reconcile_bindings(json.loads(args.bindings.read_text()), apply=args.apply)
        else:
            if not all((args.project_hash, args.audience, args.service_name, args.client)):
                parser.error("Supply the project, audience, service name and dedicated clients.")
            if args.apply != bool(args.output):
                parser.error("--apply and --output must be used together for a new registration.")
            result = provision(project=args.project_hash, audience=args.audience, service=args.service_name,
                               clients=args.client, output=args.output, profile=args.profile, admin_only=args.admin_only)
    except FileExistsError:
        parser.error("Output already exists. Refusing to replace credentials.")
    except (OSError, ValueError, RuntimeError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
