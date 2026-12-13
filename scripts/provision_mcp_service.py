"""Register one project-scoped external MCP resource and dedicated public PKCE clients.

Run as an operator from the api.auth checkout. The default is a read-only plan.
The resource secret only goes to a new, private file, never to stdout.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def provision(*, project: str, audience: str, service: str, clients: list[tuple[str, str]],
              output: Path | None = None) -> dict:
    from pymysql.cursors import Cursor
    from src.mcp_auth.admin import ClientCreate, ResourceCreate
    from src.mcp_auth.catalog import Catalog
    from src.mcp_auth.config import INTERNAL_RESOURCE, Settings
    from src.Util.db_transaction import group_transaction

    settings = Settings.from_env()
    if not settings or audience == settings.resource:
        raise ValueError("Configure the issuer and a distinct external HTTPS audience.")
    resource = ResourceCreate(display_name=service, audience=audience, project_hashes=[project], enabled=True)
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
                             or existing.display_name != resource.display_name or not existing.secret_digest):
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
                        or saved.resource_ids != (existing.resource_id,)):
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
            ids[client.display_name] = catalog.save_client(client)["id"]
        data = {
            "MCP_ISSUER": settings.issuer,
            "MCP_RESOURCE_URL": audience,
            "MCP_RESOURCE_ID": saved["id"],
            "MCP_RESOURCE_SECRET": saved["secret"],
            "MCP_CLIENT_IDS": ",".join(ids.values()),
        }
        # Exclusive creation prevents clobbering a previous secret. Flush before
        # committing so a filesystem failure rolls back both registrations.
        with os.fdopen(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as file:
            file.writelines(f"{key}={value}\n" for key, value in data.items())
            file.flush()
            os.fsync(file.fileno())
        return {**plan, "resource_id": saved["id"], "missing": [], "created": True}


def main() -> None:
    from src.Util.env_loader import load_env_file

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--project-hash", required=True)
    parser.add_argument("--audience", required=True)
    parser.add_argument("--service-name", required=True)
    parser.add_argument("--client", nargs=2, action="append", metavar=("NAME", "CALLBACK"), required=True)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--output", type=Path, help="New private server credentials file, required with --apply")
    args = parser.parse_args()
    if args.apply != bool(args.output):
        parser.error("--apply and --output must be used together")
    if not load_env_file(args.env_file):
        parser.error("Missing api.auth configuration file.")
    try:
        result = provision(project=args.project_hash, audience=args.audience, service=args.service_name,
                           clients=args.client, output=args.output)
    except FileExistsError:
        parser.error("Output already exists. Refusing to replace credentials.")
    except (OSError, ValueError, RuntimeError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
