"""Root management of OAuth registrations and permissions for api.auth's own MCP."""

import logging
from typing import Annotated
from urllib.parse import urlsplit

import pymysql
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)
from redis.exceptions import RedisError

from src.mcp_auth.approvals import ApprovalQueue
from src.mcp_auth.client_metadata import ClientDocument
from src.mcp_auth.config import check_callback, digest
from src.routes.admin_oauth import require_oauth_root
from src.Util.auth_lifecycle import validate_access_session
from src.Util.Models import EnhancedUserLogin
from src.Util.security import HTTPBearerOrCookie

router = APIRouter(
    prefix="/admin/mcp", tags=["MCP administration"], dependencies=[Depends(require_oauth_root)]
)
connections_router = APIRouter(prefix="/auth/mcp/connections", tags=["MCP connections"])
session_credential = HTTPBearerOrCookie()
log = logging.getLogger(__name__)
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160)]
Identifier = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Version(Input):
    revision: int = Field(ge=1)


Profile = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,99}$")]


class ResourceFields(Input):
    profiles: list[Profile] = Field(default_factory=list, max_length=128)

    @field_validator("profiles")
    @classmethod
    def unique_profiles(cls, names):
        if len(set(names)) != len(names):
            raise ValueError("Profile identifiers must be unique")
        return sorted(names)

    admin_only: bool = Field(
        default=False, strict=True,
        description="External resource requiring a current root or admin in one explicit login project. "
                    "Includes the consented user_type in authenticated introspection for this resource only.",
    )
    display_name: Name
    enabled: bool
    project_hashes: list[Identifier] | None = Field(
        max_length=256,
        description="Explicit login projects. JSON null uses every active project accessible to the signed-in user.",
    )

    @model_validator(mode="after")
    def validate_projects(self):
        if self.admin_only and (not self.project_hashes or len(set(self.project_hashes)) != 1):
            raise ValueError("An administrative resource requires exactly one explicit project")
        if self.project_hashes is None:
            return self
        if self.enabled and not self.project_hashes:
            raise ValueError("Select at least one login project before enabling the resource")
        self.project_hashes = list(dict.fromkeys(self.project_hashes))
        return self


class ResourceCreate(ResourceFields):
    audience: str = Field(min_length=9, max_length=2048)

    @field_validator("audience")
    @classmethod
    def canonical_audience(cls, value):
        parts = urlsplit(value)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.username is not None
            or parts.port == 0
            or any(c in value for c in "*?#\\")
            or any(c.isspace() for c in value)
        ):
            raise ValueError("Use a canonical absolute HTTPS resource URI")
        return value


class ResourceUpdate(ResourceFields, Version):
    pass


class HistoricalRestriction(Input):
    model_config = ConfigDict(hide_input_in_errors=True)
    legacy_key: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.-]{1,100}$")
    legacy_shared: bool = Field(default=False, strict=True)

    @model_validator(mode="after")
    def migration_reference(self):
        if self.legacy_shared and not self.legacy_key:
            raise ValueError("Missing shared restriction reference")
        return self


class BindingSelection(HistoricalRestriction):
    resource_id: Identifier
    profile: Profile | None


class ClientLinks(Input):
    resource_ids: list[Identifier] = Field(min_length=1, max_length=256)
    bindings: list[BindingSelection] | None = Field(default=None, min_length=1, max_length=256)

    @model_validator(mode="after")
    def unique_links(self):
        wanted = set(self.resource_ids)
        if len(wanted) != len(self.resource_ids):
            raise ValueError("Repeated resource")
        if self.bindings is not None and (len(self.bindings) != len(wanted)
                                         or {b.resource_id for b in self.bindings} != wanted):
            raise ValueError("One binding per selected resource is required")
        return self


class ClientFields(ClientLinks):
    display_name: Name
    enabled: bool
    redirect_uris: list[str] = Field(min_length=1, max_length=32)

    @field_validator("redirect_uris")
    @classmethod
    def callbacks(cls, values):
        return list(dict.fromkeys(check_callback(v) for v in values))


class ClientCreate(ClientFields):
    confidential: bool = False


class PublishedClientCreate(ClientLinks):
    """Import the operator-verified public document once, with explicit service bindings."""

    client_metadata_url: str
    document: ClientDocument
    enabled: bool

    @model_validator(mode="after")
    def exact_identity(self):
        if self.client_metadata_url != self.document.client_id:
            raise ValueError("The document client_id must match the source URL exactly.")
        return self

    def registration(self):
        return ClientCreate(
            display_name=self.document.client_name,
            redirect_uris=self.document.redirect_uris,
            resource_ids=self.resource_ids,
            bindings=self.bindings,
            enabled=self.enabled,
        )


class ClientUpdate(ClientFields, Version):
    pass


class PublishedClientUpdate(PublishedClientCreate, Version):
    def registration(self):
        return ClientUpdate(**super().registration().model_dump(exclude={"confidential"}), revision=self.revision)


class ToolUpdate(Version):
    enabled: bool
    required_permissions: list[Identifier] = Field(max_length=128)


class InternalSettingsUpdate(Version):
    client_ids: list[Identifier] = Field(max_length=256)
    enabled_skills: list[Identifier] = Field(max_length=100)
    mutations_enabled: bool


class ApprovalDecision(Input):
    approve: bool = Field(strict=True)


def issuer_for(request):
    issuer = getattr(request.app.state, "mcp_issuer", None)
    if not issuer:
        raise HTTPException(
            503, "Set PUBLIC_API_BASE_URL to the public HTTPS origin of api.auth and restart the API."
        )
    return issuer


def current_session(credentials: Annotated[HTTPAuthorizationCredentials, Depends(session_credential)]):
    return validate_access_session(credentials.credentials)


CurrentSession = Annotated[EnhancedUserLogin, Depends(current_session)]
RootSession = Annotated[EnhancedUserLogin, Depends(require_oauth_root)]


@connections_router.get("")
def own_connections(
    request: Request,
    response: Response,
    session: CurrentSession,
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
):
    """List the caller’s retained OAuth grants. Project sessions see only grants for their active project."""
    response.headers["Cache-Control"] = "no-store"
    try:
        return issuer_for(request).grants(offset, limit, session)
    except RedisError:
        raise HTTPException(503, "Connections are temporarily unavailable") from None


@connections_router.delete("/{grant_id}", status_code=204)
def disconnect(request: Request, grant_id: str, session: CurrentSession):
    """Revoke one of the caller’s grants and all its delegated tokens. Returns 404 for an inaccessible grant."""
    try:
        removed = issuer_for(request).revoke_grant(grant_id, session)
    except RedisError:
        raise HTTPException(503, "Connections are temporarily unavailable") from None
    if not removed:
        raise HTTPException(404, "Connection not found")
    return Response(status_code=204, headers={"Cache-Control": "no-store"})


def mutate(request, response, action, fn, *args):
    from src.mcp_auth.catalog import CatalogConflict

    response.headers["Cache-Control"] = "no-store"
    try:
        result = fn(*args)
    except (CatalogConflict, pymysql.IntegrityError):
        raise HTTPException(409, "Registration conflict. Reload before retrying.") from None
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    except pymysql.MySQLError:
        raise HTTPException(503, "MCP registration store is temporarily unavailable") from None
    log.info(
        "MCP administration action=%s id=%s actor=%s",
        action,
        digest(result["id"])[:12] if action.startswith("client.") else result["id"],
        getattr(request.state, "user_id", None),
    )
    return result


@router.get("")
def overview(request: Request, response: Response):
    """Return issuer state, registered services and clients, local tool policies and available login projects. Credentials are write-only."""
    response.headers["Cache-Control"] = "no-store"
    issuer = getattr(request.app.state, "mcp_issuer", None)
    if not issuer:
        return {
            "configured": False,
            "internal_mounted": False,
            "issuer": None,
            "resources": [],
            "clients": [],
            "tools": [],
            "internal": None,
            "skills": [],
            "projects": [],
            "permissions": [],
        }
    try:
        return {
            "configured": True,
            "issuer": issuer.settings.issuer,
            "internal_mounted": getattr(request.app.state, "mcp_resource", None) is not None,
            **issuer.catalog.overview(),
        }
    except pymysql.MySQLError:
        raise HTTPException(503, "MCP registration store is temporarily unavailable") from None


@router.post("/resources", status_code=201)
def create_resource(request: Request, response: Response, data: ResourceCreate):
    """Register a distinct HTTPS audience and return its introspection secret once. Select the projects that can supply identities."""
    return mutate(request, response, "resource.create", issuer_for(request).catalog.save_resource, data)


@router.put("/resources/{resource_id}")
def update_resource(request: Request, response: Response, resource_id: str, data: ResourceUpdate):
    """Change the login projects, display name or enabled state of a service. Only security changes invalidate existing grants."""
    return mutate(
        request, response, "resource.update", issuer_for(request).catalog.save_resource, data, resource_id
    )


@router.post("/resources/{resource_id}/rotate-secret")
def rotate_resource(request: Request, response: Response, resource_id: str, data: Version):
    """Replace the service’s introspection credential and invalidate its previous grants. The response reveals the new secret once."""
    return mutate(
        request,
        response,
        "resource.rotate",
        issuer_for(request).catalog.rotate,
        "resource",
        resource_id,
        data.revision,
    )


@router.post("/clients", status_code=201)
def create_client(request: Request, response: Response, data: ClientCreate | PublishedClientCreate):
    """Register an application or import a verified public client document with explicit resource IDs."""
    issuer = issuer_for(request)
    if isinstance(data, PublishedClientCreate):
        if data.client_metadata_url == issuer.settings.issuer:
            raise HTTPException(422, "A client cannot use the issuer's identifier.")
        return mutate(request, response, "client.create", issuer.catalog.save_published_client, data)
    return mutate(request, response, "client.create", issuer.catalog.save_client, data)


@router.put("/clients/{client_id:path}")
def update_client(
    request: Request, response: Response, client_id: str, data: ClientUpdate | PublishedClientUpdate
):
    """Change a registered application’s callbacks, services or enabled state using its current revision. Changes to one link invalidate only that link. Callback or status changes affect all grants."""
    if isinstance(data, PublishedClientUpdate):
        return mutate(
            request, response, "client.update", issuer_for(request).catalog.save_published_client, data, client_id
        )
    return mutate(
        request, response, "client.update", issuer_for(request).catalog.save_client, data, client_id
    )


@router.post("/clients/{client_id}/rotate-secret")
def rotate_client(request: Request, response: Response, client_id: str, data: Version):
    """Rotate a confidential application’s credential. Returns the new secret once. Public clients authenticate with PKCE."""
    return mutate(
        request,
        response,
        "client.rotate",
        issuer_for(request).catalog.rotate,
        "client",
        client_id,
        data.revision,
    )


@router.put("/internal/tools/{tool_name}")
def update_tool(request: Request, response: Response, tool_name: str, data: ToolUpdate):
    """Enable or disable a tool on api.auth’s own MCP and set all required permissions. Active tokens use the new rule immediately."""
    return mutate(
        request, response, "internal.policy", issuer_for(request).catalog.save_policy, tool_name, data
    )


@router.put("/internal/settings")
def update_settings(request: Request, response: Response, data: InternalSettingsUpdate):
    """Choose clients, domains and write access for the built-in MCP's root-only assistant operations."""
    return mutate(request, response, "internal.settings", issuer_for(request).catalog.save_settings, data)


@router.get("/internal/approvals")
def list_approvals(request: Request, response: Response, session: RootSession):
    """List pending MCP changes requested by this root account. Credential arguments are hidden."""
    response.headers["Cache-Control"] = "no-store"
    try:
        return ApprovalQueue(issuer_for(request), session.user_hash).pending()
    except RedisError:
        raise HTTPException(503, "Approvals are temporarily unavailable") from None


@router.post("/internal/approvals/{approval_id}")
def decide_approval(
    request: Request, response: Response, approval_id: str, data: ApprovalDecision, session: RootSession
):
    """Approve or reject one requested change. Only an identical authorized retry may execute it."""
    response.headers["Cache-Control"] = "no-store"
    try:
        if not ApprovalQueue(issuer_for(request), session.user_hash).decide(approval_id, data.approve):
            raise HTTPException(409, "This approval has expired or was already decided.")
    except RedisError:
        raise HTTPException(503, "Approvals are temporarily unavailable") from None
    log.info(
        "MCP administration action=internal.approval actor=%s approved=%s", session.user_id, data.approve
    )
    return {"id": approval_id}


@router.get("/grants")
def list_grants(
    request: Request, response: Response, offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200)
):
    """Page through retained OAuth grants. Current token validity is determined by introspection. No tokens are returned."""
    response.headers["Cache-Control"] = "no-store"
    try:
        return issuer_for(request).grants(offset, limit)
    except RedisError:
        raise HTTPException(503, "Connections are temporarily unavailable") from None


@router.delete("/grants/{grant_id}", status_code=204)
def revoke_grant(request: Request, grant_id: str):
    """Revoke an OAuth grant by ID. Access and refresh tokens derived from it immediately lose access."""
    try:
        issuer_for(request).revoke_grant(grant_id)
    except RedisError:
        raise HTTPException(503, "Connections are temporarily unavailable") from None
    log.info("MCP administration action=grant.revoke actor=%s", getattr(request.state, "user_id", None))
    return Response(status_code=204, headers={"Cache-Control": "no-store"})
