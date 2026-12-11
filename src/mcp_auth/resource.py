"""Streamable HTTP resource owned by api.auth, with a local root-assistant policy."""

import json
import logging
import time

from jsonschema import Draft202012Validator
from mcp.server.lowlevel import Server
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.exceptions import MCPError
from mcp.types import (
    INTERNAL_ERROR,
    CallToolResult,
    ListToolsResult,
    TextContent,
    Tool,
    ToolAnnotations,
)
from pymysql import MySQLError
from redis.exceptions import RedisError
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from src.assistant.catalog import build_catalog
from src.assistant.tools import MAX_ARGUMENT_BYTES, AssistantToolExecutor
from src.mcp_auth import protocol_access_log_filter
from src.mcp_auth.approvals import ApprovalQueue
from src.mcp_auth.browser import browser_view, font
from src.mcp_auth.catalog import PROJECT_DESCRIPTION, PROJECT_TOOL, Catalog
from src.mcp_auth.config import (
    INTERNAL_RESOURCE,
    INTERNAL_SCOPES,
    PROJECT_SCOPE,
    TOOLS_READ,
    TOOLS_WRITE,
)
from src.mcp_auth.endpoints import Endpoints, error
from src.mcp_auth.issuer import Issuer, fingerprint
from src.Util.db.db_global_roles import get_user_permissions
from src.Util.operation_session import root_operation

PRM_PATH = "/.well-known/oauth-protected-resource/mcp"
logger = logging.getLogger(__name__)


def failure(message):
    return CallToolResult(is_error=True, content=[TextContent(type="text", text=message)])


def result(data, *, failed=False):
    return CallToolResult(
        is_error=failed,
        structured_content=data,
        content=[TextContent(type="text", text=json.dumps(data, ensure_ascii=False))],
    )


class ProjectResource:
    def __init__(self, application, issuer, operations):
        self.application = application
        self.issuer = issuer
        self.operations = operations
        self.tools = {
            PROJECT_TOOL: Tool(
                name=PROJECT_TOOL,
                description=PROJECT_DESCRIPTION,
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
                output_schema={
                    "type": "object",
                    "properties": {
                        "project_hash": {"type": "string"},
                        "project_name": {"type": "string"},
                    },
                    "required": ["project_hash", "project_name"],
                },
                annotations=ToolAnnotations(read_only_hint=True, open_world_hint=False),
            ),
        }
        for spec in operations.values():
            self.tools[spec.id] = Tool(
                name=spec.name,
                description=spec.description
                + (" Requires a separate approval in MCP management." if spec.mutates else ""),
                input_schema=spec.input_schema,
                annotations=ToolAnnotations(read_only_hint=not spec.mutates, destructive_hint=spec.mutates),
            )
        server = Server(
            "api.auth",
            version="1.1.0",
            on_list_tools=self.list_tools,
            on_call_tool=self.call_tool,
            get_tool_input_schema=lambda name: self.tools[name].input_schema if name in self.tools else None,
        )
        self.http = server.streamable_http_app(
            stateless_http=True,
            json_response=True,
            transport_security=TransportSecuritySettings(
                allowed_hosts=list(issuer.settings.allowed_hosts),
                allowed_origins=[issuer.settings.issuer],
            ),
        )

    def permitted(self, state, name=None):
        identity = state.mcp_identity
        context = state.mcp_context
        if identity["exp"] <= time.time():
            return None, {}
        scopes = set(identity["scope"].split())
        agent = bool(
            context.user.user_type == "root"
            and identity.get("grant_id")
            and identity.get("session_id")
            and scopes.intersection({TOOLS_READ, TOOLS_WRITE})
        )
        settings, policies = self.issuer.catalog.policies(tool_name=name, include_agent=agent)
        # Root project sessions carry built-in permissions only. Load extra role
        # assignments once if a root tool actually requires a catalog permission.
        permissions = set(context.permissions)
        root_permissions = None
        allowed = {}
        for key, rule in policies.items():
            if not rule["enabled"]:
                continue
            required = set(rule["required_permissions"])
            if key == PROJECT_TOOL:
                if required <= permissions:
                    allowed[key] = rule
                continue
            spec = self.operations.get(key)
            if (
                not agent
                or not settings
                or not spec
                or identity["client_id"] not in settings["client_ids"]
                or spec.skill not in settings["enabled_skills"]
            ):
                continue
            if spec.mutates:
                if TOOLS_WRITE not in scopes or not settings["mutations_enabled"]:
                    continue
            elif TOOLS_READ not in scopes:
                continue
            if required - permissions:
                if root_permissions is None:
                    root_permissions = permissions.union(get_user_permissions(str(context.user.id)))
                if not required <= root_permissions:
                    continue
            allowed[key] = rule
        return settings, allowed

    async def list_tools(self, ctx, params):
        try:
            _, allowed = await run_in_threadpool(self.permitted, ctx.request.state)
        except (RedisError, MySQLError):
            raise MCPError(INTERNAL_ERROR, "Tool authorization is temporarily unavailable.") from None
        return ListToolsResult(tools=[tool for name, tool in self.tools.items() if name in allowed])

    def still_approved(self, request, name, revision, tool_revision):
        """Recheck the live grant and both policies after consuming a one-use approval."""
        state = request.state
        active, context = self.issuer.resolve_access(
            request.headers["authorization"].partition(" ")[2],
            self.issuer.settings.resource,
            local_permissions=True,
        )
        if not active["active"] or active["grant_id"] != state.mcp_identity["grant_id"]:
            return False
        state.mcp_identity = active
        state.mcp_context = context
        settings, allowed = self.permitted(state, name)
        return (
            name in allowed
            and settings["revision"] == revision
            and allowed[name]["revision"] == tool_revision
        )

    async def call_tool(self, ctx, params):
        state = ctx.request.state
        name = params.name
        identity = state.mcp_identity
        if name not in self.tools:
            return failure("Tool access denied.")
        try:
            settings, allowed = await run_in_threadpool(self.permitted, state, name)
            if name not in allowed:
                return failure("Tool access denied.")
            arguments = params.arguments or {}
            if name == PROJECT_TOOL:
                if arguments:
                    return failure("This tool takes no arguments.")
                return result(
                    {
                        "project_hash": identity["project_hash"],
                        "project_name": state.mcp_context.project.project_name,
                    }
                )
            spec = self.operations[name]
            if len(
                json.dumps(arguments, ensure_ascii=False).encode()
            ) > MAX_ARGUMENT_BYTES or not Draft202012Validator(spec.input_schema).is_valid(arguments):
                return failure("Invalid arguments. Check the tool schema.")
            if spec.mutates:
                queue = ApprovalQueue(self.issuer, identity["sub"])
                revisions = (settings["revision"], allowed[name]["revision"])
                decision = await run_in_threadpool(queue.check, identity, name, arguments, *revisions)
                if decision != "approved":
                    message = (
                        "Open MCP management → Approvals in the dashboard. After approving this action, "
                        "retry the same tool with identical arguments within five minutes."
                        if decision == "pending"
                        else "The requested change was not authorized."
                    )
                    return result(
                        {"ok": False, "error": "approval_" + decision, "message": message}, failed=True
                    )
                if not await run_in_threadpool(self.still_approved, ctx.request, name, *revisions):
                    return failure("Access changed. This approval is no longer valid.")
        except (RedisError, MySQLError):
            return failure("Authorization is temporarily unavailable.")
        except (TypeError, ValueError, RecursionError):
            return failure("Invalid application tool request.")
        return await self.execute(state, spec, arguments, settings)

    async def execute(self, state, spec, arguments, settings):
        identity = state.mcp_identity
        actor = state.mcp_context.user
        policy = {
            "enabled": True,
            "enabled_skills": settings["enabled_skills"],
            "enabled_tools": [spec.id],
            "mutations_enabled": settings["mutations_enabled"],
        }

        def audit(record):
            logger.info(
                "MCP tool=%s client=%s actor=%s ok=%s status=%s",
                spec.id,
                identity["client_id"],
                fingerprint(identity["sub"])[:12],
                record["ok"],
                record["status"],
            )

        with root_operation(state.mcp_context, identity) as handle:
            executor = AssistantToolExecutor(self.application, handle, str(actor.id), lambda: policy, audit)
            response = await executor.execute(spec.id, arguments)
        return result(response, failed=not response["ok"])

    async def metadata(self, request):
        settings = self.issuer.settings
        try:
            resource = await run_in_threadpool(self.issuer.catalog.resource_by_id, INTERNAL_RESOURCE)
        except MySQLError:
            return error("temporarily_unavailable", 503)
        if not resource or not resource.enabled:
            return error("resource_disabled", 404)
        return JSONResponse(
            {
                "resource": settings.resource,
                "authorization_servers": [settings.issuer],
                "scopes_supported": list(INTERNAL_SCOPES),
                "bearer_methods_supported": ["header"],
            }
        )

    async def __call__(self, scope, receive, send):
        request = Request(scope)
        settings = self.issuer.settings
        if request.headers.get("origin", settings.issuer) != settings.issuer:
            return await error("forbidden", 403)(scope, receive, send)
        credentials = request.headers.getlist("authorization")
        scheme, _, token = (credentials[0] if len(credentials) == 1 else "").partition(" ")
        try:
            resource = await run_in_threadpool(self.issuer.catalog.resource_by_id, INTERNAL_RESOURCE)
            if not resource or not resource.enabled:
                return await error("resource_disabled", 404)(scope, receive, send)
            active, context = {}, None
            if scheme.lower() == "bearer" and token and len(token) <= 512:
                active, context = await run_in_threadpool(
                    self.issuer.resolve_access, token, settings.resource, local_permissions=True
                )
        except (RedisError, MySQLError):
            return await error("temporarily_unavailable", 503)(scope, receive, send)
        challenge = (
            f'Bearer resource_metadata="{settings.issuer}{PRM_PATH}", scope="{" ".join(INTERNAL_SCOPES)}"'
        )
        if not active.get("active"):
            if credentials:
                challenge += ', error="invalid_token"'
            return await error("unauthorized", 401, {"WWW-Authenticate": challenge})(scope, receive, send)
        if PROJECT_SCOPE not in active["scope"].split():
            challenge += ', error="insufficient_scope"'
            return await error("insufficient_scope", 403, {"WWW-Authenticate": challenge})(
                scope, receive, send
            )
        request.state.mcp_identity = active
        request.state.mcp_context = context
        await self.http(scope, receive, send)


def install(application, settings, redis, catalog=None):
    operations = build_catalog(application)
    issuer = Issuer(settings, redis, catalog or Catalog(operations))
    endpoints = Endpoints(issuer)
    resource = ProjectResource(application, issuer, operations)
    routes = [
        Route("/.well-known/oauth-authorization-server", endpoints.metadata),
        Route(PRM_PATH, resource.metadata),
        Route("/oauth/assets/geist-latin.woff2", font),
        Route("/oauth/authorize", browser_view(endpoints.handle), methods=["GET"]),
        Route("/oauth/login/projects", endpoints.login_projects, methods=["POST"]),
        Route("/oauth/consent", browser_view(endpoints.handle), methods=["POST"]),
        Route("/oauth/token", endpoints.handle, methods=["POST"]),
        Route("/oauth/revoke", endpoints.handle, methods=["POST"]),
        Route("/oauth/introspect", endpoints.handle, methods=["POST"]),
        Route("/oauth/federation/start", browser_view(endpoints.federated_start), methods=["POST"]),
        Route(
            "/oauth/federation/callback", browser_view(endpoints.federated_callback), methods=["GET", "POST"]
        ),
        Route("/mcp", resource, methods=["GET", "POST", "DELETE"]),
    ]
    application.router.routes.extend(routes)
    application.state.mcp_http = resource.http
    application.state.mcp_issuer = issuer
    logging.getLogger("uvicorn.access").addFilter(protocol_access_log_filter)
