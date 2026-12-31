"""Streamable HTTP resource owned by api.auth, with a local root-assistant policy."""

import json
import logging
import time
from types import SimpleNamespace

from jsonschema import Draft202012Validator
from magic_auth_client import AccessDenied, ResourceMetadata
from magic_auth_client.mcp_server import RpcError, ToolContext, ToolServer, check_origin, credential, denial, serve, tool_result
from mcp.types import (
    INTERNAL_ERROR,
    CallToolResult,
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

from src.assistant.tools import MAX_ARGUMENT_BYTES, AssistantToolExecutor
from src.mcp_auth import limits
from src.mcp_auth.approvals import ApprovalQueue
from src.mcp_auth.catalog import PROJECT_DESCRIPTION, PROJECT_TOOL
from src.mcp_auth.config import (
    INTERNAL_RESOURCE,
    INTERNAL_SCOPES,
    PROJECT_SCOPE,
    TOOLS_READ,
    TOOLS_WRITE,
)
from src.mcp_auth.endpoints import error
from src.mcp_auth.issuer import fingerprint
from src.Util.db.db_global_roles import get_user_permissions
from src.Util.oauth_rate_limit import OAuthRateLimitExceeded
from src.Util.operation_session import root_operation

PRM_PATH = "/.well-known/oauth-protected-resource/mcp"
logger = logging.getLogger(__name__)


def failure(message):
    return CallToolResult(is_error=True, content=[TextContent(type="text", text=message)])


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
        self.description = ResourceMetadata(issuer.settings.issuer, issuer.settings.resource, INTERNAL_SCOPES)
        self.server = ToolServer(
            {"name": "api.auth", "version": "1.1.0"}, "", self.list_tools, self.call_tool,
            max_bytes=4 * 1024 * 1024,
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

    def charge(self, state, budget):
        limits.charge(self.issuer.limiter, state.mcp_identity, budget)

    async def list_tools(self, state, call):
        try:
            # The engine also lists tools to validate the headers of some calls. Those are charged already.
            if call.operation == "tools/list":
                await run_in_threadpool(self.charge, state, "read")
            _, allowed = await run_in_threadpool(self.permitted, state)
        except (RedisError, MySQLError):
            raise RpcError(INTERNAL_ERROR, "Tool authorization is temporarily unavailable.") from None
        return [tool for name, tool in self.tools.items() if name in allowed]

    def still_approved(self, state, name, revision, tool_revision, verified):
        """Recheck the grant and both policies after consuming a one-use approval."""
        active, context = verified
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

    async def call_tool(self, params, state, call):
        identity = state.mcp_identity
        name = params["name"]
        if name not in self.tools:
            return failure("Tool access denied.")
        changes = name in self.operations and self.operations[name].mutates
        try:
            await run_in_threadpool(self.charge, state, "write" if changes else "read")
            settings, allowed = await run_in_threadpool(self.permitted, state, name)
            if name not in allowed:
                return failure("Tool access denied.")
            arguments = params.get("arguments", {})
            if name == PROJECT_TOOL:
                if arguments:
                    return failure("This tool takes no arguments.")
                return tool_result(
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
                decision = await run_in_threadpool(
                    queue.check, identity, name, arguments, *revisions,
                    before_use=lambda: self.charge(state, "apply"),
                )
                if decision != "approved":
                    message = (
                        "Open MCP management → Approvals in the dashboard. After approving this action, "
                        "retry the same tool with identical arguments within five minutes."
                        if decision == "pending"
                        else "The requested change was not authorized."
                    )
                    return tool_result(
                        {"ok": False, "error": "approval_" + decision, "message": message}, failed=True
                    )
                if call.revalidate is None or not await run_in_threadpool(
                    self.still_approved, state, name, *revisions, await call.revalidate()
                ):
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
                "MCP tool=%s client_hash=%s actor=%s ok=%s status=%s",
                spec.id,
                fingerprint(identity["client_id"])[:12],
                fingerprint(identity["sub"])[:12],
                record["ok"],
                record["status"],
            )

        with root_operation(state.mcp_context, identity) as handle:
            executor = AssistantToolExecutor(self.application, handle, str(actor.id), lambda: policy, audit)
            response = await executor.execute(spec.id, arguments)
        return tool_result(response, failed=not response["ok"])

    async def metadata(self, request):
        try:
            check_origin(request.headers, self.description)
            resource = await run_in_threadpool(self.issuer.catalog.resource_by_id, INTERNAL_RESOURCE)
        except AccessDenied as exc:
            return denial(self.description, exc)
        except MySQLError:
            return error("temporarily_unavailable", 503)
        if not resource or not resource.enabled:
            return error("resource_disabled", 404)
        return JSONResponse(self.description.document(), headers={"Cache-Control": "no-store"})

    async def __call__(self, scope, receive, send):
        try:
            await self.handle(scope, receive, send)
        except OAuthRateLimitExceeded as exc:
            logger.warning("MCP call refused: rate limited (%s)", exc.bucket)
            await error("rate_limited", 429, {"Retry-After": str(exc.retry_after)})(scope, receive, send)
        except (RedisError, MySQLError):
            await error("temporarily_unavailable", 503)(scope, receive, send)

    async def handle(self, scope, receive, send):
        request = Request(scope, receive)
        address = request.client.host if request.client else "unknown"
        try:
            check_origin(request.headers, self.description)
            await run_in_threadpool(limits.check_network, self.issuer.limiter, address)
            resource = await run_in_threadpool(self.issuer.catalog.resource_by_id, INTERNAL_RESOURCE)
            if not resource or not resource.enabled:
                return await error("resource_disabled", 404)(scope, receive, send)
            token = credential(request)
            identity, context = await run_in_threadpool(
                self.issuer.resolve_access, token, self.description.audience, local_permissions=True
            )
            if not identity.get("active"):
                raise AccessDenied(401, "invalid_token")
            await run_in_threadpool(limits.charge, self.issuer.limiter, identity, "request")
            if PROJECT_SCOPE not in identity["scope"].split():
                raise AccessDenied(403, "insufficient_scope")
        except AccessDenied as exc:
            if exc.status == 401:
                await run_in_threadpool(limits.check_network, self.issuer.limiter, address, failed=True)
            return await denial(self.description, exc)(scope, receive, send)
        if request.method != "POST":
            # Preserve the original SDK's authenticated GET stream and DELETE semantics.
            return await self.server.dispatch(scope, receive, send)
        async def revalidate():
            return await run_in_threadpool(
                self.issuer.resolve_access, token, self.description.audience, local_permissions=True
            )

        state = SimpleNamespace(mcp_identity=identity, mcp_context=context)
        response = await serve(self.server, request, state, context=ToolContext(revalidate=revalidate))
        await response(scope, receive, send)


def install_resource(application, issuer, operations):
    resource = ProjectResource(application, issuer, operations)
    application.router.routes.extend([
        Route(PRM_PATH, resource.metadata),
        Route("/mcp", resource, methods=["GET", "POST", "DELETE"]),
    ])
    application.state.mcp_resource = resource
