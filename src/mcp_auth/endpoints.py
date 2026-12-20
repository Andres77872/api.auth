import json
import logging
import secrets
from urllib.parse import urlencode

from authlib.oauth2.base import OAuth2Error, invalid_error_characters
from authlib.oauth2.rfc6749 import InvalidRequestError
from authlib.oauth2.rfc6749.util import extract_basic_authorization
from fastapi import HTTPException
from pymysql import MySQLError
from redis.exceptions import RedisError
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse

from src.mcp_auth import federation
from src.mcp_auth.bindings import generations
from src.mcp_auth.browser import (
    choose_project_page,
    consent_page,
    consent_response,
    login_page,
    signed_project_page,
)
from src.mcp_auth.config import (
    ACCESS_SCOPE,
    INTERNAL_SCOPES,
    OFFLINE_SCOPE,
    TOOLS_READ,
    TOOLS_WRITE,
)
from src.mcp_auth.issuer import CONSENT_TTL, NO_STORE, InvalidTarget, fingerprint
from src.mcp_auth.issuer import Request as OAuthRequest
from src.routes.auth import verify_login_password
from src.Util import auth_lifecycle
from src.Util.auth_constants import ACCESS_COOKIE_NAME
from src.Util.error_handler import AuthenticationError, DatabaseError
from src.Util.JWT_Security import JWTTokenHandler
from src.Util.oauth.connections import OAuthConnectionUnavailable
from src.Util.oauth.pipeline import client_ip
from src.Util.oauth_rate_limit import OAuthRateLimitExceeded
from src.Util.oauth_state import OAuthStateStoreUnavailable

BROWSER_COOKIE = "__Host-mcp-consent"
AUTHORIZATION_FIELDS = {
    "response_type",
    "client_id",
    "redirect_uri",
    "resource",
    "scope",
    "state",
    "code_challenge",
    "code_challenge_method",
}
logger = logging.getLogger(__name__)


def error(name, status, headers=None):
    return JSONResponse({"error": name}, status, headers={**NO_STORE, **(headers or {})})


def _origin_kind(request):
    # Classify instead of logging the header: it is caller-controlled.
    origin = request.headers.get("origin")
    return "absent" if origin is None else "null" if origin == "null" else "foreign"


def refused(action, reason, name, status, request=None):
    """Refuse a browser step and say why in the log, without tickets, codes or query values.

    These routes skip the API audit and the access log carries no path, so this line is
    the only record of a refused consent or login.
    """
    if request is not None and reason == "origin":
        reason = f"origin {_origin_kind(request)}"
    logger.warning("MCP %s refused: %s (HTTP %s)", action, reason, status)
    return error(name, status)


def parameters(data):
    result = {}
    for name, value in data.multi_items():
        if not isinstance(value, str) or len(value) > 4096:
            raise InvalidRequestError("Invalid OAuth parameter.")
        # Authlib interpolates unsupported types/URIs into ASCII-only RFC 6749 errors.
        if name in {"response_type", "grant_type", "redirect_uri"} and invalid_error_characters(value):
            raise InvalidRequestError("Invalid OAuth parameter syntax.")
        if name in result:
            if name != "resource":
                raise InvalidRequestError("Repeated OAuth parameter.")
            # RFC 8707 allows repetition. Codex can send both discovered and configured URIs.
            # This pilot issues for precisely one distinct resource.
            if result[name] != value:
                raise InvalidTarget()
        result[name] = value
    return result


class Endpoints:
    def __init__(self, issuer):
        self.issuer = issuer
        self.config = issuer.settings
        self.limiter = issuer.limiter

    async def metadata(self, request):
        origin = self.config.issuer
        metadata = {
            "issuer": origin,
            "authorization_endpoint": origin + "/oauth/authorize",
            "token_endpoint": origin + "/oauth/token",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "scopes_supported": [ACCESS_SCOPE, *INTERNAL_SCOPES, OFFLINE_SCOPE],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
            "revocation_endpoint": origin + "/oauth/revoke",
            "revocation_endpoint_auth_methods_supported": [
                "none",
                "client_secret_basic",
                "client_secret_post",
            ],
            "introspection_endpoint": origin + "/oauth/introspect",
            "introspection_endpoint_auth_methods_supported": ["client_secret_basic"],
            "authorization_response_iss_parameter_supported": True,
            "client_id_metadata_document_supported": True,
        }
        return JSONResponse(metadata)

    async def handle(self, request: Request):
        if request.headers.get("host", "").lower() not in self.config.allowed_hosts:
            return refused(request.url.path.rsplit("/", 1)[1], "host not allowed", "invalid_request", 400)
        if request.url.path == "/oauth/resource-bindings":
            # Resource identity comes entirely from Basic authentication.
            # No body or selector can request a different resource's data.
            async for chunk in request.stream():
                if chunk:
                    return error("invalid_request", 400)
            data = request.query_params
        elif request.method == "POST":
            if (
                request.headers.get("content-type", "").split(";")[0].strip()
                != "application/x-www-form-urlencoded"
            ):
                return refused(request.url.path.rsplit("/", 1)[1], "not a form post", "invalid_request", 400)
            data = await request.form()
        else:
            data = request.query_params
        try:
            params = parameters(data)
            action = request.url.path.rsplit("/", 1)[1]
            if action in {"authorize", "consent"}:
                await run_in_threadpool(
                    self.limiter.check_start, ip_address=client_ip(request), scope="mcp-" + action
                )
            if action in {"token", "revoke"}:
                return await run_in_threadpool(self.token_request, request, params, action)
            if action == "resource-bindings":
                action = "resource_bindings"
            return await run_in_threadpool(getattr(self, action), request, params)
        except OAuth2Error as exc:
            # The error code only: a description can quote a submitted value.
            logger.warning("MCP %s refused: %s", request.url.path.rsplit("/", 1)[1], exc.error)
            return self.issuer.handle_error_response(None, exc)
        except OAuthRateLimitExceeded as exc:
            logger.warning("MCP %s refused: rate limited", request.url.path.rsplit("/", 1)[1])
            return error("temporarily_unavailable", 429, {"Retry-After": str(exc.retry_after)})
        except (
            RedisError,
            MySQLError,
            DatabaseError,
            OAuthConnectionUnavailable,
            OAuthStateStoreUnavailable,
        ) as exc:
            # The type only: a database message can quote row values.
            logger.warning("MCP %s unavailable: %s", request.url.path.rsplit("/", 1)[1], type(exc).__name__)
            return error("temporarily_unavailable", 503)

    def oauth_request(self, method, path, params, headers):
        return OAuthRequest(method, self.config.issuer + path, params, headers)

    def browser_session(self, request):
        token = request.cookies.get(ACCESS_COOKIE_NAME)
        if not token:
            return None
        try:
            login = auth_lifecycle.validate_access_session(token)
            claims = JWTTokenHandler.decode_access_token(token)
        except HTTPException as exc:
            if exc.status_code in (401, 403):
                return None
            raise
        return login, {
            "user_hash": login.user_hash,
            "session_scope": login.scope,
            "family_id": claims["family_id"],
            "session_id": claims["session_id"],
            "auth_time": claims.get("auth_time"),
            "auth_generation": claims.get("auth_generation"),
        }

    def validated_grant(self, params):
        return self.issuer.get_consent_grant(self.oauth_request("GET", "/oauth/authorize", params, {}))

    def session_for_project(self, session, project):
        if not session:
            return None
        login, binding = session
        project_name = login.project_name
        if login.scope == "project" and login.project_hash != project:
            return None
        if login.scope == "platform":
            if login.user_type not in {"root", "admin"}:
                return None
            context = auth_lifecycle.reconstruct_auth_context(
                {
                    **binding,
                    "user_id": login.user_id,
                    "scope": "project",
                    "project_hash": project,
                }
            )
            if context is None:
                return None
            project_name = context.project.project_name
        elif login.scope != "project":
            return None
        return {**binding, "project_hash": project}, project_name

    def take_ticket(self, request, kind, ticket):
        pending = self.issuer.read(kind, ticket)
        if not pending or not secrets.compare_digest(
            pending["browser"], fingerprint(request.cookies.get(BROWSER_COOKIE, ""))
        ):
            return None
        return pending if self.issuer.redis.getdel(self.issuer.key(kind, ticket)) else None

    def consent_scopes(self, grant, login):
        scopes = set(grant.request.scope.split())
        if not scopes.intersection({TOOLS_READ, TOOLS_WRITE}):
            return scopes
        if login.user_type != "root":
            return scopes - {TOOLS_READ, TOOLS_WRITE}
        policy = self.issuer.catalog.settings()
        if grant.client.client_id not in policy["client_ids"]:
            return scopes - {TOOLS_READ, TOOLS_WRITE}
        if not policy["mutations_enabled"]:
            scopes.discard(TOOLS_WRITE)
        return scopes

    def authorize(self, request, params):
        grant = self.validated_grant(params)
        resource = grant.request.resource
        client_name = grant.client.display_name or grant.client.client_id
        session = self.browser_session(request)
        saved = {key: value for key, value in params.items() if key in AUTHORIZATION_FIELDS}
        browser = request.cookies.get(BROWSER_COOKIE) or secrets.token_urlsafe(32)
        project = params.get("login_project")
        if session:
            login = session[0]
            available = self.issuer.catalog.login_projects(login.user_id, login.user_type, resource)
            if not available or (project is not None and project not in available):
                return error("access_denied", 403)
        else:
            # An audience allowlist is not a public directory. Ask for credentials
            # before rendering a list, even for an explicit multi-project service.
            available = {}
            if project is None and resource.project_hashes and len(resource.project_hashes) == 1:
                project = resource.project_hashes[0]
        choices = [
            (name, "/oauth/authorize?" + urlencode({**saved, "login_project": key}))
            for key, name in available.items()
        ]
        if project is None and not session:
            lookup = secrets.token_urlsafe(32)
            self.issuer.store(
                "project-picker",
                lookup,
                {
                    "browser": fingerprint(browser),
                    "params": saved,
                    "revisions": generations(grant.client, resource),
                },
                CONSENT_TTL,
            )
            response = choose_project_page(client_name, resource.display_name, saved, lookup)
            response.set_cookie(BROWSER_COOKIE, browser, secure=True, httponly=True, samesite="lax", path="/")
            return response
        if project is None:
            current = session[0].project_hash if session else None
            if session and current not in available and len(available) > 1:
                return signed_project_page(
                    client_name, resource.display_name, choices, login.username or login.user_hash
                )
            project = current if current in available else next(iter(available), None)
        if not resource.accepts_project(project):
            return error("access_denied", 403)
        binding, project_name = self.session_for_project(session, project) or (None, None)
        ticket = secrets.token_urlsafe(32)
        saved["login_project"] = project
        record = {
            "browser": fingerprint(browser),
            "params": saved,
            "binding": binding,
            "revisions": generations(grant.client, resource),
        }
        if binding:
            login = session[0]
            if resource.admin_only:
                if login.user_type not in {"root", "admin"} or resource.project_hashes != (project,):
                    return error("access_denied", 403)
                record["admin_role"] = login.user_type
            scopes = self.consent_scopes(grant, login)
            record["scopes"] = sorted(scopes)
            self.issuer.store("consent", ticket, record, CONSENT_TTL)
            response = consent_page(
                grant.client,
                grant.redirect_uri,
                resource,
                project,
                project_name,
                login.username or login.user_hash,
                ticket,
                scopes,
                choices,
            )
        else:
            bindings = federation.login_bindings(project, self.config.issuer)
            if bindings:
                self.issuer.store("login", ticket, record, CONSENT_TTL)
            response = login_page(
                client_name,
                resource.display_name,
                project,
                choices,
                [(k, v.config.display_name or k) for k, v in bindings.items()],
                ticket,
                project_name=available.get(project),
                switch_session=bool(
                    session and session[0].scope == "project" and session[0].project_hash != project
                ),
            )
        response.set_cookie(BROWSER_COOKIE, browser, secure=True, httponly=True, samesite="lax", path="/")
        return response

    async def login_projects(self, request):
        """Show a password holder their login projects without issuing a session or OAuth grant."""
        if request.headers.get("host", "").lower() not in self.config.allowed_hosts:
            return refused("login projects", "host not allowed", "access_denied", 403)
        if request.headers.get("origin") != self.config.issuer:
            return refused("login projects", "origin", "access_denied", 403, request)
        if (
            request.headers.get("content-type", "").split(";")[0].strip()
            != "application/x-www-form-urlencoded"
        ):
            return error("invalid_request", 400)
        try:
            data = parameters(await request.form())
            pending = await run_in_threadpool(self.issuer.read, "project-picker", data.get("ticket", ""))
            if not pending or not secrets.compare_digest(
                pending["browser"], fingerprint(request.cookies.get(BROWSER_COOKIE, ""))
            ):
                return error("access_denied", 403)
            grant = await run_in_threadpool(self.validated_grant, pending["params"])
            resource = grant.request.resource
            if pending["revisions"] != generations(grant.client, resource):
                return error("access_denied", 403)
            if not data.get("username") or not data.get("password"):
                return error("invalid_request", 400)
            user = await verify_login_password(
                request, data["username"], data["password"], "MCP login projects"
            )
            if isinstance(user, JSONResponse):
                user.headers.update(NO_STORE)
                return user
            projects = await run_in_threadpool(
                self.issuer.catalog.login_projects, user.id, user.user_type, resource
            )
            return JSONResponse(
                {"projects": [{"id": key, "name": name} for key, name in projects.items()]}, headers=NO_STORE
            )
        except AuthenticationError:
            return error("invalid_credentials", 401)
        except OAuth2Error:
            return error("invalid_request", 400)
        except (RedisError, MySQLError, DatabaseError):
            return error("temporarily_unavailable", 503)

    def consent(self, request, params):
        if request.headers.get("origin", self.config.issuer) != self.config.issuer:
            return refused("consent", "origin", "invalid_request", 400, request)
        if params.get("decision") not in {"allow", "deny"}:
            return refused("consent", "unknown decision", "invalid_request", 400)
        ticket = params.get("ticket", "")
        pending = self.take_ticket(request, "consent", ticket)
        if not pending or not pending["params"].get("login_project"):
            return refused("consent", "ticket expired, reused or from another browser", "access_denied", 403)
        session = self.browser_session(request)
        current = self.session_for_project(session, pending["params"]["login_project"])
        if current is None or pending["binding"] != current[0]:
            return refused("consent", "browser session changed since the consent page", "access_denied", 403)
        oauth = self.oauth_request("GET", "/oauth/authorize", pending["params"], {})
        grant = self.issuer.get_consent_grant(oauth)
        if not grant.request.resource.accepts_project(pending["params"]["login_project"]) or pending.get(
            "revisions"
        ) != generations(grant.client, grant.request.resource):
            return refused("consent", "client, resource or binding changed", "access_denied", 403)
        user = pending["binding"] if params["decision"] == "allow" else None
        if grant.request.resource.admin_only:
            role = pending.get("admin_role")
            if role not in {"root", "admin"} or session[0].user_type != role:
                return refused("consent", "administrator role changed", "access_denied", 403)
            if user:
                user = {**user, "admin_role": role}
        # A client cannot add administrator scopes to an existing pilot consent.
        scopes = self.consent_scopes(grant, session[0]) & set(pending.get("scopes", []))
        if grant.request.resource.scope not in scopes:
            return refused("consent", "resource scope no longer granted", "access_denied", 403)
        if params.get("allow_reads") != "yes":
            scopes.discard(TOOLS_READ)
        if params.get("allow_changes") != "yes":
            scopes.discard(TOOLS_WRITE)
        oauth.consented_scopes = scopes
        oauth.consented_revisions = pending["revisions"]
        logger.info(
            "MCP consent decision=%s client_hash=%s project=%s",
            params["decision"],
            fingerprint(grant.client.client_id)[:12],
            fingerprint(pending["params"]["login_project"])[:12],
        )
        response = self.issuer.create_authorization_response(oauth, grant_user=user, grant=grant)
        return consent_response(request, grant.client.client_id, response)

    def token_request(self, request, params, action):
        # The ASGI peer already incorporates the server's trusted proxy policy.
        address = request.client.host if request.client else "unknown"
        self.limiter.check_mcp_failures(action=action, ip_address=address)
        oauth = self.oauth_request("POST", "/oauth/" + action, params, request.headers)
        try:
            if action == "revoke":
                response = self.issuer.revoke(oauth)
            elif params.get("grant_type") == "refresh_token":
                response = self.issuer.refresh(oauth)
            else:
                response = self.issuer.create_token_response(oauth)
        except OAuth2Error as exc:
            # Authlib can either return an error response or raise an OAuth error.
            response = self.issuer.handle_error_response(oauth, exc)
        if not oauth.verified_caller:
            # RFC 7009 also returns 200 for unknown tokens.
            self.limiter.check_mcp_failures(action=action, ip_address=address, record=True)
        if response.status_code >= 400:
            # Authlib answers most refusals without raising, so this is their only record.
            # The server's own error code and a hash: every other value is the caller's.
            kind = "renewal" if params.get("grant_type") == "refresh_token" else action
            logger.warning(
                "MCP %s refused: %s client_hash=%s (HTTP %s)",
                kind,
                json.loads(response.body).get("error"),
                fingerprint(params.get("client_id", ""))[:12],
                response.status_code,
            )
        return response

    def _service(self, request):
        try:
            if len(request.headers.getlist("authorization")) != 1:
                raise ValueError
            name, password = extract_basic_authorization(request.headers)
        except (ValueError, UnicodeError):
            name, password = None, None
        resource = self.issuer.catalog.resource_by_id(name) if name else None
        if (
            not resource
            or not resource.enabled
            or not resource.secret_digest
            or not password
            or not secrets.compare_digest(fingerprint(password), resource.secret_digest)
        ):
            self.limiter.check_start(ip_address=client_ip(request), scope="mcp-invalid-introspection")
            return error("invalid_client", 401, {"WWW-Authenticate": 'Basic realm="introspection"'})
        return resource

    def resource_bindings(self, request, params):
        resource = self._service(request)
        if isinstance(resource, JSONResponse):
            return resource
        if params or request.query_params:
            return error("invalid_request", 400)
        links = self.issuer.catalog.resource_bindings(resource)
        return JSONResponse({"resource_id": resource.resource_id, "bindings": links}, headers=NO_STORE)

    def introspect(self, request, params):
        resource = self._service(request)
        if isinstance(resource, JSONResponse):
            return resource
        if not params.get("token"):
            return error("invalid_request", 400)
        return JSONResponse(self.issuer.inspect_access(params["token"], resource.audience), headers=NO_STORE)

    async def federated_start(self, request):
        if request.headers.get("host", "").lower() not in self.config.allowed_hosts:
            return refused("federated login", "host not allowed", "access_denied", 403)
        if request.headers.get("origin") != self.config.issuer:
            return refused("federated login", "origin", "access_denied", 403, request)
        try:
            data = parameters(await request.form())
            pending = await run_in_threadpool(self.take_ticket, request, "login", data.get("ticket", ""))
            if not pending:
                return refused(
                    "federated login", "ticket expired, reused or from another browser", "access_denied", 403
                )
            return await federation.start(self, request, data, pending)
        except OAuth2Error as exc:
            return self.issuer.handle_error_response(None, exc)
        except (RedisError, MySQLError, OAuthConnectionUnavailable, OAuthStateStoreUnavailable):
            return error("temporarily_unavailable", 503)

    async def federated_callback(self, request):
        if request.headers.get("host", "").lower() not in self.config.allowed_hosts:
            return error("invalid_request", 400)
        try:
            data = parameters(await request.form() if request.method == "POST" else request.query_params)
            return await federation.callback(self, request, data)
        except OAuth2Error as exc:
            return self.issuer.handle_error_response(None, exc)
        except (RedisError, MySQLError, OAuthConnectionUnavailable, OAuthStateStoreUnavailable):
            return error("temporarily_unavailable", 503)
