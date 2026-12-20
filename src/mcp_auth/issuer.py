"""Authlib authorization-code grant backed by the existing Redis and project identity."""

import json
import logging
import re
import secrets
import time
from dataclasses import dataclass

from authlib.common.urls import add_params_to_uri
from authlib.oauth2.base import OAuth2Error
from authlib.oauth2.rfc6749 import (
    AuthorizationServer,
    InvalidGrantError,
    InvalidRequestError,
    OAuth2Request,
)
from authlib.oauth2.rfc6749.errors import InvalidClientError, InvalidScopeError
from authlib.oauth2.rfc6749.grants import AuthorizationCodeGrant
from authlib.oauth2.rfc6749.requests import BasicOAuth2Payload
from authlib.oauth2.rfc6749.util import extract_basic_authorization
from authlib.oauth2.rfc7636 import CodeChallenge
from redis.exceptions import WatchError
from starlette.responses import JSONResponse, RedirectResponse

from src.mcp_auth.bindings import generations
from src.mcp_auth.config import (
    ACCESS_SCOPE,
    INTERNAL_RESOURCE,
    INTERNAL_SCOPES,
    OFFLINE_SCOPE,
    PROJECT_SCOPE,
    Settings,
)
from src.mcp_auth.config import digest as fingerprint
from src.Util import auth_lifecycle
from src.Util.auth_constants import (
    MCP_CONNECTION_IDLE_SECONDS,
    REFRESH_FAMILY_PREFIX,
    REVOKED_FAMILY_PREFIX,
    USER_AUTH_REVOKED_PREFIX,
)
from src.Util.oauth_rate_limit import OAuthRateLimiter

CODE_TTL = 90
ACCESS_TTL = 600
CONSENT_TTL = 300
# How long a connection lives without a renewal. Each renewal restarts it.
REFRESH_TTL = MCP_CONNECTION_IDLE_SECONDS
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache", "Referrer-Policy": "no-referrer"}
logger = logging.getLogger(__name__)


class InvalidTarget(OAuth2Error):
    error = "invalid_target"
    description = "The requested resource is not available for this grant."


class TokenResponse(dict):
    # Authlib logs the token mapping with %r at DEBUG, which this application enables.
    def __repr__(self):
        return "<MCP access token>"


class Request(OAuth2Request):
    consented_scopes: set[str] | None = None
    consented_revisions: list[int | str] | None = None
    verified_caller: bool = False

    def __init__(self, method, uri, params, headers):
        super().__init__(method, uri, headers=headers)
        self.payload = BasicOAuth2Payload(params)

    @property
    def form(self):
        return self.payload.data


@dataclass
class Code:
    key: str
    record: dict
    redirect_supplied: bool

    @property
    def code_challenge(self):
        return self.record["challenge"]

    code_challenge_method = "S256"

    def get_redirect_uri(self):
        # OAuth 2.1 omits this at exchange. Validate the exact original URI if supplied.
        return self.record["redirect_uri"] if self.redirect_supplied else None

    def get_scope(self):
        return self.record["scope"]


class Grant(AuthorizationCodeGrant):
    def authenticate_token_endpoint_client(self):
        return self.server.authenticate_application(self.request)

    def validate_authorization_request(self):
        redirect_uri = super().validate_authorization_request()
        data = self.request.payload.data
        resource = self.server.catalog.resource_for(data.get("resource"))
        if (
            not resource
            or not resource.enabled
            or self.request.client.binding(resource.resource_id) is None
            or (resource.resource_id == INTERNAL_RESOURCE and not self.server.settings.internal_enabled)
        ):
            raise InvalidTarget(redirect_uri=redirect_uri)
        offered = INTERNAL_SCOPES if resource.resource_id == INTERNAL_RESOURCE else (resource.scope,)
        scopes = set((data.get("scope") or " ".join(offered)).split())
        if not scopes <= {*offered, OFFLINE_SCOPE} or resource.scope not in scopes:
            raise InvalidScopeError(redirect_uri=redirect_uri)
        self.request.scope = " ".join(sorted(scopes))
        self.request.resource = resource
        if data.get("code_challenge_method") != "S256" or not re.fullmatch(
            r"[A-Za-z0-9_-]{43}", data.get("code_challenge", "")
        ):
            raise InvalidRequestError("An S256 PKCE challenge is required.", redirect_uri=redirect_uri)
        return redirect_uri

    def save_authorization_code(self, code, request):
        # Authlib validates the initial client request again after the consent screen.
        # Only persist what the account actually authorized on that screen.
        if (
            not request.consented_scopes
            or request.consented_revisions != generations(request.client, request.resource)
            or not request.consented_scopes <= set(request.scope.split())
        ):
            raise InvalidRequestError("The registration or the consent changed.")
        data = request.payload.data
        record = dict(
            request.user,
            client_id=request.client.client_id,
            scope=" ".join(sorted(request.consented_scopes)),
            client_revision=request.consented_revisions[0],
            resource_revision=request.consented_revisions[1],
            binding_id=request.consented_revisions[2],
            binding_revision=request.consented_revisions[3],
            resource=data["resource"],
            redirect_uri=data["redirect_uri"],
            challenge=data["code_challenge"],
        )
        self.server.store("code", code, record, CODE_TTL)

    def query_authorization_code(self, code, client):
        record = self.server.read("code", code)
        if not record or record["client_id"] != client.client_id:
            return None
        if self.request.form.get("resource") != record["resource"]:
            raise InvalidTarget()
        return Code(self.server.key("code", code), record, "redirect_uri" in self.request.form)

    def authenticate_user(self, code):
        context = self.server.identity_context(code.record, issuing=True)
        if not context:
            return None
        # The grant keeps the account row its session proved, for when that session is gone.
        code.record["user_id"] = str(context.user.id)
        return code.record

    def delete_authorization_code(self, authorization_code):
        # save_token consumes the code and publishes the token in one Redis operation.
        pass


class Issuer(AuthorizationServer):
    def __init__(self, settings: Settings, redis, catalog):
        super().__init__(scopes_supported=[ACCESS_SCOPE, *INTERNAL_SCOPES, OFFLINE_SCOPE])
        self.settings = settings
        self.redis = redis
        self.limiter = OAuthRateLimiter(redis=redis)
        self.catalog = catalog
        self.prefix = "mcp_oauth:" + fingerprint(settings.issuer) + ":"
        self.register_grant(Grant, [CodeChallenge(required=True)])

    def key(self, kind, secret):
        return f"{self.prefix}{kind}:{fingerprint(secret)}"

    def read(self, kind, secret):
        raw = self.redis.get(self.key(kind, secret))
        return json.loads(raw) if raw else None

    def store(self, kind, secret, data, ttl):
        self.redis.set(self.key(kind, secret), json.dumps(data), ex=ttl)

    def query_client(self, client_id):
        client = self.catalog.client(client_id)
        return client if client and client.enabled else None

    def authenticate_application(self, request):
        header = request.headers.get("authorization")
        data = request.form
        if header:
            try:
                client_id, secret = extract_basic_authorization(request.headers)
            except (ValueError, UnicodeError):
                client_id, secret = None, None
            if (
                not client_id
                or not secret
                or "client_secret" in data
                or data.get("client_id", client_id) != client_id
            ):
                raise InvalidClientError(status_code=401)
            method = "client_secret_basic"
        else:
            method = "client_secret_post" if "client_secret" in data else "none"
        return self.authenticate_client(request, [method])

    def create_oauth2_request(self, request):
        return request

    def send_signal(self, name, **kwargs):
        pass

    def handle_response(self, status, body, headers):
        location = dict(headers).get("Location")
        if location:
            return RedirectResponse(
                add_params_to_uri(location, {"iss": self.settings.issuer}), status, headers=NO_STORE
            )
        return JSONResponse(dict(body), status, headers={**dict(headers), **NO_STORE})

    def generate_token(self, *, scope, **kwargs):
        token = TokenResponse(
            access_token=secrets.token_urlsafe(40), token_type="Bearer", scope=scope, expires_in=ACCESS_TTL
        )
        if OFFLINE_SCOPE in scope.split():
            token["refresh_token"] = secrets.token_urlsafe(48)
        return token

    def _write_pair(self, pipe, token, grant, ttl):
        ref = {"grant_id": grant["grant_id"], "client_id": grant["client_id"], "resource": grant["resource"]}
        access_ttl = min(ttl, ACCESS_TTL)
        token["expires_in"] = access_ttl
        pipe.set(
            self.key("access", token["access_token"]),
            json.dumps(dict(ref, exp=int(time.time()) + access_ttl)),
            ex=access_ttl,
        )
        if "refresh_token" in token:
            grant["current_refresh"] = fingerprint(token["refresh_token"])
            pipe.set(self.key("refresh", token["refresh_token"]), json.dumps(ref), ex=ttl)
        else:
            grant.pop("current_refresh", None)
        pipe.set(self.key("grant", grant["grant_id"]), json.dumps(grant), ex=ttl)
        for index in self.grant_indexes(grant):
            pipe.zremrangebyscore(index, "-inf", int(time.time()))
            pipe.zadd(index, {grant["grant_id"]: grant["expires_at"]})
            pipe.expire(index, REFRESH_TTL + 1)

    def grant_indexes(self, grant):
        return (
            self.prefix + "grants",
            self.key("user-grants", grant["user_hash"]),
            self.key("project-user-grants", json.dumps([grant["user_hash"], grant["project_hash"]])),
        )

    def _admit_grant(self, request, action, grant):
        if not request.verified_caller:
            self.limiter.check_mcp_grant(action=action, user_hash=grant["user_hash"], client_id=grant["client_id"])
            request.verified_caller = True

    def save_token(self, token, request):
        code = request.authorization_code
        # Authlib has checked the code, client, PKCE and current identity.
        self._admit_grant(request, "token", code.record)
        grant = {k: v for k, v in code.record.items() if k not in {"challenge", "redirect_uri"}}
        now = int(time.time())
        ttl = REFRESH_TTL if "refresh_token" in token else ACCESS_TTL
        grant.update(grant_id=secrets.token_urlsafe(24), created_at=now, expires_at=now + ttl)
        try:
            with self.redis.pipeline() as pipe:
                family_key = REFRESH_FAMILY_PREFIX + grant["family_id"]
                pipe.watch(code.key, family_key, REVOKED_FAMILY_PREFIX + grant["family_id"])
                if not pipe.exists(code.key):
                    raise InvalidGrantError()
                family_ttl = pipe.ttl(family_key)
                if family_ttl <= 0 or pipe.exists(REVOKED_FAMILY_PREFIX + grant["family_id"]):
                    raise InvalidGrantError()
                # Only api.auth's own tools inherit what is left of the approving session.
                if self.session_bound(grant):
                    ttl = min(ttl, family_ttl)
                    grant["expires_at"] = now + ttl
                pipe.multi()
                pipe.delete(code.key)
                self._write_pair(pipe, token, grant, ttl)
                pipe.execute()
        except WatchError as exc:
            raise InvalidGrantError() from exc
        logger.info("OAuth access granted client_hash=%s resource=%s",
                    fingerprint(grant["client_id"])[:12], grant["resource"])

    def session_bound(self, grant):
        # api.auth's own tools act inside the administrator's session and end with it.
        # A connection to another service belongs to that service's user: like their
        # login there, it lasts while it is used, whatever happens to the browser
        # session that approved it.
        return grant["resource"] == self.settings.resource

    def identity_context(self, grant, *, local_permissions=False, issuing=False):
        verified = self._authorization(grant, local_permissions=local_permissions, issuing=issuing)
        return verified[0] if verified else None

    def _authorization(self, grant, *, local_permissions=False, issuing=False):
        resource = self.catalog.resource_for(grant["resource"])
        client = self.query_client(grant["client_id"])
        if (
            not client
            or not resource
            or not resource.enabled
            or (resource.resource_id == INTERNAL_RESOURCE and not self.settings.internal_enabled)
            or not (link := client.binding(resource.resource_id))
            or not link.accepts(grant)
            or (link.profile and link.profile not in resource.profiles)
            or not resource.accepts_project(grant["project_hash"])
            or (client.security_revision or client.revision) != grant.get("client_revision", 1)
            or (resource.security_revision or resource.revision) != grant.get("resource_revision", 1)
        ):
            return None
        family_id = grant["family_id"]
        session_scope = grant.get("session_scope", "project")
        if not grant.get("auth_generation"):
            return None
        # The session that approves a grant must be the live one when the code is
        # exchanged. After that only api.auth's own tools keep following it.
        bound = issuing or self.session_bound(grant)
        user_id = grant.get("user_id")
        if bound:
            raw, revoked = self.redis.mget(REFRESH_FAMILY_PREFIX + family_id, REVOKED_FAMILY_PREFIX + family_id)
            family = json.loads(raw) if raw else {}
            if (
                revoked
                or family.get("status") != "active"
                or family.get("auth_generation") != grant["auth_generation"]
                or family.get("session_id") != grant.get("session_id")
                or family.get("scope") != session_scope
                or family.get("user_hash") != grant["user_hash"]
                or (session_scope == "project" and family.get("project_hash") != grant["project_hash"])
            ):
                return None
            user_id = family["user_id"]
        # Checks the account, its auth generation and its access to the project now.
        context = auth_lifecycle.reconstruct_auth_context(
            {
                "user_hash": grant["user_hash"],
                "user_id": user_id,
                "session_id": grant.get("session_id"),
                "family_id": family_id,
                "auth_generation": grant["auth_generation"],
                "scope": "project",
                "project_hash": grant["project_hash"],
            },
            get_user_permissions_fn=None if local_permissions else lambda _: [],
            get_user_accessible_projects_fn=lambda _: [],
        )
        if context and user_id is not None and str(context.user.id) != str(user_id):
            return None
        if context and not bound:
            # Signing the account out everywhere ends the connections it had authorized.
            mark = self.redis.get(USER_AUTH_REVOKED_PREFIX + str(context.user.id))
            if mark and grant.get("created_at", 0) <= int(mark):
                return None
        # Rechecked at code exchange, refresh and every introspection. A grant never
        # acquires new authority on promotion, or survives loss of the original role.
        if resource.admin_only:
            if (resource.resource_id == INTERNAL_RESOURCE or resource.project_hashes != (grant["project_hash"],)
                    or not context or context.user.user_type not in {"root", "admin"}
                    or grant.get("admin_role") != context.user.user_type):
                return None
        elif "admin_role" in grant:
            return None
        if session_scope == "platform" and context and context.user.user_type not in {"root", "admin"}:
            return None
        return (context, link) if context else None

    def resolve_access(self, token, resource, *, local_permissions=False):
        record = self.read("access", token)
        if not record or record["resource"] != resource or record["exp"] <= time.time():
            return {"active": False}, None
        grant = self.read("grant", record["grant_id"]) if "grant_id" in record else record
        verified = self._authorization(grant, local_permissions=local_permissions) if grant else None
        if not verified or grant["resource"] != resource:
            return {"active": False}, None
        context, link = verified
        identity = {
            "active": True,
            "iss": self.settings.issuer,
            "aud": resource,
            "sub": grant["user_hash"],
            "client_id": grant["client_id"],
            "scope": grant["scope"],
            "exp": record["exp"],
            "project_hash": grant["project_hash"],
        }
        if link.profile:
            identity["binding"] = link.projection()
        if "admin_role" in grant:
            identity["user_type"] = context.user.user_type
        if local_permissions and resource == self.settings.resource:
            # These fields only travel inside the local resource, never in introspection.
            identity.update(
                grant_id=grant.get("grant_id"),
                auth_time=grant.get("auth_time"),
                session_id=grant.get("session_id"),
                family_id=grant.get("family_id"),
                auth_generation=grant.get("auth_generation"),
            )
        return identity, context

    def inspect_access(self, token, resource):
        return self.resolve_access(token, resource)[0]

    def refresh(self, request):
        client = self.authenticate_application(request)
        data = request.form
        old = data.get("refresh_token", "")
        ref = self.read("refresh", old)
        if not ref or ref["client_id"] != client.client_id:
            raise InvalidGrantError()
        if data.get("resource") != ref["resource"]:
            raise InvalidTarget()
        key = self.key("grant", ref["grant_id"])
        for _ in range(3):
            with self.redis.pipeline() as pipe:
                try:
                    pipe.watch(key)
                    raw = pipe.get(key)
                    grant = json.loads(raw) if raw else None
                    context = self.identity_context(grant) if grant else None
                    if not context:
                        raise InvalidGrantError()
                    if grant.get("current_refresh") != fingerprint(old):
                        pipe.multi()
                        pipe.delete(key)
                        for index in self.grant_indexes(grant):
                            pipe.zrem(index, ref["grant_id"])
                        pipe.execute()
                        logger.warning(
                            "MCP refresh token reused, connection closed client_hash=%s resource=%s",
                            fingerprint(grant["client_id"])[:12], grant["resource"],
                        )
                        raise InvalidGrantError("Refresh token reuse detected.")
                    # Grants issued before the account row was kept learn it here.
                    grant.setdefault("user_id", str(context.user.id))
                    # A WATCH retry is still the same verified request.
                    self._admit_grant(request, "token", grant)
                    requested = set(data.get("scope", grant["scope"]).split())
                    required = PROJECT_SCOPE if grant["resource"] == self.settings.resource else ACCESS_SCOPE
                    if not requested <= set(grant["scope"].split()) or required not in requested:
                        raise InvalidScopeError()
                    grant["scope"] = " ".join(sorted(requested))
                    now = int(time.time())
                    ttl = grant["expires_at"] - now
                    if ttl <= 0:
                        raise InvalidGrantError()
                    token = self.generate_token(scope=grant["scope"])
                    if "refresh_token" in token and not self.session_bound(grant):
                        # Use restarts the idle limit, as a refresh restarts the login's.
                        ttl = REFRESH_TTL
                        grant["expires_at"] = now + ttl
                    pipe.multi()
                    self._write_pair(pipe, token, grant, ttl)
                    pipe.execute()
                    return JSONResponse(token, headers=NO_STORE)
                except WatchError:
                    continue
        raise InvalidGrantError()

    def revoke_grant(self, grant_id, session=None):
        grant = self.read("grant", grant_id)
        if not grant or (
            session
            and (
                grant["user_hash"] != session.user_hash
                or (session.scope == "project" and grant["project_hash"] != session.project_hash)
            )
        ):
            return False
        with self.redis.pipeline() as pipe:
            pipe.delete(self.key("grant", grant_id))
            for index in self.grant_indexes(grant):
                pipe.zrem(index, grant_id)
            return bool(pipe.execute()[0])

    def revoke(self, request):
        client = self.authenticate_application(request)
        token = request.form.get("token")
        if not token:
            raise InvalidRequestError("Missing token.")
        ref = self.read("refresh", token) or self.read("access", token)
        if ref and ref["client_id"] == client.client_id:
            grant = self.read("grant", ref["grant_id"]) if "grant_id" in ref else ref
            if grant and grant.get("user_hash"):
                self._admit_grant(request, "revoke", grant)
            if "grant_id" in ref:
                self.revoke_grant(ref["grant_id"])
            else:
                self.redis.delete(self.key("access", token))
        return JSONResponse({}, headers=NO_STORE)

    def grants(self, offset, limit, session=None):
        index = self.prefix + "grants"
        if session:
            index = self.key("user-grants", session.user_hash)
            if session.scope == "project":
                index = self.key("project-user-grants", json.dumps([session.user_hash, session.project_hash]))
        self.redis.zremrangebyscore(index, "-inf", int(time.time()))
        ids = self.redis.zrevrange(index, offset, offset + limit - 1)
        keys = [self.key("grant", i.decode() if isinstance(i, bytes) else i) for i in ids]
        fields = (
            "grant_id",
            "user_hash",
            "project_hash",
            "client_id",
            "resource",
            "scope",
            "created_at",
            "expires_at",
        )
        grants = [
            {k: item[k] for k in fields}
            for raw in (self.redis.mget(keys) if keys else [])
            if raw
            for item in [json.loads(raw)]
        ]
        return {"items": grants, "total": self.redis.zcard(index)}
