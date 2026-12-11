"""Resume the downstream OAuth request after an existing project login adapter finishes."""

import secrets
from urllib.parse import parse_qs, urlencode, urlsplit

from starlette.concurrency import run_in_threadpool
from starlette.responses import RedirectResponse

from src.mcp_auth.issuer import NO_STORE, fingerprint
from src.routes.auth_oauth import build_pipeline
from src.Util.Models import LoginResponse
from src.Util.oauth.connections import get_connection_source
from src.Util.oauth.pipeline import AuthorizationStart
from src.Util.oauth.settings import load_oauth_settings
from src.Util.oauth_rate_limit import OAuthRateLimitExceeded

CALLBACK = "/oauth/federation/callback"


def provider_cookie(state):
    return "mcp-provider-state-" + fingerprint(state)[:24]


def browser_pipeline():
    pipeline = build_pipeline()
    pipeline.deps.cookie_path = "/oauth/federation"
    pipeline.deps.state_cookie_name = provider_cookie
    return pipeline


def login_bindings(project, origin):
    if not load_oauth_settings().enabled:
        return {}
    return {
        binding.binding.connection_key: binding
        for binding in get_connection_source().list_project_bindings(project_hash=project)
        if binding.binding.enabled
        and binding.binding.login_enabled
        and binding.binding.project_hash == project
        and binding.binding.is_redirect_uri_allowed(origin + CALLBACK)
        and binding.binding.is_return_origin_allowed(origin)
    }


async def start(endpoints, request, data, pending):
    from src.mcp_auth.endpoints import error

    issuer = endpoints.issuer
    project = pending["params"]["login_project"]
    grant = await run_in_threadpool(endpoints.validated_grant, pending["params"])
    if not grant.request.resource.accepts_project(project) or pending["revisions"] != [
        grant.client.revision,
        grant.request.resource.revision,
    ]:
        return error("access_denied", 403)
    bindings = await run_in_threadpool(login_bindings, project, issuer.settings.issuer)
    selected = bindings.get(data.get("connection"))
    if selected is None:
        return error("access_denied", 403)
    pipeline = browser_pipeline()
    try:
        await pipeline._limit(
            "check_start", request=request, init_token_fingerprint=fingerprint(data["ticket"])
        )
    except OAuthRateLimitExceeded as exc:
        return error("temporarily_unavailable", 429, {"Retry-After": str(exc.retry_after)})
    response = await pipeline.begin_authorization(
        request,
        AuthorizationStart(
            resolved=selected,
            purpose="login",
            project_hash=project,
            redirect_uri=issuer.settings.issuer + CALLBACK,
            return_origin=issuer.settings.issuer,
            init_fingerprint=fingerprint(data["ticket"]),
        ),
    )
    (state,) = parse_qs(urlsplit(response.headers["location"]).query)["state"]
    browser = secrets.token_urlsafe(32)
    await run_in_threadpool(
        issuer.store,
        "federation",
        state,
        {"browser": fingerprint(browser), "params": pending["params"], "revisions": pending["revisions"]},
        600,
    )
    response.set_cookie(
        "__Host-mcp-idp-" + fingerprint(state)[:24],
        browser,
        max_age=600,
        secure=True,
        httponly=True,
        samesite="none",
        path="/",
    )
    response.headers.update(NO_STORE)
    return response


async def callback(endpoints, request, data):
    from src.mcp_auth.endpoints import error

    issuer = endpoints.issuer
    state = data.get("state", "")
    cookie = "__Host-mcp-idp-" + fingerprint(state)[:24]
    pending = await run_in_threadpool(issuer.read, "federation", state)
    if not pending or not secrets.compare_digest(
        pending["browser"], fingerprint(request.cookies.get(cookie, ""))
    ):
        return error("access_denied", 403)
    if not await run_in_threadpool(issuer.redis.getdel, issuer.key("federation", state)):
        return error("invalid_request", 400)
    params = pending["params"]
    grant = await run_in_threadpool(endpoints.validated_grant, params)
    if not grant.request.resource.accepts_project(params["login_project"]) or pending.get("revisions") != [
        grant.client.revision,
        grant.request.resource.revision,
    ]:
        return error("access_denied", 403)
    if not load_oauth_settings().enabled:
        return error("access_denied", 403)
    destination = issuer.settings.issuer + "/oauth/authorize?" + urlencode(params)
    response = RedirectResponse(destination, status_code=303, headers=NO_STORE)
    pipeline = browser_pipeline()
    result = await pipeline.handle_callback(
        request, response, code=data.get("code"), state=state, error=data.get("error"), iss=data.get("iss")
    )
    if (
        isinstance(result, LoginResponse)
        and result.project
        and result.project.project_hash == params["login_project"]
    ):
        response.delete_cookie(cookie, secure=True, httponly=True, samesite="none", path="/")
        response.delete_cookie(provider_cookie(state), secure=True, httponly=True, path="/oauth/federation")
        return response
    if hasattr(result, "status_code") and result.status_code >= 400:
        result.headers.update(NO_STORE)
        return result
    return error("access_denied", 403)
