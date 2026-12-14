"""Independent registration of the OAuth authority and its optional local MCP."""

from starlette.routing import Route

from src.assistant.catalog import build_catalog
from src.mcp_auth import protocol_access_log_filter
from src.mcp_auth.browser import browser_view, font
from src.mcp_auth.catalog import Catalog
from src.mcp_auth.endpoints import Endpoints
from src.mcp_auth.issuer import Issuer


def install_issuer(application, issuer):
    endpoints = Endpoints(issuer)
    application.router.routes.extend([
        Route("/.well-known/oauth-authorization-server", endpoints.metadata),
        Route("/oauth/assets/geist-latin.woff2", font),
        Route("/oauth/authorize", browser_view(endpoints.handle), methods=["GET"]),
        Route("/oauth/login/projects", endpoints.login_projects, methods=["POST"]),
        Route("/oauth/consent", browser_view(endpoints.handle), methods=["POST"]),
        Route("/oauth/token", endpoints.handle, methods=["POST"]),
        Route("/oauth/revoke", endpoints.handle, methods=["POST"]),
        Route("/oauth/introspect", endpoints.handle, methods=["POST"]),
        Route("/oauth/resource-bindings", endpoints.handle, methods=["POST"]),
        Route("/oauth/federation/start", browser_view(endpoints.federated_start), methods=["POST"]),
        Route("/oauth/federation/callback", browser_view(endpoints.federated_callback), methods=["GET", "POST"]),
    ])
    application.state.mcp_issuer = issuer
    protocol_access_log_filter.install()


def install(application, settings, redis, catalog=None):
    operations = build_catalog(application) if settings.internal_enabled else {}
    issuer = Issuer(settings, redis, catalog or Catalog(operations))
    install_issuer(application, issuer)
    if settings.internal_enabled:
        from src.mcp_auth.resource import install_resource

        install_resource(application, issuer, operations)
    return issuer
