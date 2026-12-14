"""Opt-in OAuth issuer and MCP resource hosted by api.auth."""

from magic_auth_client.mcp import ProtocolAccessLogFilter

PROTOCOL_PATHS = frozenset(
    {
        "/mcp",
        "/.well-known/oauth-authorization-server",
        "/.well-known/oauth-protected-resource/mcp",
        "/oauth/assets/geist-latin.woff2",
        "/oauth/authorize",
        "/oauth/login/projects",
        "/oauth/token",
        "/oauth/consent",
        "/oauth/introspect",
        "/oauth/resource-bindings",
        "/oauth/revoke",
        "/oauth/federation/start",
        "/oauth/federation/callback",
    }
)


def is_protocol_request(request) -> bool:
    """The enabled OAuth/MCP routes own their credentials and redact their audit events."""
    path = getattr(getattr(request, "url", None), "path", None)
    if path in {"/mcp", "/.well-known/oauth-protected-resource/mcp"}:
        return getattr(request.app.state, "mcp_resource", None) is not None
    return path in PROTOCOL_PATHS and getattr(request.app.state, "mcp_issuer", None) is not None


protocol_access_log_filter = ProtocolAccessLogFilter(PROTOCOL_PATHS)
