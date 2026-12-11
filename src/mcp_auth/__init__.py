"""Opt-in OAuth issuer and MCP resource hosted by api.auth."""

import logging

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
        "/oauth/revoke",
        "/oauth/federation/start",
        "/oauth/federation/callback",
    }
)


def is_protocol_request(request) -> bool:
    """The enabled OAuth/MCP routes own their credentials and redact their audit events."""
    path = getattr(getattr(request, "url", None), "path", None)
    return path in PROTOCOL_PATHS and getattr(request.app.state, "mcp_http", None) is not None


class ProtocolAccessLogFilter(logging.Filter):
    """Uvicorn's access logger receives the complete request target, including OAuth state."""

    def filter(self, record):
        args = record.args
        if isinstance(args, tuple) and len(args) == 5 and isinstance(args[2], str):
            path, query, _ = args[2].partition("?")
            if query and path in PROTOCOL_PATHS:
                record.args = (*args[:2], path, *args[3:])
        return True


protocol_access_log_filter = ProtocolAccessLogFilter()
