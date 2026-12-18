"""Keep bearer links out of HTTP telemetry, including rejected requests."""
from __future__ import annotations

import logging

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send


def route_label(request) -> str:
    route = request.scope.get("route")
    return getattr(route, "path", None) or "/<unmatched>"


class SafeAccessLog(logging.Filter):
    """Uvicorn logs the full request target, including one-time secrets."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) == 5:
            client, method, _, version, status = args
            record.args = (client, method, "[redacted]", version, status)
            return True
        return False


class ReferrerPolicy:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def send_private(message: Message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                # A route that sets its own policy keeps it. The MCP consent and login pages
                # send strict-origin: under no-referrer a browser sends `Origin: null` on
                # their same-origin form POSTs, and the issuer refuses those.
                headers.setdefault("Referrer-Policy", "no-referrer")
                if scope["path"].startswith(("/auth/", "/users/me/emails", "/admin/email-templates")):
                    headers["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, receive, send_private)
