import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit

from pydantic import AnyHttpUrl

from src.Util.oauth.url_safety import validate_origin, validate_redirect_uri

PROJECT_SCOPE = "auth.project.read"
TOOLS_READ = "auth.tools.read"
TOOLS_WRITE = "auth.tools.write"
INTERNAL_SCOPES = (PROJECT_SCOPE, TOOLS_READ, TOOLS_WRITE)
ACCESS_SCOPE = "mcp.access"
OFFLINE_SCOPE = "offline_access"
INTERNAL_RESOURCE = "api-auth-mcp"
DEFAULT_CLIENTS = {
    "claude-code": ["http://localhost:8411/callback"],
    "codex-cli": ["http://127.0.0.1/callback"],
}


@dataclass(frozen=True)
class OAuthClient:
    client_id: str
    redirect_uris: tuple[str, ...]
    display_name: str = ""
    resource_ids: tuple[str, ...] = (INTERNAL_RESOURCE,)
    secret_digest: str | None = field(default=None, repr=False)
    enabled: bool = True
    revision: int = 1

    def check_redirect_uri(self, value: str) -> bool:
        if value in self.redirect_uris:
            return True
        # RFC 8252 §7.3. Only a port-less registered IP loopback has a variable port.
        for registered in self.redirect_uris:
            uri = urlsplit(registered)
            if uri.scheme == "http" and uri.netloc in {"127.0.0.1", "[::1]"}:
                base = "http://" + uri.netloc
                match = re.fullmatch(
                    re.escape(base) + r":([0-9]{1,5})" + re.escape(registered[len(base) :]), value
                )
                if match and 0 < int(match[1]) < 65536:
                    return True
        return False

    def get_default_redirect_uri(self):
        return None  # Require the explicit callback on authorization requests.

    def get_client_id(self):
        return self.client_id

    def check_endpoint_auth_method(self, method, endpoint):
        methods = {"client_secret_basic", "client_secret_post"} if self.secret_digest else {"none"}
        return endpoint == "token" and method in methods

    def check_client_secret(self, secret):
        return bool(self.secret_digest and hmac.compare_digest(self.secret_digest, digest(secret)))

    def check_response_type(self, response_type):
        return response_type == "code"

    def check_grant_type(self, grant_type):
        return grant_type in {"authorization_code", "refresh_token"}

    def get_allowed_scope(self, scope):
        names = (scope or ACCESS_SCOPE).split()
        return (
            " ".join(dict.fromkeys(names))
            if set(names) <= {ACCESS_SCOPE, *INTERNAL_SCOPES, OFFLINE_SCOPE}
            else None
        )


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def check_callback(url: str) -> str:
    if not isinstance(url, str) or len(url) > 2048 or any(ch.isspace() for ch in url):
        raise ValueError("Invalid callback URL")
    uri = urlsplit(validate_redirect_uri(url, allow_http_localhost=True))
    reserved = {"code", "state", "iss", "error", "error_description", "error_uri"}
    if (
        not uri.path
        or uri.username is not None
        or uri.port == 0
        or any(c in url for c in "#\\")
        or url.endswith("?")
        or any(key in reserved for key, _ in parse_qsl(uri.query, keep_blank_values=True))
    ):
        raise ValueError("Invalid callback URL")
    return url


@dataclass(frozen=True)
class Settings:
    issuer: str
    project_hash: str
    clients: dict[str, OAuthClient]
    introspection_secret: str = field(default="", repr=False)

    @property
    def resource(self) -> str:
        return self.issuer + "/mcp"

    @property
    def allowed_hosts(self) -> tuple[str, ...]:
        uri = urlsplit(self.issuer)
        return (uri.netloc,) if uri.port else (uri.netloc, uri.netloc + ":443")

    @classmethod
    def from_env(cls):
        issuer = os.getenv("MCP_OAUTH_ISSUER", "").strip()
        if not issuer:
            return None
        parsed = urlsplit(validate_origin(issuer))
        if (
            parsed.username is not None
            or issuer != "https://" + parsed.netloc
            or any(ch.isspace() or ch == "\\" for ch in issuer)
        ):
            raise ValueError("MCP_OAUTH_ISSUER must be an HTTPS origin without a trailing slash")
        # Accessing port validates the configured port number, including its allowed range.
        if parsed.port == 0:
            raise ValueError("Invalid MCP issuer port")
        issuer = str(AnyHttpUrl(issuer)).removesuffix("/")
        project = os.getenv("MCP_PILOT_PROJECT_HASH", "").strip()
        configured_clients = os.getenv("MCP_OAUTH_PUBLIC_CLIENTS")
        raw = json.loads(configured_clients) if configured_clients is not None else DEFAULT_CLIENTS
        if not isinstance(raw, dict):
            raise TypeError("MCP_OAUTH_PUBLIC_CLIENTS must map client IDs to callback lists")
        clients = {}
        for name, callbacks in raw.items():
            if (
                not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", name)
                or not isinstance(callbacks, list)
                or not callbacks
            ):
                raise ValueError("Invalid MCP OAuth public client")
            clients[name] = OAuthClient(name, tuple(check_callback(url) for url in callbacks))
        return cls(issuer, project, clients, os.getenv("MCP_OAUTH_INTROSPECTION_SECRET", ""))
