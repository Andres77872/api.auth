import hashlib
import hmac
import os
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit

from pydantic import AnyHttpUrl

from src.mcp_auth.bindings import Binding
from src.Util.oauth.url_safety import validate_origin, validate_redirect_uri

PROJECT_SCOPE = "auth.project.read"
TOOLS_READ = "auth.tools.read"
TOOLS_WRITE = "auth.tools.write"
INTERNAL_SCOPES = (PROJECT_SCOPE, TOOLS_READ, TOOLS_WRITE)
ACCESS_SCOPE = "mcp.access"
OFFLINE_SCOPE = "offline_access"
INTERNAL_RESOURCE = "api-auth-mcp"


@dataclass(frozen=True)
class OAuthClient:
    client_id: str
    redirect_uris: tuple[str, ...]
    display_name: str = ""
    resource_ids: tuple[str, ...] = (INTERNAL_RESOURCE,)
    secret_digest: str | None = field(default=None, repr=False)
    enabled: bool = True
    revision: int = 1
    security_revision: int | None = None
    bindings: tuple[Binding, ...] = ()

    def binding(self, resource_id):
        if resource_id not in self.resource_ids:
            return None
        return next((item for item in self.bindings if item.resource_id == resource_id), None)

    def check_redirect_uri(self, value: str) -> bool:
        if value in self.redirect_uris:
            return True
        # Only vary the port of an explicitly registered loopback. Published
        # native documents can also declare a portless localhost callback.
        for registered in self.redirect_uris:
            uri = urlsplit(registered)
            loopback = uri.netloc in {"127.0.0.1", "[::1]"} or (
                self.client_id.startswith("https://") and uri.netloc == "localhost"
            )
            if uri.scheme == "http" and loopback:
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
    internal_enabled: bool = True

    @property
    def resource(self) -> str:
        return self.issuer + "/mcp"

    @property
    def allowed_hosts(self) -> tuple[str, ...]:
        uri = urlsplit(self.issuer)
        return (uri.netloc,) if uri.port else (uri.netloc, uri.netloc + ":443")

    @classmethod
    def from_env(cls):
        public_url = os.getenv("PUBLIC_API_BASE_URL", "").strip()
        if not public_url:
            return None

        # Trust only the configured public origin. A request's Host and
        # forwarded headers must never select an issuer or token audience.
        origin = public_url.removesuffix("/")
        parsed = urlsplit(validate_origin(origin))
        if (
            parsed.username is not None
            or origin != "https://" + parsed.netloc
            or any(ch.isspace() or ch == "\\" for ch in origin)
            or parsed.port == 0
            or parsed.netloc.endswith(":")
        ):
            raise ValueError("PUBLIC_API_BASE_URL must be an HTTPS origin for OAuth")
        internal = os.getenv("MCP_INTERNAL_ENABLED", "true").strip().lower()
        return cls(str(AnyHttpUrl(origin)).removesuffix("/"), internal in {"true", "1", "yes", "on"})
