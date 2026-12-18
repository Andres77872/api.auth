"""Public OAuth client metadata imported by a trusted catalog administrator.

The exact identifier URL, name and approved redirects live in mcp_oauth_clients.
No browser request can trigger a fetch or register a new identity (CIMD §9.2).
"""

import re
from urllib.parse import unquote, urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from src.mcp_auth.config import check_callback

# A CIMD identifier is the complete URL, including any per-connection path.
# Both ASCII client_id columns and both projections in magic_auth_client use this limit.
MAX_CLIENT_ID_LENGTH = 255


def gemini_redirect_uris(client_id: str) -> set[str]:
    """Return the exact Google relay URLs for this Gemini Apps document, without fetching it."""
    match = re.fullmatch(
        r"https://accountlinking\.google\.com/clientidmetadata/user_bound_provider/"
        r"(user_bound_custom-mcp-[A-Za-z0-9_-]+)", client_id,
    )
    if not match:
        return set()
    return {
        f"https://oauth-redirect{env}.googleusercontent.com/{path}/{match[1]}"
        for env in ("", "-sandbox", "-test") for path in ("r", "a")
    }


class ClientDocument(BaseModel):
    # Store only metadata the issuer uses. Never dereference optional client URLs.
    model_config = ConfigDict(strict=True, extra="ignore")

    # These limits match mcp_oauth_clients.client_id and display_name.
    client_id: str = Field(max_length=MAX_CLIENT_ID_LENGTH)
    client_name: str = Field(min_length=1, max_length=160)
    redirect_uris: list[str] = Field(min_length=1)
    grant_types: list[str] = Field(default_factory=lambda: ["authorization_code"])
    response_types: list[str] = Field(default_factory=lambda: ["code"])
    token_endpoint_auth_method: str | None = None
    token_endpoint_auth_methods_supported: list[str] | None = None

    @model_validator(mode="before")
    @classmethod
    def public_only(cls, value):
        if isinstance(value, dict) and {"client_secret", "client_secret_expires_at"} & value.keys():
            raise ValueError("Public client documents cannot contain shared credentials.")
        return value

    @field_validator("client_id")
    @classmethod
    def exact_https_identifier(cls, value):
        parts = urlsplit(value)
        if (
            not value.isascii()
            or not value.startswith("https://")
            or not parts.hostname
            or parts.username is not None
            or parts.port == 0
            or parts.netloc.endswith(":")
            or parts.path in ("", "/")
            or any(segment in {".", ".."} for segment in unquote(parts.path).split("/"))
            or any(c in value for c in "*?#\\")
            or not value.isprintable()
            or " " in value
        ):
            raise ValueError("Use the exact HTTPS client document URL with a path.")
        return value

    @field_validator("redirect_uris")
    @classmethod
    def redirects(cls, values):
        return list(dict.fromkeys(check_callback(uri) for uri in values))

    @model_validator(mode="after")
    def public_code_flow(self):
        methods = self.token_endpoint_auth_methods_supported
        if (
            not self.client_name.strip()
            or "authorization_code" not in self.grant_types
            or "code" not in self.response_types
            or (methods is None and self.token_endpoint_auth_method != "none")
            or (methods is not None and ("none" not in methods or any(m.startswith("client_secret") for m in methods)))
            or (self.token_endpoint_auth_method or "").startswith("client_secret")
        ):
            raise ValueError("The client must support the public authorization code flow with PKCE.")
        return self
