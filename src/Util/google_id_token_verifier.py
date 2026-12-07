"""Google OAuth2 ID-token verifier with RS256/JWKS and google-auth cross-check.

Trace: `.dev/sdd/changes/google-oauth-login/tasks.md` task 6.4.

Context7 conclusions used for this implementation:
- ``google.oauth2.id_token.verify_oauth2_token`` signature is
  ``verify_oauth2_token(id_token, request, audience=None, clock_skew_in_seconds=0)``.
- The request object is built with ``google.auth.transport.requests.Request()``.
- google-auth can raise ``ValueError`` for verification failures and
  ``google.auth.exceptions.GoogleAuthError`` for invalid issuer/provider errors.

This verifier does not use ``python-jose`` and never validates Google ID tokens
with the local HS256 JWT secret.
"""

from __future__ import annotations

import base64
import email.utils
import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence


MAX_JWKS_CACHE_TTL_SECONDS = 3600
_HOSTED_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)


@dataclass(frozen=True)
class HostedDomainPolicy:
    """Normalized Google Workspace hosted-domain restriction policy."""

    restricted: bool
    allowed_domains: frozenset[str] = frozenset()


class GoogleIDTokenValidationError(RuntimeError):
    """Raised when a Google ID token cannot be validated safely.

    ``failure`` is a closed classification (see ``OAuthFailure``) so callers map
    failures to public error codes without substring-matching the message.
    """

    def __init__(self, message: str = "Google ID token is invalid", *, failure: str = "id_token_invalid") -> None:
        self.failure = failure
        super().__init__(message)


def _b64url_decode_json(segment: str) -> dict[str, Any]:
    padding = "=" * (-len(segment) % 4)
    try:
        raw = base64.urlsafe_b64decode((segment + padding).encode("ascii"))
        decoded = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise GoogleIDTokenValidationError("Malformed ID token") from exc
    if not isinstance(decoded, dict):
        raise GoogleIDTokenValidationError("Malformed ID token")
    return decoded


def validate_jose_header(id_token: str) -> dict[str, Any]:
    """Decode and validate the JOSE header before JWKS/google-auth work."""

    if not id_token or not isinstance(id_token, str) or id_token.count(".") != 2:
        raise GoogleIDTokenValidationError("Malformed ID token header")
    header = _b64url_decode_json(id_token.split(".", 1)[0])
    if header.get("alg") != "RS256":
        raise GoogleIDTokenValidationError("Google ID token must use RS256")
    if not header.get("kid"):
        raise GoogleIDTokenValidationError("Google ID token header missing kid")
    return header


def _unverified_claims(id_token: str) -> dict[str, Any]:
    parts = id_token.split(".")
    if len(parts) != 3:
        raise GoogleIDTokenValidationError("Malformed ID token claims")
    return _b64url_decode_json(parts[1])


def resolve_jwks_cache_ttl_seconds(headers: Mapping[str, Any] | None, *, default_seconds: int = MAX_JWKS_CACHE_TTL_SECONDS) -> int:
    """Honor provider cache headers but cap JWKS cache TTL at one hour."""

    headers = {str(k).lower(): str(v) for k, v in dict(headers or {}).items()}
    cache_control = headers.get("cache-control", "")
    for part in cache_control.split(","):
        name, _, value = part.strip().partition("=")
        if name.lower() == "max-age" and value.strip().isdigit():
            return max(1, min(int(value.strip()), MAX_JWKS_CACHE_TTL_SECONDS))
    expires = headers.get("expires")
    date = headers.get("date")
    if expires:
        try:
            expires_ts = email.utils.parsedate_to_datetime(expires).timestamp()
            base_ts = email.utils.parsedate_to_datetime(date).timestamp() if date else time.time()
            return max(1, min(int(expires_ts - base_ts), MAX_JWKS_CACHE_TTL_SECONDS))
        except Exception:
            pass
    return max(1, min(int(default_seconds), MAX_JWKS_CACHE_TTL_SECONDS))


def parse_hosted_domains_policy(raw_domains: Any) -> tuple[HostedDomainPolicy | None, list[str]]:
    """Parse and validate a Google ``hosted_domains`` policy.

    Open by default: ``None``, an empty collection, an empty string, or the sole
    wildcard ``"*"`` configures public sign-in (allowing both consumer Google
    accounts without an ``hd`` claim and Workspace accounts from any domain).
    Any non-empty set of explicit domain names restricts access to identities
    carrying a verified matching ``hd`` claim.

    Malformed configurations (unsupported types, blank entries, invalid domain
    syntax, or combining ``"*"`` with specific domains) return problems and a
    ``None`` policy so callers fail closed.
    """

    if raw_domains is None:
        return HostedDomainPolicy(restricted=False), []

    if isinstance(raw_domains, str):
        if raw_domains == "":
            return HostedDomainPolicy(restricted=False), []
        items: list[Any] = raw_domains.split(",")
    elif isinstance(raw_domains, (list, tuple, set, frozenset)):
        items = list(raw_domains)
        if not items:
            return HostedDomainPolicy(restricted=False), []
    else:
        return None, ["hosted_domains must be a list of domain strings"]

    problems: list[str] = []
    normalized: set[str] = set()
    for item in items:
        if not isinstance(item, str):
            problems.append("hosted_domains entries must be strings")
            continue
        candidate = item.strip().lower()
        if not candidate:
            problems.append("hosted_domains contains an empty domain entry")
            continue
        if candidate == "*":
            normalized.add("*")
            continue
        if len(candidate) > 253 or not _HOSTED_DOMAIN_RE.fullmatch(candidate):
            problems.append(f"hosted domain is malformed: {item.strip()}")
            continue
        normalized.add(candidate)

    if "*" in normalized and len(normalized) > 1:
        problems.append("hosted_domains cannot combine '*' with specific domains")

    if problems:
        return None, problems
    if normalized == {"*"}:
        return HostedDomainPolicy(restricted=False, allowed_domains=frozenset({"*"})), []
    return HostedDomainPolicy(restricted=True, allowed_domains=frozenset(normalized)), []


def _hosted_domain_allowed(hd: Any, allowed_hosted_domains: Any) -> bool:
    """Whether a Google ID token's ``hd`` claim satisfies ``allowed_hosted_domains``.

    Open by default: an empty allow-list or sole ``"*"`` permits any account
    (including Workspace accounts and consumer accounts without ``hd``). A
    restricted allow-list requires a verified non-empty string ``hd`` claim
    matching one of the configured domains (case-insensitive).
    """
    policy, problems = parse_hosted_domains_policy(allowed_hosted_domains)
    if problems or policy is None:
        return False
    if not policy.restricted:
        return True
    if not isinstance(hd, str) or not hd or hd != hd.strip():
        return False
    return hd.lower() in policy.allowed_domains


def _audience_matches(actual: Any, expected: str) -> bool:
    if isinstance(actual, str):
        return hmac.compare_digest(actual, expected)
    if isinstance(actual, Sequence) and not isinstance(actual, (str, bytes, bytearray)):
        return expected in [str(item) for item in actual]
    return False


def validate_google_claims(
    claims: Mapping[str, Any],
    *,
    expected_nonce: str,
    client_id: str,
    issuers: Sequence[str],
    now: int | None = None,
    leeway_seconds: int = 30,
    allowed_hosted_domains: Sequence[str] = (),
) -> dict[str, Any]:
    """Validate Google issuer/audience/time/nonce/hosted-domain claims."""

    now = int(time.time() if now is None else now)
    leeway = max(0, min(int(leeway_seconds), 30))
    normalized = dict(claims or {})

    if normalized.get("iss") not in tuple(issuers):
        raise GoogleIDTokenValidationError("Google ID token issuer is not allowed", failure="issuer_mismatch")
    if not _audience_matches(normalized.get("aud"), client_id):
        raise GoogleIDTokenValidationError("Google ID token audience mismatch", failure="audience_mismatch")
    azp = normalized.get("azp")
    if azp is not None and not hmac.compare_digest(str(azp), client_id):
        raise GoogleIDTokenValidationError("Google ID token azp mismatch", failure="audience_mismatch")
    try:
        exp = int(normalized["exp"])
    except Exception as exc:
        raise GoogleIDTokenValidationError("Google ID token expired claim is missing", failure="token_expired") from exc
    if exp < now - leeway:
        raise GoogleIDTokenValidationError("Google ID token expired", failure="token_expired")
    try:
        iat = int(normalized["iat"])
    except Exception as exc:
        raise GoogleIDTokenValidationError("Google ID token issued-at claim is missing", failure="token_expired") from exc
    if iat > now + leeway:
        raise GoogleIDTokenValidationError("Google ID token issued in the future", failure="token_expired")
    if not hmac.compare_digest(str(normalized.get("nonce") or ""), str(expected_nonce or "")):
        raise GoogleIDTokenValidationError("Google ID token nonce mismatch", failure="nonce_mismatch")
    policy, policy_problems = parse_hosted_domains_policy(allowed_hosted_domains)
    if policy_problems or policy is None:
        raise GoogleIDTokenValidationError(
            "Google hosted-domain restriction is misconfigured",
            failure="provider_misconfigured",
        )
    raw_hd = normalized.get("hd")
    if raw_hd is not None and not isinstance(raw_hd, str):
        raise GoogleIDTokenValidationError("Google ID token hd claim must be a string", failure="id_token_invalid")
    if policy.restricted:
        if not raw_hd or raw_hd != raw_hd.strip() or raw_hd.lower() not in policy.allowed_domains:
            raise GoogleIDTokenValidationError(
                "Workspace hosted-domain policy is not satisfied",
                failure="restriction_denied",
            )
    if not normalized.get("sub"):
        raise GoogleIDTokenValidationError("Google ID token subject is missing", failure="subject_missing")
    if "email_verified" in normalized and not isinstance(normalized.get("email_verified"), bool):
        raise GoogleIDTokenValidationError("Google ID token email_verified must be boolean")
    return normalized


def assert_google_auth_claims_agree(
    local_claims: Mapping[str, Any],
    google_auth_claims: Mapping[str, Any],
    *,
    critical_claims: Sequence[str] = ("iss", "aud", "sub", "nonce", "exp", "hd"),
) -> None:
    """Ensure google-auth cross-check agrees on critical local claims."""

    for claim in critical_claims:
        if claim not in local_claims and claim not in google_auth_claims:
            continue
        if local_claims.get(claim) != google_auth_claims.get(claim):
            raise GoogleIDTokenValidationError(f"google-auth claim mismatch for {claim}")


def sanitize_google_claims(claims: Mapping[str, Any]) -> dict[str, Any]:
    """Return only approved, non-token Google identity fields."""

    source = dict(claims or {})
    sanitized: dict[str, Any] = {
        "provider": "google",
        "sub": source.get("sub"),
        "email": source.get("email"),
        "email_verified": bool(source.get("email_verified", False)),
        "iss": source.get("iss"),
        "aud": source.get("aud"),
        "nonce": source.get("nonce"),
    }
    raw_hd = source.get("hd")
    if isinstance(raw_hd, str) and raw_hd and raw_hd == raw_hd.strip():
        sanitized["hd"] = raw_hd.lower()
    return sanitized


def _default_google_auth_verify(id_token_value: str, *, audience: str, clock_skew_in_seconds: int) -> Mapping[str, Any]:
    try:
        from google.auth.transport import requests as google_requests
        from google.oauth2 import id_token as google_id_token
    except Exception as exc:  # pragma: no cover - optional runtime install
        raise GoogleIDTokenValidationError("google-auth verifier is unavailable") from exc

    request = google_requests.Request()
    try:
        return google_id_token.verify_oauth2_token(
            id_token_value,
            request,
            audience=audience,
            clock_skew_in_seconds=clock_skew_in_seconds,
        )
    except Exception as exc:
        raise GoogleIDTokenValidationError("google-auth ID-token verification failed") from exc


@dataclass
class GoogleIDTokenVerifier:
    client_id: str
    jwks_fetcher: Any | None = None
    google_auth_verifier: Callable[..., Mapping[str, Any]] | None = None
    leeway_seconds: int = 30
    issuers: Sequence[str] = ("https://accounts.google.com", "accounts.google.com")
    jwks_cache_ttl_seconds: int = MAX_JWKS_CACHE_TTL_SECONDS
    jwks_uri: str | None = None
    allowed_hosted_domains: Sequence[str] = ()

    def __post_init__(self) -> None:
        if not self.client_id:
            raise GoogleIDTokenValidationError("Google OAuth client ID is not configured")
        self.jwks_uri = self.jwks_uri or "https://www.googleapis.com/oauth2/v3/certs"
        if self.jwks_fetcher is None:
            # Process-wide cache keyed by JWKS URI. A fresh verifier per callback used
            # to mean a JWKS fetch per callback; the instance cache never survived.
            from src.Util.oauth.http import CachedJWKSFetcher

            self.jwks_fetcher = CachedJWKSFetcher(
                jwks_uri=str(self.jwks_uri),
                ttl_seconds=int(self.jwks_cache_ttl_seconds),
            )
        self._jwks_cache: Mapping[str, Any] | None = None
        self._jwks_cache_expires_at = 0.0

    def _call_jwks_fetcher(self) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
        fetcher = self.jwks_fetcher
        result = fetcher.fetch_jwks() if hasattr(fetcher, "fetch_jwks") else fetcher()
        headers: Mapping[str, Any] = getattr(fetcher, "last_headers", {}) or {}
        if isinstance(result, tuple) and len(result) == 2:
            result, headers = result
        if not isinstance(result, Mapping):
            raise GoogleIDTokenValidationError("Google JWKS response is malformed")
        return result, headers

    def _get_jwks(self, *, force_refresh: bool = False) -> Mapping[str, Any]:
        now = time.time()
        if not force_refresh and self._jwks_cache is not None and now < self._jwks_cache_expires_at:
            return self._jwks_cache
        jwks, headers = self._call_jwks_fetcher()
        ttl = min(
            resolve_jwks_cache_ttl_seconds(headers, default_seconds=self.jwks_cache_ttl_seconds),
            MAX_JWKS_CACHE_TTL_SECONDS,
            int(self.jwks_cache_ttl_seconds),
        )
        self._jwks_cache = dict(jwks)
        self._jwks_cache_expires_at = now + ttl
        return self._jwks_cache

    @staticmethod
    def _find_key(jwks: Mapping[str, Any], kid: str) -> Mapping[str, Any] | None:
        for key in jwks.get("keys", []) if isinstance(jwks, Mapping) else []:
            if isinstance(key, Mapping) and key.get("kid") == kid:
                return key
        return None

    def _verify_signature_claims(self, id_token_value: str, jwk: Mapping[str, Any]) -> Mapping[str, Any]:
        try:
            import jwt

            key = jwt.PyJWK.from_dict(dict(jwk)).key
            return jwt.decode(
                id_token_value,
                key=key,
                algorithms=["RS256"],
                audience=self.client_id,
                options={"verify_exp": False, "verify_iat": False, "verify_iss": False},
            )
        except Exception as exc:
            raise GoogleIDTokenValidationError("Google ID token signature verification failed") from exc

    def _google_auth_claims(self, id_token_value: str) -> Mapping[str, Any]:
        if self.google_auth_verifier is None:
            return _default_google_auth_verify(
                id_token_value,
                audience=str(self.client_id),
                clock_skew_in_seconds=int(self.leeway_seconds),
            )
        try:
            return self.google_auth_verifier(
                id_token_value,
                audience=str(self.client_id),
                clock_skew_in_seconds=int(self.leeway_seconds),
            )
        except TypeError:
            return self.google_auth_verifier(id_token_value)
        except Exception as exc:
            raise GoogleIDTokenValidationError("google-auth ID-token verification failed") from exc

    def verify(self, id_token_value: str, *, expected_nonce: str, now: int | None = None) -> dict[str, Any]:
        """Verify a Google ID token and return sanitized claims only."""

        header = validate_jose_header(id_token_value)
        kid = str(header["kid"])
        jwks = self._get_jwks(force_refresh=False)
        jwk = self._find_key(jwks, kid)
        if jwk is None:
            jwks = self._get_jwks(force_refresh=True)
            jwk = self._find_key(jwks, kid)
        if jwk is None:
            raise GoogleIDTokenValidationError("Google JWKS kid not found after one refetch")

        local_claims = dict(self._verify_signature_claims(id_token_value, jwk))
        local_claims = validate_google_claims(
            local_claims,
            expected_nonce=expected_nonce,
            client_id=str(self.client_id),
            issuers=tuple(self.issuers),
            now=now,
            leeway_seconds=int(self.leeway_seconds),
            allowed_hosted_domains=self.allowed_hosted_domains,
        )
        google_claims = dict(self._google_auth_claims(id_token_value))
        assert_google_auth_claims_agree(local_claims, google_claims)
        return sanitize_google_claims(local_claims)


__all__ = [
    "GoogleIDTokenValidationError",
    "GoogleIDTokenVerifier",
    "HostedDomainPolicy",
    "assert_google_auth_claims_agree",
    "parse_hosted_domains_policy",
    "resolve_jwks_cache_ttl_seconds",
    "sanitize_google_claims",
    "validate_google_claims",
    "validate_jose_header",
]
