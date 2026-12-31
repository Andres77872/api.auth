"""Resend provider wrapper and Svix webhook verification.

The SDK mapping follows the SDD design and live Context7 docs for
`resend.Emails.send(params=..., options={"idempotency_key": ...})`.
"""

from __future__ import annotations

import logging
import os
import time
from typing import Any, Mapping

import resend
from svix.webhooks import Webhook, WebhookVerificationError as SvixWebhookVerificationError

from src.Util.email.config import EmailConfig, EmailConfigError, load_email_config, validate_email_readiness
from src.Util.email.provider import EmailProviderError, EmailSendRequest, EmailSendResult, WebhookVerificationError
from src.Util.email.security import sanitize_email_log_value


logger = logging.getLogger(__name__)


class ResendProvider:
    provider_name = "resend"

    def __init__(
        self,
        *,
        api_key: str,
        webhook_secret: str | None = None,
        enforce_runtime_guard: bool = True,
    ) -> None:
        self.api_key = api_key
        self.webhook_secret = webhook_secret
        if enforce_runtime_guard:
            self._enforce_constructor_guard()

    @classmethod
    def from_config(cls, config: EmailConfig | None = None) -> "ResendProvider":
        loaded = config or load_email_config()
        readiness = validate_email_readiness(loaded)
        if loaded.provider != "resend" or not readiness.ready:
            missing = ", ".join(readiness.missing) if readiness.missing else loaded.provider
            raise EmailConfigError(f"Resend provider is not ready: {missing}")
        return cls(
            api_key=loaded.resend_api_key or "",
            webhook_secret=loaded.resend_webhook_secret,
            enforce_runtime_guard=True,
        )

    def _enforce_constructor_guard(self) -> None:
        # Direct unit construction is allowed when the runtime is configured for
        # fake/disabled delivery.  If the active runtime config selects Resend in
        # tests without explicit opt-in, constructing the real provider is unsafe.
        if os.getenv("APP_ENV", "").strip().lower() in {"development", "dev", "local"}:
            raise EmailConfigError("development delivery requires Mailpit")
        try:
            config = load_email_config(validate_real_send_guard=False)
        except EmailConfigError:
            return
        if (
            config.explicit_test_runtime
            and config.delivery_enabled
            and config.provider == "resend"
            and not config.real_send_allowed
        ):
            raise EmailConfigError(
                "real email sends are blocked in test runtime; ResendProvider cannot be initialized"
            )

    def send(self, request: EmailSendRequest) -> EmailSendResult:
        params: dict[str, Any] = {
            "from": request.from_address,
            "to": list(request.to),
            "subject": request.subject,
            "html": request.html,
            "text": request.text,
            "headers": dict(request.headers),
            "tags": [{"name": str(key), "value": str(value)} for key, value in request.tags.items()],
        }
        if request.reply_to:
            params["reply_to"] = request.reply_to
        options = {"idempotency_key": request.idempotency_key}

        try:
            resend.api_key = self.api_key
            response = resend.Emails.send(params=params, options=options)
        except Exception as exc:
            metadata = self._sanitize_exception_metadata(exc)
            status = str(getattr(exc, "code", ""))
            logger.error("Resend email send failed http_status=%s error_type=%s",
                         metadata.get("http_status"), metadata.get("error_type"))
            raise EmailProviderError(
                "Resend provider send failed",
                metadata=metadata,
                retryable=status == "429",
                uncertain=not (status.startswith("4") and status not in {"408", "409"}),
            ) from exc

        provider_message_id = str(response.get("id") or "") if isinstance(response, dict) else ""
        headers = response.get("http_headers", {}) if isinstance(response, dict) else {}
        raw_request_id = None
        if isinstance(headers, Mapping):
            raw_request_id = headers.get("x-request-id") or headers.get("X-Request-Id")
        return EmailSendResult(
            provider=self.provider_name,
            provider_message_id=provider_message_id,
            status="sent",
            raw_request_id=raw_request_id,
            metadata={},
        )

    def verify_webhook(self, raw_body: bytes, headers: Mapping[str, str]) -> list[dict[str, Any]]:
        if not self.webhook_secret:
            raise EmailConfigError("Email webhook verification unavailable")
        verifier = Webhook(self.webhook_secret)
        try:
            verified = verifier.verify(raw_body, headers)
        except (SvixWebhookVerificationError, ValueError, UnicodeError):
            raise WebhookVerificationError("Invalid webhook signature") from None
        if not isinstance(verified, dict):
            raise WebhookVerificationError("Expected a single signed event")
        return [verified]

    def health_check(self) -> dict[str, Any]:
        ready = bool(self.api_key)
        return {"provider": self.provider_name, "status": "ready" if ready else "not_ready"}

    def _sanitize_exception_metadata(self, exc: Exception) -> dict[str, Any]:
        def clean(value: Any, length: int) -> str:
            text = sanitize_email_log_value(str(value or ""))
            if self.api_key:
                text = text.replace(self.api_key, "[REDACTED]")
            return " ".join(text.split())[:length]

        metadata: dict[str, Any] = {"provider": self.provider_name, "error": clean(exc, 300)}
        # Resend's HTTP status and error name. A failure before its answer has neither.
        for key, value in (("http_status", getattr(exc, "code", None)),
                           ("error_type", getattr(exc, "error_type", None))):
            if value:
                metadata[key] = clean(value, 64)
        return metadata


def verify_resend_webhook(raw_body: bytes, headers: Mapping[str, str]) -> list[dict[str, Any]]:
    """Convenience helper for webhook routes; verifies raw body, never sends email."""

    config = load_email_config(validate_real_send_guard=False)
    provider = ResendProvider(
        api_key=config.resend_api_key or "",
        webhook_secret=config.resend_webhook_secret,
        enforce_runtime_guard=False,
    )
    events = provider.verify_webhook(raw_body, headers)
    # The SDK verifies a five-minute window. Configuration may tighten it.
    if abs(time.time() - int(headers["svix-timestamp"])) > config.resend_webhook_tolerance_seconds:
        raise WebhookVerificationError("Invalid webhook timestamp")
    return events
