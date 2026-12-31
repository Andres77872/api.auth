"""Transactional auth email outbox worker.

Trace:
- SDD `email-activation` task 6.2.
- Design: claim durable MySQL outbox rows, decrypt transient render payloads in
  worker memory, render transactional templates, skip suppressed recipients,
  send through an `EmailProvider`, record sanitized attempts, retry with full
  jitter, and dead-letter exhausted poison messages.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import logging
import random
import signal
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from cryptography.fernet import InvalidToken

import src.Util.db_config as db_config
from src.Util.cache_manager import CacheManager
from src.Util.db import db_email
from src.Util.email.config import EmailConfig, EmailConfigError, load_email_config, validate_email_readiness
from src.Util.email.fake_provider import FakeEmailProvider
from src.Util.email.mailpit import MailpitProvider
from src.Util.email.provider import DisabledEmailProvider, EmailProvider, EmailProviderError, EmailSendRequest
from src.Util.email.resend_provider import ResendProvider
from src.Util.email.security import (
    decrypt_render_payload, delivery_blocked, encrypt_render_payload, hash_email, hash_link_token, single_recipient,
)
from src.Util.email.templates import (
    EmailTemplateDisabled,
    EmailTemplateError,
    EmailTemplateLookupError,
    pinned_template,
    render_template_parts,
)
from src.Util.patreon.security import PATREON_PROOF_PURPOSE


logger = logging.getLogger(__name__)

_PATREON_LINK_PROOF_TEMPLATE_CODE = "patreon_link_proof"
_PATREON_LINK_PROOF_ALLOWED_VARIABLES = frozenset(
    {
        "app_name",
        "recipient_masked",
        "expires_in",
        "expires_at",
        "support_email",
        "patreon_link_proof_url",
        "proof_token",
        "lookup_id",
    }
)


@dataclass(frozen=True)
class RetryPlan:
    delay_seconds: float
    cap_seconds: int
    attempt_count: int


@dataclass(frozen=True)
class ProcessResult:
    message_id: str
    status: str
    provider_message_id: str | None = None
    attempt_metadata: dict[str, Any] = field(default_factory=dict)


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="ignore")
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y", "on"}
    return bool(value)


def _is_patreon_link_proof(message: Mapping[str, Any]) -> bool:
    purpose = str(message.get("purpose") or "").strip().lower()
    template_code = str(message.get("template_code") or "").strip().lower()
    return purpose == PATREON_PROOF_PURPOSE or template_code == _PATREON_LINK_PROOF_TEMPLATE_CODE


def _patreon_link_proof_variables(
    variables: Mapping[str, Any],
    *,
    message: Mapping[str, Any],
) -> dict[str, Any]:
    """Return only render-time values allowed in the Patreon proof email.

    The raw proof token/link may exist in worker memory and in the outbound
    message body, but it must never be copied into attempt metadata, logs, audit
    records, or unrelated local email activation/password-reset render paths.
    """

    purpose = str(variables.get("purpose") or PATREON_PROOF_PURPOSE).strip().lower()
    if purpose != PATREON_PROOF_PURPOSE:
        raise EmailTemplateError("Patreon proof payload purpose mismatch")

    safe = {key: variables[key] for key in _PATREON_LINK_PROOF_ALLOWED_VARIABLES if key in variables}
    if "recipient_masked" not in safe and message.get("recipient_masked"):
        safe["recipient_masked"] = message.get("recipient_masked")
    expiry = message.get("proof_expires_at")
    if not isinstance(expiry, datetime):
        raise EmailTemplateError("Missing persisted proof expiry")
    safe["expires_at"] = expiry.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
    if "expires_in" not in safe:
        safe["expires_in"] = "a short time"
    return safe


def should_dead_letter(*, attempt_count: int, max_attempts: int) -> bool:
    """Return True once the attempt budget is exhausted."""

    return int(attempt_count) >= max(1, int(max_attempts))


def compute_next_retry(
    *,
    attempt_count: int,
    base_schedule_seconds: Sequence[int],
    jitter_seed: int | None = None,
) -> RetryPlan:
    """Compute full-jitter retry delay for the next retry attempt.

    `attempt_count` is the number of attempts already recorded before scheduling
    the next one. The selected cap follows the configured backoff sequence and
    randomizes in `[0, cap]` to avoid retry stampedes.
    """

    schedule = tuple(int(item) for item in base_schedule_seconds if int(item) >= 0) or (10,)
    index = min(max(0, int(attempt_count)), len(schedule) - 1)
    cap = schedule[index]
    rng = random.Random(jitter_seed) if jitter_seed is not None else random
    return RetryPlan(
        delay_seconds=rng.uniform(0, cap) if cap > 0 else 0,
        cap_seconds=cap,
        attempt_count=int(attempt_count),
    )


class EmailWorker:
    """Small synchronous worker over the durable MySQL email outbox."""

    def __init__(
        self,
        *,
        worker_id: str | None = None,
        provider: EmailProvider | None = None,
        redis=None,
        config: EmailConfig | None = None,
        db_module=db_email,
    ) -> None:
        self.config = config or load_email_config(validate_real_send_guard=True)
        self.worker_id = worker_id or f"email-worker-{uuid.uuid4()}"
        self.redis = redis if redis is not None else db_config.redis_client
        self.db = db_module
        self._provider_injected = provider is not None
        self.provider = provider or self._provider_from_config(self.config)
        self._stopping = False
        self._last_retention_purge_monotonic: float | None = None

    @staticmethod
    def _provider_from_config(config: EmailConfig) -> EmailProvider:
        if not config.delivery_enabled:
            return DisabledEmailProvider(configured_provider=config.provider)
        readiness = validate_email_readiness(config)
        if not readiness.ready:
            missing = ", ".join(readiness.missing) if readiness.missing else readiness.status
            raise EmailConfigError(f"Email delivery is not ready: {missing}")
        if config.provider == "resend":
            return ResendProvider.from_config(config)
        if config.provider == "mailpit":
            return MailpitProvider.from_config(config)
        if config.provider == "fake" and config.explicit_test_runtime:
            return FakeEmailProvider()
        raise EmailConfigError(f"Unsupported email provider: {config.provider}")

    @property
    def delivery_enabled(self) -> bool:
        # Tests can inject a fake provider to exercise processing while the global
        # `.env.test` keeps EMAIL_DELIVERY_ENABLED=false to prevent real sends.
        return bool(self.config.delivery_enabled or self._provider_injected)

    def request_stop(self, *_args: Any) -> None:
        self._stopping = True

    def wake(self, *, ttl_seconds: int = 30) -> bool:
        try:
            key = CacheManager.email_worker_wake_key(self.worker_id)
            return bool(self.redis.set(key, "1", ex=max(1, int(ttl_seconds))))
        except Exception:
            logger.debug("Unable to set email worker wake marker", exc_info=True)
            return False

    def drain_once(self, *, limit: int | None = None) -> list[ProcessResult]:
        """Claim and process one batch of eligible outbox rows."""

        if not self.delivery_enabled:
            logger.info("Email delivery disabled; worker drain skipped")
            return []

        batch_limit = max(1, min(50, int(limit or self.config.worker_batch_size)))
        results = []
        for _ in range(batch_limit):
            if self._stopping:
                break
            try:
                messages = self.db.claim_email_messages(
                    worker_id=self.worker_id, provider=self.config.provider, limit=1,
                    lease_seconds=self.config.worker_lease_seconds,
                )
            except Exception:
                logger.warning("Email worker claim failed")
                return results
            if not messages:
                break
            results.append(self.process_message(messages[0]))
        self._record_heartbeat(results)
        return results

    def run_forever(self, *, once: bool = False) -> None:
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)
        while not self._stopping:
            if self.db is db_email:
                from src.Util.auth_cleanup import retry_auth_cleanup

                retry_auth_cleanup()
                try:
                    self.db.recover_email_dispatches(self.config.provider)
                    self.db.reconcile_email_events()
                except Exception:
                    logger.warning("Email reconciliation sweep failed")
            self.drain_once()
            if once:
                return
            self._maybe_run_retention_purge()
            time.sleep(max(1, int(self.config.worker_poll_seconds)))

    def _maybe_run_retention_purge(self) -> None:
        """Run sp_email_retention_purge on the configured cadence.

        Closes the GDPR/PII gap where transient render payloads and plaintext
        recipient PII would otherwise accumulate forever: the purge SP existed but
        nothing invoked it. Runs independently of delivery_enabled, is idempotent,
        and is safe under concurrent workers. Interval 0 disables it. Cadence is
        tracked with a monotonic clock within this long-running process.
        """

        interval = int(getattr(self.config, "retention_purge_interval_seconds", 0) or 0)
        if interval <= 0:
            return
        now = time.monotonic()
        last = self._last_retention_purge_monotonic
        if last is not None and (now - last) < interval:
            return
        self._last_retention_purge_monotonic = now
        try:
            summary = self.db.run_email_retention_purge()
            logger.info("Email retention purge completed: %s", summary)
        except Exception:
            logger.warning("Email retention purge failed; will retry next cycle", exc_info=True)

    def process_message(self, message: Mapping[str, Any]) -> ProcessResult:
        message_id = str(message.get("id") or "")
        if not self.delivery_enabled:
            return ProcessResult(message_id, "disabled")
        if not message_id or not message.get("claim_id") or message.get("claimed_by") != self.worker_id:
            return ProcessResult(message_id, "lost_lease")
        if (message.get("provider") != self.config.provider
                or self.provider.provider_name != self.config.provider):
            return ProcessResult(message_id, "provider_mismatch")

        try:
            blocked = _as_bool(message.get("suppressed")) or delivery_blocked(
                message.get("recipient_hash"), self.db.is_recipient_suppressed,
            )
        except Exception:
            return self._retry(message, "EMAIL_SUPPRESSION_UNAVAILABLE")
        if blocked:
            return self._close(message, "suppressed", "EMAIL_SUPPRESSED")

        try:
            variables = self._render_variables(message)
            request = self._build_send_request(message, variables)
            lookup_id, verifier = self._proof_binding(message, variables)
            envelope = message.get("delivery_envelope") or encrypt_render_payload(
                {"version": 1, "request": asdict(request), "provider": self.config.provider},
                key=self.config.payload_key,
            )
        except EmailTemplateDisabled:
            return self._close(message, "cancelled", "EMAIL_TEMPLATE_DISABLED")
        except EmailTemplateLookupError:
            return self._retry(message, "EMAIL_TEMPLATE_LOOKUP_FAILED")
        except (EmailTemplateError, ValueError, InvalidToken, KeyError, TypeError):
            return self._close(message, "dead", "EMAIL_RENDER_FAILED")
        except Exception:
            return self._retry(message, "EMAIL_PREPARATION_FAILED")

        try:
            admitted = self.db.begin_email_dispatch(
                **self._reservation(message), recipient_hash=message["recipient_hash"],
                envelope=envelope, lookup_id=lookup_id, verifier=verifier,
                payload_digest=hashlib.sha256(message["render_payload_ciphertext"]).digest(),
            )
        except Exception:
            # We have not called the provider. If the SQL reply was lost, do not
            # let a second worker infer that the network operation was attempted.
            return self._retry(message, "EMAIL_PREFLIGHT_FAILED")
        if not admitted or admitted.get("status") != "dispatching":
            result = (admitted or {}).get("status")
            return ProcessResult(message_id, result if result in ("suppressed", "cancelled", "lost_lease") else "unconfirmed")

        # Never enter this block twice for a single claim, including when the
        # acknowledgment of the SQL close is lost.
        try:
            result = self.provider.send(request)
            if (result.provider != self.config.provider or result.status != "sent"
                    or not isinstance(result.provider_message_id, str)
                    or not 1 <= len(result.provider_message_id) <= 255
                    or not all(32 < ord(c) < 127 for c in result.provider_message_id)):
                return self._close(message, "uncertain", "EMAIL_DELIVERY_UNCERTAIN")
        except EmailProviderError as exc:
            # The provider's sanitized reason. Without it a rejection cannot be diagnosed here.
            failure = {key: exc.metadata[key] for key in ("http_status", "error_type", "error")
                       if exc.metadata.get(key)}
            if exc.uncertain:
                return self._close(message, "uncertain", "EMAIL_DELIVERY_UNCERTAIN", failure=failure)
            if exc.retryable:
                return self._retry(message, "EMAIL_PROVIDER_FAILED", failure=failure)
            return self._close(message, "dead", "EMAIL_PROVIDER_REJECTED", failure=failure)
        except Exception:
            return self._close(message, "uncertain", "EMAIL_DELIVERY_UNCERTAIN")

        return self._close(message, "sent", provider_message_id=result.provider_message_id)

    def _proof_binding(self, message, variables):
        purpose = message["purpose"]
        if purpose == PATREON_PROOF_PURPOSE:
            from src.Util.patreon.config import load_patreon_config
            from src.Util.patreon.security import hash_patreon_proof_token

            pepper = load_patreon_config().proof_token_pepper
            if not pepper:
                raise EmailTemplateLookupError("Proof configuration unavailable")
            lookup, secret = variables["proof_token"].split(".", 1)
            return lookup, hash_patreon_proof_token(lookup_id=lookup, secret=secret, pepper=pepper)
        if purpose not in ("email_activation", "password_reset", "admin_password_reset"):
            return None, None
        field = "activation_link" if purpose == "email_activation" else "reset_link"
        lookup, secret = variables[field].split("?token=", 1)[1].split(".", 1)
        return lookup, hash_link_token(purpose=purpose, lookup_id=lookup, secret=secret,
                                       pepper=self.config.token_pepper_bytes)

    def _reservation(self, message):
        return dict(email_message_id=message["id"], worker_id=self.worker_id,
                    claim_id=message["claim_id"], provider=self.config.provider)

    def _retry(self, message, code, *, failure=None):
        count = int(message.get("attempt_count") or 0)
        maximum = min(int(message.get("max_attempts") or 8), self.config.worker_max_attempts)
        if should_dead_letter(attempt_count=count + 1, max_attempts=maximum):
            return self._close(message, "dead", code, failure=failure)
        plan = compute_next_retry(attempt_count=count, base_schedule_seconds=self.config.worker_backoff_seconds)
        return self._close(message, "retry", code, delay=max(1, int(plan.delay_seconds)), failure=failure)

    def _close(self, message, status, code=None, *, delay=None, provider_message_id=None, failure=None):
        metadata = {"template_code": message.get("template_code"), "purpose": message.get("purpose"),
                    "template_revision": message.get("template_revision"), "status": status}
        if code:
            metadata["error_code"] = code
        if failure:
            metadata["provider_error"] = failure
        for _ in range(2):
            try:
                receipt = self.db.finalize_email_message(
                    **self._reservation(message), status=status, error_code=code,
                    provider_message_id=provider_message_id, retry_after_seconds=delay,
                    response_metadata=metadata,
                )
                if receipt and receipt.get("status"):
                    persisted = receipt["status"]
                    if persisted == "sent" and provider_message_id and self.config.provider == "resend":
                        try:
                            self.db.reconcile_email_events(self.config.provider, provider_message_id)
                        except Exception:
                            logger.warning("Email event correlation postponed")
                    return ProcessResult(message["id"], persisted,
                                         provider_message_id if persisted == "sent" else None,
                                         {**metadata, "status": persisted})
            except Exception:
                continue
        logger.error("Email close not confirmed, reconciliation required")
        return ProcessResult(message["id"], "unconfirmed")

    def _build_send_request(self, message: Mapping[str, Any], variables=None) -> EmailSendRequest:
        message_id = str(message.get("id") or message.get("email_message_id"))
        recipient_email = str(message.get("recipient_email") or "").strip()
        if not single_recipient(recipient_email):
            raise EmailTemplateError("Invalid recipient for claimed email message")

        expected_hash = hash_email(recipient_email, pepper=self.config.hash_pepper_bytes)
        if not hmac.compare_digest(expected_hash, bytes(message.get("recipient_hash") or b"")):
            raise EmailTemplateError("Inconsistent email recipient")
        template = pinned_template(message)
        if variables is None:
            variables = self._render_variables(message)
        rendered = render_template_parts(template, variables, message_id=message_id, delivery=True)
        if message.get("delivery_envelope"):
            frozen = decrypt_render_payload(bytes(message["delivery_envelope"]), key=self.config.payload_key)
            request = EmailSendRequest(**frozen["request"])
            if (frozen.get("version") != 1 or frozen.get("provider") != self.config.provider
                    or request.message_id != message_id or request.to != [recipient_email]
                    or request.idempotency_key != message["provider_idempotency_key"]
                    or (request.subject, request.html, request.text) != (rendered.subject, rendered.html, rendered.text)):
                raise EmailTemplateError("Inconsistent delivery envelope")
            return request
        return EmailSendRequest(
            message_id=message_id,
            from_address=self.config.from_address or "no-reply@example.invalid",
            to=[recipient_email],
            subject=rendered.subject,
            html=rendered.html,
            text=rendered.text,
            headers=rendered.headers,
            tags={**rendered.tags, **({"delivery_ref": message["delivery_ref"]}
                                      if message.get("delivery_ref") else {})},
            idempotency_key=str(message.get("provider_idempotency_key") or message_id),
            reply_to=self.config.reply_to_address,
        )

    def _render_variables(self, message: Mapping[str, Any]) -> dict[str, Any]:
        ciphertext = message.get("render_payload_ciphertext")
        if not ciphertext:
            return {}
        if isinstance(ciphertext, memoryview):
            ciphertext = ciphertext.tobytes()
        variables = decrypt_render_payload(ciphertext, key=self.config.payload_key)
        if _is_patreon_link_proof(message):
            return _patreon_link_proof_variables(variables, message=message)
        return variables

    def _record_heartbeat(self, results: Sequence[ProcessResult]) -> None:
        try:
            from src.Util.system_metrics import SystemMetrics

            SystemMetrics.record_email_worker_heartbeat(
                self.worker_id,
                counters={
                    "processed": len(results),
                    "uncertain": sum(1 for result in results if result.status in {"uncertain", "unconfirmed"}),
                    "sent": sum(1 for result in results if result.status == "sent"),
                    "suppressed": sum(1 for result in results if result.status == "suppressed"),
                    "retry": sum(1 for result in results if result.status == "retry"),
                    "dead": sum(1 for result in results if result.status == "dead"),
                    "cancelled": sum(1 for result in results if result.status == "cancelled"),
                },
            )
        except Exception:
            logger.debug("Unable to record email worker heartbeat", exc_info=True)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Drain transactional auth email outbox")
    parser.add_argument("--once", action="store_true", help="process one batch and exit")
    parser.add_argument("--worker-id", default=None, help="stable worker identifier")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO)
    try:
        worker = EmailWorker(worker_id=args.worker_id)
    except EmailConfigError as exc:
        logging.error("Invalid mail configuration: %s", exc)
        return 78
    if worker.delivery_enabled:
        try:
            if not db_email.email_contract_ready():
                logging.error("Email schema is incompatible. No messages were claimed.")
                return 78
        except Exception:
            logging.error("Email schema check unavailable. No messages were claimed.")
            return 75
    worker.run_forever(once=args.once)
    return 0


if __name__ == "__main__":  # pragma: no cover - command entry point.
    raise SystemExit(main())
