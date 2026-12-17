"""Provider-agnostic billing source-of-truth sync worker.

Trace: `.dev/sdd/changes/provider-agnostic-billing-stripe/tasks.md` tasks
`8.1` and `8.4`.

The worker owns only billing/provider-fact repair and bounded retention. It does
not issue local sessions/JWTs/cookies/API keys, does not mutate consumer product
membership or credit ledgers, and never logs/returns raw Stripe identifiers,
signatures, idempotency keys, HMACs, fingerprints, secrets, or raw payloads.
"""

from __future__ import annotations

import argparse
import asyncio
import inspect
import json
import logging
import os
import signal
import time
import uuid
from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

import src.Util.db_config as db_config
from src.Util import auth_constants as constants
from src.Util.billing import sync as billing_sync
from src.Util.billing.config import load_billing_config
from src.Util.billing.provider import BillingSyncJob, BillingSyncResult
from src.Util.billing.redaction import redact_billing_sensitive_data, sanitize_billing_sensitive_text
from src.Util.billing.security import EncryptedProviderRef, provider_ref_evidence, provider_ref_hmac_or_none
from src.Util.db import db_billing
from src.Util.stripe import classifier as stripe_classifier
from src.Util.stripe import subscription_facts
from src.Util.stripe import sync as stripe_source_sync
from src.Util.stripe.account import StripeAccountNotReadyError, get_stripe_client_for_group
from src.Util.stripe.client import StripeBillingClient
from src.Util.stripe.config import load_stripe_config, validate_stripe_runtime_readiness
from src.Util.system_metrics import SystemMetrics


logger = logging.getLogger(__name__)

_MODE_QUEUED = "queued"
_MODE_RETENTION_ONLY = "retention_only"
_SUPPORTED_ONE_SHOT_MODES = frozenset({_MODE_QUEUED, _MODE_RETENTION_ONLY})
_MODE_ALIASES = {"retention": _MODE_RETENTION_ONLY, "purge": _MODE_RETENTION_ONLY}

_DEFAULT_WORKER_POLL_SECONDS = 30
_DEFAULT_WORKER_BATCH_SIZE = 25
_DEFAULT_WORKER_LEASE_SECONDS = 5 * 60
_DEFAULT_RETENTION_PURGE_INTERVAL_SECONDS = 60 * 60
_RETENTION_INTERVAL_ENV = "BILLING_RETENTION_PURGE_INTERVAL_SECONDS"


@dataclass(frozen=True)
class BillingWorkerItemResult:
    """One safe worker item result."""

    status: str
    job_id: str | None = None
    job_type: str | None = None
    provider: str = constants.STRIPE_PROVIDER_NAME
    retry_after_seconds: int | None = None
    reason: str | None = None
    webhook_delivery_rows_purged: int = 0
    raw_payload_rows_purged: int = 0
    decrypt_failures: int = 0
    safe_metadata: Mapping[str, Any] = field(default_factory=dict)

    def safe_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        redacted = redact_billing_sensitive_data(payload)
        return redacted if isinstance(redacted, dict) else {}


@dataclass(frozen=True)
class BillingWorkerRunResult:
    """Aggregate one-shot result returned by tests/local invocations."""

    worker_id: str
    mode: str
    results: tuple[BillingWorkerItemResult, ...] = field(default_factory=tuple)

    @property
    def processed_count(self) -> int:
        return len(self.results)

    @property
    def retry_count(self) -> int:
        return sum(1 for item in self.results if item.status == billing_sync.SYNC_JOB_STATUS_RETRY)

    @property
    def failed_count(self) -> int:
        return sum(1 for item in self.results if item.status == billing_sync.SYNC_JOB_STATUS_FAILED)


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


def _plain_mapping(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, Mapping):
        return {str(key): item for key, item in value.items()}
    if is_dataclass(value):
        return {str(key): item for key, item in asdict(value).items()}
    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        try:
            dumped = model_dump()
        except Exception:
            dumped = None
        if isinstance(dumped, Mapping):
            return {str(key): item for key, item in dumped.items()}
    return {}


def _text_field(value: Any, *names: str, default: str | None = None) -> str | None:
    for name in names:
        candidate = value.get(name) if isinstance(value, Mapping) else getattr(value, name, None)
        if candidate is None:
            continue
        text = str(candidate).strip()
        if text:
            return text
    return default


def _bool_field(value: Any, name: str, default: bool = False) -> bool:
    candidate = value.get(name, default) if isinstance(value, Mapping) else getattr(value, name, default)
    if isinstance(candidate, bool):
        return candidate
    if candidate is None:
        return default
    return str(candidate).strip().lower() in {"1", "true", "yes", "y", "on"}


def _int_field(value: Any, *names: str, default: int = 0) -> int:
    for name in names:
        candidate = value.get(name) if isinstance(value, Mapping) else getattr(value, name, None)
        if candidate is None:
            continue
        try:
            if isinstance(candidate, bool):
                return default
            return int(candidate)
        except (TypeError, ValueError):
            return default
    return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(str(os.environ.get(name, str(default))).strip())
    except (TypeError, ValueError):
        return default


def _safe_error_text(value: Any, *, fallback: str = "billing_sync_failed") -> str:
    return billing_sync.redacted_error_text(value, fallback=fallback, max_length=500)


def _safe_metadata(metadata: Mapping[str, Any] | None = None, **extra: Any) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    if metadata:
        merged.update({str(key): item for key, item in metadata.items()})
    for key, value in extra.items():
        if value is not None:
            merged[key] = value
    redacted = redact_billing_sensitive_data(merged)
    return redacted if isinstance(redacted, dict) else {}


def _summary_count(summary: Mapping[str, Any] | None, marker: str) -> int:
    if not summary:
        return 0
    marker_text = marker.lower()
    for key, value in summary.items():
        if marker_text not in str(key).lower():
            continue
        try:
            if isinstance(value, bool):
                continue
            return int(value)
        except (TypeError, ValueError):
            continue
    return 0


def _to_sync_result(value: Any, *, job: billing_sync.ClaimedBillingSyncJob) -> BillingSyncResult:
    if isinstance(value, BillingSyncResult):
        return value
    mapped = _plain_mapping(value)
    if mapped:
        status = str(mapped.get("status") or billing_sync.SYNC_JOB_STATUS_COMPLETED).strip().lower()
        return BillingSyncResult(
            provider=str(mapped.get("provider") or job.provider or constants.STRIPE_PROVIDER_NAME),
            job_id=str(mapped.get("job_id") or job.job_id),
            status=status,
            retry_after_seconds=_int_field(mapped, "retry_after_seconds", default=0) or None,
            retryable=_bool_field(mapped, "retryable", status == billing_sync.SYNC_JOB_STATUS_RETRY),
            reason=_text_field(mapped, "reason"),
            safe_metadata=_safe_metadata(mapped.get("safe_metadata") if isinstance(mapped.get("safe_metadata"), Mapping) else None),
        )
    return BillingSyncResult(provider=job.provider, job_id=job.job_id, status=billing_sync.SYNC_JOB_STATUS_COMPLETED)


def _ciphertext_bytes(ciphertext: Any) -> bytes | None:
    if isinstance(ciphertext, memoryview):
        ciphertext = ciphertext.tobytes()
    if isinstance(ciphertext, str):
        return ciphertext.encode("utf-8") or None
    if isinstance(ciphertext, (bytes, bytearray)):
        return bytes(ciphertext) or None
    return None


def _encrypted_ref_from_row(row: Mapping[str, Any], *ciphertext_names: str) -> EncryptedProviderRef | None:
    key_id = _text_field(row, "provider_ref_key_id", "key_id", "encryption_key_id")
    if not key_id:
        return None
    for name in ciphertext_names:
        ciphertext_bytes = _ciphertext_bytes(row.get(name))
        if ciphertext_bytes:
            return EncryptedProviderRef(ciphertext=ciphertext_bytes, key_id=key_id)
    return None


def _context_ref(context: Mapping[str, Any], ciphertext_name: str, key_id_name: str) -> EncryptedProviderRef | None:
    """One encrypted ref from a `sp_billing_get_sync_context` row, whose key ids are per ref."""

    key_id = _text_field(context, key_id_name)
    ciphertext_bytes = _ciphertext_bytes(context.get(ciphertext_name))
    if not key_id or not ciphertext_bytes:
        return None
    return EncryptedProviderRef(ciphertext=ciphertext_bytes, key_id=key_id)


_stripe_id = subscription_facts.stripe_id
_first_price_id = subscription_facts.first_price_id


def _datetime_from_epoch(value: Any) -> datetime | None:
    try:
        seconds = int(value)
    except (TypeError, ValueError):
        return None
    return datetime.fromtimestamp(seconds, tz=timezone.utc) if seconds > 0 else None


_TERMINAL_DISPUTE_STATUSES = frozenset({"dispute_won", "dispute_lost"})
# The job read a subscription, but a read that started later was already stored.
_STALE_OBSERVATION_REASON = "stale_observation_discarded"
# Priority of the user resync queued when a job stores a subscription as ended. Same as
# the jobs the webhook queues: the user may be paying for a subscription not stored yet.
_SUBSCRIPTION_ENDED_RESYNC_PRIORITY = 3
# Completed jobs that wrote nothing: nothing in Stripe to write back, or a newer read already stored.
_NOOP_COMPLETION_REASONS = frozenset({"no_provider_refs", "no_provider_subscription", _STALE_OBSERVATION_REASON})
# How long a job claimed while it may not run (its group's sync off, or BILLING_ENABLED off)
# waits before it is due again. The claim skips the jobs of a group whose sync is off, so
# such a job waits for the group's sync to be turned back on, with no further attempts.
_PAUSED_JOB_RETRY_SECONDS = 300


class BillingSyncWorker:
    """Small async worker over generic billing sync jobs and retention purge."""

    def __init__(
        self,
        *,
        worker_id: str | None = None,
        client: Any | None = None,
        stripe_client: Any | None = None,
        provider_adapter: Any | None = None,
        db_module: Any | None = None,
        db: Any | None = None,
        redis: Any | None = None,
        config: Any | None = None,
        stripe_config: Any | None = None,
    ) -> None:
        self.config = config or load_billing_config()
        self.stripe_config = stripe_config or load_stripe_config()
        self.worker_id = worker_id or f"billing-sync-worker-{uuid.uuid4()}"
        self.redis = redis if redis is not None else db_config.redis_client
        self.db = db_module if db_module is not None else db if db is not None else db_billing
        self.provider_adapter = provider_adapter
        self._client_injected = client is not None or stripe_client is not None
        self.client = client if client is not None else stripe_client if stripe_client is not None else self._client_from_config()
        self._stopping = False
        self._last_retention_purge_monotonic: float | None = None

    @property
    def sync_enabled(self) -> bool:
        """Whether this worker runs sync jobs at all: the ``BILLING_ENABLED`` kill switch.

        Each job also needs its billing group's own ``sync_enabled`` capability. The claim skips
        the jobs of a group whose sync is off, and the worker reads it again before running a
        job, so turning it on or off needs no restart. Turning it off pauses the group's jobs.
        """

        return bool(_bool_field(self.config, "billing_enabled", False) or self.provider_adapter is not None)

    def _client_from_config(self) -> StripeBillingClient | None:
        try:
            readiness = validate_stripe_runtime_readiness(self.stripe_config)
            if not readiness.ready or not _bool_field(self.stripe_config, "billing_enabled", False):
                return None
            return StripeBillingClient.from_config(self.stripe_config)
        except Exception:
            return None

    def request_stop(self, *_args: Any) -> None:
        self._stopping = True

    async def run_once(self, *, mode: str | None = None, limit: int | None = None, now: datetime | None = None) -> BillingWorkerRunResult:
        """Run one safe worker pass.

        ``retention_only`` executes only bounded billing retention cleanup:
        webhook ledger rows after 90 days and raw encrypted quarantine after at
        most 30 days. It never deletes normalized entitlement or purchase history.
        """

        normalized_mode = str(mode or _MODE_QUEUED).strip().lower()
        normalized_mode = _MODE_ALIASES.get(normalized_mode, normalized_mode)
        if normalized_mode not in _SUPPORTED_ONE_SHOT_MODES:
            normalized_mode = _MODE_QUEUED

        if normalized_mode == _MODE_RETENTION_ONLY:
            result = await self.run_retention_purge(now=now)
            await self._record_heartbeat(mode=normalized_mode, results=[result])
            return BillingWorkerRunResult(self.worker_id, normalized_mode, (result,))

        # Retention runs whether or not jobs do: it only deletes expired local rows, and
        # stopping billing must not keep webhook payloads past their retention window.
        results = await self.process_queued_jobs(limit=limit)
        retention_result = await self._maybe_run_retention_purge(now=now)
        if retention_result is not None:
            results.append(retention_result)
        if not results:
            results = [BillingWorkerItemResult(status="noop", reason="no_claimed_jobs")]
        await self._record_heartbeat(mode=normalized_mode, results=results)
        return BillingWorkerRunResult(self.worker_id, normalized_mode, tuple(results))

    async def drain_once(self, **kwargs: Any) -> BillingWorkerRunResult:
        return await self.run_once(**kwargs)

    async def process_once(self, **kwargs: Any) -> BillingWorkerRunResult:
        return await self.run_once(**kwargs)

    async def sync_once(self, **kwargs: Any) -> BillingWorkerRunResult:
        return await self.run_once(**kwargs)

    async def process_queued_jobs(self, *, limit: int | None = None) -> list[BillingWorkerItemResult]:
        if not self.sync_enabled:
            return [BillingWorkerItemResult(status="disabled", reason="billing_disabled")]
        try:
            jobs = billing_sync.claim_sync_jobs(
                worker_id=self.worker_id,
                limit=max(1, int(limit or self._worker_batch_size())),
                lease_seconds=max(1, self._worker_lease_seconds()),
                db_module=self.db,
            )
        except Exception as exc:
            logger.warning("Billing sync job claim failed: %s", type(exc).__name__)
            return [BillingWorkerItemResult(status="claim_failed", reason=_safe_error_text(exc))]

        results: list[BillingWorkerItemResult] = []
        for row in jobs or []:
            results.append(await self._process_claimed_job(row))
        return results

    async def run_retention_only(self, *, now: datetime | None = None) -> BillingWorkerItemResult:
        """Operational hook for bounded retention-only maintenance."""

        return await self.run_retention_purge(now=now)

    async def run_retention_purge(self, *, now: datetime | None = None) -> BillingWorkerItemResult:
        """Invoke `sp_billing_retention_purge` through the DB wrapper.

        The SQL procedure purges only bounded webhook ledger rows and encrypted
        raw quarantine ciphertext. Normalized billing entitlement and purchase
        histories remain indefinite.
        """

        _ = now
        windows = self._retention_windows()
        try:
            summary = await self._run_retention_backend(windows=windows)
            webhook_count = _summary_count(summary, "webhook")
            raw_count = _summary_count(summary, "raw")
            await self._record_activity(
                event="billing_retention_purged",
                outcome=billing_sync.SYNC_JOB_STATUS_COMPLETED,
                details={
                    "webhook_delivery_retention_days": windows["webhook_delivery_retention_days"],
                    "raw_payload_retention_days": windows["raw_payload_retention_days"],
                    "webhook_delivery_rows_purged": webhook_count,
                    "raw_payload_rows_purged": raw_count,
                    "history_retention": "indefinite",
                },
            )
            return BillingWorkerItemResult(
                status=billing_sync.SYNC_JOB_STATUS_COMPLETED,
                job_type=billing_sync.JOB_TYPE_RETENTION,
                webhook_delivery_rows_purged=webhook_count,
                raw_payload_rows_purged=raw_count,
                reason="normalized_billing_history_preserved_indefinitely",
            )
        except Exception as exc:
            reason = _safe_error_text(exc)
            await self._record_activity(
                event="billing_retention_purged",
                outcome=billing_sync.SYNC_JOB_STATUS_FAILED,
                details={"reason": reason, "history_retention": "indefinite"},
            )
            return BillingWorkerItemResult(status=billing_sync.SYNC_JOB_STATUS_FAILED, job_type=billing_sync.JOB_TYPE_RETENTION, reason=reason)

    async def _process_claimed_job(self, row: Any) -> BillingWorkerItemResult:
        row_map = _plain_mapping(row)
        try:
            job = row if isinstance(row, billing_sync.ClaimedBillingSyncJob) else billing_sync.claimed_sync_job_from_row(row_map)
        except Exception as exc:
            job_id = _text_field(row_map, "id", "job_id")
            if job_id:
                await self._complete_job(job_id=job_id, status=billing_sync.SYNC_JOB_STATUS_FAILED, last_error=exc)
            return BillingWorkerItemResult(status=billing_sync.SYNC_JOB_STATUS_FAILED, job_id=job_id, reason=_safe_error_text(exc))

        if job.job_type == billing_sync.JOB_TYPE_RETENTION:
            result = await self.run_retention_purge()
            await self._complete_job(job_id=job.job_id, status=result.status, last_error=result.reason)
            return BillingWorkerItemResult(
                status=result.status,
                job_id=job.job_id,
                job_type=job.job_type,
                provider=job.provider,
                webhook_delivery_rows_purged=result.webhook_delivery_rows_purged,
                raw_payload_rows_purged=result.raw_payload_rows_purged,
                reason=result.reason,
            )

        if job.provider != constants.STRIPE_PROVIDER_NAME:
            await self._complete_job(job_id=job.job_id, status=billing_sync.SYNC_JOB_STATUS_FAILED, last_error="unsupported_provider")
            return BillingWorkerItemResult(
                status=billing_sync.SYNC_JOB_STATUS_FAILED,
                job_id=job.job_id,
                job_type=job.job_type,
                provider=job.provider,
                reason="unsupported_provider",
            )

        if not self.sync_enabled:
            # BILLING_ENABLED is off: no job is claimed then, but one claimed before waits.
            return await self._pause_job(job, reason="billing_disabled")

        if not job.billing_group_id:
            # No group means no credentials and no sync switch: the job can never run. Only the
            # job's own column counts, as in the claim: deleting a group sets it to NULL, and
            # the group id its metadata still names no longer exists.
            await self._complete_job(job_id=job.job_id, status=billing_sync.SYNC_JOB_STATUS_FAILED, last_error="billing_group_missing")
            return BillingWorkerItemResult(
                status=billing_sync.SYNC_JOB_STATUS_FAILED,
                job_id=job.job_id,
                job_type=job.job_type,
                provider=job.provider,
                reason="billing_group_missing",
            )

        if not await self._group_sync_enabled(job):
            # The group's sync was turned off after the claim, its group is not active, or the
            # capability could not be read: nothing is read from its provider account, and the
            # job waits instead of being dropped.
            return await self._pause_job(job, reason="group_sync_disabled")

        try:
            await self._record_activity(
                event="billing_sync_started",
                outcome="started",
                details={"provider": job.provider, "job_type": job.job_type},
            )
            sync_result = await self._dispatch_stripe_sync(job=job, row=row_map)
            item = await self._finalize_sync_job(job=job, result=sync_result)
            await self._record_activity(
                event="billing_sync_completed" if item.status == billing_sync.SYNC_JOB_STATUS_COMPLETED else "billing_sync_failed",
                outcome=item.status,
                details={"provider": job.provider, "job_type": job.job_type, "reason": item.reason},
            )
            return item
        except Exception as exc:
            return await self._handle_provider_failure(error=exc, job=job)

    async def _dispatch_stripe_sync(self, *, job: billing_sync.ClaimedBillingSyncJob, row: Mapping[str, Any]) -> BillingSyncResult:
        provider_job = BillingSyncJob(
            job_id=job.job_id,
            provider=job.provider,
            job_type=job.job_type,
            user_id=job.user_id,
            project_id=job.project_id,
            billing_group_id=job.billing_group_id,
            customer_id=job.customer_id,
            subscription_id=job.subscription_id,
            purchase_id=job.purchase_id,
            attempts=job.attempts,
            max_attempts=job.max_attempts,
            safe_metadata=_safe_metadata(job.sanitized_metadata),
        )

        adapter = self.provider_adapter or (self.client if callable(getattr(self.client, "source_of_truth_resync", None)) else None)
        method = getattr(adapter, "source_of_truth_resync", None) if adapter is not None else None
        if callable(method):
            try:
                raw_result = await _maybe_await(method(job=provider_job))
            except TypeError:
                raw_result = await _maybe_await(method(provider_job))
            return _to_sync_result(raw_result, job=job)

        context = await self._sync_context_for_job(job)
        operational_refs = await self._operational_refs_for_job(job=job, row=row, context=context)
        client = self._client_for_job(job)
        # Taken before asking Stripe: the database uses it to discard this read if one
        # that started later is stored first.
        read_started_at = subscription_facts.read_started_at()
        raw_result = stripe_source_sync.source_of_truth_resync(
            job=provider_job,
            client=client,
            operational_refs=operational_refs,
            decryption_keys_by_id=getattr(self.config, "decryption_keys_by_id", {}),
        )
        return await self._write_back(
            job=job, context=context, result=_to_sync_result(raw_result, job=job), read_started_at=read_started_at
        )

    async def _sync_context_for_job(self, job: billing_sync.ClaimedBillingSyncJob) -> dict[str, Any]:
        """Local identity + encrypted refs for a job (`sp_billing_get_sync_context`); {} when unavailable."""

        method = getattr(self.db, "get_sync_context", None)
        if not callable(method):
            return {}
        billing_group_id = job.billing_group_id or _text_field(job.sanitized_metadata or {}, "billing_group_id")
        try:
            return _plain_mapping(
                await _maybe_await(
                    method(
                        provider=job.provider,
                        user_id=job.user_id,
                        billing_group_id=billing_group_id,
                        subscription_id=job.subscription_id,
                        purchase_id=job.purchase_id,
                    )
                )
            )
        except Exception as exc:
            logger.debug("Billing sync context unavailable: %s", type(exc).__name__)
            return {}

    async def _write_back(
        self,
        *,
        job: billing_sync.ClaimedBillingSyncJob,
        context: Mapping[str, Any],
        result: BillingSyncResult,
        read_started_at: datetime | None = None,
    ) -> BillingSyncResult:
        """Persist the fetched Stripe object as normalized facts; a failed write retries the job.

        `read_started_at` is when the job began asking Stripe for the object.
        """

        if str(result.status or "").strip().lower() != billing_sync.SYNC_JOB_STATUS_COMPLETED or not result.provider_object:
            return result
        try:
            if result.object_type == "subscription":
                reason = await self._write_subscription_fact(
                    job=job,
                    context=context,
                    subscription=result.provider_object,
                    fetched_by=_text_field(result.safe_metadata or {}, "fetched_by"),
                    observed_at=read_started_at or subscription_facts.read_started_at(),
                )
            elif result.object_type in {"charge", "payment_intent"}:
                reason = await self._write_purchase_fact(
                    job=job, context=context, provider_object=result.provider_object, object_type=result.object_type
                )
            else:
                reason = "unsupported_object"
        except Exception as exc:
            logger.warning("Billing sync write-back failed: %s", type(exc).__name__)
            return BillingSyncResult(
                provider=result.provider,
                job_id=result.job_id,
                status=billing_sync.SYNC_JOB_STATUS_RETRY,
                retryable=True,
                reason="fact_write_failed",
                safe_metadata=result.safe_metadata,
            )
        if reason == _STALE_OBSERVATION_REASON:
            # Not a failure: what is stored comes from a read that started after this one.
            return BillingSyncResult(
                provider=result.provider,
                job_id=result.job_id,
                status=billing_sync.SYNC_JOB_STATUS_COMPLETED,
                reason=reason,
                safe_metadata=result.safe_metadata,
            )
        if reason is not None:
            # Fetched but not attributable to a local user/purchase: repeating the job cannot help.
            return BillingSyncResult(
                provider=result.provider,
                job_id=result.job_id,
                status=billing_sync.SYNC_JOB_STATUS_FAILED,
                retryable=False,
                reason=reason,
                safe_metadata=result.safe_metadata,
            )
        return BillingSyncResult(
            provider=result.provider,
            job_id=result.job_id,
            status=billing_sync.SYNC_JOB_STATUS_COMPLETED,
            reason="facts_written",
            safe_metadata=result.safe_metadata,
        )

    async def _lookup_provider_refs(self, *, billing_group_id: str | None, **raw_ids: str | None) -> dict[str, Any]:
        """Local rows and catalog labels for fetched provider ids (`sp_billing_resolve_event_scope`)."""

        method = getattr(self.db, "resolve_event_scope", None)
        if not callable(method):
            return {}
        kinds = {
            "subscription_id_hmac": ("subscription", "subscription_id"),
            "payment_intent_id_hmac": ("payment_intent", "payment_intent_id"),
            "charge_id_hmac": ("charge", "charge_id"),
            "customer_id_hmac": ("customer", "customer_id"),
            "price_id_hmac": ("price", "price_id"),
        }
        args = {
            arg: provider_ref_hmac_or_none(raw_ids.get(name), kind=kind, config=self.config, provider=constants.STRIPE_PROVIDER_NAME)
            for arg, (name, kind) in kinds.items()
        }
        if not any(args.values()):
            return {}
        try:
            return _plain_mapping(
                await _maybe_await(
                    method(provider=constants.STRIPE_PROVIDER_NAME, billing_group_id=billing_group_id, checkout_ref=None, **args)
                )
            )
        except Exception as exc:
            logger.debug("Billing sync ref lookup unavailable: %s", type(exc).__name__)
            return {}

    async def _write_subscription_fact(
        self,
        *,
        job: billing_sync.ClaimedBillingSyncJob,
        context: Mapping[str, Any],
        subscription: Mapping[str, Any],
        fetched_by: str | None = None,
        observed_at: datetime | None = None,
    ) -> str | None:
        """Store a subscription read from Stripe. Returns why it was not stored, or None.

        `observed_at` is when the read started; left out, it is taken now.
        """

        user_id = job.user_id or _text_field(context, "user_id")
        billing_group_id = job.billing_group_id or _text_field(context, "billing_group_id") or _text_field(job.sanitized_metadata or {}, "billing_group_id")
        if not user_id or not billing_group_id:
            return "missing_local_scope"
        raw_subscription_id = _stripe_id(subscription.get("id"))
        lookup = await self._lookup_provider_refs(
            billing_group_id=billing_group_id,
            subscription=raw_subscription_id,
            customer=_stripe_id(subscription.get("customer")),
            price=_first_price_id(subscription),
        )
        if _text_field(lookup, "user_id") and _text_field(lookup, "user_id") != user_id:
            return "provider_object_owned_by_another_user"
        matched_row = lookup if _text_field(lookup, "matched_by") == "subscription" else {}
        if not matched_row and fetched_by == "subscription_ref" and _text_field(context, "subscription_id"):
            # Fetched through the context row's own ref, so it is that row.
            matched_row = {
                "subscription_id": context.get("subscription_id"),
                "subscription_ref": context.get("subscription_ref"),
                "subscription_status": context.get("subscription_status"),
                "plan_code": context.get("subscription_plan_code"),
                "tier_code": context.get("subscription_tier_code"),
                "tier_name": context.get("subscription_tier_name"),
            }
        customer_id = _text_field(context, "customer_id") or _text_field(lookup, "customer_id")
        if not customer_id:
            return "missing_local_customer"

        written = await subscription_facts.write_subscription_fact(
            subscription=subscription,
            observe_subscription=self.db.observe_subscription,
            config=self.config,
            user_id=user_id,
            billing_group_id=billing_group_id,
            customer_id=customer_id,
            observed_at=observed_at or subscription_facts.read_started_at(),
            sync_source="api_pull",
            reason="source_of_truth_resync",
            known_row=matched_row,
            catalog=lookup,
            safe_metadata={"sync_job_type": job.job_type, "classification_version": stripe_classifier.CLASSIFICATION_VERSION},
        )
        if not written.applied:
            return _STALE_OBSERVATION_REASON
        self._invalidate_user_sessions(user_id)
        # A job that listed the customer's subscriptions already chose among all of them;
        # only a job that read this one subscription can have missed another.
        if fetched_by != "customer_listing" and subscription_facts.released_the_slot(
            written, previous_status=matched_row.get("subscription_status")
        ):
            await self._queue_user_resync_after_subscription_end(user_id=user_id, billing_group_id=billing_group_id)
        return None

    async def _queue_user_resync_after_subscription_end(self, *, user_id: str, billing_group_id: str) -> None:
        """Queue the job that looks at Stripe for another subscription of the same user.

        While the subscription just stored as ended held the user's place in the group, the
        database refused any other one. The job lists the customer's subscriptions and
        stores the live one, if there is one. Same job and same dedupe key as the webhook
        queues, so the two merge. Never raises: what this job read is already stored.
        """

        reason = subscription_facts.SUBSCRIPTION_ENDED_RESYNC_REASON
        try:
            await _maybe_await(
                billing_sync.enqueue_sync_job(
                    provider=constants.STRIPE_PROVIDER_NAME,
                    job_type=billing_sync.JOB_TYPE_WEBHOOK_RESYNC,
                    user_id=user_id,
                    billing_group_id=billing_group_id,
                    dedupe_key_hmac=billing_sync.sync_job_dedupe_hmac(
                        provider=constants.STRIPE_PROVIDER_NAME,
                        job_type=billing_sync.JOB_TYPE_WEBHOOK_RESYNC,
                        secret=getattr(self.config, "id_hmac_secret", None) or b"",
                        user_id=user_id,
                        billing_group_id=billing_group_id,
                        reason=reason,
                    ),
                    priority=_SUBSCRIPTION_ENDED_RESYNC_PRIORITY,
                    source="scheduled",
                    sanitized_metadata={"reason": reason, "billing_group_id": billing_group_id},
                    db_module=self.db,
                )
            )
            logger.info("Billing sync stored an ended subscription; user resync queued")
        except Exception as exc:
            logger.warning("Billing sync user resync after a subscription ended was not queued: %s", type(exc).__name__)

    async def _write_purchase_fact(
        self,
        *,
        job: billing_sync.ClaimedBillingSyncJob,
        context: Mapping[str, Any],
        provider_object: Mapping[str, Any],
        object_type: str,
    ) -> str | None:
        purchase_id = _text_field(context, "purchase_id")
        purchase_ref = _text_field(context, "purchase_ref")
        user_id = _text_field(context, "user_id") or job.user_id
        project_id = _text_field(context, "project_id") or job.project_id
        billing_group_id = _text_field(context, "billing_group_id") or job.billing_group_id
        if not (purchase_id and purchase_ref and user_id and project_id and billing_group_id):
            return "missing_local_purchase"
        known_status = _text_field(context, "purchase_status")
        if object_type == "charge":
            status = stripe_classifier.purchase_status_from_charge(provider_object)
            raw_charge_id = _stripe_id(provider_object.get("id"))
            raw_payment_intent_id = _stripe_id(provider_object.get("payment_intent"))
        else:
            status = stripe_classifier.purchase_status_from_payment_intent(provider_object)
            raw_charge_id = _stripe_id(provider_object.get("latest_charge"))
            raw_payment_intent_id = _stripe_id(provider_object.get("id"))
        if status == "disputed" and known_status in _TERMINAL_DISPUTE_STATUSES:
            # The charge only says it was disputed; the recorded outcome is more precise.
            status = known_status
        if status == "unknown" and known_status:
            return None
        first_seen = status != known_status
        created_at = _datetime_from_epoch(provider_object.get("created"))
        now = datetime.now(timezone.utc).replace(microsecond=0)
        payment_intent_evidence = provider_ref_evidence(raw_payment_intent_id, kind="payment_intent_id", config=self.config, provider=constants.STRIPE_PROVIDER_NAME)
        charge_evidence = provider_ref_evidence(raw_charge_id, kind="charge_id", config=self.config, provider=constants.STRIPE_PROVIDER_NAME)
        await _maybe_await(
            self.db.record_purchase_event(
                purchase_id=purchase_id,
                history_id=f"bph-{uuid.uuid4().hex}",
                user_id=user_id,
                project_id=project_id,
                billing_group_id=billing_group_id,
                customer_id=_text_field(context, "customer_id"),
                provider=constants.STRIPE_PROVIDER_NAME,
                purchase_ref=purchase_ref,
                checkout_ref=_text_field(context, "checkout_ref"),
                status=status,
                credit_product_code=_text_field(context, "credit_product_code"),
                quantity=_int_field(context, "quantity", default=0) or None,
                provider_payment_intent_id_ciphertext=payment_intent_evidence["ciphertext"] if payment_intent_evidence else None,
                provider_payment_intent_id_hmac=payment_intent_evidence["hmac"] if payment_intent_evidence else None,
                provider_payment_intent_id_fingerprint=payment_intent_evidence["fingerprint"] if payment_intent_evidence else None,
                provider_charge_id_ciphertext=charge_evidence["ciphertext"] if charge_evidence else None,
                provider_charge_id_hmac=charge_evidence["hmac"] if charge_evidence else None,
                provider_charge_id_fingerprint=charge_evidence["fingerprint"] if charge_evidence else None,
                provider_ref_key_id=(charge_evidence or payment_intent_evidence or {}).get("key_id"),
                observed_at=now,
                sync_source="api_pull",
                # paid_at comes from Stripe; refund/dispute times are only known when first seen here.
                paid_at=created_at if status != "pending" and status != "unknown" else None,
                refunded_at=now if first_seen and "refund" in status else None,
                disputed_at=now if first_seen and "dispute" in status else None,
                stale_after=None,
                reason="source_of_truth_resync",
                safe_metadata={"sync_job_type": job.job_type, "classification_version": stripe_classifier.CLASSIFICATION_VERSION},
            )
        )
        return None

    @staticmethod
    def _invalidate_user_sessions(user_id: str | None) -> None:
        """Best-effort: drop the user's derived ``session_full:*`` entries so a repaired plan shows on
        the next /auth/validate. Access sessions stay valid; a resync must not sign anyone out."""

        if not user_id:
            return
        try:
            from src.Util.cache_manager import cache_manager

            cache_manager.invalidate_user_full_sessions(user_id)
        except Exception as exc:
            logger.debug("Session cache invalidation after billing resync skipped: %s", type(exc).__name__)

    async def _pause_job(self, job: billing_sync.ClaimedBillingSyncJob, *, reason: str) -> BillingWorkerItemResult:
        """Put a claimed job back unrun; it is due again after ``_PAUSED_JOB_RETRY_SECONDS``."""

        await self._complete_job(
            job_id=job.job_id,
            status=billing_sync.SYNC_JOB_STATUS_RETRY,
            retry_after_seconds=_PAUSED_JOB_RETRY_SECONDS,
            last_error=reason,
        )
        return BillingWorkerItemResult(
            status="disabled", job_id=job.job_id, job_type=job.job_type, provider=job.provider, reason=reason
        )

    async def _group_sync_enabled(self, job: billing_sync.ClaimedBillingSyncJob) -> bool:
        """The job's billing group has its own ``sync_enabled`` capability on (fail-closed)."""

        billing_group_id = job.billing_group_id
        if not billing_group_id:
            return False
        method = getattr(self.db, "get_billing_group_operational_credentials", None)
        if not callable(method):
            return False
        try:
            row = await _maybe_await(method(id=billing_group_id))
        except Exception as exc:
            logger.debug("Billing group sync capability unavailable: %s", type(exc).__name__)
            return False
        return _bool_field(_plain_mapping(row), "sync_enabled", False)

    def _client_for_job(self, job: billing_sync.ClaimedBillingSyncJob) -> StripeBillingClient | None:
        if self._client_injected:
            return self.client
        billing_group_id = job.billing_group_id
        if not billing_group_id:
            return None
        try:
            return get_stripe_client_for_group(
                billing_group_id=billing_group_id,
                decryption_keys_by_id=getattr(self.config, "decryption_keys_by_id", {}),
                stripe_global_config=self.stripe_config,
                db=self.db,
            )
        except (StripeAccountNotReadyError, Exception) as exc:
            logger.debug("Billing sync per-group Stripe client unavailable: %s", type(exc).__name__)
            return None

    async def _finalize_sync_job(self, *, job: billing_sync.ClaimedBillingSyncJob, result: BillingSyncResult) -> BillingWorkerItemResult:
        result_status = str(result.status or billing_sync.SYNC_JOB_STATUS_COMPLETED).strip().lower()
        if result_status == billing_sync.SYNC_JOB_STATUS_COMPLETED:
            # A no-op completion keeps its reason on the job row, as `no_provider_refs` does.
            noop_reason = result.reason if result.reason in _NOOP_COMPLETION_REASONS else None
            await self._complete_job(job_id=job.job_id, status=billing_sync.SYNC_JOB_STATUS_COMPLETED, last_error=noop_reason)
            return BillingWorkerItemResult(
                status=billing_sync.SYNC_JOB_STATUS_COMPLETED,
                job_id=job.job_id,
                job_type=job.job_type,
                provider=job.provider,
                reason=_safe_error_text(result.reason) if result.reason else None,
                safe_metadata=_safe_metadata(result.safe_metadata),
            )

        retryable = bool(result.retryable or result_status == billing_sync.SYNC_JOB_STATUS_RETRY)
        if retryable:
            decision = billing_sync.decide_retry_backoff(
                error=result.reason or "provider_or_sync_failure",
                attempts=job.attempts,
                max_attempts=job.max_attempts,
                retry_after_seconds=result.retry_after_seconds,
            )
            await self._complete_job(
                job_id=job.job_id,
                status=decision.status,
                retry_after_seconds=decision.retry_after_seconds,
                last_error=result.reason or decision.reason,
            )
            return BillingWorkerItemResult(
                status=decision.status,
                job_id=job.job_id,
                job_type=job.job_type,
                provider=job.provider,
                retry_after_seconds=decision.retry_after_seconds,
                reason=_safe_error_text(result.reason or decision.reason),
                decrypt_failures=1 if "decrypt" in str(result.reason or "").lower() else 0,
                safe_metadata=_safe_metadata(result.safe_metadata),
            )

        await self._complete_job(job_id=job.job_id, status=billing_sync.SYNC_JOB_STATUS_FAILED, last_error=result.reason or result_status)
        return BillingWorkerItemResult(
            status=billing_sync.SYNC_JOB_STATUS_FAILED,
            job_id=job.job_id,
            job_type=job.job_type,
            provider=job.provider,
            reason=_safe_error_text(result.reason or result_status),
            decrypt_failures=1 if "decrypt" in str(result.reason or "").lower() else 0,
            safe_metadata=_safe_metadata(result.safe_metadata),
        )

    async def _handle_provider_failure(self, *, error: Any, job: billing_sync.ClaimedBillingSyncJob) -> BillingWorkerItemResult:
        decision = billing_sync.decide_retry_backoff(error=error, attempts=job.attempts, max_attempts=job.max_attempts)
        await self._complete_job(
            job_id=job.job_id,
            status=decision.status,
            retry_after_seconds=decision.retry_after_seconds,
            last_error=error or decision.reason,
        )
        reason = _safe_error_text(error or decision.reason)
        await self._record_activity(
            event="billing_sync_failed",
            outcome=decision.status,
            details={"provider": job.provider, "job_type": job.job_type, "reason": reason},
        )
        return BillingWorkerItemResult(
            status=decision.status,
            job_id=job.job_id,
            job_type=job.job_type,
            provider=job.provider,
            retry_after_seconds=decision.retry_after_seconds,
            reason=reason,
            decrypt_failures=1 if "decrypt" in reason.lower() else 0,
        )

    async def _complete_job(
        self,
        *,
        job_id: str | None,
        status: str,
        retry_after_seconds: int | None = None,
        last_error: Any = None,
    ) -> Mapping[str, Any] | None:
        if not job_id:
            return None
        try:
            return await _maybe_await(
                billing_sync.complete_sync_job(
                    job_id=job_id,
                    status=status,
                    retry_after_seconds=retry_after_seconds,
                    last_error=last_error,
                    db_module=self.db,
                )
            )
        except Exception:
            logger.warning("Billing sync job completion failed: %s", "completion_unavailable")
            return None

    async def _operational_refs_for_job(
        self,
        *,
        job: billing_sync.ClaimedBillingSyncJob,
        row: Mapping[str, Any],
        context: Mapping[str, Any] | None = None,
    ) -> dict[str, EncryptedProviderRef]:
        refs: dict[str, EncryptedProviderRef] = {}

        for name, ciphertext_name, key_id_name in (
            ("customer", "provider_customer_id_ciphertext", "customer_provider_ref_key_id"),
            ("subscription", "provider_subscription_id_ciphertext", "subscription_provider_ref_key_id"),
            ("charge", "provider_charge_id_ciphertext", "purchase_provider_ref_key_id"),
            ("payment_intent", "provider_payment_intent_id_ciphertext", "purchase_provider_ref_key_id"),
        ):
            ref = _context_ref(context or {}, ciphertext_name, key_id_name)
            if ref is not None:
                refs[name] = ref
        if refs:
            return refs

        for method_name in ("get_billing_operational_refs_for_sync_job", "get_operational_refs_for_billing_sync_job"):
            method = getattr(self.db, method_name, None)
            if callable(method):
                try:
                    result = _plain_mapping(await _maybe_await(method(job_id=job.job_id)))
                except TypeError:
                    result = _plain_mapping(await _maybe_await(method(job)))
                refs.update(self._refs_from_mapping(result))
                if refs:
                    return refs

        refs.update(self._refs_from_mapping(row))
        if refs:
            return refs

        if job.job_type == billing_sync.JOB_TYPE_CUSTOMER:
            customer_ref = await self._customer_ref_for_job(job)
            if customer_ref is not None:
                refs["customer"] = customer_ref
        elif job.job_type == billing_sync.JOB_TYPE_SUBSCRIPTION:
            subscription_ref = await self._subscription_ref_for_job(job)
            if subscription_ref is not None:
                refs["subscription"] = subscription_ref
        elif job.job_type in {billing_sync.JOB_TYPE_PURCHASE, billing_sync.JOB_TYPE_WEBHOOK_RESYNC}:
            purchase_refs = await self._purchase_refs_for_job(job)
            refs.update(purchase_refs)
            if not refs and job.job_type == billing_sync.JOB_TYPE_WEBHOOK_RESYNC:
                customer_ref = await self._customer_ref_for_job(job)
                if customer_ref is not None:
                    refs["customer"] = customer_ref
        return refs

    def _refs_from_mapping(self, row: Mapping[str, Any]) -> dict[str, EncryptedProviderRef]:
        refs: dict[str, EncryptedProviderRef] = {}
        customer = _encrypted_ref_from_row(row, "provider_customer_id_ciphertext", "customer_ciphertext", "customer")
        subscription = _encrypted_ref_from_row(row, "provider_subscription_id_ciphertext", "subscription_ciphertext", "subscription")
        charge = _encrypted_ref_from_row(row, "provider_charge_id_ciphertext", "charge_ciphertext", "charge")
        payment_intent = _encrypted_ref_from_row(row, "provider_payment_intent_id_ciphertext", "payment_intent_ciphertext", "payment_intent")
        if customer is not None:
            refs["customer"] = customer
        if subscription is not None:
            refs["subscription"] = subscription
        if charge is not None:
            refs["charge"] = charge
        if payment_intent is not None:
            refs["payment_intent"] = payment_intent
        return refs

    async def _customer_ref_for_job(self, job: billing_sync.ClaimedBillingSyncJob) -> EncryptedProviderRef | None:
        method = getattr(self.db, "get_customer_operational_ref", None)
        if not callable(method) or not job.user_id:
            return None
        try:
            if job.billing_group_id:
                row = _plain_mapping(
                    await _maybe_await(
                        method(user_id=job.user_id, billing_group_id=job.billing_group_id, provider=job.provider)
                    )
                )
            elif job.project_id:
                row = _plain_mapping(await _maybe_await(method(user_id=job.user_id, project_id=job.project_id, provider=job.provider)))
            else:
                return None
        except Exception:
            return None
        return _encrypted_ref_from_row(row, "provider_customer_id_ciphertext", "ciphertext")

    async def _subscription_ref_for_job(self, job: billing_sync.ClaimedBillingSyncJob) -> EncryptedProviderRef | None:
        for method_name in ("get_subscription_operational_ref", "get_billing_subscription_operational_ref"):
            method = getattr(self.db, method_name, None)
            if not callable(method):
                continue
            try:
                row = _plain_mapping(await _maybe_await(method(subscription_id=job.subscription_id, provider=job.provider)))
            except TypeError:
                row = _plain_mapping(await _maybe_await(method(job.subscription_id)))
            except Exception:
                row = {}
            ref = _encrypted_ref_from_row(row, "provider_subscription_id_ciphertext", "ciphertext")
            if ref is not None:
                return ref
        if not job.subscription_id:
            return None
        try:
            from src.Util.db_config import get_connection

            with get_connection() as con:
                cur = con.cursor()
                cur.execute(
                    """
                    SELECT provider_subscription_id_ciphertext, provider_ref_key_id
                    FROM billing_subscriptions
                    WHERE id = %s AND provider = %s
                    LIMIT 1
                    """,
                    (job.subscription_id, job.provider),
                )
                row = cur.fetchone()
                columns = [desc[0] for desc in cur.description] if cur.description else []
                mapped = dict(zip(columns, row)) if row else {}
            return _encrypted_ref_from_row(mapped, "provider_subscription_id_ciphertext")
        except Exception:
            return None

    async def _purchase_refs_for_job(self, job: billing_sync.ClaimedBillingSyncJob) -> dict[str, EncryptedProviderRef]:
        for method_name in ("get_purchase_operational_ref", "get_billing_purchase_operational_ref"):
            method = getattr(self.db, method_name, None)
            if not callable(method):
                continue
            try:
                row = _plain_mapping(await _maybe_await(method(purchase_id=job.purchase_id, provider=job.provider)))
            except TypeError:
                row = _plain_mapping(await _maybe_await(method(job.purchase_id)))
            except Exception:
                row = {}
            refs = self._refs_from_mapping(row)
            if refs:
                return refs
        if not job.purchase_id:
            return {}
        try:
            from src.Util.db_config import get_connection

            with get_connection() as con:
                cur = con.cursor()
                cur.execute(
                    """
                    SELECT provider_payment_intent_id_ciphertext,
                           provider_charge_id_ciphertext,
                           provider_ref_key_id
                    FROM billing_purchase_events
                    WHERE id = %s AND provider = %s
                    LIMIT 1
                    """,
                    (job.purchase_id, job.provider),
                )
                row = cur.fetchone()
                columns = [desc[0] for desc in cur.description] if cur.description else []
                mapped = dict(zip(columns, row)) if row else {}
            return self._refs_from_mapping(mapped)
        except Exception:
            return {}

    def _retention_windows(self) -> dict[str, int]:
        webhook_days = min(
            constants.MAX_BILLING_WEBHOOK_DELIVERY_RETENTION_DAYS,
            max(
                0,
                _int_field(
                    self.config,
                    "webhook_delivery_retention_days",
                    default=constants.DEFAULT_BILLING_WEBHOOK_DELIVERY_RETENTION_DAYS,
                ),
            ),
        )
        raw_days = min(
            constants.MAX_BILLING_RAW_PAYLOAD_RETENTION_DAYS,
            max(
                0,
                _int_field(
                    self.config,
                    "raw_payload_retention_days",
                    default=constants.DEFAULT_BILLING_RAW_PAYLOAD_RETENTION_DAYS,
                ),
            ),
        )
        return {
            "webhook_delivery_retention_days": webhook_days,
            "raw_payload_retention_days": raw_days,
        }

    async def _run_retention_backend(self, *, windows: Mapping[str, int]) -> Mapping[str, Any]:
        method = getattr(self.db, "run_retention_purge", None)
        if callable(method):
            try:
                result = await _maybe_await(
                    method(
                        webhook_delivery_retention_days=windows["webhook_delivery_retention_days"],
                        raw_payload_retention_days=windows["raw_payload_retention_days"],
                    )
                )
            except TypeError:
                result = await _maybe_await(method())
            return _plain_mapping(result)
        return {
            "webhook_delivery_rows_purged_after_90d": 0,
            "raw_payload_quarantine_rows_purged_after_max_30d": 0,
            "history_retention_status": "billing_entitlement_history_and_billing_purchase_history_preserved_indefinitely",
        }

    async def _maybe_run_retention_purge(self, *, now: datetime | None = None) -> BillingWorkerItemResult | None:
        interval = self._retention_purge_interval_seconds()
        if interval <= 0:
            return None
        current = time.monotonic()
        last = self._last_retention_purge_monotonic
        if last is not None and (current - last) < interval:
            return None
        self._last_retention_purge_monotonic = current
        return await self.run_retention_purge(now=now)

    def _worker_batch_size(self) -> int:
        return _int_field(self.config, "sync_worker_batch_size", "worker_batch_size", default=_DEFAULT_WORKER_BATCH_SIZE)

    def _worker_lease_seconds(self) -> int:
        return _int_field(self.config, "sync_job_lease_seconds", "worker_lease_seconds", default=_DEFAULT_WORKER_LEASE_SECONDS)

    def _worker_poll_seconds(self) -> int:
        return _int_field(self.config, "sync_worker_poll_seconds", "worker_poll_seconds", default=_DEFAULT_WORKER_POLL_SECONDS)

    def _retention_purge_interval_seconds(self) -> int:
        configured = _int_field(self.config, "retention_purge_interval_seconds", default=-1)
        if configured >= 0:
            return configured
        return _env_int(_RETENTION_INTERVAL_ENV, _DEFAULT_RETENTION_PURGE_INTERVAL_SECONDS)

    async def _record_activity(self, *, event: str, outcome: str, details: Mapping[str, Any]) -> None:
        payload = _safe_metadata(details, event=event, outcome=outcome)
        for method_name in ("record_billing_activity", "record_activity"):
            method = getattr(self.db, method_name, None)
            if not callable(method):
                continue
            try:
                await _maybe_await(method(event=event, outcome=outcome, details=payload))
                return
            except TypeError:
                try:
                    await _maybe_await(method(activity_type=event, outcome=outcome, details=payload))
                    return
                except Exception:
                    return
            except Exception:
                return

    async def _record_heartbeat(self, *, mode: str, results: Sequence[BillingWorkerItemResult]) -> None:
        counters = {
            "processed": len(results),
            "completed": sum(1 for item in results if item.status == billing_sync.SYNC_JOB_STATUS_COMPLETED),
            "retry": sum(1 for item in results if item.status == billing_sync.SYNC_JOB_STATUS_RETRY),
            "failed": sum(1 for item in results if item.status == billing_sync.SYNC_JOB_STATUS_FAILED),
            "disabled": sum(1 for item in results if item.status == "disabled"),
            "noop": sum(1 for item in results if item.status == "noop"),
            "claim_failed": sum(1 for item in results if item.status == "claim_failed"),
            "decrypt_failures": sum(item.decrypt_failures for item in results),
            "webhook_delivery_rows_purged": sum(item.webhook_delivery_rows_purged for item in results),
            "raw_payload_rows_purged": sum(item.raw_payload_rows_purged for item in results),
        }
        safe_results = [item.safe_dict() for item in results]

        for method_name in ("record_billing_worker_heartbeat", "record_worker_heartbeat"):
            method = getattr(self.db, method_name, None)
            if not callable(method):
                continue
            try:
                await _maybe_await(method(worker_id=self.worker_id, mode=mode, counters=counters, results=safe_results))
                break
            except TypeError:
                try:
                    await _maybe_await(method(worker_id=self.worker_id, counters=counters, results=safe_results))
                    break
                except Exception:
                    break
            except Exception:
                break

        payload = {
            "worker_id": self.worker_id[:128],
            "mode": mode[:64],
            "recorded_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "counters": counters,
            "results": safe_results[:10],
        }
        try:
            self.redis.set(
                SystemMetrics.billing_worker_heartbeat_key(self.worker_id),
                json.dumps(payload, sort_keys=True, default=str),
                ex=300,
            )
        except Exception:
            try:
                SystemMetrics.record_billing_worker_heartbeat(
                    self.worker_id,
                    mode=mode,
                    counters=counters,
                    results=safe_results,
                )
            except Exception:
                pass

    def run_forever(self, *, once: bool = False) -> None:
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)
        while not self._stopping:
            asyncio.run(self.run_once())
            if once:
                return
            time.sleep(max(1, self._worker_poll_seconds()))

    async def run_loop(self) -> None:
        while not self._stopping:
            await self.run_once()
            await asyncio.sleep(max(1, self._worker_poll_seconds()))


BillingWorker = BillingSyncWorker


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the billing sync worker once or forever")
    parser.add_argument("--once", action="store_true", help="Process one batch and exit")
    parser.add_argument("--mode", default=_MODE_QUEUED, choices=sorted(_SUPPORTED_ONE_SHOT_MODES), help="One-shot mode")
    parser.add_argument("--limit", type=int, default=None, help="Maximum jobs to claim")
    parser.add_argument("--worker-id", default=None, help="Stable worker identifier (heartbeat key)")
    args = parser.parse_args(argv)

    worker = BillingSyncWorker(worker_id=args.worker_id)
    if args.once:
        asyncio.run(worker.run_once(mode=args.mode, limit=args.limit))
    else:
        worker.run_forever()
    return 0


if __name__ == "__main__":  # pragma: no cover - CLI hook.
    raise SystemExit(main())


__all__ = [
    "BillingSyncWorker",
    "BillingWorker",
    "BillingWorkerItemResult",
    "BillingWorkerRunResult",
    "main",
]
