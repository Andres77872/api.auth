"""Patreon source-of-truth sync worker.

Trace: SDD change ``patreon-account-link`` tasks ``8.1`` through ``8.7``:
worker foundation, creator-token failure posture, retention, quarantine, health
metrics, operational hooks, and fail-closed stale/degraded provider failures.

This worker is an entitlement/link synchronizer only.  It never registers routes,
never issues local sessions/JWTs/refresh tokens/cookies/API keys, and never logs
raw Patreon IDs, emails, payloads, signatures, hash prefixes, fingerprints, or
creator-token material. The worker runs in a separate process. MySQL owns
job leases and Redis coordinates provider budgets, scheduling and health.
"""

from __future__ import annotations

import argparse
import asyncio
import inspect
import json
import logging
import random
import signal
import time
import uuid
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field, is_dataclass, replace
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

import src.Util.db_config as db_config
from src.Util import auth_constants as constants
from src.Util.db import db_patreon
from src.Util.patreon import progress
from src.Util.patreon import sync as patreon_sync
from src.Util.patreon.reconciliation import Reconciliation
from src.Util.patreon.catalog import ensure_patreon_catalog_safely
from src.Util.patreon.client import PatreonClient, PatreonUnauthorizedError
from src.Util.patreon.config import PatreonConfigError, load_patreon_config
from src.Util.patreon.security import hash_patreon_identifier, sanitize_patreon_log_value
from src.Util.system_metrics import SystemMetrics


logger = logging.getLogger(__name__)

_MODE_QUEUED = "queued"
_MODE_FULL_CAMPAIGN_SWEEP = "full_campaign_sweep"
_MODE_MANUAL_RESYNC_QUEUE = "manual_resync_queue"
_MODE_PER_MEMBER_SYNC = "per_member_sync"
_MODE_TOKEN_REFRESH = "token_refresh"
_MODE_RETENTION_ONLY = "retention_only"
_SUPPORTED_ONE_SHOT_MODES = frozenset(
    {
        _MODE_QUEUED,
        _MODE_FULL_CAMPAIGN_SWEEP,
        _MODE_MANUAL_RESYNC_QUEUE,
        _MODE_PER_MEMBER_SYNC,
        _MODE_TOKEN_REFRESH,
        _MODE_RETENTION_ONLY,
    }
)
_MODE_ALIASES = {
    "manual": _MODE_MANUAL_RESYNC_QUEUE,
    "manual_resync": _MODE_MANUAL_RESYNC_QUEUE,
    "manual_queue": _MODE_MANUAL_RESYNC_QUEUE,
    "member": _MODE_PER_MEMBER_SYNC,
    "manual_member": _MODE_PER_MEMBER_SYNC,
    "campaign": _MODE_FULL_CAMPAIGN_SWEEP,
    "full_campaign": _MODE_FULL_CAMPAIGN_SWEEP,
    "retention": _MODE_RETENTION_ONLY,
}
_TOKEN_REFRESH_CHECK_INTERVAL_SECONDS = 60 * 60
_JOB_TYPE_ALIASES = {
    "manual_member": patreon_sync.JOB_TYPE_USER_MEMBER,
    "member": patreon_sync.JOB_TYPE_USER_MEMBER,
    "per_member": patreon_sync.JOB_TYPE_USER_MEMBER,
    "campaign": patreon_sync.JOB_TYPE_FULL_CAMPAIGN,
    "full": patreon_sync.JOB_TYPE_FULL_CAMPAIGN,
    "full_campaign_sweep": patreon_sync.JOB_TYPE_FULL_CAMPAIGN,
    "retention": patreon_sync.JOB_TYPE_RETENTION,
    "retention_only": patreon_sync.JOB_TYPE_RETENTION,
    "token": patreon_sync.JOB_TYPE_TOKEN_REFRESH,
}


@dataclass(frozen=True)
class PatreonWorkerItemResult:
    """One safe worker item result."""

    status: str
    job_id: str | None = None
    job_type: str | None = None
    members_seen: int = 0
    members_persisted: int = 0
    pages_fetched: int = 0
    tier_map_misses: int = 0
    proof_requests_purged: int = 0
    webhook_delivery_hashes_purged: int = 0
    raw_payloads_purged: int = 0
    retry_after_seconds: int | None = None
    reason: str | None = None


@dataclass(frozen=True)
class PatreonWorkerRunResult:
    """Aggregate one-shot result returned by tests/local invocations."""

    worker_id: str
    mode: str
    results: tuple[PatreonWorkerItemResult, ...] = field(default_factory=tuple)

    @property
    def processed_count(self) -> int:
        return len(self.results)

    @property
    def members_seen(self) -> int:
        return sum(item.members_seen for item in self.results)

    @property
    def pages_fetched(self) -> int:
        return sum(item.pages_fetched for item in self.results)

    @property
    def tier_map_misses(self) -> int:
        return sum(item.tier_map_misses for item in self.results)

    @property
    def retry_count(self) -> int:
        return sum(1 for item in self.results if item.status == patreon_sync.SYNC_JOB_STATUS_RETRY)


def _utc_now(now: datetime | None = None) -> datetime:
    candidate = now or datetime.now(timezone.utc)
    if candidate.tzinfo is None:
        candidate = candidate.replace(tzinfo=timezone.utc)
    return candidate.astimezone(timezone.utc).replace(microsecond=0)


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


LostClaim = patreon_sync.LostClaim


def _safe_error_text(value: Any) -> str:
    return sanitize_patreon_log_value(str(value or "patreon_sync_failed"))[:500]


def _summary_count(summary: Mapping[str, Any] | None, marker: str) -> int:
    """Sum the purge counters of a retention summary row whose column name contains ``marker``."""

    if not isinstance(summary, Mapping):
        return 0
    marker_text = str(marker or "").lower()
    total = 0
    for key, value in summary.items():
        if marker_text not in str(key).lower() or isinstance(value, bool):
            continue
        try:
            total += int(value)
        except (TypeError, ValueError):
            continue
    return total


def _is_token_invalid_error(error: BaseException) -> bool:
    return bool(
        isinstance(error, PatreonUnauthorizedError)
        or getattr(error, "token_invalid", False)
        or getattr(error, "creator_token_invalid", False)
        or getattr(error, "token_state", None) == "invalid"
        or "unauthorized" in type(error).__name__.lower()
    )


def _job_type(row: Mapping[str, Any]) -> str:
    raw = str(row.get("job_type") or row.get("kind") or patreon_sync.JOB_TYPE_USER_MEMBER).strip()
    return _JOB_TYPE_ALIASES.get(raw, raw)


def _job_id(row: Mapping[str, Any]) -> str | None:
    return _text_field(row, "id", "job_id")


def _bytes_or_hex_field(value: Any) -> bytes | None:
    if isinstance(value, bytes):
        return value if len(value) == 32 else None
    if isinstance(value, bytearray):
        return bytes(value) if len(value) == 32 else None
    if isinstance(value, memoryview):
        data = bytes(value)
        return data if len(data) == 32 else None
    if isinstance(value, str):
        text = value.strip()
        if len(text) == 64:
            try:
                data = bytes.fromhex(text)
            except ValueError:
                return None
            return data if len(data) == 32 else None
    return None


def _campaign_ids_from_config(config: Any) -> list[str]:
    values = getattr(config, "campaign_ids", None)
    if callable(values):
        values = values()
    if values:
        return [str(item).strip() for item in values if str(item).strip()]
    entries = getattr(config, "campaign_tier_maps", None) or getattr(config, "tier_map_entries", None) or getattr(config, "tier_maps", None) or ()
    seen: set[str] = set()
    campaigns: list[str] = []
    for entry in entries:
        campaign_id = _text_field(entry, "campaign_id")
        if campaign_id and campaign_id not in seen:
            seen.add(campaign_id)
            campaigns.append(campaign_id)
    return campaigns


class PatreonSyncWorker:
    """Small async worker over Patreon sync jobs and scheduled sweeps."""

    def __init__(
        self,
        *,
        worker_id: str | None = None,
        client: Any | None = None,
        patreon_client: Any | None = None,
        db_module: Any | None = None,
        db: Any | None = None,
        redis=None,
        config: Any | None = None,
    ) -> None:
        self.config = config or load_patreon_config()
        self.worker_id = worker_id or f"patreon-sync-worker-{uuid.uuid4()}"
        self.redis = redis if redis is not None else db_config.redis_client
        self.db = db_module if db_module is not None else db if db is not None else db_patreon
        # Built on first use: a deployment with Patreon disabled (no creator token)
        # must still be able to start the worker without crashing the container.
        self._client = client if client is not None else patreon_client
        # A scheduled pass and a claimed pass may overlap on one event loop.
        self._claim: ContextVar[Mapping[str, Any]] = ContextVar("patreon_claim", default={})
        self._stopping = False
        self._next_scheduled_sweep_monotonic: float | None = None
        self._next_retention_monotonic: float | None = None
        self._next_token_check_monotonic: float | None = None

    @property
    def client(self) -> Any:
        if self._client is None:
            self._client = PatreonClient.from_config(self.config)
        return self._client

    @client.setter
    def client(self, value: Any) -> None:
        self._client = value

    @property
    def sync_enabled(self) -> bool:
        return _bool_field(self.config, "sync_enabled", False) or _bool_field(self.config, "sync", False)

    @property
    def token_refresh_enabled(self) -> bool:
        return _bool_field(self.config, "creator_token_refresh_enabled", False)

    def request_stop(self, *_args: Any) -> None:
        self._stopping = True

    async def run_once(
        self,
        *,
        mode: str | None = None,
        limit: int | None = None,
        member_id: str | None = None,
        member_id_hash: bytes | str | None = None,
        user_id: str | None = None,
        campaign_id: str | None = None,
        now: datetime | None = None,
    ) -> PatreonWorkerRunResult:
        """Run one safe worker pass.

        ``retention_only`` executes only bounded Patreon retention cleanup.  It
        never deletes link, snapshot, entitlement, or unlink history.
        """

        normalized_mode = str(mode or _MODE_QUEUED).strip().lower()
        normalized_mode = _MODE_ALIASES.get(normalized_mode, normalized_mode)
        if normalized_mode == _MODE_RETENTION_ONLY:
            result = await self.run_retention_purge(now=now)
            await self._record_heartbeat(mode=normalized_mode, results=[result], now=now)
            return PatreonWorkerRunResult(self.worker_id, normalized_mode, (result,))

        if normalized_mode not in _SUPPORTED_ONE_SHOT_MODES:
            normalized_mode = _MODE_QUEUED

        if not self.sync_enabled and normalized_mode != _MODE_TOKEN_REFRESH:
            result = PatreonWorkerItemResult(status="disabled", reason="sync_disabled")
            await self._record_heartbeat(mode=normalized_mode, results=[result], now=now)
            return PatreonWorkerRunResult(self.worker_id, normalized_mode, (result,))

        if normalized_mode == _MODE_FULL_CAMPAIGN_SWEEP:
            results = await self.run_full_campaign_sweep(now=now)
        elif normalized_mode == _MODE_MANUAL_RESYNC_QUEUE:
            results = await self.process_manual_resync_queue(limit=limit)
        elif normalized_mode == _MODE_PER_MEMBER_SYNC:
            results = [
                await self.run_per_member_sync(
                    member_id=member_id,
                    member_id_hash=member_id_hash,
                    user_id=user_id,
                    campaign_id=campaign_id,
                    now=now,
                )
            ]
        elif normalized_mode == _MODE_TOKEN_REFRESH:
            try:
                results = [await self._run_token_refresh_job(job_id=None)]
            except Exception as exc:
                results = [
                    await self._handle_provider_failure(
                        error=exc,
                        job_id=None,
                        job_type=patreon_sync.JOB_TYPE_TOKEN_REFRESH,
                    )
                ]
        else:
            # Memberships reference campaign rows: keep the catalog mirror current.
            ensure_patreon_catalog_safely(self.config, db_module=self.db)
            if self._scheduled_sweep_due():
                self._enqueue_scheduled_sweep()
            results = await self.process_queued_jobs(limit=limit)
            if not results:
                results = [PatreonWorkerItemResult(status="noop", reason="no_claimed_jobs")]

        await self._record_heartbeat(mode=normalized_mode, results=results, now=now)
        return PatreonWorkerRunResult(self.worker_id, normalized_mode, tuple(results))

    async def drain_once(self, **kwargs: Any) -> PatreonWorkerRunResult:
        return await self.run_once(**kwargs)

    async def process_once(self, **kwargs: Any) -> PatreonWorkerRunResult:
        return await self.run_once(**kwargs)

    async def sync_once(self, **kwargs: Any) -> PatreonWorkerRunResult:
        return await self.run_once(**kwargs)

    async def run_full_campaign_sweep(self, *, now: datetime | None = None) -> list[PatreonWorkerItemResult]:
        if not self.sync_enabled:
            return [PatreonWorkerItemResult(status="disabled", job_type=patreon_sync.JOB_TYPE_FULL_CAMPAIGN, reason="sync_disabled")]
        campaign_ids = self._campaign_ids()
        if not campaign_ids:
            return [PatreonWorkerItemResult(status="noop", reason="no_configured_campaigns")]

        try:
            return [await self._reconcile(campaign_ids, now=now)]
        except LostClaim:
            raise
        except Exception as exc:
            return [await self._handle_provider_failure(error=exc, job_id=None, job_type=patreon_sync.JOB_TYPE_FULL_CAMPAIGN)]

    async def run_full_campaign_sync(self, *, now: datetime | None = None) -> list[PatreonWorkerItemResult]:
        """Operational hook for an explicit full source-of-truth campaign sync."""

        return await self.run_full_campaign_sweep(now=now)

    async def run_campaign_sync(self, *, campaign_id: str, now: datetime | None = None) -> PatreonWorkerItemResult:
        """Operational hook for one configured campaign; returns only counts."""

        if not self.sync_enabled:
            return PatreonWorkerItemResult(status="disabled", job_type=patreon_sync.JOB_TYPE_FULL_CAMPAIGN, reason="sync_disabled")
        safe_campaign_id = str(campaign_id or "").strip()
        if not safe_campaign_id:
            return PatreonWorkerItemResult(status="noop", job_type=patreon_sync.JOB_TYPE_FULL_CAMPAIGN, reason="missing_campaign")
        try:
            return await self._sync_campaign(campaign_id=safe_campaign_id, now=now)
        except LostClaim:
            raise
        except Exception as exc:
            return await self._handle_provider_failure(error=exc, job_id=None, job_type=patreon_sync.JOB_TYPE_FULL_CAMPAIGN)

    async def process_queued_jobs(self, *, limit: int | None = None) -> list[PatreonWorkerItemResult]:
        if not self.sync_enabled:
            return [PatreonWorkerItemResult(status="disabled", reason="sync_disabled")]
        results = []
        # Claim just in time so the last job in a batch does not lose its lease
        # while earlier jobs are waiting for the provider.
        for _ in range(max(1, int(limit or self._worker_batch_size()))):
            try:
                jobs = await _maybe_await(self.db.claim_patreon_sync_jobs(
                    worker_id=self.worker_id, limit=1, lease_seconds=self._worker_lease_seconds(),
                ))
            except Exception as exc:
                logger.warning("Patreon sync job claim failed: %s", type(exc).__name__)
                results.append(PatreonWorkerItemResult(status="claim_failed", reason="claim_unavailable"))
                break
            if not jobs:
                break
            result = await self._process_claimed_job(_plain_mapping(jobs[0]))
            results.append(result)
            if result.reason in ("provider_rate_limited", "creator_token_invalid"):
                break
        return results

    async def process_manual_resync_queue(self, *, limit: int | None = None) -> list[PatreonWorkerItemResult]:
        """Operational hook for manual/internal resync queue draining."""

        return await self.process_queued_jobs(limit=limit)

    async def run_retention_only(self, *, now: datetime | None = None) -> PatreonWorkerItemResult:
        """Operational hook for bounded retention-only maintenance."""

        return await self.run_retention_purge(now=now)

    async def run_per_member_sync(
        self,
        *,
        member_id: str | None = None,
        member_id_hash: bytes | str | None = None,
        user_id: str | None = None,
        campaign_id: str | None = None,
        now: datetime | None = None,
    ) -> PatreonWorkerItemResult:
        """Operational hook for one member/user resync without exposing raw IDs."""

        row = {
            "job_type": patreon_sync.JOB_TYPE_USER_MEMBER,
            "member_id": member_id,
            "member_id_hash": member_id_hash,
            "user_id": user_id,
            "campaign_id": campaign_id,
        }
        try:
            result = await self._run_member_job(row=row, job_id=None, job_type=patreon_sync.JOB_TYPE_USER_MEMBER, now=now)
        except Exception as exc:
            result = await self._handle_provider_failure(
                error=exc,
                job_id=None,
                job_type=patreon_sync.JOB_TYPE_USER_MEMBER,
            )
        await self._record_heartbeat(mode=_MODE_PER_MEMBER_SYNC, results=[result], now=now)
        return result

    async def run_retention_purge(self, *, now: datetime | None = None) -> PatreonWorkerItemResult:
        """Run bounded Patreon retention cleanup.

        The purge contract is intentionally narrow: proof rows after
        expiry+24h, webhook delivery hashes after 90d, and encrypted raw-payload
        quarantine after at most 30d.  This worker never calls any history-delete
        seam; link, snapshot, entitlement, and unlink history remain indefinite.
        """

        windows = self._retention_windows()
        try:
            summary = await self._run_retention_backend(windows=windows)
            proof_count = _summary_count(summary, "proof")
            webhook_count = _summary_count(summary, "webhook")
            raw_count = _summary_count(summary, "raw")
            await self._record_activity(
                event="patreon_retention_purged",
                outcome=patreon_sync.SYNC_JOB_STATUS_COMPLETED,
                details={
                    "proof_retention_after_expiry_hours": windows["proof_retention_after_expiry_hours"],
                    "webhook_delivery_retention_days": windows["webhook_delivery_retention_days"],
                    "raw_payload_retention_days": windows["raw_payload_retention_days"],
                    "proof_requests_purged": proof_count,
                    "webhook_delivery_hashes_purged": webhook_count,
                    "raw_payloads_purged": raw_count,
                    "history_retention": "indefinite",
                },
            )
            return PatreonWorkerItemResult(
                status=patreon_sync.SYNC_JOB_STATUS_COMPLETED,
                job_type=patreon_sync.JOB_TYPE_RETENTION,
                proof_requests_purged=proof_count,
                webhook_delivery_hashes_purged=webhook_count,
                raw_payloads_purged=raw_count,
                reason="link_snapshot_unlink_history_preserved_indefinitely",
            )
        except Exception as exc:
            reason = _safe_error_text(exc)
            await self._record_activity(
                event="patreon_retention_purged",
                outcome=patreon_sync.SYNC_JOB_STATUS_FAILED,
                details={"reason": reason, "history_retention": "indefinite"},
            )
            return PatreonWorkerItemResult(
                status=patreon_sync.SYNC_JOB_STATUS_FAILED,
                job_type=patreon_sync.JOB_TYPE_RETENTION,
                reason=reason,
            )

    def _retention_windows(self) -> dict[str, int]:
        proof_hours = min(
            constants.MAX_PATREON_PROOF_RETENTION_AFTER_EXPIRY_HOURS,
            max(
                0,
                _int_field(
                    self.config,
                    "proof_retention_after_expiry_hours",
                    default=constants.DEFAULT_PATREON_PROOF_RETENTION_AFTER_EXPIRY_HOURS,
                ),
            ),
        )
        webhook_days = min(
            constants.MAX_PATREON_WEBHOOK_DELIVERY_RETENTION_DAYS,
            max(
                0,
                _int_field(
                    self.config,
                    "webhook_delivery_retention_days",
                    default=constants.DEFAULT_PATREON_WEBHOOK_DELIVERY_RETENTION_DAYS,
                ),
            ),
        )
        raw_days = min(
            constants.MAX_PATREON_RAW_PAYLOAD_RETENTION_DAYS,
            max(
                0,
                _int_field(
                    self.config,
                    "raw_payload_retention_days",
                    default=constants.DEFAULT_PATREON_RAW_PAYLOAD_RETENTION_DAYS,
                ),
            ),
        )
        return {
            "proof_retention_after_expiry_hours": proof_hours,
            "webhook_delivery_retention_days": webhook_days,
            "raw_payload_retention_days": raw_days,
        }

    async def _run_retention_backend(self, *, windows: Mapping[str, int]) -> Mapping[str, Any]:
        method = self.db.run_patreon_retention_purge
        try:
            result = await _maybe_await(
                method(
                    proof_retention_after_expiry_hours=windows["proof_retention_after_expiry_hours"],
                    webhook_delivery_retention_days=windows["webhook_delivery_retention_days"],
                    raw_payload_retention_days=windows["raw_payload_retention_days"],
                )
            )
        except TypeError:
            result = await _maybe_await(method())
        return _plain_mapping(result)

    async def _maybe_quarantine_raw_payload(
        self,
        *,
        source: str,
        payload: Mapping[str, Any],
        capture_reason: str,
    ) -> None:
        """Optionally retain encrypted provider payload bytes for diagnostics.

        The feature is disabled by default.  When enabled, the DB wrapper owns
        encryption and retention-cap enforcement, and this method never logs or
        returns raw payload content.
        """

        if not _bool_field(self.config, "raw_payload_capture_enabled", False):
            return
        method = getattr(self.db, "quarantine_patreon_raw_payload", None)
        if not callable(method):
            return
        try:
            raw_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
            await _maybe_await(
                method(
                    raw_payload=raw_payload,
                    source=source,
                    capture_enabled=True,
                    encryption_key=_text_field(self.config, "provider_token_encryption_key"),
                    encryption_key_id=_text_field(self.config, "provider_token_encryption_key_id"),
                    retention_days=self._retention_windows()["raw_payload_retention_days"],
                    capture_reason=capture_reason,
                    created_by=None,
                    sanitized_metadata={"source": source, "capture_reason": capture_reason},
                )
            )
        except Exception:
            logger.warning("Patreon raw-payload quarantine skipped: %s", "quarantine_unavailable")

    def run_forever(self, *, once: bool = False) -> None:
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)
        # A single event loop must span the worker's whole lifetime: the Patreon
        # client creates its aiohttp ClientSession lazily and then reuses it, and
        # an aiohttp session is bound to the loop it was created in. Driving each
        # pass with its own asyncio.run() would bind the session to a loop that is
        # then closed, breaking every later pass that touches the Patreon API.
        asyncio.run(self._serve(once=once))

    async def _serve(self, *, once: bool = False) -> None:
        try:
            while not self._stopping:
                # One failed pass (DB blip, provider outage) must not end the process:
                # the container entrypoint treats a worker exit as fatal for the API too.
                try:
                    await self.run_once()
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Patreon sync worker pass failed: %s", type(exc).__name__)
                try:
                    await self._run_scheduled_maintenance()
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Patreon sync worker maintenance failed: %s", type(exc).__name__)
                if once:
                    return
                await asyncio.sleep(max(1, self._worker_poll_seconds()))
        finally:
            await self.aclose()

    async def _run_scheduled_maintenance(self) -> None:
        """Retention purge and creator-token refresh on their own cadences."""

        now = time.monotonic()
        if self.token_refresh_enabled and (
            self._next_token_check_monotonic is None or now >= self._next_token_check_monotonic
        ):
            self._next_token_check_monotonic = now + _TOKEN_REFRESH_CHECK_INTERVAL_SECONDS
            if self._creator_token_refresh_due():
                await self.run_once(mode=_MODE_TOKEN_REFRESH)

        if self._next_retention_monotonic is not None and now < self._next_retention_monotonic:
            return
        self._next_retention_monotonic = now + constants.DEFAULT_PATREON_RETENTION_INTERVAL_SECONDS
        result = await self.run_retention_purge()
        await self._record_heartbeat(mode=_MODE_RETENTION_ONLY, results=[result])

    def _creator_token_refresh_due(self) -> bool:
        """Refresh before expiry instead of waiting for a 401 to break sync.

        Without a persisted token state the expiry of the bootstrap token is
        unknown, so the first check refreshes once to establish it.
        """

        reader = getattr(self.db, "get_patreon_provider_token_state", None)
        if not callable(reader):
            return False
        try:
            row = _plain_mapping(reader())
        except Exception:
            return False
        if not row or str(row.get("status") or "") != "active":
            return True
        expires_at = row.get("expires_at")
        if isinstance(expires_at, str):
            try:
                expires_at = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
            except ValueError:
                return True
        if not isinstance(expires_at, datetime):
            return True
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        margin = _int_field(
            self.config,
            "creator_token_refresh_margin_seconds",
            default=constants.DEFAULT_PATREON_CREATOR_TOKEN_REFRESH_MARGIN_SECONDS,
        )
        return (expires_at - _utc_now()).total_seconds() <= margin

    async def run_loop(self) -> None:
        await self._serve(once=False)

    async def aclose(self) -> None:
        """Close the Patreon client's HTTP session if the worker owns it."""

        close = getattr(self._client, "close", None)
        if not callable(close):
            return
        try:
            await _maybe_await(close())
        except Exception:
            pass

    def _worker_batch_size(self) -> int:
        return _int_field(
            self.config,
            "sync_worker_batch_size",
            "worker_batch_size",
            default=constants.DEFAULT_PATREON_SYNC_WORKER_BATCH_SIZE,
        )

    def _worker_lease_seconds(self) -> int:
        return _int_field(
            self.config,
            "sync_job_lease_seconds",
            "worker_lease_seconds",
            default=constants.DEFAULT_PATREON_SYNC_JOB_LEASE_SECONDS,
        )

    def _worker_poll_seconds(self) -> int:
        return _int_field(
            self.config,
            "sync_worker_poll_seconds",
            "worker_poll_seconds",
            default=constants.DEFAULT_PATREON_SYNC_WORKER_POLL_SECONDS,
        )

    def _campaign_ids(self) -> list[str]:
        config_campaigns = _campaign_ids_from_config(self.config)
        if config_campaigns:
            return config_campaigns
        for method_name in ("list_enabled_patreon_campaigns", "list_enabled_campaigns"):
            method = getattr(self.db, method_name, None)
            if not callable(method):
                continue
            try:
                rows = method()
            except Exception:
                continue
            campaigns = []
            for row in rows or []:
                campaign_id = _text_field(row, "campaign_id", "raw_campaign_id", "provider_campaign_id", "id")
                if campaign_id:
                    campaigns.append(campaign_id)
            if campaigns:
                return campaigns
        return []

    def _scheduled_sweep_due(self) -> bool:
        interval = _int_field(
            self.config,
            "sync_interval_seconds",
            default=constants.DEFAULT_PATREON_SYNC_INTERVAL_SECONDS,
        )
        if interval <= 0:
            return False
        now = time.monotonic()
        if self._next_scheduled_sweep_monotonic is None:
            self._next_scheduled_sweep_monotonic = now
        return now >= self._next_scheduled_sweep_monotonic

    def _enqueue_scheduled_sweep(self) -> None:
        interval = max(1, _int_field(self.config, "sync_interval_seconds", default=constants.DEFAULT_PATREON_SYNC_INTERVAL_SECONDS))
        jitter = max(0, _int_field(self.config, "sync_jitter_seconds", default=constants.DEFAULT_PATREON_SYNC_JITTER_SECONDS))
        delay = interval + random.SystemRandom().randint(0, jitter)
        key = progress.scope(self.config) + f":scheduled:{interval}:{jitter}"
        try:
            if not self.redis.get(key):
                # Commit first. Multiple schedulers share the unique active job
                # key, and a crash before setting the clock cannot skip a sweep.
                result = self.db.enqueue_patreon_sync_job(
                    job_id=f"psj-{uuid.uuid4().hex}", job_type="full_campaign", user_id=None,
                    campaign_id=None, member_id_hash=None, priority=1, not_before=None, source="scheduled",
                    dedupe_key_hash=patreon_sync.sync_job_dedupe_hash("full_campaign", "all"),
                    max_attempts=self.config.sync_max_attempts, sanitized_metadata={"reason": "scheduled_sweep"},
                )
                if not result or not result.get("job_id"):
                    raise RuntimeError("Missing scheduled Patreon job")
                self.redis.set(key, "1", nx=True, ex=delay)
            self._next_scheduled_sweep_monotonic = time.monotonic() + max(1, self.redis.ttl(key))
        except Exception as exc:
            logger.warning("Patreon sweep scheduling failed: %s", type(exc).__name__)

    async def _sync_campaign(self, *, campaign_id: str, now: datetime | None = None) -> PatreonWorkerItemResult:
        # An individual campaign alone cannot decide a global entitlement.
        campaigns = self._campaign_ids()
        if campaign_id not in campaigns:
            raise patreon_sync.PatreonSyncError("Unconfigured Patreon campaign")
        return await self._reconcile(campaigns, now=now)

    async def _reconcile(self, campaigns: list[str], *, user_id: str | None = None, now=None) -> PatreonWorkerItemResult:
        started = time.monotonic()
        deadline = started + _int_field(self.config, "api_scan_seconds", default=constants.DEFAULT_PATREON_API_SCAN_SECONDS)
        claim = self._claim.get()
        full = user_id is None
        kind = patreon_sync.JOB_TYPE_FULL_CAMPAIGN if full else patreon_sync.JOB_TYPE_USER_MEMBER
        pages = seen = saved = misses = failures = discarded = 0
        complete = False
        counters = {}
        stage = "resolution_failures"
        try:
            batch = Reconciliation(self.db, self.config, campaigns, user_id=user_id,
                                   expected_account=claim.get("expected_external_account_id"))
            if not full and not batch.accounts:
                return PatreonWorkerItemResult(status="completed", job_type=kind, reason="user_not_linked_noop")
            for campaign in campaigns:
                stage = "incomplete_reads"
                async for page in patreon_sync.iter_campaign_member_pages(
                    self.client, campaign, max_pages=getattr(self.config, "api_max_pages_per_sync", None),
                    deadline=deadline,
                ):
                    pages += 1
                    await self._maybe_quarantine_raw_payload(
                        source=constants.PATREON_SYNC_SOURCE_API_PULL, payload=page,
                        capture_reason="campaign_sync_page",
                    )
                    stage = "resolution_failures"
                    for member in page["data"]:
                        seen += 1
                        batch.observe(member)
                    stage = "incomplete_reads"
            if time.monotonic() > deadline:
                raise patreon_sync.PatreonSyncError("Patreon scan deadline exceeded")

            stage = "publication_failures"
            observed = _utc_now(now)
            # Resolve all present accounts before declaring any account absent.
            # One bad account may not withdraw unrelated users' benefits.
            for account in sorted(batch.accounts.values(), key=lambda item: not item.observations):
                if failures and (not account.observations or account.absent):
                    continue
                try:
                    result = await asyncio.to_thread(
                        batch.publish, account, claim=claim, worker_id=self.worker_id, now=observed,
                    )
                except LostClaim:
                    raise
                except Exception as exc:
                    logger.warning("Patreon membership publication failed: %s", type(exc).__name__)
                    failures += 1
                    continue
                if result is None:
                    continue
                if isinstance(result, bool):
                    if not result:
                        discarded += 1
                    else:
                        saved += 1
                        await self._record_activity(event="patreon_entitlement_changed", outcome="absence_confirmed",
                                                    details={"reason": patreon_sync.ABSENT_MEMBER_REASON})
                    continue
                if result.persistence_status == "lost_claim":
                    raise LostClaim()
                if not result.persisted:
                    discarded += 1
                    if result.persistence_status == "newer_observation":
                        # A concurrent observation won. The queue deduplicates
                        # this against a webhook and a running targeted job.
                        patreon_sync.enqueue_member_resync(
                            user_id=account.owner, expected_external_account_id=account.key,
                            config=self.config, source="scheduled" if full else "manual",
                            db_module=self.db, sanitized_metadata={"reason": "newer_observation"},
                        )
                    continue
                saved += 1
                if result.tier_map_miss:
                    misses += 1
                    await self._record_activity(
                        event="patreon_tier_map_miss", outcome="failed_safe",
                        details=patreon_sync.tier_map_miss_metadata(result),
                    )

            if failures:
                counters["publication_failures"] = failures
            complete = not failures and not discarded
            await self._record_activity(
                event="patreon_sync_completed", outcome="completed" if complete else "partial",
                details={"pages_fetched": pages, "members_seen": seen, "members_persisted": saved,
                         "tier_map_misses": misses, "member_failures": failures, "discarded": discarded},
            )
            return PatreonWorkerItemResult(
                status="retry" if failures else "completed", job_type=kind,
                members_seen=seen, members_persisted=saved, pages_fetched=pages, tier_map_misses=misses,
                reason="member_failures_skipped" if failures else ("late_observation" if discarded else None),
            )
        except LostClaim:
            raise
        except Exception:
            counters[stage] = 1
            raise
        finally:
            counters["late_discards"] = discarded
            # A leased full scan only becomes a success after the final CAS
            # commits. A single-user attempt cannot replace full-scan timing.
            if not (claim and full and complete):
                progress.record(self.redis, self.config, completed=full and complete, pages=pages, members=seen,
                                duration_ms=int((time.monotonic()-started)*1000), counters=counters, full=full)

    async def _process_claimed_job(self, row: Mapping[str, Any]) -> PatreonWorkerItemResult:
        token = self._claim.set(row)
        try:
            if not _job_id(row) or not row.get("claim_version"):
                raise LostClaim()
            self._renew_claim(row)
            work = asyncio.create_task(self._execute_claim(row))
            try:
                while True:
                    done, _ = await asyncio.wait({work}, timeout=self._worker_lease_seconds() / 3)
                    if done:
                        return await work
                    self._renew_claim(row)
            finally:
                if not work.done():
                    work.cancel()
                    await asyncio.gather(work, return_exceptions=True)
        except LostClaim:
            progress.record(self.redis, self.config, counters={"lost_claims": 1}, full=False)
            return PatreonWorkerItemResult(status="discarded", job_id=_job_id(row), job_type=_job_type(row),
                                           reason="lost_claim")
        finally:
            self._claim.reset(token)

    def _renew_claim(self, row: Mapping[str, Any]) -> None:
        try:
            held = self.db.renew_patreon_sync_job(
                job_id=_job_id(row), worker_id=self.worker_id, claim_version=row["claim_version"],
                lease_seconds=self._worker_lease_seconds(),
            )
        except Exception:
            raise LostClaim() from None
        if not held:
            raise LostClaim()

    async def _execute_claim(self, row: Mapping[str, Any]) -> PatreonWorkerItemResult:
        job_id = _job_id(row)
        job_type = _job_type(row)
        try:
            if (job_type in {patreon_sync.JOB_TYPE_CAMPAIGN_MEMBER, patreon_sync.JOB_TYPE_USER_MEMBER,
                             patreon_sync.JOB_TYPE_WEBHOOK_RESYNC}
                    and not row.get("expected_external_account_id")):
                # Pre-upgrade work has no verifiable owner. Never infer one from a subsequent relink.
                await self._complete_job(
                    job_id=job_id, status=patreon_sync.SYNC_JOB_STATUS_CANCELLED, last_error="missing_link_identity",
                )
                return PatreonWorkerItemResult(
                    status=patreon_sync.SYNC_JOB_STATUS_CANCELLED, job_type=job_type,
                    job_id=job_id, reason="missing_link_identity",
                )
            if job_type == patreon_sync.JOB_TYPE_FULL_CAMPAIGN:
                # Every link has one global winner. A campaign-scoped request
                # still needs all configured campaigns before it can publish.
                started = time.monotonic()
                result = await self._reconcile(self._campaign_ids())
                if result.status == "retry":
                    raise patreon_sync.PatreonSyncError("Incomplete Patreon publication")
                await self._complete_job(job_id=job_id, status=result.status, last_error=result.reason)
                if result.status == "completed" and not result.reason:
                    progress.record(self.redis, self.config, completed=True, pages=result.pages_fetched,
                                    members=result.members_seen, duration_ms=int((time.monotonic()-started)*1000))
                return replace(result, job_id=job_id)
            if job_type == patreon_sync.JOB_TYPE_TOKEN_REFRESH:
                return await self._run_token_refresh_job(job_id=job_id)
            if job_type == patreon_sync.JOB_TYPE_RETENTION:
                result = await self.run_retention_purge()
                await self._complete_job(job_id=job_id, status=result.status, last_error=result.reason)
                return PatreonWorkerItemResult(
                    status=result.status,
                    job_id=job_id,
                    job_type=job_type,
                    proof_requests_purged=result.proof_requests_purged,
                    webhook_delivery_hashes_purged=result.webhook_delivery_hashes_purged,
                    raw_payloads_purged=result.raw_payloads_purged,
                    reason=result.reason,
                )
            if job_type in {patreon_sync.JOB_TYPE_CAMPAIGN_MEMBER, patreon_sync.JOB_TYPE_USER_MEMBER, patreon_sync.JOB_TYPE_WEBHOOK_RESYNC}:
                return await self._run_member_job(row=row, job_id=job_id, job_type=job_type)
            await self._complete_job(job_id=job_id, status=patreon_sync.SYNC_JOB_STATUS_COMPLETED, last_error="unsupported_job_noop")
            return PatreonWorkerItemResult(status="noop", job_id=job_id, job_type=job_type, reason="unsupported_job_noop")
        except LostClaim:
            raise
        except Exception as exc:
            return await self._handle_provider_failure(error=exc, job_id=job_id, job_type=job_type, attempts=_int_field(row, "attempts", default=0), max_attempts=_int_field(row, "max_attempts", default=constants.DEFAULT_PATREON_SYNC_MAX_ATTEMPTS))

    async def _run_member_job(
        self, *, row: Mapping[str, Any], job_id: str | None, job_type: str, now: datetime | None = None,
    ) -> PatreonWorkerItemResult:
        if not self.sync_enabled:
            return PatreonWorkerItemResult(status="disabled", job_id=job_id, job_type=job_type, reason="sync_disabled")
        user_id = _text_field(row, "user_id")
        if user_id is None:
            # Legacy one-shot member selectors resolve the local owner first.
            # A point read alone must never replace another campaign's winner.
            raw_member = _text_field(row, "member_id", "raw_member_id", "provider_member_id")
            digest = _bytes_or_hex_field(row.get("member_id_hash"))
            if raw_member:
                digest = hash_patreon_identifier(raw_id=raw_member, kind="member", pepper=self.config.id_hmac_secret)
            if digest:
                owners = self.db.list_active_patreon_memberships(member_id_hash=digest)
                if len(owners) == 1:
                    user_id = owners[0]["user_id"]
        if not user_id:
            await self._complete_job(job_id=job_id, status="cancelled", last_error="member_not_linked")
            return PatreonWorkerItemResult(status="cancelled", job_id=job_id, job_type=job_type, reason="member_not_linked")
        result = await self._scan_for_user_id(user_id=user_id, now=now)
        if result.status == "retry":
            raise patreon_sync.PatreonSyncError("Incomplete Patreon publication")
        await self._complete_job(job_id=job_id, status=result.status, last_error=result.reason)
        return replace(result, job_id=job_id, job_type=job_type)

    async def _scan_for_user_id(self, *, user_id: str, campaign_id: str | None = None, now=None):
        if not user_id or not user_id.strip():
            raise patreon_sync.PatreonSyncError("Missing Patreon account owner")
        return await self._reconcile(self._campaign_ids(), user_id=user_id, now=now)

    async def _run_token_refresh_job(self, *, job_id: str | None) -> PatreonWorkerItemResult:
        if not self.token_refresh_enabled:
            await self._complete_job(job_id=job_id, status=patreon_sync.SYNC_JOB_STATUS_COMPLETED, last_error="token_refresh_disabled_noop")
            return PatreonWorkerItemResult(status="disabled", job_id=job_id, job_type=patreon_sync.JOB_TYPE_TOKEN_REFRESH, reason="token_refresh_disabled")
        refresher = getattr(self.client, "refresh_creator_token", None)
        if not callable(refresher):
            await self._complete_job(job_id=job_id, status=patreon_sync.SYNC_JOB_STATUS_RETRY, retry_after_seconds=60, last_error="token_refresh_unavailable")
            return PatreonWorkerItemResult(status=patreon_sync.SYNC_JOB_STATUS_RETRY, job_id=job_id, job_type=patreon_sync.JOB_TYPE_TOKEN_REFRESH, retry_after_seconds=60, reason="token_refresh_unavailable")
        refresh_result = await _maybe_await(refresher(db_module=self.db))
        if str(getattr(refresh_result, "status", "refreshed")) == "refreshed":
            await self._record_activity(
                event="patreon_token_refreshed",
                outcome=patreon_sync.SYNC_JOB_STATUS_COMPLETED,
                details={
                    "reason": "creator_token_refreshed",
                    "token_state_status": getattr(refresh_result, "token_state_status", None),
                },
            )
        await self._complete_job(job_id=job_id, status=patreon_sync.SYNC_JOB_STATUS_COMPLETED)
        return PatreonWorkerItemResult(status=patreon_sync.SYNC_JOB_STATUS_COMPLETED, job_id=job_id, job_type=patreon_sync.JOB_TYPE_TOKEN_REFRESH)

    async def _handle_provider_failure(
        self,
        *,
        error: BaseException,
        job_id: str | None,
        job_type: str | None,
        attempts: int = 0,
        max_attempts: int | None = None,
    ) -> PatreonWorkerItemResult:
        decision = patreon_sync.decide_retry_backoff(
            error=error,
            attempts=attempts,
            max_attempts=max_attempts,
            config=self.config,
        )
        degraded_reason = decision.reason or patreon_sync.provider_failure_reason(error)
        # Existing entitlements are left untouched: readers label them `stale` once
        # `stale_after` passes, and the retry lives in the job ledger and the
        # `patreon_sync_failed` activity below.
        token_invalid = _is_token_invalid_error(error)
        token_refresh_failed = False
        if token_invalid:
            await self._record_creator_token_degraded(error=error)
            await self._record_activity(
                event="patreon_token_revoked",
                outcome="degraded",
                details={"reason": degraded_reason, "auto_refresh_enabled": self.token_refresh_enabled},
            )
            if self.token_refresh_enabled and job_type != patreon_sync.JOB_TYPE_TOKEN_REFRESH:
                try:
                    await self._run_token_refresh_job(job_id=None)
                except Exception:
                    token_refresh_failed = True
        await self._complete_job(
            job_id=job_id,
            status=decision.status,
            retry_after_seconds=decision.retry_after_seconds,
            last_error=decision.reason,
        )
        await self._record_activity(
            event="patreon_sync_failed",
            outcome=decision.status,
            details={
                "reason": degraded_reason,
                "retry_after_seconds": decision.retry_after_seconds,
                "preserve_last_known_snapshot": True,
                "fail_closed_new_paid_grants": True,
                "creator_token_refresh_failed": token_refresh_failed,
            },
        )
        return PatreonWorkerItemResult(
            status=decision.status,
            job_id=job_id,
            job_type=job_type,
            retry_after_seconds=decision.retry_after_seconds,
            reason=degraded_reason,
        )

    async def _complete_job(
        self,
        *,
        job_id: str | None,
        status: str,
        retry_after_seconds: int | None = None,
        last_error: str | None = None,
    ) -> None:
        if not job_id:
            return
        method = getattr(self.db, "complete_patreon_sync_job", None)
        if not callable(method):
            return
        kwargs = {
            "worker_id": self.worker_id,
            "claim_version": self._claim.get().get("claim_version"),
            "job_id": job_id,
            "status": status,
            "retry_after_seconds": retry_after_seconds,
            "last_error_redacted": _safe_error_text(last_error) if last_error else None,
        }
        outcome = await _maybe_await(method(**kwargs))
        if not outcome or outcome.get("job_status") == "discarded":
            raise LostClaim()

    async def _record_activity(self, *, event: str, outcome: str, details: Mapping[str, Any] | None = None) -> None:
        safe_details = patreon_sync._safe_metadata(details or {}) if hasattr(patreon_sync, "_safe_metadata") else dict(details or {})
        for method_name in ("record_patreon_activity", "record_activity"):
            method = getattr(self.db, method_name, None)
            if not callable(method):
                continue
            try:
                await _maybe_await(method(event=event, outcome=outcome, details=safe_details))
                return
            except TypeError:
                try:
                    await _maybe_await(method(activity_type=event, outcome=outcome, details=safe_details))
                    return
                except Exception:
                    return
            except Exception:
                return

    async def _record_creator_token_degraded(self, *, error: BaseException) -> None:
        method = getattr(self.db, "record_patreon_creator_token_degraded", None)
        if not callable(method):
            return
        try:
            await _maybe_await(
                method(
                    auto_refresh_enabled=self.token_refresh_enabled,
                    encryption_key_id=_text_field(self.config, "provider_token_encryption_key_id"),
                    status="revoked" if _is_token_invalid_error(error) else "refresh_failed",
                    last_error_redacted=_safe_error_text(error),
                )
            )
        except Exception:
            pass

    async def _record_heartbeat(
        self,
        *,
        mode: str,
        results: Sequence[PatreonWorkerItemResult],
        now: datetime | None = None,
    ) -> None:
        counters = {
            "processed": len(results),
            "members_seen": sum(item.members_seen for item in results),
            "members_persisted": sum(item.members_persisted for item in results),
            "pages_fetched": sum(item.pages_fetched for item in results),
            "tier_map_misses": sum(item.tier_map_misses for item in results),
            "retry": sum(1 for item in results if item.status == patreon_sync.SYNC_JOB_STATUS_RETRY),
            "failed": sum(1 for item in results if item.status == patreon_sync.SYNC_JOB_STATUS_FAILED),
            "proof_requests_purged": sum(item.proof_requests_purged for item in results),
            "webhook_delivery_hashes_purged": sum(item.webhook_delivery_hashes_purged for item in results),
            "raw_payloads_purged": sum(item.raw_payloads_purged for item in results),
        }
        # The Redis heartbeat is what `worker.status` in Patreon health reads.
        SystemMetrics.record_patreon_worker_heartbeat(
            self.worker_id,
            mode=mode,
            counters=counters,
            results=[
                {
                    "status": item.status,
                    "job_type": item.job_type,
                    "members_seen": item.members_seen,
                    "members_persisted": item.members_persisted,
                    "pages_fetched": item.pages_fetched,
                    "tier_map_misses": item.tier_map_misses,
                    "proof_requests_purged": item.proof_requests_purged,
                    "webhook_delivery_hashes_purged": item.webhook_delivery_hashes_purged,
                    "raw_payloads_purged": item.raw_payloads_purged,
                    "retry_after_seconds": item.retry_after_seconds,
                    "reason": item.reason,
                }
                for item in results
            ],
            ttl_seconds=max(60, self._worker_poll_seconds() * 10),
        )
        logger.info("Patreon sync worker heartbeat: worker=%s mode=%s counters=%s", self.worker_id, mode, counters)


PatreonWorker = PatreonSyncWorker


def _idle_until_stopped() -> None:
    stopping = False

    def _stop(*_args: Any) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    while not stopping:
        time.sleep(5)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the Patreon entitlement sync worker")
    parser.add_argument("--once", action="store_true", help="process one worker pass and exit")
    parser.add_argument("--mode", choices=sorted(_SUPPORTED_ONE_SHOT_MODES | {_MODE_RETENTION_ONLY}), default=_MODE_QUEUED)
    parser.add_argument("--worker-id", default=None, help="stable worker identifier")
    parser.add_argument("--member-id", default=None, help="server-only Patreon member id for one-shot per-member sync")
    parser.add_argument("--member-id-hash", default=None, help="server-only hex member hash for one-shot per-member sync")
    parser.add_argument("--user-id", default=None, help="local user id for manual resync scan")
    parser.add_argument("--campaign-id", default=None, help="server-only configured campaign id for scoped sync")
    parser.add_argument("--limit", type=int, default=None, help="maximum queued jobs to process in one pass")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO)
    try:
        worker = PatreonSyncWorker(worker_id=args.worker_id)
    except PatreonConfigError:
        # Exiting would stop the API too (the container entrypoint waits on any
        # child); stay idle and visible in logs until restarted with valid config.
        logger.error("Patreon configuration is invalid; the Patreon sync worker is idle until restarted")
        if args.once:
            return 1
        _idle_until_stopped()
        return 0
    if args.once:

        async def _run_once_scoped() -> None:
            try:
                await worker.run_once(
                    mode=args.mode,
                    limit=args.limit,
                    member_id=args.member_id,
                    member_id_hash=args.member_id_hash,
                    user_id=args.user_id,
                    campaign_id=args.campaign_id,
                )
            finally:
                await worker.aclose()

        asyncio.run(_run_once_scoped())
    else:
        worker.run_forever(once=False)
    return 0


if __name__ == "__main__":  # pragma: no cover - command entry point.
    raise SystemExit(main())
