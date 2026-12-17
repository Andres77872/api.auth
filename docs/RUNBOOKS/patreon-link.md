# Patreon Link Runbook

Operational runbook for Patreon account linking, creator-token access, webhooks, tier-map seeding, source-of-truth resync, session and optional S2S entitlement reads, retention, incident response, rollout, and non-destructive rollback.

Use the deployment order and non-destructive rollback below. Keep proof, account, webhook and observation evidence through the change.

## Scope and Safety Rules

- Patreon is **entitlement/link only**. It is not a local login provider, must not issue local sessions, and must not mutate JWTs, refresh-token state, cookies, API keys, or `/auth/validate`.
- `api.auth` owns Patreon link authority, proof lifecycle, webhook verification, source-of-truth resync, normalized snapshots, entitlement classification, retention, and redacted audit/activity evidence.
- Applications validate the session and expected project, then read `GET /auth/patreon/link/status` with the same bearer. The optional S2S credential is global and belongs only on trusted backends.
- The feature is disabled by default. Enable only the narrow switch required for the current rollout step.
- Never paste real Patreon IDs, real campaign/tier IDs, real member emails, real tokens, raw secrets, raw webhook payloads, signatures, HMAC hashes, hash prefixes, fingerprints, or audit rows into this runbook, tickets, logs, docs, or chat.

## Kill Switches

Primary switches:

- `PATREON_LINKING_ENABLED=false` — disables proof requests and confirmations. Status and unlink remain available.
- `PATREON_WEBHOOKS_ENABLED=false` — disables webhook processing behavior.
- `PATREON_SYNC_ENABLED=false` — disables scheduled/source-of-truth provider sync work.
- `PATREON_S2S_ENTITLEMENT_ENABLED=false` — disables companion S2S entitlement reads.

Secondary switches:

- `PATREON_CREATOR_TOKEN_REFRESH_ENABLED=false` — disables automatic creator-token refresh/persistence.
- `PATREON_RAW_PAYLOAD_CAPTURE_ENABLED=false` — keeps raw payload quarantine disabled; this should be the normal state.
- Ingress controls can block `/webhooks/patreon` during incidents.
- Drain the worker through the deployment manager. The combined entrypoint waits on any child, so killing the worker can stop the API too.
- Suspend internal reads in trusted consumers if the service needs isolation.

Do not use destructive schema rollback after live Patreon data exists.

## Check an existing database before scheduling DDL

Confirm the intended MySQL host, port and database independently of the API
origin. Exported variables take precedence over values in the env file.
Use an operator account that can inspect stored routine bodies. A restricted
application account can execute a routine without seeing its definition.

```bash
python scripts/migrations/patreon_link_upgrade.py --env-file .env --verify &&
python scripts/migrations/patreon_repair.py --env-file .env --dry-run
```

If verification passes, the definitions match the intended release and the
repair preview is clean, skip both apply steps. The upgrade dry run describes
the replacement plan even on an up-to-date database. A failed verification
requires investigating the target, permissions and differences before making
changes. Follow the recovery guidance below for interrupted upgrades.

## Existing installations with the original Patreon schema

Coordinate a maintenance window for the API and all workers. This upgrade
replaces procedure signatures. Stop old writers, including generic external
account mutations, webhooks and administrative retries. Disabling new links
alone does not stop those paths. Save the prior definitions and confirm a
recovery plan before applying DDL.

Use the schema operator's existing connection settings. An account that can
run the API may lack permission to replace routines owned by another definer.
Review the preflight output and resolve ownership with the operator before
applying. Do not elevate the normal application user.

```bash
python scripts/migrations/patreon_link_upgrade.py --env-file .env --dry-run
```

Only proceed for an installation that needs the upgrade, after draining
writers and verifying a recoverable backup.

```bash
python scripts/migrations/patreon_link_upgrade.py --env-file .env --apply --backup-dir ".migration-backups/patreon-$(date -u +%Y%m%dT%H%M%SZ)"
python scripts/migrations/patreon_link_upgrade.py --env-file .env --verify
python scripts/migrations/patreon_repair.py --env-file .env --dry-run
```

The operator creates a new private directory with DDL and a SHA-256 manifest.
Keep a separate recoverable database backup. The targeted upgrade requires the
OAuth namespace and catalog. It adds `observation_version`,
`expected_external_account_id` and `claim_version`, installs the effective
view and 18 procedures including five shared guards, and removes incompatible
signatures. It checks a named maintenance lock and rejects active reservations.
MySQL can commit partway through DDL. After an interruption, keep all writers
drained and replay the compatible upgrade with a fresh backup directory.
A general billing or schema refresh is unnecessary.

Review `before` and `actions` in the read-only report. A missing projection
can be rebuilt as pending only for an existing linked account. Obsolete jobs,
orphan levels, detached memberships and proofs predating closure can be
retired. A spent retry budget stays spent. Investigate quarantined owners
separately. Once the proposed changes are understood, run the bounded
repair and check that the second preview has no actions.

```bash
python scripts/migrations/patreon_repair.py --env-file .env --apply
python scripts/migrations/patreon_repair.py --env-file .env --dry-run
python scripts/migrations/patreon_link_upgrade.py --env-file .env --verify
```

Check the effective view using the normal application connection. Confirm
terminal links expose no tier or dates. Handle `past_freshness` by fetching
new evidence. Never extend timestamps as a repair. Reapply a **compatible**
set of routines and its matching code during rollback. The DDL backup is for
inspection and recovery rehearsal, not permission to restore obsolete writers
over newer links, closures or token rotations.

## Prerequisites

- Additive Patreon schema, stored procedures, triggers, activity catalog, email outbox purpose, runtime routes, worker, and health metrics are deployed.
- Secret management exists for creator token material, webhook secret, S2S bearer token, HMAC peppers, proof-token pepper, and optional token encryption key.
- Redis is available for rate limits, proof/replay guards, sync locks, and worker heartbeat.
- The transactional auth email worker is available for `patreon_link_proof` delivery.
- Authenticated operators can inspect `/system/health` without exposing secrets.
- No production domains, real Patreon IDs, or real tokens are stored in docs or smoke examples.

## Server-Only Configuration

Keep values in secret/config management, not source control.

Feature flags:

```text
PATREON_LINKING_ENABLED=false
PATREON_WEBHOOKS_ENABLED=false
PATREON_SYNC_ENABLED=false
PATREON_S2S_ENTITLEMENT_ENABLED=false
PATREON_CREATOR_TOKEN_REFRESH_ENABLED=false
PATREON_RAW_PAYLOAD_CAPTURE_ENABLED=false
```

Server-only credential/config keys:

```text
PATREON_CREATOR_ACCESS_TOKEN
PATREON_CREATOR_REFRESH_TOKEN
PATREON_CLIENT_ID
PATREON_CLIENT_SECRET
PATREON_WEBHOOK_SECRET
PATREON_WEBHOOK_ID
PATREON_S2S_BEARER_TOKEN
PATREON_PROVIDER_SUB_PEPPER
PATREON_EMAIL_HASH_PEPPER
PATREON_PROOF_TOKEN_PEPPER
PATREON_ID_HMAC_SECRET
PATREON_WEBHOOK_DELIVERY_HASH_PEPPER
PATREON_PROVIDER_TOKEN_ENCRYPTION_KEY
PATREON_PROVIDER_TOKEN_ENCRYPTION_KEY_ID
```

`PATREON_WEBHOOK_ID` is optional inventory. Health reports only whether
it is present. The receiver verifies signatures using `PATREON_WEBHOOK_SECRET`.
Confirm the actual target and events in the creator account.

Tier-map keys:

```text
PATREON_CAMPAIGN_TIER_MAP
PATREON_TIER_MAP_JSON
PATREON_TIER_MAP_FILE
PATREON_CAMPAIGN_IDS
```

Use `PATREON_CAMPAIGN_TIER_MAP`, `PATREON_TIER_MAP_JSON`, or `PATREON_TIER_MAP_FILE` as the production source of truth for raw campaign/tier IDs and normalized plan/tier codes. `PATREON_CAMPAIGN_IDS` adds campaigns to discovery and sweeps; it does not replace the tier map and does not make entitlement projection ready by itself.

Retention defaults:

```text
PATREON_PROOF_RETENTION_AFTER_EXPIRY_HOURS=24
PATREON_WEBHOOK_DELIVERY_RETENTION_DAYS=90
PATREON_RAW_PAYLOAD_RETENTION_DAYS=30
```

Link, snapshot, entitlement history, unlink history, and audit/activity evidence are retained indefinitely in privacy-minimized form.

## Setup Baseline

1. Deploy code and additive schema with all Patreon feature flags disabled.
2. Confirm existing local auth, Google OAuth, sessions, refresh, and `/auth/validate` remain unaffected.
3. Configure server-only secrets by key name. Do not print values.
4. Configure tier maps using secret/config management or `PATREON_TIER_MAP_FILE`.
5. Using a valid access session, confirm `/system/health` reports Patreon as `disabled` or `not_ready`, not as an unrelated local-auth failure.
6. Seed/validate tier maps before enabling entitlement projection.
7. Enable only one behavior at a time during rollout. Use the deployment order below; do not skip directly from disabled config to public linking, webhook processing, or scheduled sync.

## Creator Token Storage and Rotation

Patreon does not provide a separate machine/service-account model. The creator registers a client in the Patreon developer portal and receives creator-owned token material for that creator account/campaign.

Storage rules:

- Store creator access/refresh token material only in server-side secret management or the optional encrypted global provider-token state.
- Never store creator tokens in `user_external_accounts`, user rows, membership rows, audit rows, activity details, browser-visible responses, or S2S DTOs.
- Never store per-user Patreon access or refresh tokens. This integration is creator-owned, not member OAuth.
- Keep the encryption key and its version available after a restart. Once a
  rotated pair exists, the process must be able to decrypt both values. A
  storage failure, incomplete pair, swapped token types or mismatched key
  version blocks provider calls. Repair access to the latest encrypted state
  before retrying. A previous environment file may contain spent credentials.

Rotation/refresh checklist:

1. Prepare new creator token material in secret management.
2. If automatic refresh is enabled, verify `PATREON_CREATOR_REFRESH_TOKEN`, `PATREON_CLIENT_ID`, `PATREON_CLIENT_SECRET`, `PATREON_PROVIDER_TOKEN_ENCRYPTION_KEY`, and `PATREON_PROVIDER_TOKEN_ENCRYPTION_KEY_ID` are present by key name only.
3. Coordinate the deployment of matching key versions and encrypted state
   across replicas. Changing the environment alone cannot replace a stored
   pair. Stop rotations during any authorized re-encryption or rebootstrap.
4. Check `components.patreon.creator_token.status`, `configured`, `degraded`, `expires_at`, `refreshed_at`, and `rotated_at`.
5. Run a controlled resync after token health is healthy.
6. Revoke old token material only after validation passes.

If token refresh fails, preserve last known snapshots as stale/degraded. Do not downgrade users solely because creator-token health is degraded.

## Webhook Registration

Register only the api.auth webhook receiver:

```text
POST /webhooks/patreon
```

Required posture:

- Store `PATREON_WEBHOOK_SECRET` in secret management.
- Subscribe only to allowed member/pledge events needed for entitlement: `members:create`, `members:update`, `members:delete`, `members:pledge:create`, `members:pledge:update`, `members:pledge:delete`.
- Verify `X-Patreon-Signature` with HMAC-MD5 over exact raw request bytes before JSON parsing.
- Reject invalid signatures before any mutation.
- Keep raw body excluded from unsafe audit capture.
- Start the worker before accepting notifications. A successful receipt confirms a durable decision. Only the subsequent read can grant a changed tier.

Validation:

1. Send only sanitized signed fixtures or a controlled live smoke when explicitly approved.
2. Confirm valid signed webhook returns safe success and creates `patreon_webhook_received` / `act-cat-080` evidence.
3. Confirm invalid signature returns rejection and creates `patreon_webhook_rejected` / `act-cat-081` evidence without raw signature/payload leakage.
4. Confirm duplicate delivery is idempotent and creates `patreon_webhook_replay_ignored` / `act-cat-082` where applicable.

Auto-pause recovery:

1. Fix receiver health first.
2. Validate signature handling with exact raw bytes.
3. Unpause/redeliver from Patreon only after api.auth can accept valid webhooks.
4. Run source-of-truth resync after recovery.

## Tier-Map Seeding

Patreon tier mapping is campaign-scoped and supports multiple campaigns from day one. Raw campaign/tier IDs are server-only inputs. Browser-visible and S2S responses receive only normalized plan/tier codes.

The server-only tier-map configuration is the classification authority. The runtime mirrors it into `patreon_campaigns` / `patreon_tier_map` automatically (sync worker every pass, link requests, and the admin tier-map view), so editing the configuration and restarting is enough; removed entries are deactivated, never deleted. The seeder remains available to pre-seed or validate a configuration without starting the service.

Use the seeder in dry-run mode first:

```bash
PATREON_ID_HMAC_SECRET="<secret-managed-value>" \
  ./.venv/bin/python scripts/migrations/patreon_tier_map_seed.py \
  --config-json '<server-only-json>'
```

Operational rules:

- Do not paste real IDs into this runbook or tickets.
- `PATREON_ID_HMAC_SECRET` is required for stable campaign/member/tier HMACs.
- Validate ambiguity before enabling entitlement projection.
- Unknown active tiers must fail safe and produce `patreon_tier_map_miss` / `act-cat-087`.
- Do not expose raw Patreon campaign or tier IDs to a project or browser.

Fixture names such as `magic_worlds_plus`, `artisan`, `pro`, `campaign-mw-alpha`, and `tier-mw-alpha-artisan` are synthetic fixtures, not production values.

## Health Checks

Use the existing system health endpoint:

Any valid access session is sufficient; this endpoint is not admin-only.

```bash
curl -X GET "${BASE_URL}/system/health" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  -H "User-Agent: ops/1.0"
```

Inspect the Patreon component only for non-secret posture:

- `readiness` — feature flags, configured campaign/tier-map count, retention settings, missing config key names.
- `creator_token` — `configured` (static env token), the refreshed token state (`active`, `refresh_failed`, `revoked`, `expired`) when auto-refresh is on, or `not_ready` when linking/sync need a token that is missing. A revoked/failed token degrades the overall status.
- `webhooks` — signature failure counts, failed deliveries, paused/degraded signal.
- `snapshots` — linked/active counts and stale counts/age (linked rows only).
- `tier_map` — configured entries, 24h miss count, and `healthy`/`degraded`/`not_ready`.
- `proof_delivery` — aggregate proof email delivery status.
- `s2s` — enablement, ready status, S2S rate counters.
- `worker` — sync worker heartbeat and latest safe counters. Check process activity independently of coverage.
- `reconciliation` — last complete sweep and last attempt, pages, members, duration, campaign count and UTC daily errors. Investigate a missing success or an age greater than the configured interval plus jitter and sweep duration.
- `snapshots.divergent_count` — stored levels contradicted by the effective reading. Inspect `linked_without_projection_count` separately and use the dry-run report.
- `sync_queue.oldest_ready_age_seconds` — time since eligible work became due. Investigate delays beyond one lease, expired leases and exhausted jobs. Delayed retries are excluded.
- `sync_queue` — pending/running/retry jobs and failed jobs in the last 24 hours, plus retention status.
- `database_clock` — the DB session's offset from UTC. Patreon SQL compares `NOW()` with UTC times written by the application, so any offset skews proof expiry, staleness and every time window; a non-zero offset adds `db_session_timezone_not_utc` to `readiness.degraded`. Run MySQL (or the connection) in UTC.

Disabled Patreon should not degrade unrelated local authentication health. Enabled but not-ready/degraded Patreon should be visible as a separate component.

A completed sweep covers one creator, the configured campaigns and their
tier map. A changed mapping needs fresh coverage. Redis expiry or loss of
this signal calls for a verified new scan. Keep shared budget and rotation
locks intact through worker restarts.

## Resync Operations

A webhook requests reconciliation against the current provider state. A queued request requires a working sync process.

Manual S2S resync enqueue:

```text
POST /internal/users/{user_hash}/entitlements/patreon/resync
Authorization: Bearer <server-side-s2s-token>
```

ROOT admin dashboard (cookie/session, `is_root_user` gated) management surface:

```text
GET  /admin/patreon/status                      # operational health (existing)
GET  /admin/patreon/entitlements?limit&offset&status&plan_code&link_status&search
GET  /admin/patreon/entitlements/{user_hash}
GET  /admin/patreon/entitlements/{user_hash}/history?limit
GET  /admin/patreon/tier-map?limit&offset&active
GET  /admin/patreon/sync-jobs?limit&offset&status
GET  /admin/patreon/webhooks?limit&offset&status
POST /admin/patreon/resync                       # body {scope:'user'|'all', user_hash?, reason}
```

These power the magic-auth-dashboard Patreon management tabs (Overview, Entitlements,
Tier Map, Sync & Webhooks). They are sanitized read surfaces plus an admin-triggered
resync; `scope='user'` enqueues a per-user member resync (or answers `not_linked`
when the user has no linked membership), `scope='all'` enqueues a single
full-campaign job that the worker drains as a full sweep. A request identical to an
already-queued job is merged into it and reports that job's id.

> IMPORTANT: A dashboard/S2S resync only **enqueues** a job. Jobs are processed only
> while `src/workers/patreon_sync_worker.py` is running as a separate process (it is not
> wired into the API). If the worker is stopped, queued resyncs accumulate and entitlements
> will not advance. Watch the worker heartbeat on the dashboard Overview tab
> (`GET /admin/patreon/status` → `worker`) and keep the worker running in any environment
> where sync is enabled.

Worker one-shot modes:

```bash
./.venv/bin/python -m src.workers.patreon_sync_worker --once --mode queued
./.venv/bin/python -m src.workers.patreon_sync_worker --once --mode full_campaign_sweep
./.venv/bin/python -m src.workers.patreon_sync_worker --once --mode manual_resync_queue --limit 25
./.venv/bin/python -m src.workers.patreon_sync_worker --once --mode per_member_sync --member-id-hash "<server-only-hex-hash>"
./.venv/bin/python -m src.workers.patreon_sync_worker --once --mode retention_only
```

Rules:

- Respect provider rate limits and local retry `not_before` metadata.
- Preserve last known paid snapshots as stale/degraded on provider outage, timeout, token failure, or 429.
- Fail closed for new paid grants when source-of-truth data cannot be confirmed.
- Do not log raw member IDs, campaign IDs, tier IDs, emails, tokens, payloads, hashes, hash prefixes, or fingerprints.

## Incident Response

### Creator token expired, revoked, or refresh failed

1. Disable new linking/sync if new grants cannot be confirmed safely.
2. Rotate/refresh token material in secret management.
3. Check `components.patreon.creator_token`.
4. Run controlled resync.
5. Preserve stale snapshots; do not downgrade solely due to credential failure.

### Webhook signature mismatch spike

1. Keep invalid deliveries rejected before mutation.
2. Check raw-body preservation and secret deployment by version label only.
3. Use `PATREON_WEBHOOKS_ENABLED=false` or ingress block if the spike is active.
4. After fix, validate with signed sanitized fixtures and resync.

### Webhook auto-pause

1. Repair api.auth receiver health.
2. Confirm valid signatures pass and invalid signatures fail.
3. Unpause/redeliver from Patreon.
4. Run source-of-truth resync for affected campaigns/members.

### Tier-map miss

1. Keep paid entitlement ungranted for unmapped tiers.
2. Add/validate campaign-scoped mapping.
3. Run per-member or full-campaign resync.
4. Verify only normalized plan/tier codes appear in S2S/browser-visible surfaces.

### Stale sync

1. Check worker heartbeat and sync queue.
2. Check provider token/rate-limit health.
3. Restart worker or run one-shot resync once safe.
4. Preserve stale/degraded status until source-of-truth read succeeds.

### Companion S2S failures

1. Check `PATREON_S2S_ENTITLEMENT_ENABLED` and `PATREON_S2S_BEARER_TOKEN` presence by key name only.
2. Confirm the trusted service uses the dedicated bearer. A user session must use the holder route.
3. Check S2S rate counters.
4. Confirm response DTO contains only normalized allow-listed fields.

### PII or secret leak suspicion

1. Stop further capture: keep `PATREON_RAW_PAYLOAD_CAPTURE_ENABLED=false` and disable affected ingress/worker paths if needed.
2. Preserve audit evidence; do not delete history casually.
3. Rotate exposed secret material.
4. Purge raw payload quarantine within the configured max window and document only sanitized evidence.

## Retention and Purge

Required windows:

| Artifact | Retention |
| --- | --- |
| Proof requests | Purge/strip 24h after expiry |
| Webhook delivery hashes / idempotency ledger | 90d |
| Raw payload quarantine | Disabled by default; 30d max when explicitly enabled |
| Finished sync jobs | 30d |
| Link, snapshot, entitlement, unlink history | Indefinite, privacy-minimized |

The running sync worker purges on its own once a day using the configured windows (capped at the maxima above). Run a retention-only pass by hand when needed:

```bash
./.venv/bin/python -m src.workers.patreon_sync_worker --once --mode retention_only
```

Never use retention purge to erase live link/snapshot/unlink history or audit evidence.

## Deployment Order

1. Verify normal login, project switching and session renewal. Drain writers
   and follow the installation or upgrade procedure above. Inspect all
   integrity counts and rehearse recovery on a separate copy.
2. Configure one creator and the approved tier map consistently on every
   replica. Keep raw capture off. Start the compatible worker with
   `PATREON_SYNC_ENABLED=true`. Verify the first complete sweep before
   enabling deferred changes. Confirm pending work survives a restart.
3. Check the session reader and, if required, S2S. An unknown hash receives
   a neutral free result. A technical read failure is `503`. A project
   must verify its own session and apply its own benefit policy.
4. Verify signed fixtures, duplicate handling and recovery after a forced
   enqueue failure. Enable the receiver, register the approved HTTPS target
   and test delivery. Never expose a development mailbox or loopback API to
   register a webhook.
5. Enable proof delivery and linking. Restrict the pilot through the
   participating applications. The server switches affect all projects.
   Test an e-mail return from A, confirmation in B, a control account,
   a membership change and global unlink. Verify no new local session.
6. Expand only after measuring actual mail delivery, event receipt and a
   successful later observation. Local Mailpit and signed fixtures cover
   behavior in development. Keep external acceptance separate.

### Verify a pilot

```bash
.venv/bin/python -m scripts.patreon_pilot --provider
```

The provider check reads the configured campaigns and prints counts only.
It fails for an invalid page or missing mappings. It does not create links.
For a controlled, already linked test account, configure
`PATREON_LIVE_API_BASE_URL`, `PATREON_LIVE_TEST_USER_HASH`,
`PATREON_EXPECTED_TIER_CODE` and the dedicated S2S bearer privately.
Use an approved HTTPS authentication origin or HTTP on loopback only.

```bash
RUN_PATREON_E2E=1 .venv/bin/python -m scripts.patreon_pilot --resync
```

The check compares the previous observation, a durable `202 queued` receipt
and a subsequent `linked/active` read with the expected tier, a newer UTC
timestamp and unexpired freshness. It waits up to three minutes for that
change. For the external pilot, confirm real mail and the cross-project
link first. Correlate the signed event, completed job and changed tier in
both projects **before** requesting a manual resync. Finish with global
unlink and check both sessions again. Record only aggregate evidence.

## Non-Destructive Rollback

Keep the effective reader available and preserve evidence. The backup
directory contains previous DDL, which can include obsolete signatures.
Never reinstall a writer that lacks owner, version or lease checks.

1. **Flip kill switches closed**: set `PATREON_LINKING_ENABLED=false`, `PATREON_WEBHOOKS_ENABLED=false`, `PATREON_SYNC_ENABLED=false`, and `PATREON_S2S_ENTITLEMENT_ENABLED=false`. Keep `PATREON_RAW_PAYLOAD_CAPTURE_ENABLED=false` unless an approved incident process explicitly requires bounded quarantine.
2. **Disable ingress/webhook intake**: block `/webhooks/patreon` at ingress and/or rotate/revoke the Patreon webhook secret. Invalid or paused deliveries must not mutate entitlement state, and received delivery/snapshot evidence remains preserved.
3. **Stop sync execution**: stop `src/workers/patreon_sync_worker.py` and any scheduler/one-shot job that can claim Patreon sync, retention, manual resync, creator-token refresh, or full-campaign sweep work.
4. **Pause benefit decisions.** Stop affected consumers from making new grants. A temporary error must not be persisted as an unlink.
5. **Clear only Patreon Redis namespaces when approved**: remove Patreon proof/rate/dedupe/sync lock keys only if immediate cleanup is required in local/test or approved incident response. Never clear local auth session, refresh-token, user-session, or unrelated Redis namespaces as part of Patreon rollback.
6. **Preserve additive schema and history**: leave Patreon schema, link rows, current snapshots, entitlement history, webhook delivery history, proof rows within retention policy, unlink history, audit evidence, and activity rows intact once live data exists. Destructive schema rollback is refused unless preflight/dev checks prove no Patreon data or evidence exists.

Redis cleanup scope, when approved:

```text
patreon_link_request:*
patreon_proof_request:*
patreon_proof_token:*
patreon_proof_consume:*
patreon_unlink:*
patreon_link_status:*
patreon_s2s_entitlement:*
patreon_webhook_delivery:*
patreon_webhook_signature_failure:*
patreon_sync_enqueue:*
patreon_sync_job:*
patreon_sync_lock:*
patreon_creator_token_refresh:*
patreon_rate:*
```

Do not clear unrelated `session:*`, `refresh_family:*`, `refresh_token:*`, `user_sessions:*`, or local auth namespaces as part of Patreon rollback.

Destructive schema rollback is allowed only in preflight/dev environments where checks prove no Patreon links, snapshots, webhook deliveries, proof rows, unlink history, audit records, or activity records exist.

Destructive rollback refusal scope must include live/history evidence in
`user_external_accounts` where provider is Patreon, `patreon_link_proofs`,
`patreon_memberships`, `patreon_member_snapshots`,
`patreon_member_snapshot_history`, `patreon_entitlements_current`,
`patreon_entitlement_history`, `patreon_webhook_deliveries`,
`patreon_sync_jobs`, `patreon_raw_payload_quarantine`, and `activity_logs`
where activity type starts with `patreon_`. If any row exists, refuse the
destructive path and use the non-destructive disable/archive rollback above.

## Evidence Checklist

- [ ] Feature flags captured by key name only.
- [ ] `/system/health` Patreon component captured without secrets.
- [ ] Activity evidence captured from `act-cat-075` through `act-cat-090` as counts/statuses only.
- [ ] Tier-map validation captured without raw IDs.
- [ ] Webhook signature validation captured without signatures or payloads.
- [ ] S2S response reviewed for normalized allow-listed fields only.
- [ ] Retention windows preserved.
- [ ] Rollback, if used, was non-destructive.
