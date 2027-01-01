# Stripe Billing Runbook

Operational runbook for provider-agnostic billing with Stripe: deploy-disabled rollout, schema/bootstrap checks, fixture validation, sandbox enablement, Checkout/Portal gates, monitoring, incident response, key rotation, retention, rollback, ingress blocking, secret rotation, evidence preservation, and optional live smoke gates.

This runbook is intentionally non-destructive. Rollout enables one narrow behavior at a time, and rollback disables behavior without deleting normalized billing history, purchase history, webhook ledger evidence still under retention, encrypted operational refs required for evidence, audit rows, or activity history.

## Scope and Safety Rules

- Stripe billing is **provider-facts only** for raw provider state. It must not issue local sessions or mutate JWTs, refresh-token state, cookies, or API keys. The one intentional identity projection: project-scoped consumer login, `/auth/validate`, and consumer API-key validation carry a neutral subscription `plan` object (state `none|free|trial|active|past_due|canceled` + `plan_code`/`tier_code`/expiry) resolved through the session project's billing group. Current refresh and switch-project response bodies omit it. Subscriptions only.
- **Billing unit = billing group.** A billing group owns one standalone Stripe account (credentials encrypted in the DB) and one catalog, and can span multiple projects (a standalone project is a group of one). Facts (customers/subscriptions/entitlements) are keyed by `(user, billing_group, provider)`; one subscription applies to every project in the group. Credit purchases keep both `project_id` and `billing_group_id`.
- `api.auth` owns per-group Stripe secret usage, **the centralized product-agnostic catalog** (plans/packages with opaque `features` JSON it never interprets) and its Stripe `Product`/`Price` provisioning, Checkout/Portal session creation, webhook verification, provider fact normalization, encrypted operational refs, idempotency, sync, retention, and redacted audit/activity/metrics.
- Consuming projects own benefits, quotas, membership projection, credit balances, and credit ledgers, and interpret the opaque `features`/`credits` they read back. They no longer hard-code the catalog: they read it from `GET /internal/projects/{project_hash}/billing/catalog`.
- Billing is disabled by default. Enable only the narrow switch required for the current rollout step.
- Never paste real Stripe secrets, webhook secrets, raw provider refs, signed webhook payloads, signatures, idempotency keys, HMACs, fingerprints, card/payment-method details, receipt links, S2S bearer tokens, or real customer data into this runbook, tickets, logs, docs, or chat.

## Kill Switches

Global billing switch:

- `BILLING_ENABLED=false` is the only global billing switch, and a complete kill switch. While
  it is off, the S2S routes answer `401`, the Stripe webhook answers `503`, provisioning and
  catalog sync refuse, and the sync worker claims no job (queued jobs wait). The retention
  purge still runs. Billing and Stripe readiness in `/system/health` report `disabled`.

Stripe provider setting:

- `STRIPE_WEBHOOK_SUBSCRIPTION_READ_ENABLED=false` stops the webhook from calling the Stripe
  API. Subscription events are handed to sync jobs instead
  ([webhooks read subscriptions from Stripe](#webhooks-read-subscriptions-from-stripe)).

Per-group switches: each billing group has its own `checkout_enabled`, `portal_enabled`,
`provisioning_enabled`, `webhooks_enabled`, and `sync_enabled` capabilities. Turn one off with
`PUT /admin/billing/{group_hash}/capabilities` or the admin dashboard to stop it for that group
only; it takes effect on the next request, with no restart. Turning a capability off is always
allowed. Suspending the group (`status=suspended`) turns all five off.

Retired and ignored: `BILLING_S2S_ENABLED`, `BILLING_CHECKOUT_ENABLED`,
`BILLING_PORTAL_ENABLED`, `BILLING_SYNC_ENABLED`, `STRIPE_BILLING_ENABLED`,
`STRIPE_WEBHOOKS_ENABLED`, `STRIPE_CHECKOUT_ENABLED`, `STRIPE_PORTAL_ENABLED`, and
`STRIPE_SYNC_ENABLED` are no longer read, so setting one to `false` stops nothing. The API and
the worker log one warning per process naming those still set, and `/system/health` lists them
in `billing.readiness.ignored_flags` (names only) so they can be deleted.

Operational isolation controls:

- Block `/webhooks/stripe/*` at ingress during active webhook incidents.
- Stop `src/workers/billing_sync_worker.py` to pause source-of-truth repair and retention cadence. The Docker entrypoint starts it in every API container; redeploy with `BILLING_SYNC_WORKER_ENABLED=0` to leave it out. To pause repair for one group, turn off its `sync_enabled`: the worker leaves that group's queued jobs waiting until it is turned back on, and a subscription event of the group that cannot be read from Stripe or written is answered `500` instead of being handed to a job, and Stripe retries it.
- Disable consumer S2S pulls in the companion service if `api.auth` billing needs isolation.

Do not use destructive schema rollback after live or test billing evidence exists.

## Billing Groups, Catalog & Per-Account Credentials

A billing group is the unit that owns one Stripe account + one catalog and maps to one or
more projects. Provision a group in this order (all behind disabled-by-default flags):

1. **Create the group** — `POST /admin/billing` (dashboard → Billing → New billing
   group), or seed the first one with `scripts/migrations/billing_group_bootstrap.py`
   (`--apply`, dry-run by default, redacted output). That script reads the project to
   attach from `BILLING_PROJECT_HASH`; `--apply` fails without it.
2. **Attach project(s)** — `POST /admin/billing/{hash}/projects` with `project_hash`.
   A project belongs to exactly one group; re-attaching to a different group is rejected
   (409). One subscription then applies to every project in the group.
3. **Set the group's Stripe credentials (root only)** — `PUT /admin/billing/{hash}/credentials`
   with the group's own `secret_key` + `webhook_secret` (+ optional portal config). Sent as
   JSON, encrypted server-side immediately, never echoed (responses show presence flags +
   fingerprints only). Requires `BILLING_PROVIDER_REF_ENCRYPTION_KEY/_ID` +
   `BILLING_ID_HMAC_SECRET`. Later saves and `POST .../credentials/rotate` keep a stored
   `webhook_secret`, portal configuration id, or label that the body omits (re-encrypted
   under the current key); send `""` to remove one.
4. **Author the catalog** — `POST /admin/billing/{hash}/catalog` (subscription_plan /
   credit_package). When the group is enabled + has active credentials, this provisions a
   Stripe `Product`+`Price` on the group's account and stores encrypted refs; otherwise the
   row stays `pending`; enabling the group later does not provision it. Send the item's current
   `amount_cents` again with `PUT /admin/billing/{group_hash}/catalog/{item_hash}` once the group is
   ready; that call provisions it. `features` JSON is opaque (api.auth
   never interprets it). Price changes create a new Stripe `Price` on the item's Product and
   deactivate the old one once the new one is stored; a failed reprice leaves the old one live.
5. **Point Stripe at the per-account webhook endpoint** — each account's webhook destination
   is `POST /webhooks/stripe/{billing_group_hash}` (its own signing secret is selected by the
   URL; verification is single-attempt).
6. **Enable group capabilities** — `checkout_enabled`/`portal_enabled`/`provisioning_enabled`/
   `webhooks_enabled`/`sync_enabled`, set with `PUT /admin/billing/{hash}/capabilities` or the
   dashboard, are gated server-side: they only take effect when the group is `active`
   with `credential_status='active'`. The per-group webhook endpoint answers `503` (Stripe
   retries) while the group is not `active` or `webhooks_enabled` is off. Turn on `sync_enabled`
   together with `webhooks_enabled`: while it is off, a subscription event that cannot be read
   from Stripe or written is answered `500` instead of being handed to a sync job. Effective
   enablement = `BILLING_ENABLED` AND group flag AND active group and credentials.

Consumers read the catalog from `GET /internal/projects/{project_hash}/billing/catalog`
(S2S bearer) and the subscription `plan` from `/auth/validate`. After checkout, consumers
should call their reconcile path (a direct S2S read) for credit-grant fulfillment rather
than trusting the cached `plan`.

## Prerequisites

- Additive `billing_*` schema, stored procedures, triggers, DB wrapper, routes, worker, health, metrics, audit, activity, and redaction code are deployed.
- Stripe SDK package is pinned to `15.2.1` and runtime readiness can verify it.
- Stripe API version is pinned to `2026-05-27.dahlia`.
- Secret management exists for Stripe secret key, Stripe webhook secret, billing S2S bearer token, HMAC secret, provider-ref encryption key, provider-ref key id, and decrypt key map.
- Redis is available for rate limits, replay/idempotency helpers, sync locks, and billing worker heartbeat.
- Authenticated operators can inspect `/system/health` without exposing secrets.
- No production secrets or real provider refs are stored in docs, tests, examples, or smoke logs.

## Server-Only Configuration

Keep values in secret/config management, not source control.

Feature flags:

```text
BILLING_ENABLED=false
```

It is the only global billing switch ([kill switches](#kill-switches)). Checkout, Portal,
provisioning, webhooks, and sync are capabilities of each billing group.

One more flag changes an answer of the Checkout route and is not a kill switch:

```text
BILLING_CHECKOUT_REJECT_SECOND_SUBSCRIPTION=false
```

Turn it on after every consumer handles `409` with `error_code` `EXT_8216`
([one subscription per user](#one-subscription-per-user-and-billing-group)).

Server-only credential/config key names:

```text
BILLING_S2S_BEARER_TOKEN
BILLING_ID_HMAC_SECRET
BILLING_PROVIDER_REF_ENCRYPTION_KEY
BILLING_PROVIDER_REF_ENCRYPTION_KEY_ID
BILLING_PROVIDER_REF_DECRYPTION_KEYS_JSON
```

### Per-group credentials and readiness

Each billing group owns its own Stripe account: its **secret key, webhook secret, and portal
configuration id** are stored encrypted on `billing_groups` and set via
`PUT /admin/billing/{hash}/credentials`. Every real Stripe call (checkout, portal, catalog
provisioning, reconcile, source-of-truth reads, and the path-scoped webhook endpoint) uses the
**per-group** key, fail-closed, with **no fallback to the env secret**.

- **Operational readiness is per group.** With a valid access session, read `/system/health` →
  `billing_provider_stripe.per_group` for the true state: `credentials_active` /
  `credentials_absent` / `credentials_rotating` / `credentials_revoked`, `groups_with_webhook_secret`,
  and `webhook_secret_missing_active_groups`. When `BILLING_ENABLED` is on but
  `credentials_active == 0`, health reports `not_ready` (reason `no_group_credentials_active`); when
  `webhook_secret_missing_active_groups > 0` (an active group with `webhooks_enabled` and no
  webhook secret), health reports `degraded`.
- **Webhook routing.** Multi-account deployments MUST point each Stripe account's webhook at the
  path-scoped `POST /webhooks/stripe/{billing_group_hash}` endpoint (it selects that group's own
  signing secret from the URL — single-attempt verification).
- **Portal config has no env fallback:** a group that offers the Customer Portal must set its own
  `portal_configuration_id`; without one, portal sessions are refused with `422` (group not ready).

### Catalog reconcile + import (pull from Stripe)

The catalog is owned by api.auth (it provisions Product/Price on the group's account). To detect
drift or adopt an existing Stripe catalog, admins can pull from Stripe:

- `GET  /admin/billing/{group_hash}/catalog/reconcile` — read-only: list the group's Stripe
  products/prices, match to local items by HMAC fingerprint (and `lookup_key`), report
  `in_sync` / drift (`price_archived`/`amount_mismatch`/`interval_mismatch`/`unresolved`) and orphan
  import candidates. No writes.
- `POST /admin/billing/{group_hash}/catalog/sync` — reconcile and repair: adopt missing provider refs
  onto existing rows (never overwrites local money/`plan_code`) and record `last_catalog_synced_at` /
  `catalog_sync_status`.
- `POST /admin/billing/{group_hash}/catalog/import` — adopt selected orphan Stripe prices as
  already-provisioned catalog items (idempotent by price fingerprint; `plan_code` derived from
  `lookup_key` → product metadata → product name slug, with conflicts flagged for an override).

All catalog reconcile/import reads use only native Stripe SDK list calls and surface fingerprints
only — never raw `prod_`/`price_` ids.

Safe public configuration values:

```text
STRIPE_API_VERSION=2026-05-27.dahlia
BILLING_WEBHOOK_DELIVERY_RETENTION_DAYS=90
BILLING_RAW_PAYLOAD_RETENTION_DAYS=30
STRIPE_WEBHOOK_SIGNATURE_TOLERANCE_SECONDS=300
STRIPE_ALLOWED_WEBHOOK_EVENTS=<the 9 handled types, or a subset to pause some>
STRIPE_WEBHOOK_SUBSCRIPTION_READ_ENABLED=true
```

Return-origin allow-list values (`BILLING_RETURN_URL_ALLOWLIST`) are not secrets, but keep them environment-specific and exact. Do not use wildcard production origins. The allow-list fails closed: while it is empty, every Checkout and Portal request is refused with `503`, and no group can turn on `checkout_enabled` or `portal_enabled`.

`STRIPE_ALLOWED_WEBHOOK_EVENTS` is applied by both webhook routes: a signed event of a type it does not list is acknowledged `ignored_noop` without writes. Narrow it only deliberately, since Stripe does not redeliver acknowledged events.

## Setup Baseline

1. Deploy code and additive schema with `BILLING_ENABLED=false`.
2. Confirm local auth authority, Google OAuth, email, sessions, refresh tokens,
   API keys, and Patreon remain unaffected. Confirm the intentional
   project-scoped `plan` projection is `none` while billing is disabled.
3. Configure server-only secrets by key name. Do not print values.
4. Run schema/bootstrap checks in dry-run mode first.
5. Using a valid access session, confirm `/system/health` reports billing/Stripe as `disabled` or `not_ready` in billing components only.
6. Enable only one behavior at a time using the deployment order below.

## Schema and Bootstrap Checks

Dry-run bootstrap:

```bash
./.venv/bin/python scripts/migrations/billing_provider_bootstrap.py --dry-run
```

Optional DB readiness check in a controlled environment:

```bash
./.venv/bin/python scripts/migrations/billing_provider_bootstrap.py --dry-run --check-db
```

Apply seed only after readiness review:

```bash
./.venv/bin/python scripts/migrations/billing_provider_bootstrap.py --apply
```

Rules:

- Bootstrap must seed Stripe disabled by default.
- Bootstrap output must remain redacted and operationally opaque.
- Additive schema registration must follow existing Patreon artifacts.
- Do not alter or drop `patreon_*` artifacts.
- Do not widen identity/external-account provider semantics to make Stripe a login provider.

## Fixture Validation Gate

Use sanitized byte-exact fixtures only. Fixture validation should prove:

- no real secrets in fixture files,
- exact raw-body preservation,
- valid signature accepts only unchanged bytes,
- tampered/normalized bodies fail verification,
- unsupported events are safe no-ops,
- approved events map to normalized facts,
- logs/audit/activity do not retain raw body or signature values.

Reference fixture docs: `tests/fixtures/stripe/README.md`.

Suggested targeted validation before enabling webhooks:

```bash
./.venv/bin/python -m pytest tests/unit/test_stripe_security.py tests/integration/test_stripe_webhooks.py tests/integration/test_stripe_webhook_fact_resolution.py -q
```

Do not run live provider tests unless the explicit live smoke gate below is approved.

## Health Checks

Use system health:

Any valid access session is sufficient; this endpoint is not admin-only.

```bash
curl -X GET "${BASE_URL}/system/health" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  -H "User-Agent: ops/1.0"
```

Inspect only non-secret billing components:

- `billing` — generic enablement, S2S, Checkout, Portal, sync readiness, and `readiness.ignored_flags` (retired switches still set, names only).
- `billing_provider_stripe` — provider status, SDK/API version labels, missing key names, mismatch labels.
- `billing_webhooks` — signature failure rate; and, for deliveries of the last 24 hours, the longest delivery lag, deliveries waiting for a retry (`retrying_deliveries`), failed deliveries (`failed_deliveries_24h`), deliveries abandoned past their 10-minute lease (`abandoned_deliveries_24h`), and duplicates of processed events (`duplicate_events_24h`).
- `billing_sync` — pending/running/retry/failed jobs, oldest pending age, worker heartbeat, decrypt failures, retention health.

Disabled billing should not degrade unrelated local authentication health. Enabled but not-ready billing should be visible as a separate component.

## Deployment Order

Run these steps in order. Do not skip from disabled config to broad production exposure.

1. **Deploy disabled**: deploy code, additive schema, docs, worker artifact, and health metrics with `BILLING_ENABLED=false`.
2. **Validate auth boundary**: confirm JWTs, cookies, Redis session payloads,
   refresh authority, Google OAuth, email, and Patreon remain free of provider
   state. Confirm project-scoped login/validation/API-key responses expose only
   the allowed subscription `plan`.
3. **Bootstrap provider registry**: run bootstrap dry-run and apply disabled provider seed only after review.
4. **Enable generic S2S read for controlled projects**: set `BILLING_ENABLED=true` only after S2S bearer/HMAC readiness; the S2S routes answer once `BILLING_S2S_BEARER_TOKEN` and `BILLING_ID_HMAC_SECRET` are set. Every group capability is still off. Verify projects resolve to the intended billing group, catalog reads are correct, and users without billing rows receive the group-scoped free default.
5. **Enable webhook route in not-mutating posture**: configure each Stripe
   account for `/webhooks/stripe/{billing_group_hash}`. Keep processing
   disabled (the group's `webhooks_enabled` off) until signed sanitized fixture
   validation and raw-body audit exclusion pass.
6. **Enable Stripe webhook processing in test mode**: turn on the test group's `webhooks_enabled` and `sync_enabled` capabilities (`PUT /admin/billing/{group_hash}/capabilities` or the dashboard) only in a controlled test environment. Process only approved MVP events.
7. **Enable Checkout for one controlled billing group**: turn on the group's `checkout_enabled` after encryption/HMAC/redaction/idempotency/return-origin checks pass. Require the trusted consumer to select `price_ref` and opaque labels from the project catalog; the current route does not enforce that binding server-side.
8. **Enable Portal after restricted-config proof**: turn on the group's `portal_enabled` only after Portal configuration verification proves plan changes are disabled.
9. **Enable sync worker**: start `src/workers/billing_sync_worker.py` after provider readiness, decrypt key map, rate limits, and rollback drills pass. In Docker the entrypoint already runs it. It claims jobs while `BILLING_ENABLED` is on, and only those of groups whose `sync_enabled` is on (step 6); the jobs of other groups wait.
10. **Coordinate consumers separately**: consuming projects update their own S2S
    client, membership projection, and credit ledger. `api.auth` owns catalog
    Product/Price mappings; consumers own their interpretation and benefits.
11. **Gradual project enablement**: expand by project while monitoring signature failures, webhook lag, stale reads, idempotency conflicts, decrypt failures, sync backlog, and consumer projection errors.

At every step, keep billing out of authentication contracts.

## Sandbox Enablement Gate

For Stripe test-mode/sandbox validation:

1. Use isolated test-mode Stripe credentials from secret management.
2. Use exact test return origins.
3. Configure a test webhook endpoint for
   `/webhooks/stripe/{billing_group_hash}` using that test group's signing
   secret.
4. Enable only the controlled project/cohort.
5. Validate Checkout returns hosted URL plus opaque refs only.
6. Validate Portal returns hosted URL plus opaque `portal_ref` only and plan changes are disabled.
7. Validate that `customer.subscription.*`, `invoice.*`, `charge.refunded`, and `charge.dispute.*` events after a Checkout update the facts: the S2S status read shows the Stripe status and the purchase read shows refunds and disputes.
8. Validate consumer projection uses `/auth/validate.plan` only for the narrow
   subscription summary and pulls catalog/detailed purchase facts through S2S.

## Optional Live Smoke Gate

Live/sandbox smoke is opt-in only.

Required gates:

- `RUN_STRIPE_E2E=true` set explicitly for that run only.
- Isolated Stripe test-mode credentials in secret management.
- Test user/project hashes supplied through environment-specific config.
- No real customer data.
- Logs reviewed for no secret/raw provider leaks.
- Rollback path rehearsed before smoke.

Suggested command when approved:

```bash
RUN_STRIPE_E2E=true ./.venv/bin/python -m pytest tests/providers/test_stripe_live_opt_in.py -q
```

Keep the default `RUN_STRIPE_E2E=false` outside deliberate smoke windows.

## Worker Operations

Queued sync one-shot:

```bash
./.venv/bin/python -m src.workers.billing_sync_worker --once --mode queued --limit 25
```

Retention-only pass:

```bash
./.venv/bin/python -m src.workers.billing_sync_worker --once --mode retention_only
```

Long-running worker:

```bash
./.venv/bin/python -m src.workers.billing_sync_worker
```

In the Docker image, `scripts/docker-entrypoint.sh` runs the long-running worker with `--worker-id container-<HOSTNAME>-billing` (override with `BILLING_WORKER_ID`). Set `BILLING_SYNC_WORKER_ENABLED=0` to leave it out of a container.

The worker claims jobs only while `BILLING_ENABLED` is on, and skips the jobs of billing groups whose `sync_enabled` is off: they stay `pending` or `retry`, attempts untouched, and run once the group's sync is turned on, with no restart. The retention purge runs on its interval either way.

What a job does: the worker reads the job's local context (`sp_billing_get_sync_context`), fetches the subscription, charge, or payment intent from the group's Stripe account (for a user-level job queued by the S2S resync route, the customer's current subscription), and writes it back through `sp_billing_subscription_observe` or `sp_billing_purchase_event_record` with `sync_source` `api_pull`. Check outcomes in `billing_sync_jobs`: `completed` (with `last_error_redacted` `no_provider_refs` or `no_provider_subscription` when there was nothing to repair), `retry` (with `group_sync_disabled` when the group's sync was turned off after the claim or could not be read, or `billing_disabled` when `BILLING_ENABLED` was off; such a job ran nothing and is due again after 5 minutes), or `failed` with the reason in `last_error_redacted` (`billing_group_missing` for a job without a billing group, for example because its group was deleted).

Rules:

- Do not run sync when decrypt key map or Stripe readiness is not safe.
- Respect retry/backoff metadata.
- Decrypt operational refs only in memory.
- Log only redacted status/reason/counts.
- Worker heartbeat keys must stay in billing namespace, never auth/session namespace.

## Monitoring

Monitor these safe signals:

| Signal | Why |
| --- | --- |
| Billing readiness status | Confirms default-off/not-ready/ready posture. |
| Stripe SDK/API mismatch labels | Prevents version drift provider mutation. |
| Webhook signature failures | Detects bad secret, proxy mutation, or hostile traffic. |
| Webhook lag | Detects receiver/DB/provider retry issues. Measured from first receipt to the recorded outcome, retries included. |
| Failed webhook deliveries | Events that were not applied. Some are expected (events of other products on the same Stripe account); a rise means writes are failing or being refused. Read the outcomes in [troubleshooting](../USAGE/stripe-billing/troubleshooting.md#webhooks-return-200-but-facts-do-not-change). |
| Abandoned webhook deliveries | A process died, or could not record the outcome, after recording the delivery. The next retry or resend processes the event. |
| Duplicate deliveries | Expected with retries, but spikes may indicate instability. |
| Idempotency conflicts | Consumer retry or idempotency-key misuse. |
| Stale snapshot count | Provider/source-of-truth freshness risk. |
| Sync pending/running/retry/failed jobs | Worker and provider repair health. A rise in pending jobs together with `resync_required` deliveries whose outcome is `subscription_read_failed` means the webhook cannot read from Stripe. |
| Decrypt failures | Key rotation/config incident. |
| Retention purge counts | Confirms bounded evidence cleanup. |

Metrics must not contain raw provider refs, secrets, signatures, idempotency keys, payment-method details, receipt links, HMACs, fingerprints, or consumer-owned credit amounts.

## Incident Response

### Webhook signature failure spike

1. Keep invalid deliveries rejected before mutation.
2. Check exact raw-body handling and secret deployment by version label only.
3. Temporarily turn off the affected group's `webhooks_enabled` or block `/webhooks/stripe/*` at ingress if active failures continue.
4. Validate with sanitized signed fixtures.
5. Re-enable and run source-of-truth resync for affected scopes if needed.

### SDK/API version mismatch

1. Keep Stripe behavior not-ready.
2. Deploy supported Stripe SDK and API version config.
3. Run targeted Stripe readiness/security tests.
4. Re-enable only after health reports no critical mismatches.

### Decrypt failure

1. Disable affected Checkout/Portal/sync paths.
2. Restore previous decrypt key map through secret management.
3. Verify decryption in controlled maintenance without printing decrypted refs.
4. Run key rotation/re-encryption.
5. Preserve evidence and document only sanitized counts/reasons.

### Checkout/Portal incident

1. Turn off the affected groups' `checkout_enabled` and/or `portal_enabled` first.
2. Preserve S2S read if safe; otherwise remove `BILLING_S2S_BEARER_TOKEN` (every S2S call then gets `401`) or, for full isolation, set `BILLING_ENABLED=false`.
3. Check return-origin allow-list, provider readiness, idempotency conflicts, and Portal restricted configuration.
4. Resume one project/cohort at a time.

### Sync backlog or provider outage

1. Check worker heartbeat and queue counts. The jobs of a group whose `sync_enabled` is off
   wait and are counted too; group the waiting jobs by `billing_group_id` to tell a paused
   group from a backlog.
2. Confirm provider readiness and rate limits.
   While Stripe's API is unreachable, each subscription event waits up to 4 seconds and then
   queues a sync job. For a long outage set `STRIPE_WEBHOOK_SUBSCRIPTION_READ_ENABLED=false`
   so events are handed to the worker without the wait; set it back when Stripe recovers.
3. Restart worker only after config is safe.
4. Preserve stale/unknown facts until source-of-truth confirmation succeeds.
5. Do not downgrade product membership in `api.auth`; consumer policy decides local behavior.

### PII, secret, or raw evidence leak suspicion

1. Stop further exposure: disable affected ingress/worker paths if needed. No code path captures raw Stripe payloads.
2. Preserve audit/activity evidence; do not delete normalized history casually.
3. Rotate exposed Stripe/billing secrets.
4. Purge encrypted raw quarantine within policy once evidence handling is complete.
5. Document only sanitized counts, key names, and timestamps.

## Key Rotation

Provider-ref key rotation:

1. Add new `BILLING_PROVIDER_REF_ENCRYPTION_KEY` and `BILLING_PROVIDER_REF_ENCRYPTION_KEY_ID` in secret management.
2. Keep prior keys available in `BILLING_PROVIDER_REF_DECRYPTION_KEYS_JSON`.
3. New writes use the new key id.
4. No re-encryption job ships with this repository. Existing rows keep their old key id until they are rewritten (for example a catalog reprice), so keep the old key in `BILLING_PROVIDER_REF_DECRYPTION_KEYS_JSON` until no row references it.
5. Confirm no rows reference the old key id.
6. Remove old key only after rollback window expires.

Secret rotation after suspected disclosure:

1. Disable Checkout, Portal, webhooks, and sync.
2. Rotate Stripe secret key and webhook secret in Stripe and secret manager.
3. Rotate billing S2S bearer with coordinated consumer deployment.
4. Rotate HMAC/encryption material only with migration planning; HMAC rotation can affect joins/idempotency.
5. Preserve evidence and run source-of-truth resync after recovery.

## Retention and Purge

Required windows:

| Artifact | Retention |
| --- | --- |
| Webhook delivery ledger | 90 days |
| Encrypted raw payload quarantine | Not written by any code path; cleared after at most 30 days |
| Normalized billing history | Indefinite |
| Normalized purchase history | Indefinite |

Retention-only worker pass:

```bash
./.venv/bin/python -m src.workers.billing_sync_worker --once --mode retention_only
```

Never use retention purge to erase normalized billing status, purchase history, audit evidence, or activity history.

## Deploying webhook ownership validation

This release keeps the existing billing HTTP contract and `magic_auth_client` methods.
Applications do not need a new billing-group parameter, SDK version, or credentials.
Scope conflicts on signed Stripe deliveries return generic `403`; unavailable scope
lookups return `503` before the delivery is deduplicated. Neither creates billing facts
or resync jobs. Ownership is also checked by stored procedures and integrity triggers.

1. Run the read-only ownership audit against the intended environment, using an explicit
   environment file or exported database settings:

   ```bash
   ./.venv/bin/python scripts/migrations/billing_ownership_audit.py --env-file /secure/path/billing-db.env
   ```

   It uses a read-only consistent transaction and reports counts and local record ids.
   It never repairs data or prints provider identifiers, credentials, ciphertext, or HMACs.
   `purchases_without_checkout_evidence` identifies legacy records for review, not
   necessarily corruption: purchases whose group still matches their project remain
   readable. Other findings require investigation against the original Stripe account.
2. In staging, apply the canonical billing procedure and trigger definitions and run
   the signed webhook, real-MySQL ownership, and existing client billing tests. Include
   a checkout → paid webhook → purchase lookup smoke flow.
3. For production, pause webhook intake and billing sync (turn off each group's
   `webhooks_enabled` and `sync_enabled`), and stop the sync worker during the update.
   Scope lookup fails closed while paused; Stripe can redeliver unavailable requests.
   Keep consumer reads available except during the brief replacement of procedure
   definitions.
4. Apply `schemas/stored_procedures/17_billing_provider_facts.sql`, then
   `schemas/triggers/07_billing_provider_facts_triggers.sql`. No table-column migration
   is needed. The internal `sp_billing_resolve_event_scope` now accepts eleven
   parameters; deploy the API and worker together with the matching Python DB wrapper.
   Do not recreate the database or use provider bootstrap `--apply` to perform this
   upgrade: bootstrap seeds registry rows, not SQL definitions.
   The billing-only migration command performs a dry-run by default:

   ```bash
   ./.venv/bin/python scripts/migrations/billing_scope_upgrade.py --env-file /secure/path/billing-db.env --expected-host 192.168.1.90
   ```

   After stopping the API and worker, apply it with a new private backup directory:

   ```bash
   ./.venv/bin/python scripts/migrations/billing_scope_upgrade.py --env-file /secure/path/billing-db.env --expected-host 192.168.1.90 --apply --processes-stopped --backup-dir /secure/path/billing-scope-backup
   ```

   It backs up existing billing procedure/trigger definitions, records the ownership
   audit, replaces only the two files above, and verifies the deployed bodies, resolver
   signature, table definitions, row counts, and table checksums. Billing cleanup
   replaces old definitions; it never deletes records or drops tables/columns. MySQL
   DDL cannot be rolled back as a transaction. If interrupted, keep processing stopped
   and reapply the reviewed migration with a new backup directory. Retain the previous
   definitions as evidence; do not restore vulnerable webhook processing.
5. Confirm readiness with `billing_provider_bootstrap.py --dry-run --check-db`, restart
   the updated API/worker, smoke-test a valid same-group purchase, then turn the groups'
   `webhooks_enabled` and `sync_enabled` back on. Monitor scope-rejection logs, webhook
   403/503 rates, sync failures, and unexpected purchase 404s.

Original checkout intents preserve the purchase's user, project, provider, and billing
group after project reassignment. Valid historical purchases and their refund/dispute
updates retain that original group. A contradictory checkout is rejected even when the
purchase matches the project's current group. Historical records without either valid
original checkout evidence or the matching current group return the existing `404`.

Consumers already receive `AuthNotFoundError` for a purchase `404`. Handle it as an
unverified purchase and withhold credit fulfilment until resolved; never use a Checkout
redirect as proof of payment. Consumers already handling this exception need no code
change. The fix does not reverse credits previously granted by an application.

Reconcile audit findings against provider evidence before considering repairs. Preserve
history and do not automatically rewrite billing groups, delete facts, or reverse balances.
If deployment must be rolled back, disable affected processing and retain the ownership
guards and evidence; restore service with a compatible server/worker build.

## Repairing facts recorded before the webhook fixes

Builds before the webhook fixes wrote almost no facts after Checkout: the Checkout metadata sent to Stripe carried `project_hash` masked as `***FILTERED***`, and subscription, invoice, refund, and dispute events carried no metadata at all. The S2S status read also answered `free` for every user with a Stripe customer. After deploying the fixed build:

1. **Re-apply the billing procedures.** Apply `schemas/stored_procedures/17_billing_provider_facts.sql` (it replaces procedure definitions only; no table or row changes). It adds `sp_billing_resolve_event_scope` and `sp_billing_get_sync_context` and updates `sp_billing_subscription_observe`. Without them webhook events resolve from metadata only and resync jobs fail with `missing_local_customer`. Confirm with `scripts/migrations/billing_provider_bootstrap.py --dry-run --check-db`.
2. **Configure the return-URL allow-list** before re-enabling Checkout or Portal; an empty list now refuses them with `503`.
3. **Repair subscriptions.** Existing Stripe subscriptions still carry no metadata, but their events now resolve through the user's stored Stripe customer, so the next renewal fixes them. To fix them now, with the group's `sync_enabled` on and the worker running, queue a resync per affected user: `POST /internal/users/{user_hash}/billing/resync` with the project hash. The worker writes each user's current Stripe subscription.
4. **Repair credit purchases.** A purchase whose `checkout.session.completed` was never recorded has no row, so its refunds and disputes cannot be attributed and the purchase read answers `404`. Resend those `checkout.session.completed` events from the group's Stripe account (Dashboard event page, or the Stripe CLI); they now resolve through their Checkout ref even with the masked project hash. Then resend the purchase's `charge.refunded` or `charge.dispute.*` events, if any. A resend is processed only when the delivery ledger does not hold the event as `processed`, which needs the build and procedures described in [the delivery ledger records outcomes](#the-delivery-ledger-records-outcomes); Stripe resends an event only during the 15 days after it was created. Resending in any order is safe for purchases, because a purchase never moves backwards.
5. **Verify.** The S2S status read returns the paid status with `project_hash` as sent, and `billing_sync_jobs` shows the resync jobs `completed`.

Customer rows recorded by older webhook code with `bcustref-...` refs remain valid.

## The delivery ledger records outcomes

Earlier builds recorded every verified delivery as `received` and never updated it, and
answered `200` when a fact could not be written. An event that was not applied could not be
repaired: Stripe did not retry it, and a manual resend was answered as a duplicate. From this
build on, each delivery ends with an outcome, and only a `processed` event is a duplicate
([architecture](../USAGE/stripe-billing/architecture.md#webhook-processing)).

Deploy:

1. Dry-run the procedure replacement and review its report. It replaces procedure and trigger
   definitions only: it adds `sp_billing_webhook_delivery_mark` and changes
   `sp_billing_webhook_delivery_record` and `sp_billing_purchase_event_record`. No table or row
   changes.

   ```bash
   ./.venv/bin/python scripts/migrations/billing_scope_upgrade.py --env-file /secure/path/billing-db.env --expected-host <host>
   ```

2. Pause webhook intake and billing sync (each group's `webhooks_enabled` and `sync_enabled`
   off), as in [deploying webhook ownership validation](#deploying-webhook-ownership-validation).
   A paused endpoint answers `503` before recording anything, and Stripe retries for up to 3
   days.
3. Stop the API and the worker, then apply the same command with
   `--apply --processes-stopped --backup-dir <new private directory>`.
4. Confirm readiness with `billing_provider_bootstrap.py --dry-run --check-db`, start the
   updated API and worker, then turn the groups' `webhooks_enabled` and `sync_enabled` back
   on.
5. Confirm new deliveries end `processed`:

   ```sql
   SELECT status, COUNT(*) AS deliveries, MAX(received_at) AS latest
   FROM billing_webhook_deliveries
   GROUP BY status;
   ```

What changes for operators:

- Stripe now sees `500` when a purchase cannot be written, and `503` for a retry that arrives
  while the first delivery is still running. Both are retried by Stripe and need no action
  unless they persist.
- Deliveries recorded by earlier builds stay `received`. They are no longer treated as
  duplicates, so resending one processes it. Use this to repair events from the last 15 days
  that were not applied; a resent subscription event stores the state Stripe holds when it
  is resent, so any event of the subscription repairs it.
- The old build can run against the new procedures. With it, no outcome is recorded, a
  redelivery after 10 minutes is processed again, and `retrying_deliveries` counts every
  delivery of its window.

## Webhooks read subscriptions from Stripe

Earlier builds stored the subscription state each event described. Stripe does not deliver
events in order, so a late event could bring back a canceled plan; a paid invoice marked a
canceled subscription `active` and dropped a scheduled cancellation; and the first invoice
of a free trial turned `trialing` into `active`. From this build on, the webhook reads the
subscription from Stripe for every subscription, invoice, and subscription Checkout event and
stores what Stripe returns
([architecture](../USAGE/stripe-billing/architecture.md#subscription-state-is-read-from-stripe)).

Before deploying, confirm:

- The API servers can reach `api.stripe.com`. Until now only Checkout, Portal, the admin
  routes, and the worker called Stripe.
- Each group's secret key can read Subscriptions. A restricted key (`rk_`) needs that
  permission.
- Each group's `sync_enabled` is on and the worker is running. The sync job is what repairs
  an event whose read failed; without it those events are answered `500`.
- Replica clocks are synchronized (NTP). The order of two reads is decided by the time each
  started, to the second.

Deploy:

1. Replace the procedures as in
   [the delivery ledger records outcomes](#the-delivery-ledger-records-outcomes), steps 1 to 4.
   The only change is in `sp_billing_subscription_observe`: it discards a write whose read
   started before the stored `last_synced_at` and returns an `applied` column. No table or
   row changes. Apply the procedures before the new code, or together with it.
2. Start the updated API and worker with `STRIPE_WEBHOOK_SUBSCRIPTION_READ_ENABLED` unset or
   `true`.
3. Send or wait for a subscription event and confirm how it ended:

   ```sql
   SELECT event_type, status,
          JSON_UNQUOTE(JSON_EXTRACT(sanitized_metadata, '$.outcome')) AS outcome,
          COUNT(*) AS deliveries, MAX(received_at) AS latest
   FROM billing_webhook_deliveries
   WHERE received_at >= NOW() - INTERVAL 1 HOUR
   GROUP BY event_type, status, outcome
   ORDER BY latest DESC;
   ```

   Subscription events should end `processed` with `facts_written`, or
   `stale_observation_discarded` when a newer read was already stored.

What changes for operators:

- Each subscription event costs one Stripe API read with the group's key. Stripe sends
  several events for one change (a new subscription produces three or more), so expect that
  many reads.
- `resync_required` with outcome `subscription_read_failed` means Stripe could not be read
  within 4 seconds and a job was queued. Occasional ones need no action; a steady stream is
  covered in [troubleshooting](../USAGE/stripe-billing/troubleshooting.md#the-webhook-cannot-read-subscriptions-from-stripe).
- `failed` with outcome `subscription_not_found_at_provider` is expected for test events whose
  subscription was deleted. For a real subscription it means the group's key belongs to
  another Stripe account or mode.
- An invoice or Checkout Session that names no subscription is answered `ignored_noop`.
  Earlier builds created a subscription row for it.
- A resent subscription event now stores the state Stripe holds when it is resent, not the
  state in the event. Resending any event of a subscription repairs it.
- `checkout.session.completed` no longer writes `pending`. Rows that still hold `pending` or
  an old status change at their next event; to change them now,
  [request a resync](../USAGE/stripe-billing/usage.md#queue-a-resync).
- Two subscription or purchase writes running at the same moment can deadlock in MySQL, as in
  earlier builds. A subscription write is now run again (up to 3 attempts). A purchase write
  is not: its event is answered `500` and repaired by Stripe's retry.
  [Billing writes lock only their own rows](#billing-writes-lock-only-their-own-rows) removes
  most of these deadlocks.

Mixed versions are safe. The earlier build runs against the new procedure and ignores
`applied`. The new build runs against the earlier procedure, treats every write as applied,
and has no protection against reads that finish out of order until the procedure is replaced.

To stop the webhook from calling Stripe without reverting the code, set
`STRIPE_WEBHOOK_SUBSCRIPTION_READ_ENABLED=false` and restart the API. Subscription events are
then handed to sync jobs and the plan changes when the worker runs them. It does not bring
back the earlier behavior: an event's own state is never stored.

## Billing writes lock only their own rows

Earlier builds checked who owns a customer, subscription, or purchase with one query over
several keys. It read every row of the table and kept a shared lock on each, so any two
billing writes running at once deadlocked and MySQL rolled one back, even for two different
users. The lookup every webhook delivery starts with locked the whole purchase table the same
way. From this build on, each check looks rows up by one indexed key and each write locks
its own row first ([architecture](../USAGE/stripe-billing/architecture.md#writes-running-at-the-same-moment)).
The ownership rules themselves did not change.

The check that a user can reach a billing group had a second problem. It read the view
`v_user_billing_group_access` inside `IF EXISTS`, a form in which MySQL builds the view for
every user, so each Checkout read the whole of `users` and the group and project tables and
kept a shared lock on every row. It now reads the view with a plain `SELECT`, reaches the
user's rows by index, and locks none. Who is let through did not change.

The change is in the database only: two new indexes on `billing_purchase_events`, and new
definitions of `sp_billing_assert_customer_upsert`, `sp_billing_assert_subscription_upsert`,
`sp_billing_assert_purchase_upsert`, `sp_billing_assert_purchase_scope`,
`sp_billing_customer_upsert`, `sp_billing_subscription_observe`,
`sp_billing_purchase_event_record`, and `sp_billing_resolve_event_scope`, and of the triggers
`trg_billing_customers_before_insert` and `trg_billing_checkout_intents_before_insert`. No
column or row changes, and no new code is needed to use it.

Deploy:

1. Add the indexes. The script reports what is missing and changes nothing until `--apply`:

   ```bash
   ./.venv/bin/python scripts/migrations/billing_purchase_indexes.py --env-file /secure/path/billing-db.env --expected-host <host>
   ```

   ```bash
   ./.venv/bin/python scripts/migrations/billing_purchase_indexes.py --env-file /secure/path/billing-db.env --expected-host <host> --apply
   ```

   MySQL builds them online, so the API and the worker keep running. The script gives up
   after 15 seconds if a long transaction holds the table, and can be run again: it adds only
   what is missing. It refuses to touch an index of the same name over other columns.
2. Replace the procedures and triggers as in
   [the delivery ledger records outcomes](#the-delivery-ledger-records-outcomes), steps 1 to 4.
3. Confirm both indexes are `present` by running the first command of step 1 again.

Do step 1 first. The new procedures also work without the indexes, but then a purchase write
and every webhook lookup still read and lock the whole purchase table. A fresh database gets
the indexes from `schemas/tables/12_billing_provider_facts.sql`, and the dev database from
`scripts/schema_sync.py`.

What stays as before:

- Two writes of a row that is not stored yet still deadlock: the first two writes of a user's
  first subscription in a group, and the first two writes of a new purchase. Starting a
  Checkout stores no purchase row; the first purchase event creates it. First writes of two
  different users deadlock occasionally, when their new rows are neighbours in an index. The
  subscription write is run again; a purchase event is answered `500` and repaired by
  Stripe's retry.
- `Subscription write lost a deadlock` in the API or worker log is that retry. A few around
  new subscriptions are expected; a steady stream for subscriptions that already exist means
  the procedures were not replaced.

To check that a purchase write no longer locks the table, run this in one session against a
purchase that exists and count the rows it reports. It should report a handful, not one per
purchase:

```sql
START TRANSACTION;
CALL sp_billing_assert_purchase_upsert('<purchase id>', '<user id>', '<project id>', '<group id>', 'stripe', '<purchase ref>', NULL, NULL);
SELECT OBJECT_NAME, INDEX_NAME, LOCK_MODE, COUNT(*) AS locks
FROM performance_schema.data_locks
WHERE THREAD_ID = (SELECT THREAD_ID FROM performance_schema.threads WHERE PROCESSLIST_ID = CONNECTION_ID())
  AND LOCK_TYPE = 'RECORD'
GROUP BY OBJECT_NAME, INDEX_NAME, LOCK_MODE;
ROLLBACK;
```

To check that the access check reaches one user's rows by index, look at the plan for a
user, project and billing group that exist:

```sql
EXPLAIN FORMAT=TREE
SELECT COUNT(*) FROM v_user_billing_group_access
WHERE user_id = '<user id>' AND project_id = '<project id>'
  AND billing_group_id = '<group id>' AND billing_group_provider = 'stripe';
```

The plan must show `Index lookup on ugm using uk_user_group_member (user_id=...)` and no
`Table scan`. A table scan means this MySQL version does not apply the filter inside the
view, and each Checkout reads every user again. This was verified on MySQL 8.0.46.

Also note `SELECT @@binlog_format`. With `ROW` the check locks nothing. With `MIXED` or
`STATEMENT`, the check inside the two triggers keeps a shared lock on the user's own
membership, group and project rows, and on the index gaps next to them, until the write
ends.

Rolling back: apply the procedure and trigger files of the previous release with that
release's `billing_scope_upgrade.py`. The indexes can stay; nothing else depends on them.

## One subscription per user and billing group

The database stores one live subscription per user and billing group. A second one is
charged by Stripe and its facts are refused, so the user pays and keeps the old plan. Four
changes contain this. They are application code only: no table, procedure, or trigger
changes. The flag and the repair do not depend on each other. The repair needs the first
change running in the worker: older code stores an expired subscription as `incomplete`
again.

| Change | Effect | Needs |
| --- | --- | --- |
| `incomplete_expired` is stored as `canceled` | A subscription whose first payment was never made stops holding the slot, and the user's next one is stored. It used to be stored as `incomplete`, for good | Deploying the code |
| `BILLING_CHECKOUT_REJECT_SECOND_SUBSCRIPTION` | A subscription Checkout for a user who already has a subscription is refused with `409` and `error_code` `EXT_8216`, before an intent is stored or Stripe is called | Consumers that handle the answer, then the flag |
| A user-level sync job is queued when a stored subscription ends | A subscription the database refused while the slot was taken is stored when the one that held it ends, not at its next invoice | Deploying the code to the API and the worker; the sync worker running, with the group's `sync_enabled` on |
| `scripts/migrations/billing_stuck_subscriptions.py` | Rows stored as `incomplete` before the first change are read from Stripe again | The sync worker running, with `BILLING_ENABLED` and the group's `sync_enabled` on |

Order:

1. Deploy the code with the flag off. From then on an `incomplete_expired` subscription is
   stored as `canceled`; consumers that showed `incomplete` for it now show `canceled`.
2. Tell the consumers about the `409`. They tell it apart from the idempotency conflict by
   `error_code`, send the user to the Portal, and stop offering a plan to a user whose status
   is `trialing`, `active`, `past_due`, `unpaid`, or `paused`
   ([change plan](../USAGE/stripe-billing/scenarios.md#change-plan)).
3. Set `BILLING_CHECKOUT_REJECT_SECOND_SUBSCRIPTION=true` and restart the API. Check that a
   subscription Checkout for a test user with an `active` plan gets `409` with `EXT_8216`, and
   that a credit purchase for the same user still gets `202`.
4. Repair the stuck rows ([below](#subscriptions-stuck-in-incomplete)).

What the flag does not cover: two subscription Checkouts opened before either is paid both
pass, and a subscription created in the Stripe Dashboard never goes through Checkout. With
the flag on, a failed read of the user's status answers `503`, so a database outage stops
subscription Checkouts; credit purchases are not affected.

Rolling back: set the flag to `false`, or deploy the previous code. A subscription stored as
`canceled` stays `canceled`, which is what Stripe holds for it.

### A subscription the database refused

An event of a second subscription is answered `200` and left `failed` with
`fact_write_rejected` in `billing_webhook_deliveries`. Stripe does not deliver it again and
no sync job is queued for it. It is stored later, by one of these:

1. The subscription that holds the slot ends and that end is stored as `canceled`. The
   webhook, or the worker if a sync job read the end, queues a `webhook_resync` job for the
   user with reason `subscription_ended`. The worker lists the customer's subscriptions and
   stores the current one
   ([reference](../USAGE/stripe-billing/reference.md#after-a-subscription-ends)).
2. Its own next event after the slot is free, normally its next invoice.
3. A [resync](../USAGE/stripe-billing/usage.md#queue-a-resync) for the user after the slot is
   free.

The jobs queued by the first:

```sql
SELECT status, source, last_error_redacted, COUNT(*)
FROM billing_sync_jobs
WHERE job_type = 'webhook_resync' AND JSON_EXTRACT(sanitized_metadata, '$.reason') = 'subscription_ended'
GROUP BY status, source, last_error_redacted;
```

- Every cancellation queues one of these jobs, also for a user with no other subscription.
  It costs one Stripe API call and stores the canceled subscription once more, which adds
  one row to `billing_entitlement_history`. `source` is `webhook` or `scheduled`.
- The job is queued only while the group's `sync_enabled` is on. With it off, the end is
  stored and nothing is queued.
- While both subscriptions are live the user pays for both. Cancel one in Stripe; the job
  does not do that.

### Subscriptions stuck in incomplete

Stripe keeps a subscription `incomplete` for 23 hours at most. A row still `incomplete` or
`pending` a day after it was created missed the last change: Stripe sends no more events for
an ended subscription, so nothing reads it again. Count them:

```sql
SELECT billing_group_id, status, COUNT(*)
FROM billing_subscriptions
WHERE provider = 'stripe' AND status IN ('incomplete', 'pending')
  AND created_at < NOW() - INTERVAL 1 DAY
GROUP BY billing_group_id, status;
```

List them with the repair script. Without `--apply` it changes nothing:

```bash
./.venv/bin/python scripts/migrations/billing_stuck_subscriptions.py --env-file .env --expected-host <db-host>
```

The report has one entry per row (row id, user id, billing group, status, creation time,
whether a Stripe id is stored, whether the group's sync is on as `group_sync_enabled`) and
the counts per group. It never reads or prints a Stripe id. Review it, then queue the repair
one billing group at a time:

```bash
./.venv/bin/python scripts/migrations/billing_stuck_subscriptions.py --env-file .env --expected-host <db-host> --billing-group-id <group-id> --apply
```

For each row `--apply` queues two sync jobs and edits nothing else:

1. a `subscription` job that reads that subscription from Stripe and stores what Stripe
   holds: `canceled` for one that expired unpaid, `active` for one whose payment was never
   recorded;
2. a `webhook_resync` job for the user, due 15 minutes later (`--resync-delay-minutes`), that
   lists the customer's subscriptions and stores the current one. This registers a
   subscription the user paid for while the slot was taken.

- `--apply` refuses to queue while `BILLING_ENABLED` is off in the environment it runs with,
  and queues nothing for a row whose group has `sync_enabled` off: the worker runs none of
  that group's jobs while it is off. Such a row shows `skipped` `group_sync_disabled` and is
  counted in `rows_skipped_group_sync_off`; turn the group's sync on and run it again.
- The script reads `billing_groups.sync_enabled`, so it needs the schema step of
  [upgrading to per-group capabilities](#upgrading-to-per-group-capabilities) first.
- A run handles 200 rows (`--limit`, up to 1000), oldest first. `more_than_limit` `true`
  means there are more: wait for the worker to finish them and run it again.
- Running it twice is safe. A job that is still queued is not queued again.
- The jobs have a lower priority than the ones webhooks queue, so live traffic goes first.
  Each job makes one Stripe API call with the group's key.
- A row without a stored Stripe id (`without_stripe_id`) cannot be read by id and gets only
  the user-level job. It is repaired only if the customer's current subscription in Stripe
  carries that row's `api_auth_subscription_ref`; otherwise it stays listed and needs a
  manual review.
- If the user-level job runs before the subscription job could (Stripe failed for the first
  read), its write is refused, it goes to `retry`, and it is stored on a later attempt.
- When the subscription job stores the row as `canceled`, the worker queues its own
  user-level job as well ([above](#a-subscription-the-database-refused)). It runs on the
  next pass, usually before the one this script delayed, so the customer's subscriptions
  can be listed twice: up to three Stripe API calls for a repaired row. That job has
  `source` `scheduled` and reason `subscription_ended`, so the query below does not count it.

Check the result when the worker has run the jobs:

```sql
SELECT job_type, status, last_error_redacted, COUNT(*)
FROM billing_sync_jobs
WHERE source = 'manual' AND JSON_EXTRACT(sanitized_metadata, '$.reason') = 'stuck_subscription_repair'
GROUP BY job_type, status, last_error_redacted;
```

Then run the dry-run again. A row that is still listed was not repaired: its job is in
`retry` (the worker tries 8 times over about 22 hours) or ended `failed` with the reason in
`last_error_redacted`. A subscription Stripe still reports as `incomplete` after a day is not
expected; look at it in the Stripe Dashboard.

The repair cannot be undone and does not need to be: it stores the state Stripe holds, and
adds snapshot and history rows.

From this build on a row leaves `incomplete` when the event Stripe sends at the end of the 23
hours is processed. Run the dry-run now and then: a row it lists means that event did not
arrive or was not applied, and the same `--apply` repairs it.

## Upgrading to per-group capabilities

Earlier builds gated each capability with global switches in the environment as well as with
the group's own flag. From this build on, `BILLING_ENABLED` is the only global switch and the
others are ignored ([kill switches](#kill-switches)). Checkout, Portal, provisioning,
webhooks, and the new sync capability are turned on per billing group and take effect on the
next request.

Before deploying, read each group's flags (`GET /admin/billing`). With `BILLING_ENABLED` on, a
flag that is on takes effect as soon as the new code runs, even where a retired switch kept it
off until now. Turn off any that must stay off.

1. Update the schema. Without `--apply` the script only reports what it would change:

   ```bash
   ./.venv/bin/python scripts/schema_sync.py --env-file <env> --apply
   ```

   It adds `billing_groups.sync_enabled`, off for every group, and replaces the billing
   procedures and triggers, among them the sync job claim
   (`schemas/stored_procedures/17_billing_provider_facts.sql`), which now skips the jobs of
   groups whose `sync_enabled` is off. Do not use `billing_scope_upgrade.py` from the sections
   above for this: it does not add the column, and the procedures and triggers it installs
   need it, so it refuses to run while the column is missing (`missing_columns` in its error).
   `scripts/schema_sync.py --verify` now also fails while `billing_groups.sync_enabled` is
   missing.

   The code already deployed keeps working: it ignores the column, and
   `sp_billing_group_set_capabilities` keeps its signature. Its worker, though, now claims only
   jobs of groups with `sync_enabled` on, and every group starts with it off: its jobs wait
   until the new image is deployed and sync is turned on (step 4).
   `scripts/migrations/billing_stuck_subscriptions.py` reads the column too, so run it only
   after this step.
2. Deploy the new image to the API and the worker. Update the schema first: until it is
   updated, the new code reads every group's sync as off and cannot turn it on, and the new
   worker claims every due job and puts it back as `retry` (`group_sync_disabled`) every 5
   minutes, using up one of the job's 8 attempts each time.
3. Keep `BILLING_ENABLED=true`. Delete the retired switches from the env file: they are
   ignored, and `billing.readiness.ignored_flags` in `/system/health` lists those still
   present.
4. For each group, turn on the capabilities it needs in the dashboard or with the admin API.
   The other four keep their values; `sync_enabled` starts off everywhere. Turn sync on right
   after the deploy: until then the group's queued jobs wait, and a subscription event of the
   group that cannot be read from Stripe or written is answered `500` instead of being handed
   to a sync job (Stripe retries it). The waiting jobs run once sync is on, with no restart.

   ```bash
   curl -X PUT "${BASE_URL}/admin/billing/${GROUP_HASH}/capabilities" \
     -H "Authorization: Bearer ${ACCESS_TOKEN}" \
     -H "Content-Type: application/json" \
     -d '{"webhooks_enabled": true, "sync_enabled": true}'
   ```

   Webhooks need the group's stored webhook secret; turn sync on together with them. Checkout
   and Portal also need a non-empty `BILLING_RETURN_URL_ALLOWLIST`.
5. Check each group:
   - `GET /admin/billing/{group_hash}`: `readiness.capabilities` shows what you turned on, and
     `readiness.missing` names no prerequisite of it.
   - Its jobs run. Ten minutes after its sync is on, no job of the group is left in `retry`
     with `last_error_redacted` `group_sync_disabled` (a job put back unrun is due again after
     5 minutes), and no `pending` job of it has been due for more than a few minutes:

     ```sql
     SELECT status, last_error_redacted, COUNT(*) AS jobs, MIN(not_before) AS oldest_due
     FROM billing_sync_jobs
     WHERE billing_group_id = '<billing group id>' AND status IN ('pending', 'retry')
     GROUP BY status, last_error_redacted;
     ```

   - A test delivery from Stripe to the group's endpoint is answered `200`.

Rolling back: deploy the previous image and restore the switches it reads. The column and
the procedures can stay, but the previous worker then claims only jobs of groups whose
`sync_enabled` is on, and the previous build cannot turn it on: leave it on for every group
whose jobs should run.

## Non-Destructive Rollback

Preferred rollback disables behavior and preserves evidence:

1. **Stop new provider actions**: turn off each affected group's `checkout_enabled`, `portal_enabled`, `webhooks_enabled`, and `sync_enabled` (`PUT /admin/billing/{group_hash}/capabilities` or the dashboard; no restart).
2. **Close generic billing if needed**: set `BILLING_ENABLED=false` if isolation requires it. The S2S routes then answer `401`, the webhook `503`, and the worker claims no job.
3. **Disable ingress/webhook intake**: block `/webhooks/stripe/*` at ingress and/or rotate Stripe webhook secret to stop new deliveries.
4. **Stop sync execution**: stop `src/workers/billing_sync_worker.py` (in Docker, `BILLING_ENABLED=false` from step 2 already idles it apart from the retention purge, and it claims no job of a group whose `sync_enabled` is off from step 1; `BILLING_SYNC_WORKER_ENABLED=0` removes the process) and any scheduler/one-shot job that can claim billing sync jobs.
5. **Disable consumer consumption**: consuming projects stop billing S2S pulls and fall back to local product behavior/free-default policy.
6. **Clear only billing/Stripe Redis namespaces when approved**: clean rate-limit, replay, idempotency, sync lock, and heartbeat keys in billing/Stripe namespaces only. Never clear local auth/session/refresh namespaces.
7. **Preserve additive schema and history**: leave `billing_*` schema, normalized current/history, purchase history, webhook ledger within retention, encrypted refs needed for evidence, raw quarantine until retention, audit, and activity rows intact once evidence exists.
8. **Rotate secrets if security-related**: rotate Stripe/billing secrets through secret management.

Redis cleanup scope, when approved:

```text
billing_rate:*
billing_s2s_read:*
billing_checkout_intent:*
billing_portal_session:*
billing_purchase_status:*
billing_resync:*
billing_webhook_delivery:*
billing_sync_job:*
billing_sync_lock:*
billing_retention_lock:*
stripe_rate:*
```

Do not clear unrelated `session:*`, `refresh_family:*`, `refresh_token:*`, `user_sessions:*`, API-key, Google OAuth, email, or Patreon namespaces as part of Stripe billing rollback.

Destructive schema rollback is refused in environments with any billing provider, customer, checkout intent, subscription, current entitlement, entitlement history, purchase event, purchase history, webhook delivery, sync job, raw quarantine, audit, or billing activity evidence.

## Evidence Checklist

- [ ] Feature flags captured by key name only.
- [ ] `/system/health` billing components captured without secrets.
- [ ] SDK/API version readiness captured.
- [ ] Bootstrap/schema readiness captured without raw provider refs.
- [ ] Fixture/webhook signature validation captured without signatures or payloads.
- [ ] S2S response reviewed for allow-listed fields only.
- [ ] Checkout/Portal responses reviewed for hosted URLs plus opaque local refs only.
- [ ] Activity evidence captured from `act-cat-091` through `act-cat-106` as counts/statuses only.
- [ ] Retention windows preserved.
- [ ] Rollback, if used, was non-destructive.
- [ ] No raw provider refs, secrets, signatures, payloads, HMACs, fingerprints, idempotency keys, payment-method details, receipt links, or consumer-owned credit amounts were pasted into incident records.

---

**Document Version**: 1.0
