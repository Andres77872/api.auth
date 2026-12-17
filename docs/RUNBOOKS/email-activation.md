# Email Activation & Transactional Auth Email Runbook

Operational runbook for optional activated emails, reset-link delivery, MySQL outbox worker, Resend/Svix webhooks, suppression handling, retention, and rollback.

## Scope

This subsystem is **transactional auth email only**: email activation links, self-service password reset links, admin-triggered reset links, delivery status, bounce, complaint, suppression, and audit events. It is not for marketing, newsletters, broadcast notifications, product updates, or preference-center email.

## Key Safety Rules

- Email is optional for registration, login, admin creation, root creation, and account use.
- Public verify/forgot/reset endpoints return generic `202 Accepted` for syntactically processable requests.
- `429 + Retry-After` is the only detailed public exception for rate limits.
- Activation/reset links never create sessions.
- `user_emails` is authoritative; the `v_users.email` read projection derives the activated primary address.
- Real provider sends must stay disabled in tests unless an explicit smoke-test opt-in is set.
- Webhooks must verify raw request bytes; do not parse and reserialize before Svix verification.
- A hard bounce or complaint flips the matching `user_emails` row to `status='suppressed'` (and clears `is_primary`), which removes that address from email login and password-reset resolution. Username login is unaffected. The `email_suppressions` hashed ledger blocks the worker from sending; the status flip is what excludes the address from the auth flows.
- Transactional templates are catalog-backed. `email_template_catalog` owns enabled/dynamic metadata and `email_templates` stores version history. Built-in templates may use in-code defaults only when enabled and no DB version exists.
- Admission fixes the template revision and digest. Edits affect future requests. Disabling the code still blocks pending messages.
- Template DB lookup failures fail closed in the worker: the message retries with `EMAIL_TEMPLATE_LOOKUP_FAILED`, rather than falling back and possibly bypassing a disabled/dynamic template state.
- `DELETE /admin/email-templates/{template_code}` means disable, not hard-delete. Pending/retry messages for that code are finalized `cancelled` with `EMAIL_TEMPLATE_DISABLED` when claimed.
- Activation-resend cooldown (`EMAIL_RESEND_COOLDOWN_SECONDS`) is enforced both at the route via Redis and inside `sp_user_email_resend_and_enqueue` (returns lifecycle `cooldown` and enqueues nothing) so a resend cannot be replayed within the window even if the Redis check is bypassed.

## Local capture stack

From the checkout, with Docker Compose v2 running, start or verify the private working instance.

```bash
python3 scripts/dev_email_stack.py up
python3 scripts/dev_email_stack.py check
```

The API listens on `http://127.0.0.1:8091` and the Mailpit inbox on `http://127.0.0.1:8025`.
The relay exposes only these two loopback ports. MySQL, Redis, the API, the worker and Mailpit
communicate on an internal Docker network. SMTP goes to the capture service. Keep both ports
private because local inbox access includes live development links. Anyone with local access can
read the inbox. Use synthetic addresses.

The first start creates a private `.dev/email-local/active/` directory and a dedicated MySQL
volume. The setup command generates independent credentials and checks for an empty schema.
It installs the canonical SQL and creates the local owner, project and groups. Read the initial
password for `root` from `BOOTSTRAP_ROOT_PASSWORD` in `setup.env`. Find the project and registration
group hashes in `instance.json` under `project` and `group`. Do not publish these files, execute
them in a shell or copy settings from other environments. Subsequent starts check the server,
project, schema and catalog before opening the API and starting the worker. If a check fails,
keep the incompatible instance separate and reprovision an empty destination. The setup command
never imports or deletes old users. Use `python3 scripts/dev_email_stack.py stop` to stop this
project without deleting the volume. Redis sessions and Mailpit captures are disposable.

The development entrypoint provides confirmation pages for activation and recovery. A GET
clears the link from the address bar without consuming it. Only an explicit form submission
sends the credential. Other deployments must provide their own pages on the trusted origin.

### Disposable acceptance instance

Run the exercise once on a fresh trial. It creates synthetic users and messages, waits through
the real resend cooldown, and verifies invalidation through login, validation and refresh.
It uses a different network, project, volume and credentials. The trial API and Mailpit use
loopback ports 8093 and 8026. From a checkout with the test dependencies installed, run

```bash
python3 scripts/dev_email_stack.py up --trial
.venv/bin/python -B scripts/check_email_trial.py
python3 scripts/dev_email_stack.py check --trial
python3 scripts/dev_email_stack.py stop --trial
```

When restarting the exercise from zero, retire only the resources of `api-auth-email-trial`
and its matching `.dev/email-local/trial/` configuration. Never reuse that volume for the working
instance. Do not remove a shared database, clear shared Redis keys or point older workers at
the new queue.

### Coordinated credit and browser checks

The two-process revocation check and worker restart drill need a running trial. Use a
fresh trial for an independent run. Keep it running through the grant check below.
The worker drill temporarily stops only the idle trial worker, restores it in a finally
block and checks for exactly one captured activation after two submissions.

```bash
python3 scripts/dev_email_stack.py up --trial
.venv/bin/python -I -B scripts/check_worlds_sessions.py
.venv/bin/python -I -B scripts/check_email_worker_pause.py --trial
```

The browser check uses a separate `--integration` installation.
That profile listens on IPv4 loopback. The API is on 8094, Mailpit on 8027, the consumer
on 5177, its BFF on 8017 and the test dashboard on 15780. Only this profile uses a
12-second recent sign-in window and a fixed link destination of `http://127.0.0.1:5177`.
Keep the same hostname in both builds and in CORS. The test server binds the development
ports only while the browser script is running.

The browser and grant checks use neighboring Worlds and SDK checkouts, the Worlds Python
environment, a disposable local MySQL 8.4 Unix socket under `/tmp`, and built UI assets
under `/tmp`. Set `LLM_PROFILE_TEST_MYSQL_SOCKET` to the private socket of the
network-isolated, disposable server. The test harness uses the local MySQL root user
to create and drop its own temporary schemas. Install Playwright in the Worlds test
environment and point `CHROMIUM_EXECUTABLE` at a local compatible browser if necessary.
Set `WORLDS_BUILD` and `DASHBOARD_BUILD` to the absolute output directories of the two
builds, each containing `index.html` and `assets/`. Build the consumer with
`VITE_API_BASE_URL=http://127.0.0.1:8017` and `VITE_MAINTENANCE_MODE=false`, and the dashboard
with `VITE_API_BASE_URL=http://127.0.0.1:8094`. From the identity repository, run

```bash
../magic-worlds-api/.venv/bin/python -I -B scripts/check_worlds_grants.py
python3 scripts/dev_email_stack.py check --trial
python3 scripts/dev_email_stack.py stop --trial
python3 scripts/dev_email_stack.py up --integration
../magic-worlds-api/.venv/bin/python -I -B scripts/check_worlds_browser.py "$WORLDS_BUILD" --dashboard "$DASHBOARD_BUILD"
python3 scripts/dev_email_stack.py check --integration
python3 scripts/dev_email_stack.py stop --integration
```

The grant script targets the trial. Its optional `--capacity` exercise adds 500 synthetic
messages. Run the account timing comparison in `scripts/check_public_email_pairs.py` on
a separate fresh trial so real IP quotas remain effective. Both stop commands keep their
volumes and configuration. Stopping and starting alone does not reproduce a clean install.

At startup, an enabled worker verifies the receipt indexes, status columns and revision
parameter before claiming anything. An incompatible schema returns exit 78. A database
check failure returns exit 75. The identity API advertises `receipts-and-status-v1` only on
current root session validations after startup checks. Keep creation, dispatch and refresh
paused when this capability is missing. Recover existing receipts by explicit lookup. Restart
the matching services after a successful schema check. Use a fresh synthetic installation
for a rollback rehearsal and keep earlier workers away from the new queue.

## Required Configuration

Production enablement requires `EMAIL_DELIVERY_ENABLED=true`, `EMAIL_PROVIDER=resend`, `RESEND_API_KEY`, `RESEND_WEBHOOK_SECRET`, sender address/domain verification, token/hash/idempotency peppers, payload key, MySQL 8.0+, Redis, and SPF/DKIM/DMARC.

Use `EMAIL_PROVIDER=mailpit` and `EMAIL_ALLOW_REAL_SEND_IN_TESTS=false` locally. Delivery is disabled in the example environment and enabled in the dedicated capture stack. The `fake` provider is reserved for explicit test runtimes.

**Development capture.** Set `APP_ENV=development` and `EMAIL_PROVIDER=mailpit`. The worker rejects real delivery in development. Use a dedicated capture network and independent secrets. Never source the environment as a shell script.

`EMAIL_RETENTION_PURGE_INTERVAL_SECONDS` controls how often the long-running worker invokes `sp_email_retention_purge` (default `3600`; `0` disables in-worker purging). All other `EMAIL_*` tuning vars (TTLs, rate limits, worker backoff) default from `auth_constants.py`/`email/config.py` when unset; set them explicitly per deployment for auditability.

Before rollout, confirm:

- Inventory each frontend's origin, email-request headers and link pages; configure exact HTTPS
  `ALLOWED_ORIGINS` entries and send `X-Public-Base-Url` for per-app destinations. Leave all
  public-base pin aliases unset for that mode. Add entries and headers before deploying the fix;
  see [client migration](../USAGE/client-authentication-guide.md#email-link-origins-and-client-migration).
- Stage a real email flow for every application. Untrusted origins must return `400` `VAL_3001`
  with no token issuance; missing/invalid trust configuration must return `503` `INT_7003`.
  Monitor these errors and delivery after release; correct configuration instead of restoring
  unsafe Host/wildcard fallbacks. Ingress should reject unknown API hosts and sanitize forwarding
  headers. Existing queued/sent emails retain their original URLs.
- MySQL is 8.0+ so worker claims can use `FOR UPDATE SKIP LOCKED`.
- Redis is reachable for session checks, rate limits and worker heartbeats. MySQL owns request receipts and signed event deduplication.
- Sender domain SPF/DKIM/DMARC records are verified by the provider.
- The worker process is deployed independently from the API: `python -m src.workers.email_worker`.
- Authenticated operators can access `/system/health` and `/admin/email/logs` without exposing recipient PII.

## Health Checks

`/system/health` requires a valid access session, but it is not admin-only.

```bash
curl -X GET "${BASE_URL}/system/health" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  -H "User-Agent: ops/1.0"
```

Check `email_provider`, `email_outbox` and `email_worker`. A healthy empty queue reports zero. If the outbox query fails, its status is `unknown` and both depth counters are null. Disabled email delivery should not make unrelated auth health fail.

## Queue Growth / Worker Down

Symptoms: `email_outbox.queue_depth` grows, oldest pending age rises, or `email_worker.status` is `unknown` while delivery is enabled.

Actions:

1. Verify `python -m src.workers.email_worker` is running.
2. Verify Redis is reachable for worker heartbeats and rate limits.
3. Verify MySQL 8 can execute `sp_claim_email_messages` with `FOR UPDATE SKIP LOCKED`.
4. Check `EMAIL_DELIVERY_ENABLED`; disabled delivery leaves rows durable but unsent.

## Provider Outage

Keep the worker running with `EMAIL_DELIVERY_ENABLED=false` to continue reconciliation and expiry. Check `pending_by_provider` before resuming. The provider is fixed on each row.

## DLQ / Dead Letters

Inspect sanitized attempts and `last_error_code`. A worker can reclaim an expired
`reserved` row. A `dispatching` row with a lost reply becomes `uncertain`. Do not reset
its status or generate a new provider key. Check the provider's receipt and the signed
event ledger. `uncertain_count` and `expired_dispatches` degrade health. Reconciliation
closes an unresolved delivery at its deadline, with a maximum of 23 hours. A terminal
message has no reusable encrypted envelope. Request a fresh link if the user still needs it.

## Webhook reconciliation

MySQL records the verified `svix-id` before the API sends `200`. The provider should
retry a `503`. Check `events_pending`, `events_overdue` (five minutes), and `events_review`.
The worker processes up to 50 pending receipts per pass, including while sending is paused.
Temporary bounces are ignored. Missing or ambiguous bounce classifications require review.
A projection failure is retried after 60 seconds. Contradictory references and events that
still cannot be matched or applied after 48 hours require investigation. The 30-day receipt purge does not lift a suppression.
Inspect only IDs, timestamps, status, reason and conflict counts. Keep the request body,
signature, proof, email address and rendered envelope out of diagnostics.

## Template Catalog Operations

- Use `POST /admin/email-templates` only for internal dynamic templates (`delivery_operation` or `security_notification`). Auth/reset/Patreon purposes remain built-in.
- Use `PUT /admin/email-templates/{template_code}` to save a new active version. If the template was disabled, a successful PUT re-enables it.
- Use `DELETE /admin/email-templates/{template_code}` to disable. Do not delete rows manually; version history is audit evidence and rollback material.
- Use rollback only after the target version validates. Rollback re-enables the template and bumps catalog `revision`.
- Monitor worker attempts for `EMAIL_TEMPLATE_DISABLED`, `EMAIL_TEMPLATE_LOOKUP_FAILED`, and `EMAIL_RENDER_FAILED` to distinguish intentional disablement, transient catalog unavailability, and invalid active content.

## Password Recovery / Change Delta

Password recovery and authenticated password change are a delta on this runbook, not a separate provider/outbox system.

Operational facts:

- `POST /auth/password/forgot`, `POST /auth/password/reset`, and admin reset-link requests reuse `user_emails`, `user_email_link_tokens`, `email_messages`, rate limits, idempotency, and provider delivery from this subsystem.
- Recovery is activated-email-only; pending, removed, suppressed, unknown, or legacy-only email identifiers keep generic public posture and do not enqueue recovery mail.
- `POST /auth/password/change` is authenticated, requires `current_password`, creates no replacement session, preserves the authorizing session, and revokes other sessions/families after success.
- Reset-link consumption creates no session and revokes existing sessions only after a successful password update.

### Reset-Link Security Design

Reset links are superseded per user, across `password_reset` and `admin_password_reset` and across all of the user's activated email addresses. The earlier implementation consumed only the presented token row; an attacker with an older unused link could reset the password again after recovery. Issuance now revokes earlier links atomically, and consumption invalidates all remaining reset siblings after success.

| Event | Result for previously issued reset links |
|---|---|
| Link A issued, then link B issued | A is revoked as `superseded`; B is valid. |
| B successfully resets the password | B is consumed; every remaining reset sibling is revoked. |
| Authenticated/manual password change or password-hash rehash | Old links fail verification against the current password state. |
| Profile update or login timestamp change | Recovery links remain usable until another invalidating event or expiry. |
| Issuance or consumption transaction fails | Token and password changes roll back together. |

The URL keeps the existing `lookup_id.secret` format with a cryptographically random 256-bit secret. The application computes its purpose-separated, peppered HMAC-SHA-256 verifier. The reset procedures bind that verifier to security-relevant user state before storing it:

```text
state = SHA256(HEX(users.id) + ":" + HEX(users.password_hash))
stored_verifier = SHA256("password-reset:v2:" + HEX(token_HMAC) + ":" + state)
```

Here `HEX` uses uppercase UTF-8 byte hex, and `state` is lowercase SHA-256 hex, matching MySQL. The user ID and salted password hash are included only inside server-side hashes; neither is added to the URL or returned to the caller. The random secret and keyed HMAC retain the existing guessing and offline-attack protections. Activation tokens keep their existing verifier format.

Both reset issuers and consumption acquire the same `users` row with `FOR UPDATE` before locking email/token rows. Consumption discovers the owner with an unlocked read, then rereads both the password and token with current locking reads. This prevents a waiting request from validating against a stale snapshot after a newer issuance, another reset, or a manual password change commits. Manual password writes already acquire the same user-row lock through their `UPDATE`. Only security-relevant row state enters the digest, so incidental user updates do not break links. [MySQL's locking-read documentation](https://dev.mysql.com/doc/refman/8.0/en/innodb-locking-reads.html) describes the current-read and exclusive-lock guarantees used here.

This follows [OWASP's password-recovery guidance](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html): random, securely stored, expiring, single-use tokens; generic public responses and rate limits; and invalidation of outstanding recovery links after recovery. [Django's password-reset implementation](https://github.com/django/django/blob/stable/5.2.x/django/contrib/auth/tokens.py) provides a primary-source precedent for binding recovery verifiers to the current salted password hash. The user-state binding complements explicit latest-link revocation; both are required for the behavior above.

Install the schema and service from the same revision into an empty development instance. Use `scripts/create_database.py --fresh-dev` with a dedicated Redis database. Never mix earlier access tokens, procedures or queue items with this release. A completed recovery revokes pending activation links and prior sessions in MySQL. The worker retries deferred Redis cleanup independently.

Regression coverage is in `tests/integration/test_password_reset_tokens_real_db.py`, without contacting a real provider. It requires a disposable `reset_verify_*` schema or the isolated Docker E2E service. It exercises both purposes, manual changes, legacy links, expiry and invalid secrets, rollback, concurrent issuance/consumption, and a consumer waiting on a manual password update.

Schema posture for password recovery (post-cleanup):

The canonical schema in `schemas/` is installed by the local stack with
`python scripts/create_database.py --fresh-dev`. An earlier outbox lacks dispatch evidence
and cannot be upgraded by replaying the stored procedures. `schema_sync.py --apply` refuses
incompatible delivery columns before running DDL. To keep an existing database, see
[Upgrade an existing email outbox](#upgrade-an-existing-email-outbox).

1. The fresh schema uses only hash-backed `user_email_link_tokens` for password recovery.
   Retired plaintext recovery storage must not reappear in fresh bootstrap or docs.
2. Confirm the modern reset objects exist after setup: `user_email_link_tokens` plus the
   password reset enqueue and consume procedures.
3. If recovery must be paused, disable the public reset/change routes at ingress/router; the hash-only
   reset-link storage stays intact regardless.

Monitor after rollout:

- reset outbox queue depth and oldest pending age
- `password_changed` activity volume
- `INT_7005` rates for change-password and email-link flows
- session/family revocation metrics after successful password changes and resets

## Upgrade an existing email outbox

`schema_sync.py` reports `Incompatible email schema` when the outbox predates dispatch
evidence. Upgrade a database whose users you keep in place:

1. Take a full dump of the database, then stop the API and every worker. The script refuses
   while another session uses the database.
2. Dry-run: `python scripts/migrations/email_outbox_rebuild.py --env-file <env> --expected-host <db host>`.
   It prints the plan, the rows it would archive and anything that blocks it.
3. Apply: the same command with `--apply`. It writes the outbox rows to
   `.migration-backups/email-outbox-<host>-<time>/email_outbox.sql`, replaces
   `email_messages` and `email_delivery_attempts` with empty canonical tables, and adds the
   columns and keys the other email tables gained.
4. Run `python scripts/schema_sync.py --env-file <env> --apply --verify`, then start the
   code of the same revision.

The script refuses when an outbox message is still pending, processing or waiting for a
retry, when existing rows would break a new unique key, or when a Patreon link proof exists
while `patreon_link_proofs` lacks `delivery_hash`. Finished messages are not carried over,
because the new outbox has no dispatch evidence for them. They stay in the backup file, and
references to them in `email_idempotency_keys` and `patreon_link_proofs` become NULL. To roll
back, restore the dump from step 1 and start the earlier code.

## Bounce / Complaint Spike

Confirm webhook signatures, sender DNS/authentication, and recipient source changes. Respect suppressions; do not manually bypass complaint or hard-bounce suppression. If the spike continues, disable delivery and investigate.

## Webhook Secret Rotation

1. Create/update the Resend webhook endpoint secret.
2. Deploy new `RESEND_WEBHOOK_SECRET`.
3. Verify valid Svix-signed `POST /webhooks/email/resend` events are accepted.
4. Verify invalid/missing signatures return `400` and do not mutate state.

## Resend API Key Rotation

Create a new least-privilege send key, deploy `RESEND_API_KEY`, restart workers, verify `/system/health`, prove a worker send, then revoke the old key.

## SPF / DKIM / DMARC

Configure the sender domain in Resend, add SPF/DKIM records exactly as provided, roll out DMARC conservatively, and set `EMAIL_SENDER_DOMAIN_VERIFIED=true` only after provider/domain checks pass.

### DKIM Selector Rotation

When rotating DKIM selectors, publish the new selector before removing the old one. Keep both selectors valid until provider verification and successful test delivery pass, then remove the retired selector after DNS TTL has elapsed. Do not enable production sends during an uncertain selector state.

## Retention / Anonymization

Use `sp_email_retention_purge` and `sp_anonymize_user_email_data`. Token rows and render payloads should be purged/anonymized after terminal/expiry windows; delivery attempts keep PII-stripped metadata; suppressions store hashed recipients only.

The long-running worker (`python -m src.workers.email_worker` via `run_forever`) now invokes `sp_email_retention_purge` automatically on the `EMAIL_RETENTION_PURGE_INTERVAL_SECONDS` cadence (default hourly), so transient render payloads and plaintext `recipient_email` are redacted, expired link tokens deleted, old delivery-attempt metadata stripped, and expired idempotency keys retired without an external cron. The purge is idempotent and safe under concurrent workers. If you run the worker only with `--once` (batch mode), it does **not** auto-purge — schedule `sp_email_retention_purge` separately (cron/systemd timer) in that deployment. `sp_anonymize_user_email_data(user_id)` remains the on-demand GDPR erasure path.

## Rollback

1. Set `EMAIL_DELIVERY_ENABLED=false`.
2. Keep a compatible worker running for event reconciliation while delivery is paused. Stop it before switching schema revisions.
3. Keep additive email tables for inspection.
4. Disable new email routes at ingress only if public API rollback is required.
5. Do not destructively drop email tables until retention/legal review is complete.
6. Do not restore plaintext reset tokens or temporary passwords as live recovery behavior during password-recovery rollback.
