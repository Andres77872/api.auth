# Email architecture

How a transactional email moves from a request to the provider, and the design choices behind
each step. Endpoint contracts and configuration are in [reference.md](reference.md); rollout and
recovery procedures are in the [email activation runbook](../../RUNBOOKS/email-activation.md).

## Components

| Component | Location | Role |
| --- | --- | --- |
| Enqueue paths | Activation and reset stored procedures in `schemas/stored_procedures/14_email_activation.sql`; `src/routes/internal_email.py` | Insert an `email_messages` row with an encrypted render payload |
| Outbox tables | `schemas/tables/09_email_activation_tables.sql` | `email_messages`, `email_delivery_attempts`, `email_provider_events`, `email_recipient_controls`, `email_suppressions`, `email_idempotency_keys`, `email_template_catalog`, `email_templates` |
| Worker | `src/workers/email_worker.py` | Claims, renders, sends, retries, dead-letters, purges |
| Providers | `src/Util/email/resend_provider.py`, `src/Util/email/mailpit.py`, `src/Util/email/fake_provider.py` | Deliver one rendered message |
| Templates | `src/Util/email/templates.py`, `src/Util/email/template_validation.py`, `src/Util/db/db_email_templates.py` | Resolve, validate and render templates |
| Admin template API | `src/routes/email_templates.py` | Edit, preview, test, disable, roll back |
| Webhook | `src/routes/email_webhooks.py` | Apply provider delivery events and suppressions |
| Config and guards | `src/Util/email/config.py` | Parse settings, readiness, no-real-send guard |
| Rate limiter | `src/Util/email/rate_limit.py` | Redis buckets for sends, consumes, resends and failed logins |
| Crypto helpers | `src/Util/email/security.py` | Recipient hashing, masking, link tokens, payload encryption |

## Delivery pipeline

1. MySQL accepts a message and fixes the provider, recipient digest, template revision, version and body digest. For a link, the same transaction issues the proof and completes the optional request receipt.
2. The worker claims one due row for its configured provider with `FOR UPDATE SKIP LOCKED`. The worker ID, random claim ID and lease must all match. An expired reservation can be reclaimed before dispatch starts.
3. The worker checks suppression, decrypts the variables and renders the pinned version. `sp_begin_email_dispatch` validates the current account, address, proof, expiry, template control and lease. The procedure stores an encrypted envelope and starts one numbered attempt. MySQL releases the locks before network I/O.
4. `sp_finalize_email_message` records the attempt and delivery outcome together. A repeated close can read its receipt without another transport call. Terminal transitions clear the encrypted variables, envelope and reservation.
5. `sp_receive_email_provider_event` records a verified callback independently of delivery attempts. The API tries to apply it immediately. The worker also matches pending receipts after provider acceptance and during its normal sweep.

### Retries and dead-lettering

A confirmed temporary rejection allows another attempt with the same sender, reply address,
content, destination and provider key. A permanent failure goes to `dead`. An unavailable
suppression check postpones the message and prevents a provider call. The worker respects
the lower of the row and worker attempt limits, the proof expiry and the retry window.

A timeout after submission or loss of the worker during dispatch leaves a `processing` row
with `delivery_phase=uncertain`. The ordinary claim query excludes it. Signed events can
resolve it. After the earlier of the validity deadline and 23 hours from first dispatch,
the worker closes it for review. A delayed acknowledgment cannot reopen a cancellation.
This is a local state guarantee. A provider may already have received an in-flight message.

### Run modes and retention

The worker claims one message per slot, up to `EMAIL_WORKER_BATCH_SIZE` messages per pass
(capped at 50). `--once` performs one pass without the retention purge. The long-running
worker reconciles expired dispatches, deferred session cleanup and provider events even
when sending is disabled.

The default purge cadence is 3,600 seconds. Zero disables periodic purge. The routine drops
spent or expired proofs and minimizes recipient details after 30 days. It clears disused
render data by its own deadline and removes expired event receipts after 30 days. Attempt
metadata is stripped after 365 days. Incident suppressions survive event retention.

### Deployment

The worker is a separate process; `src/main.py` does not start it.

- **Host**: `scripts/run_email_worker.sh` runs the worker from `.venv`. The application reads `.env` as configuration without executing shell commands.
- **Container**: `scripts/docker-entrypoint.sh`, the image's `CMD`, starts the email worker, the
  Patreon and billing workers and the API in one container, forwards SIGTERM/SIGINT, and exits
  when any of them exits. The worker ID is `EMAIL_WORKER_ID` or `container-$HOSTNAME`.

Configuration comes from the process environment and is read at import time, so the worker needs
the same database, Redis and email variables as the API. With delivery enabled but readiness
`not_ready`, the worker raises at start.

`GET /system/health` (valid access session) reports `email_provider` readiness and an
`email_worker` status: `disabled`, `not_ready`, `healthy` (a heartbeat exists) or `unknown` (no
heartbeat).

## Providers

`EmailProvider` (`src/Util/email/provider.py`) has `send`, `verify_webhook` and `health_check`.

| `EMAIL_PROVIDER` | Class | Notes |
| --- | --- | --- |
| `resend` | `ResendProvider` | Resend SDK; passes the message's idempotency key; webhooks verified with Svix |
| `mailpit` | `MailpitProvider` | Plain SMTP to `MAILPIT_SMTP_HOST:MAILPIT_SMTP_PORT` for local capture |
| `fake` | `FakeEmailProvider` | Records sends in memory; accepted only in a test runtime |

With delivery disabled the worker holds a `DisabledEmailProvider` and does not claim rows. The
webhook route always verifies with `RESEND_WEBHOOK_SECRET`, whatever `EMAIL_PROVIDER` is.

## Templates

### Storage and resolution

- `email_template_catalog` has one row per code: purpose, allowed and required variables,
  built-in or dynamic, enabled flag, `revision`, and who disabled it.
- `email_templates` keeps every version; one is active per code.
- Built-in codes also have in-code bodies in `src/Util/email/templates.py`.

Every code requires a readable, enabled catalog control. Five built-in codes start with a
known Python body digest. Patreon and credit notifications start with SQL version 1.
`scripts/generate_email_seeds.py --check` verifies the generated content. Reapplying seeds
does not edit a saved version. A missing or damaged version stops that delivery.

Edits and rollbacks affect new messages. Pending messages retain the accepted version and digest.
Disabling a code blocks delivery even for older versions. Preview can render a disabled draft
with sample variables.

### Rendering

The editor, preview, rollback, test send and worker check the same action contract. Each identity
link is the full destination of a visible HTML anchor and a standalone URL in plain text.
The path and trusted origin are checked again for real delivery. The Patreon proof code is
visible separately in both parts. Sensitive variables are forbidden in the subject, CSS,
hidden text, resource URLs and dynamic template definitions. The HTML renderer escapes values
and validates both the authored and rendered content.

## Idempotency

- Public and owner requests can use `Idempotency-Key`. MySQL reserves a keyed digest, confirms the effect and closes the receipt in one transaction. A conflicting intent cannot overwrite it.
- Outbound messages use their own provider key. Retries reuse the encrypted request. A provider call with an unknown result requires reconciliation.
- Webhooks use signed `svix-id` and a separate durable MySQL receipt. Delivery attempts never share their sequence with events. See [webhook events](reference.md#webhook-events).

## Rate limiting

`EmailRateLimiter` uses fixed-window Redis counters whose keys contain only hashes. Send buckets
are per purpose: recipient per hour and per day, user per hour, IP per hour. Consume, resend
cooldown and failed-login buckets protect the public flows. The limiter fails closed: if Redis is
unavailable, the request is refused. Limits are read at import time.

## Safety guards

- Development uses Mailpit. Production rejects Mailpit. Fake transport is restricted to
  test runtimes. Test sends from the template editor require a capture transport and
  a verified, unsuppressed email owned by the root operator.
- **Readiness.** `validate_email_readiness` returns `disabled`, `not_ready` (with `missing[]`) or
  `ready` from configuration alone. Send-test and the worker require `ready`.
- **Recipient privacy.** Addresses are hashed with `EMAIL_HASH_PEPPER` (HMAC-SHA-256) for lookups
  and shown masked; the plaintext `recipient_email` is kept only until the retention purge.
