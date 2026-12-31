# Email reference

The contract for the template admin API, the internal email routes, the provider webhook, and the
email configuration. Suite-wide rules are in [README.md](README.md#rules-and-caveats).

## Endpoints

### Template admin

Prefix `/admin/email-templates`. Access token (`Authorization: Bearer` or the `access_token`
cookie) of a root user. `{template_code}` is matched case-insensitively.

| Path | Method | Body | Purpose |
| --- | --- | --- | --- |
| `/admin/email-templates` | GET | — | List every code with its active version and state (no bodies) |
| `/admin/email-templates` | POST | [`TemplateCreateRequest`](#templatecreaterequest) | Create a dynamic code and activate version 1 |
| `/admin/email-templates/preview-new` | POST | [`TemplateCreateRequest`](#templatecreaterequest) | Render a new dynamic draft with synthetic values, without saving or reserving the code |
| `/admin/email-templates/{template_code}` | GET | — | Active subject and bodies, variables, in-code default, version history |
| `/admin/email-templates/{template_code}` | PUT | [`TemplateUpdate`](#templateupdate) | Validate and save a new active version; re-enables a disabled code |
| `/admin/email-templates/{template_code}` | DELETE | — | Disable the code; history is kept |
| `/admin/email-templates/{template_code}/preview` | POST | Optional [`TemplatePreviewRequest`](#templatepreviewrequest) | Render a draft or the active version with sample values |
| `/admin/email-templates/{template_code}/send-test` | POST | Optional [`TemplatePreviewRequest`](#templatepreviewrequest) | Send a rendered test to the caller's own activated address |
| `/admin/email-templates/{template_code}/rollback` | POST | [`TemplateRollbackRequest`](#templaterollbackrequest) | Re-activate a stored version; re-enables a disabled code |

### Internal email

Prefix `/internal/email`. Access token of a root user (`require_root_user`).

| Path | Method | Body | Success | Purpose |
| --- | --- | --- | --- | --- |
| `/internal/email/resolve-identity` | POST | `{"email": "..."}` | `200` | Find the active user who owns an activated address |
| `/internal/email/send-template` | POST | [Send-template body](#send-template-body) | `202` | Queue an email from a `delivery_operation` or `security_notification` template |
| `/internal/email/receipts/lookup` | POST | Same `Idempotency-Key` header and submitting root | `200` | Recover a receipt without admitting another message |
| `/internal/email/message-status/batch` | POST | `{"email_message_ids":["em-…"]}`, 1–200 unique IDs | `200` | Read credit notification states in one request |
| `/internal/email/message-status` | POST | `{"email_message_id": "em-..."}` | `200` | Read one outbox message's redacted state |

### Provider webhook

| Path | Method | Auth | Success |
| --- | --- | --- | --- |
| `/webhooks/email/resend` | POST | `svix-id`, `svix-timestamp`, `svix-signature` headers, verified over the raw body with `RESEND_WEBHOOK_SECRET` | `200` after durable receipt |

## Request bodies

### TemplateDraft

All three fields are required.

| Field | Rules |
| --- | --- |
| `subject_template` | One line, at most 255 characters |
| `html_template` | At most 65,535 bytes as UTF-8 (the `TEXT` column); see [draft validation](#draft-validation) |
| `text_template` | At most 40,000 characters and 65,535 bytes as UTF-8 |

### TemplateUpdate

Send all three draft fields and the positive integer `expected_revision` from the detail.
The revision is optional for legacy callers. The server compares the revision read before
validation with the locked catalog row inside the write transaction. Concurrent saves from
the same revision yield one new version and one `409`. Retain local edits for comparison.

### TemplateCreateRequest

`TemplateDraft` plus:

| Field | Required | Rules |
| --- | --- | --- |
| `template_code` | Yes | Lowercase snake_case, 1–100 characters, not a built-in code |
| `purpose` | Yes | `delivery_operation` or `security_notification` |
| `allowed_variables` | No | Identifier names; duplicates removed |
| `required_variables` | No | Must be a subset of `allowed_variables`; each must appear in the draft |

### TemplatePreviewRequest

Omit the body or all three draft keys to render the active version. Sending even one key
requires valid, nonempty `subject_template`, `html_template` and `text_template`. Explicit
empty strings, nulls and partial drafts are rejected. Only the server supplies sample values.
Preview and send-test also accept `expected_revision`. A stale revision returns `409`.

### TemplateRollbackRequest

| Field | Required | Rules |
| --- | --- | --- |
| `version` | Yes | An existing version number of this code |

### Send-template body

Credit notifications require `Idempotency-Key`. The API returns `422` if it is absent
or `503` if the deployment has not confirmed support for receipts and status revisions.
Use the legacy option only with other templates.

| Field | Required | Default | Rules |
| --- | --- | --- | --- |
| `recipient_email` | Yes | — | 3–320 characters; trimmed and lower-cased. Need not belong to a user. |
| `template_code` | Yes | — | Enabled code whose purpose is `delivery_operation` or `security_notification` |
| `variables` | No | `{}` | With `Idempotency-Key`, use only allowlisted string variables and omit server-provided `app_name` and `recipient_masked`. Legacy mode drops unknown variables and stringifies values. `action_url`, when present, must be an absolute `http`/`https` URL with a usable host. |
| `provider_idempotency_key` | No | `template-email-{email_message_id}` | Legacy mode only. At most 128 characters and unique per provider. |
| `notice_generation` | No | `1` | Integer in 1–4294967295, fixed across replays |
| `priority` | No | `4` | 0–9; lower values are claimed first |

## Draft validation

`validate_template_draft` runs on create, update, preview and send-test drafts, and on the stored
version before a rollback. It stops at the first violation and returns it as `400` `VAL_3001`.

1. Subject, HTML and text are present and within the length limits; the subject is one line.
2. Every `$name` or `${name}` placeholder is in the code's allowed variables. A stray `$` is an
   error; write `$$` for a literal dollar sign.
3. Both bodies must show required content. Use the complete action placeholder as the
   `href` of a visible HTML link and place the URL on its own line in plain text. Show a
   Patreon proof code separately in both bodies. Only controlled cosmetic variables may
   appear in identity subjects. Dynamic templates cannot declare identity secrets.
4. HTML safety:
   - allowed tags: `html`, `head`, `body`, `title`, `meta`, `style`, `table`, `thead`, `tbody`,
     `tfoot`, `tr`, `td`, `th`, `div`, `span`, `p`, `br`, `hr`, `a`, `img`, `h1`–`h6`, `strong`,
     `b`, `em`, `i`, `u`, `small`, `blockquote`, `ul`, `ol`, `li`, `center`, `font`;
   - no `on*` attributes, no `srcdoc`, no `<meta http-equiv="refresh">`;
   - Dynamic URL attributes are checked after substitution. Use absolute `http` or
     `https` URLs with a host, or `mailto` in `href`. Action links follow their specific
     route and origin rules. Relative secondary assets remain available in built-in templates.
   - `style` values contain no `expression(`, `javascript:`, `vbscript:`, `@import`,
     `behavior:` or `-moz-binding`.
5. The draft renders with the code's sample values.

Common messages: `template uses variables outside the allowlist: ...`,
`template must reference the required variable(s): ...`,
`template contains an invalid $ placeholder`, `disallowed HTML tag <script>`,
`unrecognized HTML tag <...> is not permitted in email templates`.

## Template variables

Values are HTML-escaped in the HTML part. When a message does not supply them, `app_name`,
`recipient_masked`, `expires_in`, `support_email` and `event_title`
can use built-in defaults. Required business fields such as `message` and `status_summary` must be supplied. Any other placeholder used in the template must be supplied, even
if it is not required, or rendering fails. Required variables must have a non-empty value.

Activation and password-reset emails set `expires_in` from the configured link lifetime (see
[Configuration](#configuration)): whole days from two days up read "2 days", whole hours read
"1 hour" or "24 hours", and anything else reads in whole minutes, rounded down ("90 minutes").

| Code | Allowed variables |
| --- | --- |
| `email_activation` | `app_name`, `recipient_masked`, `expires_in`, `support_email`, `activation_link` |
| `password_reset` | `app_name`, `recipient_masked`, `expires_in`, `support_email`, `reset_link` |
| `admin_password_reset` | Same fields as `password_reset` plus `admin_notice`. The server supplies this fixed notice. Both bodies must display it. |
| `security_notification` | `app_name`, `support_email`, `event_title`, `message` |
| `delivery_operation` | `app_name`, `support_email`, `status_summary` |
| `email_credit_grant_notification` | `app_name`, `recipient_masked`, `credits`, `action_url`, `expires_at`, `support_email`, `expires_in` |
| `patreon_link_proof` | `app_name`, `recipient_masked`, `expires_in`, `expires_at`, `support_email`, `patreon_link_proof_url`, `proof_token`, `lookup_id` |
| Dynamic codes | The `allowed_variables` given at creation |

Rendered messages carry the headers `X-Transactional-Scope: auth_transactional`,
`X-Template-Code`, `X-Template-Version` (stored versions), `X-Template-Revision` and
`X-Entity-Ref-ID` (the message ID). `List-Unsubscribe` is never added.

## Responses

### Template list and detail

`GET /admin/email-templates` returns `templates` (sorted by code) and `generated_at`:

```json
{
  "templates": [
    {
      "template_code": "email_activation",
      "purpose": "email_activation",
      "subject_template": "Activate your $app_name email",
      "source": "code",
      "version": null,
      "is_customized": false,
      "is_enabled": true,
      "is_dynamic": false,
      "revision": 1,
      "disabled_at": null,
      "disabled_by": null,
      "required_variables": ["activation_link"],
      "allowed_variables": ["activation_link", "app_name", "expires_in", "recipient_masked", "support_email"]
    }
  ],
  "generated_at": "2026-09-24T12:00:00Z"
}
```

`source` is `db` when a stored version is active and `code` when the in-code default is used;
`is_customized` is `source == "db"`. The list reads the catalog once and checks every code as
the detail route does: a missing or damaged control fails the whole list with that route's
error (`404`), and an unreadable catalog with `400`. `GET /admin/email-templates/{template_code}` adds
`html_template`, `text_template`, `default` (the in-code subject and bodies for built-in codes,
`null` for dynamic ones) and `versions[]` (`version`, `subject_template`, `is_active`,
`created_at`).

`field_rules` lists `subject_variables`, `direct_link`, `both_bodies`, `standalone_text`
and `forbidden_body_variables`. Clients use the rules as authoring hints. Server validation
still checks the complete rendered message. `test_delivery` is an advisory result for the
current operator. Possible values are `available`, `disabled`, `no_verified_address`,
`capture_unavailable`, `blocked` and `unavailable`. Reading the detail consumes no send
quota. The final request checks the current recipient, suppression status, operator,
revision, capture transport and rate limits.

### Write responses

| Route | Response fields |
| --- | --- |
| `POST /admin/email-templates` | `success`, `template_code`, `purpose`, `version` (`1`), `revision`, `is_dynamic`, `is_enabled`, `used_variables`, `created_at` |
| `PUT /admin/email-templates/{template_code}` | `success`, `template_code`, `version`, `revision`, `is_enabled` (`true`), `used_variables`, `updated_at` |
| `DELETE /admin/email-templates/{template_code}` | `success`, `template_code`, `is_enabled` (`false`), `revision`, `disabled_at` |
| `POST .../rollback` | `success`, `template_code`, `version`, `revision`, `is_enabled` (`true`), `rolled_back_at` |
| `POST .../preview` or `POST .../preview-new` | `template_code`, `revision` (null for a new draft), `subject`, `html`, `text`, `sample_variables`, `generated_at` |
| `POST .../send-test` | `success`, `template_code`, `recipient_masked`, `provider`, `sent_at` |

`used_variables` is sorted. Update, disable and rollback increment the catalog `revision`; create
starts it at `1`.

```json
{
  "success": true,
  "template_code": "email_activation",
  "version": 5,
  "revision": 8,
  "is_enabled": true,
  "used_variables": ["activation_link", "app_name", "expires_in", "recipient_masked"],
  "updated_at": "2026-09-24T12:00:00Z"
}
```

Preview and send-test use the same render path as the worker, so the HTML matches a real send.
Send-test adds the subject prefix `[TEST] ` and the header `X-Email-Template-Test: true`.
It sends directly to Mailpit or an explicit test fake. Success confirms capture only.

### Internal responses

`POST /internal/email/resolve-identity`:

| Case | Fields |
| --- | --- |
| No active user has the address as an activated, non-removed email | `matched: false`, `email`, `email_masked` |
| Match | `matched: true`, `email`, `email_masked`, `user_hash`, `username`, `user_type`. With several matches, the primary email wins, then the earliest activation. |

`POST /internal/email/send-template` returns `202`:

```json
{
  "accepted": true,
  "email_message_id": "em-5b0c3f5e-1f0a-4c1e-9d0b-2a6f1d2e3c4b",
  "lifecycle_status": "template_email_enqueued",
  "template_code": "delivery_operation"
}
```

For a recoverable admission, persist one `Idempotency-Key` per intent and generation before
sending. Its format is `v1.<10-digit Unix seconds>.<32 random lowercase hex digits>`.
Supply `notice_generation` as a positive integer (default 1), allowlisted string variables
and no transport key. The initial window is 24 hours, with at most five minutes of clock
skew into the future. A matching replay returns the original `202` receipt, even if
the current template or provider changed. An incompatible intent returns `409`.

With the same verified root, `POST /internal/email/receipts/lookup` returns the same four
fields with `200`. Only `404` with `EMAIL_RECEIPT_NOT_FOUND` indicates absence. Recheck
eligibility and use the same key and intent. Keep uncertain attempts for lookup after a
timeout, service interruption or malformed receipt. Stop on `410`. Receipts are retained
for at least 30 days and through outstanding reconciliation. After purge the initial window
still prevents admitting an expired key. A lookup never admits or restarts a message.

`POST /internal/email/message-status/batch` returns an `items` array. Each item has only
`email_message_id`, `purpose` (`delivery_operation`), `template_code`
(`email_credit_grant_notification`), `status`, positive integer `revision` and Boolean
`uncertain`. Match the ID exactly. Ignore older revisions, contradictory repeated
revisions, duplicates and unrelated IDs. Keep the last known data on omissions or
service errors. A message in reconciliation or with expired reconciliation remains
unsafe to retry. The lookup is read-only and never triggers another delivery.

`POST /internal/email/message-status` returns `email_message_id`, `purpose`, `template_code`,
`recipient_masked`, `provider`, `provider_message_id`, `status`, `attempt_count`,
`max_attempts`, `sent_at`, `terminal_at`, `last_error_code`, `created_at` and `updated_at`. The
recipient address, body and variables are never returned.

## Error codes

### Template admin errors

| Status | Code | When |
| --- | --- | --- |
| `401` | `AUTH_1003` | Missing, invalid or expired access token |
| `403` | `AUTHZ_2001` | Caller is not a root user ("ROOT access required to manage email templates") |
| `404` | `NF_4004` | Unknown `template_code`, or rollback to a version that does not exist |
| `409` | `CONF_5004` | Create with a `template_code` that already exists |
| `409` | — | Preview, update or test request with an outdated catalog revision |
| `400` | `VAL_3001` | Request body fails schema validation ("Request validation failed") |
| `400` | `VAL_3001` | Create: code not snake_case or collides with a built-in; purpose not allowed; invalid variable names; required not a subset of allowed |
| `400` | `VAL_3001` | Draft fails [validation](#draft-validation), or the stored version fails it on rollback |
| `400` | `VAL_3001` | "Email template state is unavailable" (catalog could not be read) |
| `400` | `VAL_3001` | Send-test: template disabled; no activated email ("You have no verified email address on file ..."); "Email delivery is not ready (status: ...)"; "Test email could not be sent by the provider" |
| `503` | `INT_7003` | Direct test delivery requires a capture transport and a successful eligibility check. |
| `400` | `INT_7005` | Send-test: "Too many test emails; please wait before sending another" |

### Internal email errors

| Status | `error.message` | When |
| --- | --- | --- |
| `401` | — | Missing, invalid or expired access token |
| `403` | "Root user access required" (`AUTHZ_2002`) | Caller is not a root user |
| `400` | "Request validation failed" | Body fails schema validation (lengths, `priority` range) |
| `422` | `valid email is required` | Address has no `@`, contains spaces, or is too long |
| `422` | `template_code is invalid` / `template_code is disabled` | Unknown or disabled code |
| `422` | `template_code is not allowed for internal template delivery` | Purpose is not `delivery_operation` or `security_notification` |
| `422` | `valid action_url is required` / `template variables are invalid` | Bad `action_url`, or a required variable is missing or empty |
| `409` | Duplicate entry (`CONF_5004`) | `provider_idempotency_key` already used for this provider |
| `503` | `Transactional email template state is unavailable.` / `Transactional email is not configured.` | Catalog unreadable, or email config (peppers, payload key) invalid |
| `404` | `email_message_id not found` | Unknown message ID on `message-status` |

`422` responses carry `error.code` `VAL_3001`.

### Webhook errors

| Status | When |
| --- | --- |
| `400` | Missing, duplicated or invalid Svix headers, stale signature or invalid signed object |
| `413` | Body exceeds the API limit |
| `503` | Verification configuration unavailable or MySQL did not confirm durable receipt |

## Webhook events

The API verifies the exact bytes and stores one minimal receipt per provider and signed
`svix-id`. A `200` confirms persistence, including duplicate and ignored events.
A duplicate with different signed content raises a conflict flag and preserves the original.
See [Resend webhook delivery](https://resend.com/docs/webhooks/create-webhook) and
[signature verification](https://resend.com/docs/webhooks/verify-webhooks-requests).

| Event | Effect |
| --- | --- |
| `email.sent` | Records provider acceptance |
| `email.delivered` | Marks delivery unless a stronger result exists |
| `email.suppressed` | Blocks subsequent transport |
| `email.bounced` | A permanent bounce withdraws the channel and blocks delivery. An explicit temporary bounce is ignored. Unknown bounce classifications require review. |
| `email.complained` | Withdraws the channel and blocks delivery |
| Other types | Records an ignored receipt |

Match by provider and external message ID. The signed delivery reference and matching mailbox
digest can resolve a submission with an unknown outcome. A contradictory local ID, digest,
reference or ambiguous recipient requires review. Cancelled and dead messages stay closed.
Duplicate and lower-priority events do not create transport attempts. An earlier permanent
bounce or complaint survives a later delivery event.

The worker checks pending receipts in groups of 50. Events waiting five minutes degrade
health. Unmatched receipts move to review at 48 hours. Receipt retention is 30 days.
The API stores no raw event, signature, subject or recipient address in the receipt.

## Outbox statuses and worker error codes

| Status | Meaning |
| --- | --- |
| `pending` | Queued, not yet claimed |
| `processing` | Only an expired `reserved` claim can be reclaimed. A timed-out `dispatching` attempt becomes `uncertain` pending reconciliation. |
| `retry` | Failed; waiting for `next_attempt_at` |
| `sent` | Accepted by the provider |
| `delivered`, `bounced`, `complained` | Set by webhook events |
| `suppressed` | A local block prevented submission or the provider reported suppression |
| `dead` | Retries exhausted or permanent failure |
| `cancelled` | Revoked, expired, superseded or consumed proof, disabled template, ineligible user or erasure |

| `last_error_code` | Outcome |
| --- | --- |
| `EMAIL_SUPPRESSED` | `suppressed` |
| `EMAIL_TEMPLATE_DISABLED` | `cancelled` |
| `EMAIL_TEMPLATE_LOOKUP_FAILED` | `retry` (template catalog unreadable) |
| `EMAIL_RENDER_FAILED` | `dead` at once (render error or missing recipient) |
| `EMAIL_PROVIDER_FAILED` | Known temporary rejection. Retry while the proof, attempt budget and retry window permit it. |
| `EMAIL_PREPARATION_FAILED` / `EMAIL_PREFLIGHT_FAILED` | Retry authorization before contacting the provider |
| `EMAIL_SUPPRESSION_UNAVAILABLE` | Postpone delivery pending an explicit suppression decision |
| `EMAIL_PROVIDER_REJECTED` | `dead` after an explicit permanent rejection. See the provider's reason below. |
| `EMAIL_DELIVERY_UNCERTAIN` | `processing` pending reconciliation, excluded from ordinary claims |
| `EMAIL_RECONCILIATION_EXPIRED` | `dead` after the reconciliation deadline |
| `EMAIL_NO_LONGER_ELIGIBLE` / `EMAIL_PROOF_CLOSED` | `cancelled` after eligibility or proof loss |

When the provider refuses or fails a send, `email_delivery_attempts.response_metadata` keeps its
reason under `provider_error`: `http_status`, `error_type` and `error`, the message without
addresses, links or tokens. The worker logs the first two.

## Configuration

`load_email_config` in `src/Util/email/config.py` reads these variables. `.env.example` is the
maintained template.

### Delivery and provider

| Variable | Default | Meaning |
| --- | --- | --- |
| `EMAIL_DELIVERY_ENABLED` | `false` | Master switch. When false, rows stay queued and the worker sends nothing. |
| `EMAIL_PROVIDER` | `fake` | `resend`, `mailpit` or `fake`. `fake` is ready only in a test runtime. |
| `EMAIL_FROM_ADDRESS` | — | Sender: one mailbox, bare or `Name <addr>`. Required; a malformed value makes readiness `not_ready`. Quotes around the whole value are dropped. |
| `EMAIL_REPLY_TO_ADDRESS` | — | Optional single mailbox, bare or `Name <addr>`. A malformed value makes readiness `not_ready`. |
| `EMAIL_SENDER_DOMAIN_VERIFIED` | `false` | Must be `true` for `resend` when `APP_ENV` is `prod` or `production` |
| `EMAIL_ALLOW_REAL_SEND_IN_TESTS` | `false` | Allows `resend` sends in a test runtime (provider smoke tests only) |
| `APP_ENV` | — | `test`, `testing` or `pytest` marks a test runtime; unset also counts as test under pytest |
| `AUTH_EMAIL_PUBLIC_BASE_URL` | — | Validated pin for activation/reset/Patreon links; optional path prefix. HTTPS outside explicit dev/test. Overrides per-app selection; aliases `PUBLIC_AUTH_BASE_URL`, then `BASE_URL`. See [README.md](README.md#rules-and-caveats). |

### Resend and Mailpit

| Variable | Default | Meaning |
| --- | --- | --- |
| `RESEND_API_KEY` | — | Required for `resend` readiness |
| `RESEND_WEBHOOK_SECRET` | — | Svix signing secret; required for `resend` readiness and for the webhook |
| `RESEND_WEBHOOK_TOLERANCE_SECONDS` | `300` | Can tighten the 300-second Svix verification window |
| `MAILPIT_SMTP_HOST`, `MAILPIT_SMTP_PORT` | — | Required for `mailpit` readiness |
| `MAILPIT_API_BASE_URL` | — | Parsed; used only by e2e tests |

### Secrets

All four are required; `load_email_config` fails without them.

| Variable | Meaning |
| --- | --- |
| `EMAIL_TOKEN_PEPPER` | HMAC pepper for link tokens |
| `EMAIL_HASH_PEPPER` | HMAC pepper for recipient hashes (suppression, rate-limit keys, `recipient_hash`) |
| `EMAIL_IDEMPOTENCY_PEPPER` | Pepper for idempotency keys |
| `EMAIL_RECEIPT_PREVIOUS_PEPPER` | Optional previous value for verifying internal receipt replays during rotation. Keep it until all older receipts expire, including reconciliation. Rotate once per recovery window. This does not rotate public idempotency keys. |
| `EMAIL_PAYLOAD_KEY` | Fernet key (URL-safe base64, 32 bytes) that encrypts render payloads |

### Lifetimes and retention

| Variable | Default | Meaning |
| --- | --- | --- |
| `EMAIL_ACTIVATION_TOKEN_TTL_SECONDS` | `86400` | Activation link lifetime; the email's `expires_in` text is derived from it (`86400` reads "24 hours") |
| `EMAIL_PASSWORD_RESET_TOKEN_TTL_SECONDS` | `3600` | Reset link lifetime; the email's `expires_in` text is derived from it, not fixed (`3600` reads "1 hour") |
| `EMAIL_IDEMPOTENCY_TTL_SECONDS` | `86400` | Lifetime of email-route idempotency records |
| `EMAIL_TERMINAL_RETENTION_DAYS` | `30` | Sets `payload_purge_at` for `send-template` messages only; the purge procedure also clears data after a fixed 30 days |
| `EMAIL_DELIVERY_ATTEMPT_RETENTION_DAYS` | `365` | Parsed but not used; the purge procedure uses a fixed 365 days |
| `EMAIL_RETENTION_PURGE_INTERVAL_SECONDS` | `3600` | How often the long-running worker calls `sp_email_retention_purge`; `0` disables |

### Worker

| Variable | Default | Meaning |
| --- | --- | --- |
| `EMAIL_WORKER_POLL_SECONDS` | `5` | Sleep between drains |
| `EMAIL_WORKER_BATCH_SIZE` | `25` | Rows claimed per drain |
| `EMAIL_WORKER_LEASE_SECONDS` | `300` | Claim lease |
| `EMAIL_WORKER_MAX_ATTEMPTS` | `8` | Fallback attempt budget; rows carry their own `max_attempts` (`8` when enqueued) |
| `EMAIL_WORKER_BACKOFF_SECONDS` | `10,30,120,600,1800,3600,7200,14400` | Retry caps; the delay is random between 0 and the cap |

### Rate limits

Read once at import; restart the API after changing them. Keys are hashed; Redis errors fail
closed.

| Variable | Default | Bucket |
| --- | --- | --- |
| `EMAIL_SEND_RECIPIENT_HOURLY_LIMIT` | `3` | Sends per recipient per hour, per purpose |
| `EMAIL_SEND_RECIPIENT_DAILY_LIMIT` | `10` | Sends per recipient per day, per purpose |
| `EMAIL_SEND_USER_HOURLY_LIMIT` | `5` | Sends per user per hour, per purpose |
| `EMAIL_SEND_IP_HOURLY_LIMIT` | `20` | Sends per IP per hour, per purpose |
| `EMAIL_CONSUME_LOOKUP_HOURLY_LIMIT` | `5` | Link consumes per lookup ID per hour |
| `EMAIL_CONSUME_IP_HOURLY_LIMIT` | `30` | Link consumes per IP per hour |
| `EMAIL_RESEND_COOLDOWN_SECONDS` | `60` | Cooldown between resends |
| `EMAIL_LOGIN_IDENTIFIER_FAILURE_LIMIT`, `EMAIL_LOGIN_IDENTIFIER_FAILURE_WINDOW_SECONDS` | `10`, `900` | Failed logins per identifier and IP |
| `EMAIL_LOGIN_ACCOUNT_FAILURE_LIMIT`, `EMAIL_LOGIN_ACCOUNT_FAILURE_WINDOW_SECONDS` | `30`, `900` | Failed logins per identifier across IPs |

Send-test uses the send buckets under the purpose `email_template_test`. The login buckets are
enforced by `POST /auth/login` and answer `429` with `Retry-After`.

### Readiness

`validate_email_readiness` checks configuration without calling the provider:

| Status | When |
| --- | --- |
| `disabled` | `EMAIL_DELIVERY_ENABLED` is false |
| `not_ready` | A key listed in `missing[]` is absent or invalid: a missing or malformed `EMAIL_FROM_ADDRESS`, a malformed `EMAIL_REPLY_TO_ADDRESS`; for `resend`, `RESEND_API_KEY`, `RESEND_WEBHOOK_SECRET` and (production) `EMAIL_SENDER_DOMAIN_VERIFIED`; for `mailpit`, host and port; `EMAIL_PROVIDER` when it is unknown, or `fake` outside a test runtime |
| `ready` | Everything required is present |

Send-test and the worker require `ready`; with delivery enabled but not ready, the worker refuses
to start. In the Docker image that also stops the API, because the container exits when any of its
processes does.

## Redis keys

| Key | TTL | Purpose |
| --- | --- | --- |
| `email_rate:{bucket}:{digest}` | Bucket window | Rate-limit counters |
| `email_cooldown:{purpose}:{digest}` | Cooldown | Resend cooldown |
| Worker heartbeat | 120 seconds | Written after each drain; read by `GET /system/health` |
