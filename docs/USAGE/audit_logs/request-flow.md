# Audit logs request flow

How a request is recorded, and how each read endpoint assembles its answer. Components and
tables are described in [architecture.md](architecture.md).

## Capturing a request

Middleware runs outermost first: `RequestBodyLimitMiddleware`, then
`AuthContextMiddleware`, `APIAuditMiddleware`, `RequestValidationMiddleware` and CORS,
then the route.

```text
request
  -> RequestBodyLimitMiddleware
       reject declared lengths over 8 MiB before reading or audit work
       meter actual bytes during downstream reads; stop at the first over-limit chunk
  -> AuthContextMiddleware
       X-API-Key present (and path is not /auth/validate or /auth/validate-api-key)?
         validate the key -> request.state.user, session_id = key ID, auth_method = "api_key"
       else Bearer token or access_token cookie?
         validate_session -> request.state.user, session_id = the token's session_id claim, auth_method = "session"
       never rejects the request
  -> APIAuditMiddleware
       skip if OPTIONS, or path is /ping, /system/ping, /health, /metrics, /docs, /redoc,
       /openapi.json, /documentation, /auth/validate or /webhooks/email (exact or sub-path)
       read user, session_id (never token bytes), project and auth_method from request.state
       redact headers/query; enable capture of at most 64 KiB during normal body reads
       start a monotonic clock (time.perf_counter)
       CALL sp_log_api_request  (synchronous, before the route runs; response_status = 0)
  -> RequestValidationMiddleware, CORS, route handler
  <- response
       duration_ms = clock reading when the response is ready (also when the handler raised)
       compute security_event and tags from path, method, status and user type
       attach a background task: update bounded request capture, then CALL sp_update_api_response
         (status, is_success = 2xx or 3xx, tags, security_event, resource guess),
         then UPDATE duration_ms with the measured value,
         in one transaction, preserving the initial request_timestamp
  <- response sent, then the background task runs
```

Consequences:

- A request that enters audit middleware is recorded even if the handler crashes.
  Missing `User-Agent` and streamed body overflows are recorded too. Declared oversized
  requests are rejected before audit and appear only in structured body-limit warnings.
- Until the background task runs, the row shows `response_status = 0` and `is_success = null`.
- `duration_ms` is the middleware's measurement, not a difference of the stored timestamps: those
  are whole seconds. The procedure does not write it, so a row completed by older code during an
  upgrade has `duration_ms = null`.
- `is_success` is true for 2xx and 3xx. The OAuth flows answer `303` and `307`, and a redirect is
  not a failure.
- Audit capture does not force a body read. Complete JSON up to 64 KiB is redacted;
  larger/incomplete bodies contain omission notes, and raw webhook bodies stay excluded.
  `request_size_bytes` counts actual bytes read; metadata records whether the read completed.
- The middleware receives the response as a stream. For a `4xx`/`5xx` JSON body of at most
  64 KiB it drains the stream, records `error_code`, `error_message` and the redacted
  `response_body`, and replays the same bytes to the client. When an unhandled exception
  escapes, the response row is written at once with status `500` and the exception class name.
  Body-limit failures instead record `413` and `VAL_3010`, even if parsing wraps the exception.
- A failure to write the audit row is logged and ignored; the request still proceeds.

## Writing an activity entry

Activity rows come from three places:

```text
@log_and_handle_errors(operation_name, activity_type, log_success)
  handler has a `credentials` parameter?
    validate_session -> LogContext (user, project)
  run the handler
    returned and log_success and activity_type -> ActivityLogger.log_activity(...)
      unless the handler returned a 4xx/5xx response (a 429 it answered itself)
      or called mark_activity_not_performed(request) (a replay, nothing queued)
      affected_project_id = request.state.audit_affected_project_id, when the handler set it
    AppException or unexpected error and activity_type
      -> log_activity(failure type, ..., success = false)
  no LogContext (no `credentials` parameter, or require_auth=False) -> no activity row

@log_unauthenticated_operation(operation_name, activity_type)   sign-in routes
  run the handler
    returned a user_id -> log_activity(...), with project_id and affected_project_id taken
      from request.state.audit_affected_project_id (set by /auth/login once access is checked)
    AppException or unexpected error -> log_activity(failure type, user_id = null, ...)

services (email, OAuth, Patreon, billing, password flows)
  -> ActivityLogger.log_activity(...) with domain details

database triggers on users, projects, groups, memberships, roles, permissions, sessions, API keys
  -> INSERT INTO activity_logs (id = 'act-log-{uuid}')
```

`ActivityLogger.log_activity` calls `sp_log_activity`, which looks up the type in
`activity_catalog` to set `activity_catalog_id` and `severity_level` (`info` when not found). A
failure to write is logged and ignored.

The decorator records `details` as `{"operation", "success", "duration_seconds", "request_id"}`,
plus `error_code` and `error_message` on failure. A failure keeps the route's activity type,
except that `user_login` becomes `user_login_failed` and `project_switched` becomes
`project_switch_failed`, so a refused sign-in or project switch never reads as done. The
unauthenticated decorator used by the sign-in routes applies the same rule.

The audit reads, `GET /auth/validate`, `GET /users/profile`, `GET /users/access-summary` and the
API-key reads pass `activity_type=None`, so reading them writes no activity row. The API-key
changes under `/users/api-keys` pass `None` as well, because the `user_project_api_keys` triggers
already write the `api_key_*` row. `POST /auth/register` passes `None` for the same reason:
`trg_after_user_insert` writes the `user_registration` row for every new account. The dashboard
routes pass `admin_action` with `log_success=False`, so only their failures (for example a `403`)
are logged.

`POST /auth/logout` runs with `require_auth=False`, because it also accepts an expired access token,
so its decorator has no user. The handler writes `user_logout` itself, from the refresh family it
revokes, and only when that family was still active: a repeated logout writes nothing.

`POST /users/me/emails` and `POST /users/me/emails/{email_id}/resend` answer a neutral `202` whatever
happened. They write their activity row only when an activation link was queued, and call
`mark_activity_not_performed` otherwise: on an idempotent replay, when the address is already
activated, suppressed or cooling down, when a resend names an unknown or non-pending address, and
when the enqueue fails. A `429` they return (rate limit, resend cooldown) writes no row either.

## Reading endpoints

Every handler first checks that the caller's user type is root or admin (`403` `AUTHZ_2001`
otherwise).

### Activity feed

```text
GET /admin/activity
  -> sp_get_activity_logs(limit, offset, user_id, project_id, activity_type, days, search)
  -> sp_count_activity_logs(user_id, project_id, activity_type, days, search)
  -> format rows (user / project / target_user objects), has_more = offset + limit < total
```

### API audit logs

```text
GET /admin/audit/logs
  -> sp_get_audit_logs(limit, offset, filters..., days)
  -> sp_count_audit_logs(filters..., days)
  -> has_more = offset + limit < total
```

### Security events

```text
GET /admin/audit/security-events
  source is null or api_audit:
    sp_get_security_events(limit, 0, days)       rows with security_event = true
    severity from status; drop rows not matching `severity`
  source is null or activity_log:
    sp_get_recent_security_events(days * 24, limit)   rows with severity warning or critical
    drop rows not matching `severity`
  merge, sort by timestamp descending, keep the first `limit`
  summary counts are computed on the kept events
```

### Statistics

```text
GET /admin/audit/statistics
  -> sp_get_audit_statistics(days)   four result sets: overview, by method, top 20 endpoints,
                                     status distribution
  -> success_rate = successful / total * 100
```

### User activity

```text
GET /admin/users/{user_id}/activity
  -> get_user_by_id                                   404 NF_4001 if missing
  -> sp_get_activity_logs(500, 0, user_id, ...)       rows where the user is the actor
       group by category and name -> activity_summary
  -> sp_get_user_api_activity_summary(user_id, days)  totals (endpoint breakdown is not returned)
  -> sp_get_audit_logs(50, 0, user_id, ...)           audit rows for the timeline
  -> timeline = first 50 activity rows + 50 audit rows, sorted newest first
```

### Email delivery logs

```text
GET /admin/email/logs
  -> db_email.list_email_delivery_logs   inline SELECT of 19 redacted columns from email_messages,
                                         optional exact filters, ORDER BY created_at DESC
  -> has_more = (returned == limit); no count query
```

### Export

```text
POST /admin/audit/export
  parse JSON body                       400 VAL_3001 if not JSON
  source and format present             400 VAL_3002
  source and format valid               400 VAL_3012
  limit in 1..10000 (default 1000)      400 VAL_3009
  count matching rows (sp_count_audit_logs or sp_count_activity_logs)
    more than 10,000                    400 VAL_3009
  fetch up to `limit` rows (sp_get_audit_logs or sp_get_activity_logs)
  stream CSV (fixed columns) or a JSON array (all fields) as an attachment
```

The count and the fetch are separate queries, so rows written in between can appear in the file.
