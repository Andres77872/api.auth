# Audit logs troubleshooting

Symptom, cause and fix. Error codes are listed in [reference.md](reference.md#error-codes).

## Access

### An audit request returns 403

Use a live root or admin account for audit reads. Global summaries and the email delivery ledger require root.

### Assigned project history is empty

Check the caller's current administrative assignments and the record's `affected_project_id`.
Existing rows without verified ownership remain available to root. A session's project alone
does not establish ownership.

## Missing or unexpected data

### A request is not in `GET /admin/audit/logs`

**Cause:** one of:

- The path is excluded: `/ping`, `/system/ping`, `/health`, `/metrics`, `/docs`, `/redoc`,
  `/openapi.json`, `/documentation`, `/auth/validate`, `/webhooks/email` (and their sub-paths), or
  the method is `OPTIONS`.
- It is older than `days` (default `30`).
- The filter uses a user or project hash instead of the internal ID.
- Writing the audit row failed; the failure is only in the application log.

**Fix:** widen `days` (up to `365`), drop filters one at a time, and use internal IDs.

### `response_status` is `0` and `is_success` is `null`

**Cause:** the request row is written before the route runs, and the response is written by a
background task after the response is sent. The task has not run yet, or it failed.

**Fix:** retry the query after a moment. Rows that stay at `0` point to an audit write failure in
the application log. These rows also appear as status `0` in `status_distribution`.

### `error_code`, `error_message` and `response_body` are empty for an error

**Cause:** the row is a success, still has `response_status = 0` (the response row is not written
yet), or the error body was not JSON or was larger than 64 KiB, so it was not captured. Keys that
look sensitive (including `code`) are masked inside `response_body`; `error_code` keeps the value.

**Fix:** filter on `status_code` and `is_success`, and read `error_code` rather than
`response_body.error.code`.

### `route_pattern` is `null`

**Cause:** no route matched the path (a `404` from the router), or the row was written before the
middleware resolved route templates.

**Fix:** use `endpoint_path` with a substring filter for those rows.

### The activity feed is empty or thin

**Cause:** one of:

- Read-only routes do not write activity rows, and many decorated routes log only failures.
- The type you filter on is never written. `GET /admin/activity/types` lists enum values, not
  types that actually occur.
- `activity_type_filter` is an exact match, not a prefix or substring.

**Fix:** remove the type filter and use `search`, then pick the exact type from the results.

### `user_login` rows that are not sign-ins

**Cause:** rows written before `project_switched` and `project_switch_failed` existed. Until then
`POST /auth/switch-project` was logged as `user_login`, successful or not, and `GET /auth/validate`,
`GET /users/profile` and `GET /users/access-summary` wrote a `user_login` row with
`"success": false` when they failed. Their `details.operation` is `switch_project`,
`validate_session`, `get_user_profile` or `get_access_summary`.

**Fix:** read `details.operation`. Only `user_login` (`POST /auth/login`) and
`platform_user_login` (`POST /auth/platform/login`) are sign-ins, and only with `"success": true`;
older failed sign-ins are `user_login` rows with `"success": false`. To list the old project
switches:

```bash
curl "http://localhost:8000/admin/activity?activity_type_filter=user_login&search=switch_project&days=90" \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

New rows of those routes use the types in [Sign-in and session types](reference.md#sign-in-and-session-types).

### Activity detail returns 400 or 404

Copy the full ID from the feed. The detail endpoint accepts application IDs (`act-<32 hex>`)
and trigger IDs (`act-log-<UUID>`). A valid ID outside the caller’s scope returns 404.

### The activity `user_id` is the changed user, not the admin who changed it

**Cause:** triggers on `users` store the updated user in `user_id`; triggers do not know the
actor.

**Fix:** find the request at the same time in `GET /admin/audit/logs`, whose `user_id` is the
caller. See [Trace a permission or user-type change](scenarios.md#trace-a-permission-or-user-type-change).

### Security events are full of admin reads

**Cause:** rows written before admin reads stopped being flagged still have
`security_event = true`. New `GET` requests under `/admin/` are audited but not flagged.

**Fix:** they leave the feed as they fall out of the `days` window. Until then, filter the
`api_audit` events on `http_method` or `endpoint_path` on the client, or use
`GET /admin/audit/logs?security_event=true` with `endpoint_path` and `status_code` filters.

### Fewer security events than `limit`

**Cause:** each source reads `limit` rows, then `severity` is applied, then the merged list is cut
to `limit`. A severity filter can drop most rows. Activity events are only `warning` or
`critical`, so `severity=info` returns API audit events only.

**Fix:** query one source at a time with a higher `limit`. There is no `offset`.

### The user activity timeline stops at 100 entries

**Cause:** the timeline takes at most 50 rows from each log and has no paging. The activity counts
are based on the latest 500 activity rows.

**Fix:** use `GET /admin/activity` and `GET /admin/audit/logs` with `user_id` for full history.

### `GET /admin/email/logs` is empty

**Cause:** `status`, `purpose` and `provider` are exact matches, and unknown values return an
empty list instead of an error. There is no `days` window here, so age is not the cause.

**Fix:** run it without filters, then copy the exact values from a row.

### `has_more` is `true` but the next page is empty

**Cause:** email logs have no count query; `has_more` is `true` whenever the page was full.

**Fix:** stop when a page returns fewer rows than `limit`.

## Export

### `400` `VAL_3009` "Export would return N records"

**Cause:** more than `10,000` records match `filters`. The check ignores `limit`.

**Fix:** add filters until at most `10,000` match. Splitting by `days` does not work, because
`days` is always counted back from now; split by `project_id`, `user_id`, `http_method`,
`is_success`, `security_event` or `activity_type` instead. Check a count first with
`GET /admin/audit/logs?limit=1` and `pagination.total`.

### `400` `VAL_3001` "Invalid JSON body", or `VAL_3002`

**Cause:** the body is form data or malformed JSON (`VAL_3001`), or `source` or `format` is
missing (`VAL_3002`).

**Fix:** send `Content-Type: application/json` with both fields:

```bash
curl -X POST "http://localhost:8000/admin/audit/export" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"source": "api_audit", "format": "csv"}' \
  --output export.csv
```

### The CSV file is a single blank line

**Cause:** no records matched; the CSV writer then emits one empty row and no header.

**Fix:** widen the filters, or treat a one-line file as empty.

### The CSV lacks `metadata`, `session_id` or request bodies

**Cause:** the CSV has fixed columns. The JSON format returns every field.

**Fix:** export with `"format": "json"`, and handle the file as sensitive.

## Retention

### The tables keep growing

**Cause:** nothing deletes audit or activity rows. `sp_cleanup_old_activity_logs` exists but is
not scheduled, and `api_audit_log` has no cleanup procedure.

**Fix:** export on a schedule, then prune with your own job. For activity rows,
`CALL sp_cleanup_old_activity_logs(365, TRUE)` shows how many `info` rows a cleanup would delete.
