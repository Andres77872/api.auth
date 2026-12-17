# Users troubleshooting

Symptom, cause and fix for the `/users`, `/user-types` and bulk user routes. Error codes are in the
[reference](reference.md#errors).

## Access and scoping

### An admin cannot read a target account

A project admin may read non-root accounts that reach a project the admin is currently assigned
to administer. Check the admin's project assignments and the target's active group memberships.
Account owners may read their own profile.

### An admin can read a user but gets 403 on account changes

Account status changes, deletion, staff renames, assisted recovery, activation resends and
global role changes require root. An additional project assignment only changes project visibility.

### List or search returns fewer users than the limit

The directory total counts users in scope who match all filters. Search returns at most 100
matching active accounts. A short page can mean there are fewer matches than requested.

### User is signed out after a type change

**Cause:** by design. Changing a user's type (any type-change route or bulk update) revokes all of
their access sessions and refresh tokens, because a session carries the type it was issued for.
Username changes keep sessions valid. A password change revokes only the user's other sessions.

**Fix:** the user signs in again.

### `/auth/validate` still shows the old username

**Cause:** a session keeps the username it was issued with; a rename leaves existing sessions valid
and does not rewrite them.

**Fix:** the new name appears after the user's next sign-in. Read `GET /users/profile` for the
current value.

### Access changes do not show in the client

**Cause:** each request re-checks that the user is active, their type, admin assignments and project
reach, but the `accessible_projects` and `user_groups` returned at sign-in are snapshots.

**Fix:** read `GET /users/access-summary` for the current state. A client whose session project was
removed from the user's reach is signed out on its next request and must sign in to another project.

## Lifecycle

### Reactivating a user returns 404

Root can reactivate an existing account using `PUT /users/{user_hash}/status?is_active=true`
or bulk update. Check the public user hash if the single-user endpoint returns 404. Group
memberships disabled by a soft delete need to be granted again separately.

### Soft delete returns 500 but the user is gone

**Cause:** the database still runs an old `sp_delete_user`, which reported the number of group
memberships it deactivated instead of whether the account changed. For a user without active
memberships the route then answers `500` (`INT_7001`), and bulk delete reports `Delete failed`, even
though the account was deactivated.

**Fix:** re-apply the procedures with `python scripts/schema_sync.py --env-file .env --apply`. The
affected user already shows `is_active: false` in
`GET /users/list?include_inactive=true&search=<username>`; do not retry.

### Login and token validation return 500 after an upgrade

**Cause:** the code reads the credential-generation columns (`users.auth_generation` and
`users.preserved_session`), but the database predates them and still runs the old user
procedures. The log shows `IndexError: tuple index out of range` in `get_user_by_id`, or
`not enough values to unpack (expected 11, got 10)` in `get_user_by_credentials`.
`python scripts/schema_sync.py --env-file <env> --verify` reports the missing columns.

Check the delivery schema first. If the tool reports `Incompatible email schema`, the email
outbox predates dispatch evidence. For development, use the
[fresh development stack](../../RUNBOOKS/email-activation.md#local-capture-stack). To keep an
existing database, upgrade its email tables first
([Upgrade an existing email outbox](../../RUNBOOKS/email-activation.md#upgrade-an-existing-email-outbox)),
then continue with the fix below.

**Fix:** stop the API and the workers, run
`python scripts/schema_sync.py --env-file <env> --apply --verify`, then start the matching code.
The new procedures do not work with older code, so update the schema and the code in the same
window. Existing users and outstanding reset links start at generation 1 and stay valid.
Sessions issued before the upgrade carry no generation and are refused, so everyone signs in
once more.

### Status change or soft delete returns 400

**Cause:** you targeted your own account. Nobody can deactivate or delete themselves.

**Fix:** have another root or admin do it.

### Hard delete returns 403 or 400

**Cause:** `403`: the caller is not root. `400`: a root tried to delete their own account.

**Fix:** use a different root account. Check that permanent removal is really required first
([Permanently delete a user](usage.md#permanently-delete-a-user)).

## User types

### New admin cannot sign in to any project

**Cause:** the admin has no assigned project. Either the type was set with `PATCH /users/{user_hash}/type`,
`PUT /users/{user_hash}` or bulk update, or every project given at creation had no admin group and was
skipped (listed in the creation response's `skipped_projects`).

**Fix:** check `GET /user-types/admin/{user_hash}/projects`, then add a project with
`POST /user-types/admin/{user_hash}/projects/add`. A `404` (`NF_4003`) there means the project has no
`admin_<project_id>` group. The admin can use `POST /auth/platform/login` in the meantime.

### Create-admin response has `skipped_projects`

**Cause:** those projects have no admin group: an active `admin_<project_id>` user group granted a
project group that contains the project (archived or inactive projects never qualify). The admin was
not assigned to them; `assigned_projects` lists only the real assignments.

**Fix:** give the project an admin group ([How admin assignment works](user-types.md#how-admin-assignment-works);
`POST /projects` creates one), then add the project with
`POST /user-types/admin/{user_hash}/projects/add`.

### Promotion to admin returns 404 `NF_4003`

**Cause:** `PUT /user-types/{user_hash}/type` with `user_type=admin` names a project that has no admin
group. The check runs before anything changes, so the user keeps their old type.

**Fix:** choose a project with an admin group, or give the project one first (see
[Create-admin response has `skipped_projects`](#create-admin-response-has-skipped_projects)).

### Statistics show system-wide counts to an admin

**Cause:** `GET /user-types/stats` always counts every active user; only the `scope` block differs
for admins.

**Fix:** none; for project-level numbers use `GET /users/list?project_filter=<project_hash>`.

### Demoted admin still reaches the old projects

**Cause:** changing the type does not remove `admin_<project_id>` memberships, and those groups grant
their projects to any member.

**Fix:** remove the memberships with `DELETE /admin/user-groups/{group_hash}/members/{user_hash}`. Next
time, remove the projects before demoting ([Demote an admin](user-types.md#demote-an-admin)).

### Admin project routes return 400 "User is not an admin user"

**Cause:** the four `/user-types/admin/{user_hash}/projects` routes only accept users whose current
type is `admin`.

**Fix:** check the type with `GET /user-types/{user_hash}/info`.

### Removing an admin from a project returns 404

**Cause:** the admin is not assigned to that project (`NF_4003`), or the user or project is unknown.

**Fix:** read `GET /user-types/admin/{user_hash}/projects` first and only remove listed projects,
using their `project_id`.

## Password reset and email

### Reset-password returns `has_delivery_target: false`

**Cause:** the user has no `activated` address. Pending, removed and suppressed addresses do not
count.

**Fix:** the user adds and activates an address ([User email management](email-management.md)); an
operator can re-send a pending activation with `POST /users/{user_hash}/emails/{email_id}/resend`.

### Adding an address returns 202 but no email arrives

**Cause:** the `202` is identical for every outcome. Nothing is sent when the address is already
activated or suppressed on the account, or the account already has 5 pending or activated
addresses. A queued email can also still be waiting in the outbox.

**Fix:** check `GET /users/me/emails` (or the admin view). Remove unused pending addresses to get under
the limit, then check delivery in the [email suite](../email/README.md).

### Activation link opened but the address stays `pending`

**Cause:** another account already holds the address as activated, the link expired
(`EMAIL_ACTIVATION_TOKEN_TTL_SECONDS`, default `86400`), or a newer link replaced it.

**Fix:** request a new link with the resend route. If another account holds the address, the user
needs a different address, or root frees it
([Free an address held by a deleted account](scenarios.md#free-an-address-held-by-a-deleted-account)).

### Email routes return 429

**Cause:** a send bucket (per recipient, caller or IP) is full, the resend cooldown
(`EMAIL_RESEND_COOLDOWN_SECONDS`, default `60`) is active, or Redis is unavailable (the limiter fails
closed). Retries with the same `Idempotency-Key` still count.

**Fix:** wait for `Retry-After`. Check Redis health if every send is refused.

### Setting the primary address returns 409

**Cause:** the address is not one of the caller's own `activated`, non-removed addresses.

**Fix:** activate it first, or pick an `id` from `GET /users/me/emails` with `status: "activated"`.

### Users are signed out after email changes

**Cause:** by design. Activating an address signs the user out everywhere; removing an address or
changing the primary signs out every session except the one that made the change.

**Fix:** sign in again on the other devices.

## Bulk operations

### Bulk update or delete reports "User not found" for a known user

Deletion and deactivation look up active users. Root can reactivate an inactive account using
`is_active=true` in bulk update.

### Bulk routes return 403 for a valid token

Global account mutations require an active root account. Use a root session to change account
status, types or roles, or to soft-delete users. Bulk deletion rejects root targets and both
routes reject self-deactivation or self-deletion.
