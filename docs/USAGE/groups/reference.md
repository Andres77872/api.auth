# Groups reference

The contract for `/admin/user-groups` and `/admin/project-groups`. Suite-wide rules (permissions,
the `admin_` guard, soft deletes) are in [README.md](README.md#rules-and-caveats).

## Authorization

Every route takes an access token (`Authorization: Bearer <access JWT>` or the `access_token`
cookie). Authentication validates the session; authorization then reads the caller's live user
type and assigned projects. Consumers are refused regardless of their permission names.

| Prefix | Caller | Scope |
| --- | --- | --- |
| `/admin/user-groups` | Root or admin | Root: all groups. Admin: every associated/bound project must be assigned |
| `/admin/project-groups` | Root or admin | Same scope; access changes also check affected user groups |

Missing/invalid sessions return `401`; consumers and reserved-group writes return `403`
`AUTHZ_2002`. Existing groups/projects outside scope return `403` `AUTHZ_2003`; out-of-scope
users return `403` `AUTHZ_2001`. Unknown targets return `404`. Writes to `admin_...` groups, or project-group access changes affecting their assignments,
require root. These rules also cover `/admin/user-groups/bulk-assign`.

## User group endpoints

The "`admin_` guard" column marks routes that refuse non-root callers when the group's current
name (or, for create and rename, the new name) starts with `admin_`.

| Path | Method | Input | `admin_` guard | Purpose |
| --- | --- | --- | --- | --- |
| `/admin/user-groups` | GET | Query: [list parameters](#list-parameters) | No | List active user groups with member counts |
| `/admin/user-groups` | POST | Form: `group_name`, `description`, `project_hash` | Yes | Create a user group |
| `/admin/user-groups/{group_hash}` | GET | Path only | No | Group, members, granted project groups, reachable projects |
| `/admin/user-groups/{group_hash}` | PUT | Form: `group_name`, `description`, `project_hash` | Yes | Rename and/or change the description |
| `/admin/user-groups/{group_hash}` | DELETE | No body | Yes | Soft-delete the group, its memberships and its grants; revokes sessions |
| `/admin/user-groups/{group_hash}/members` | GET | Query: `limit` (1-100, default `50`), `offset` | No | Page through active members |
| `/admin/user-groups/{group_hash}/members` | POST | Form: `user_hash` | Yes | Add or reactivate one member |
| `/admin/user-groups/{group_hash}/members/bulk` | POST | JSON: `{"user_hashes": [...]}` (1-100) | Yes | Add up to 100 members |
| `/admin/user-groups/{group_hash}/members/{user_hash}` | DELETE | No body | Yes | Remove one member; revokes lost project sessions |
| `/admin/user-groups/{group_hash}/project-groups` | GET | Path only | No | List active grants |
| `/admin/user-groups/{group_hash}/project-groups` | POST | Form: `project_group_hash` | Yes | Grant (or re-grant) a project group |
| `/admin/user-groups/{group_hash}/project-groups/{project_group_hash}` | DELETE | No body | Yes | Revoke a grant; revokes sessions |
| `/admin/user-groups/users/{user_hash}/groups` | GET | Path only | No | List the active groups one user belongs to |

## Project group endpoints

| Path | Method | Input | Purpose |
| --- | --- | --- | --- |
| `/admin/project-groups` | GET | Query: [list parameters](#list-parameters) | List active project groups with project counts |
| `/admin/project-groups` | POST | Form: `group_name`, `description`, `project_hash` | Create an empty project group |
| `/admin/project-groups/{group_hash}` | GET | Path only | Group and its assigned projects |
| `/admin/project-groups/{group_hash}/user-groups` | GET | Query: [list parameters](#list-parameters) | User groups granted this project group, with member counts and `granted_at` |
| `/admin/project-groups/{group_hash}` | PUT | Form: `group_name`, `description`, `project_hash` | Rename and/or change the description |
| `/admin/project-groups/{group_hash}` | DELETE | No body | Soft-delete the group, its project assignments and every grant to it; revokes sessions |
| `/admin/project-groups/{group_hash}/projects` | POST | Form: `project_hash` | Add or reactivate a project in the group |
| `/admin/project-groups/{group_hash}/projects/{project_hash}` | DELETE | No body | Remove a project from the group; revokes sessions |

There is no route that lists a project group's projects on its own. Read `assigned_projects` from
`GET /admin/project-groups/{group_hash}`.

`GET /admin/project-groups/{group_hash}/user-groups` answers "who can reach this project group" in
one request. It lists only active grants, and only user groups the caller would see in
`GET /admin/user-groups`: an admin does not see a grant to a group that also reaches projects
outside their scope.

## Request fields

`project_hash` is required on both POST collection endpoints for admins and optional for root.
It records an administrative binding only: a new group still has no project assignments/grants.
Missing admin creation scope returns `400` `VAL_3002`; foreign scope returns `403` `AUTHZ_2003`.
On both PUT group endpoints, a nonempty `project_hash` is root-only and binds/rebinds the group;
it can be the only update field. Omitting it keeps the binding.


Form bodies accept `application/x-www-form-urlencoded` or `multipart/form-data`. An empty form
value counts as omitted.

| Field | Routes | Required | Rules |
| --- | --- | --- | --- |
| `group_name` | `POST` on either prefix | Yes | Up to 100 characters. Unique among all groups of that kind, deleted ones included, ignoring case |
| `group_name` | `PUT` on either prefix | No | Omitted keeps the current name |
| `description` | `POST`, `PUT` on either prefix | No | Omitted keeps the current value; it cannot be cleared |
| `user_hash` | `POST /admin/user-groups/{group_hash}/members` | Yes | Hash of an active user |
| `user_hashes` | `POST /admin/user-groups/{group_hash}/members/bulk` | Yes | JSON array of 1 to 100 user hashes |
| `project_group_hash` | `POST /admin/user-groups/{group_hash}/project-groups` | Yes | Hash of an active project group |
| `project_hash` | `POST /admin/project-groups/{group_hash}/projects` | Yes | Hash of an active project; archived projects are accepted but grant nothing |

Both `PUT` routes need at least one of `group_name` and `description`. With neither,
`PUT /admin/user-groups/{group_hash}` returns `400` `VAL_3002` but
`PUT /admin/project-groups/{group_hash}` returns `500` `INT_7001`.

## List parameters

`GET /admin/user-groups`, `GET /admin/project-groups` and
`GET /admin/project-groups/{group_hash}/user-groups` take the same query parameters.

| Parameter | Type | Default | Range | Notes |
| --- | --- | --- | --- | --- |
| `limit` | int | `50` | 1-1000 | Page size |
| `offset` | int | `0` | 0 or more | Rows to skip |
| `sort_by` | string | `group_name` | `group_name`, `name`, `created_at`, `updated_at` (any case) | Any other value sorts by `group_name`; see [sorting](#sorting) |
| `sort_order` | string | `asc` / `ASC` | `desc` (any case) for descending | Anything else sorts ascending |
| `search` | string | none | Up to 200 characters | Words that must all match; see [searching](#searching) |
| `default_groups` | string | `include` | `include`, `exclude`, `only` | Filter the groups created with each project; see [default groups](#default-groups-filter) |

A value out of range, an unknown `default_groups` or a longer `search` returns `400` `VAL_3001`.

### Searching

`search` is split into words on spaces and on `·`, the separator dashboards use in labels such as
`Shop · Administrators`. Every word (at most 8; later words are ignored) must appear,
case-insensitively, in one of:

- the group's name;
- its description;
- the name of the project it belongs to, the one `scope_project` reports. An admin matches only
  projects they administer, the same ones the response would name.

So `shop` finds every group of a project named "Shop", including `admin_<project_id>`, and
`shop admin` finds its administrators group through the description "Project administrators".
`%` and `_` match themselves, not any text.

### Sorting

`group_name`, `created_at` and `updated_at` sort by that column. `name` sorts in display order: a
project's default groups under the project's name (for user groups: admin, user, read-only), other
groups under their own name. Every sort ends with the group's ID, so equal values (default groups
share `created_at`) keep one order and consecutive pages neither repeat nor skip a group.

### Default groups filter

`default_groups` keeps (`include`), leaves out (`exclude`) or keeps only (`only`) the groups created
with each project: `admin_<project_id>`, `user_<project_id>` and `readonly_<project_id>` user groups
(`default_role` is set) and each project's `default_<project_id>` project group
(`is_project_default` is `true`). A group whose project no longer exists counts as a normal group.

### Pagination

On all three routes scope, `search` and `default_groups` filter before `limit`/`offset`.
`pagination.total` counts the matches and `has_more` is `true` while `offset` plus the items returned
is below `total`.

## Response shapes

Every success body has `success: true` and usually a `message`. Fields typed by a shared model are
always present and may be `null` (for example `member_count` outside the list route).

### User group objects

| Route | Top-level fields |
| --- | --- |
| `GET /admin/user-groups` | `user_groups[]` (`group_hash`, `group_name`, `description`, `member_count`, `created_at`), `pagination` |
| `POST /admin/user-groups`, `PUT /admin/user-groups/{group_hash}` | `user_group` |
| `GET /admin/user-groups/{group_hash}` | `user_group`, `members[]` (`user_hash`, `username`, `email`), `accessible_projects[]` (`project_hash`, `project_name`, `project_description`), `accessible_project_groups[]`, `derived_projects` (always `[]`), `statistics` |
| `DELETE /admin/user-groups/{group_hash}` | `message`, `warning` |
| `GET /admin/user-groups/{group_hash}/members` | `user_group`, `members[]`, `pagination` (with `has_more`), `statistics` (`total_members`, `members_shown`), `generated_at` |
| `POST /admin/user-groups/{group_hash}/members` | `assignment` (`user`, `group`, `assigned_by` username) |
| `POST /admin/user-groups/{group_hash}/members/bulk` | `user_group`, `summary`, `results[]`, `errors[]`, `performed_by`, `performed_at` |
| `DELETE /admin/user-groups/{group_hash}/members/{user_hash}` | `message` |
| `GET /admin/user-groups/{group_hash}/project-groups` | `user_group`, `project_groups[]`, `total_project_groups`, `total_derived_projects` (always `0`) |
| `POST /admin/user-groups/{group_hash}/project-groups` | `access_details`, `user_group`, `project_group` |
| `DELETE /admin/user-groups/{group_hash}/project-groups/{project_group_hash}` | `message` |
| `GET /admin/user-groups/users/{user_hash}/groups` | `user` (`user_hash`, `username`, `email`, `user_type`), `groups[]`, `statistics.total_groups`, `generated_at` |

Details of the nested items:

- `accessible_projects[]` on the details route lists active, non-archived projects reached through
  the group's grants. `statistics` holds `total_members`, `total_projects`,
  `total_project_groups` and `total_derived_projects` (always `0`).
- `accessible_project_groups[]` and `project_groups[]` items have `group_id` (internal ID),
  `group_hash`, `group_name`, `group_description`, `created_at`, `is_active`, `granted_at`,
  `granted_by` (internal user ID), `scope_project` and `is_project_default`, sorted by name.
- `groups[]` on the reverse lookup have `group_hash`, `group_name`, `description`, `joined_at`,
  `scope_project` and `default_role`.
- `members[]` on the members route have `user_hash`, `username`, `email`, `user_type`,
  `is_active` and `joined_at`, sorted by username. Inactive users are excluded.
- For an admin, `member_count`, `members[]` and the member totals cover only the members the admin
  may administer: the admin and non-root users who reach one of the admin's projects. Root sees
  every active member.
- `joined_at` (members route and reverse lookup) is when the membership was last activated.
  Re-adding a current member resets it.
- `access_details` holds `access_id`, `user_group_id`, `project_group_id`, `granted_by` and
  `granted_at`. On a re-grant `access_id` is newly generated and does not match the stored row.
- Bulk `summary` holds `total_requested`, `success_count` and `error_count`. Each `results[]` item
  has `user_hash`, `username`, `status` (`success` or `error`) and `message`. Unknown or inactive
  users appear only as strings in `errors[]` (`"User not found: <hash>"`).

```json
{
  "success": true,
  "message": "Bulk assignment completed: 2 succeeded, 1 failed",
  "user_group": {"group_hash": "5C1E0F2A", "group_name": "qa_team"},
  "summary": {"total_requested": 3, "success_count": 2, "error_count": 1},
  "results": [
    {"user_hash": "usr-a1", "username": "ana", "status": "success", "message": "Added to group successfully"},
    {"user_hash": "usr-b2", "username": "ben", "status": "success", "message": "Added to group successfully"}
  ],
  "errors": ["User not found: usr-zz"],
  "performed_by": "root",
  "performed_at": "2026-09-24T10:30:00.000000Z"
}
```

### Project group objects

| Route | Top-level fields |
| --- | --- |
| `GET /admin/project-groups` | `project_groups[]` (`group_hash`, `group_name`, `description`, `project_count`, `created_at`), `pagination` |
| `POST /admin/project-groups` | `project_group` (`project_count: 0`) |
| `GET /admin/project-groups/{group_hash}` | `project_group`, `assigned_projects[]` (`project_hash`, `project_name`, `project_description`), `statistics.total_projects` |
| `GET /admin/project-groups/{group_hash}/user-groups` | `user_groups[]` (the `GET /admin/user-groups` items plus `granted_at`, when the active grant was made), `pagination` |
| `PUT /admin/project-groups/{group_hash}` | `project_group` |
| `DELETE /admin/project-groups/{group_hash}` | `message`, `warning` |
| `POST /admin/project-groups/{group_hash}/projects` | `assignment` (`project`, `group`, `assigned_by` username) |
| `DELETE /admin/project-groups/{group_hash}/projects/{project_hash}` | `message` |

`project_count`, `assigned_projects` and `statistics.total_projects` include only active,
non-archived projects.

The lists read `member_count` and `project_count` for the whole page at once. If that read fails
the request returns `500`; a count is never reported as `0` instead.

### The project a group belongs to

Default group names carry the internal project ID (`admin_<project_id>`, `default_<project_id>`),
which clients never see. To let them show something readable, group objects also have:

- `scope_project`: `{project_hash, project_name, project_description}` of the group's
  administrative project (`scope_project_id`) or, for a default group without one, of the project
  its name refers to. `null` when the group has neither, or when the caller does not administer
  that project. It grants no access.
- `default_role` (user groups): `admin`, `user` or `readonly` when the group is that project's
  default group, otherwise `null`.
- `is_project_default` (project groups): `true` for the project's own `default_<project_id>`
  group, `false` for other groups with a project, `null` without one.

They are filled on the user-group and project-group routes above, on
`GET /projects/{project_hash}/groups`, on `project_groups[]` of `GET /projects/{project_hash}`
(which names another project only for callers who administer it) and on `groups[]` of
`GET /users/list`. Login and refresh responses do not include them. The lookup is one query per
response; if it fails, the response still succeeds with these fields `null`.

## Idempotency

| Operation | Repeat behavior |
| --- | --- |
| Add a member (single or bulk) | Reactivates the row and returns `200`; `joined_at` is reset |
| Grant a project group | Reactivates the grant and returns `200`; `granted_at` is reset |
| Add a project to a project group | Reactivates the assignment and returns `200` |
| Remove a member | `200` even when the user was not a member |
| Remove a project from a project group | `200` even when the project was not in the group |
| Revoke a grant | `500` `INT_7001` when no active grant exists |
| Delete a group | `404` once the group is deleted |

## Session revocation

These routes snapshot the affected users and projects, perform the change, then call
`revoke_project_sessions_losing_access()` with a reason. Sessions of users who still reach the
project through another chain are kept. How it works:
[architecture](architecture.md#session-revocation).

| Route | Reason |
| --- | --- |
| `DELETE /admin/user-groups/{group_hash}` | `user_group_deleted` |
| `DELETE /admin/user-groups/{group_hash}/members/{user_hash}` | `user_removed_from_group` |
| `DELETE /admin/user-groups/{group_hash}/project-groups/{project_group_hash}` | `user_group_project_group_access_revoked` |
| `DELETE /admin/project-groups/{group_hash}` | `project_group_deleted` |
| `DELETE /admin/project-groups/{group_hash}/projects/{project_hash}` | `project_removed_from_group` |

Adding members, granting access, and renaming revoke no sessions. Lost-access revocation runs
after commit; affected API-key validation caches are invalidated after group mutations.

## Error codes

Envelope and catalog: [errors.md](../errors.md).

| Status | Code | When |
| --- | --- | --- |
| `400` | `VAL_3001` | Missing or empty required form field, malformed bulk body, empty or oversized `user_hashes`, query value out of range, unknown `default_groups`, `search` over 200 characters |
| `400` | `VAL_3002` | `PUT /admin/user-groups/{group_hash}` with nothing to update |
| `401` | `AUTH_1003` | Missing, invalid or expired access token |
| `403` | `AUTHZ_2002` | Consumer caller, or a non-root change to protected administrator assignments |
| `404` | `NF_4003` | User group unknown or deleted |
| `404` | `NF_4004` | Project group unknown or deleted; unknown project on the `/admin/project-groups/{group_hash}/projects` routes |
| `404` | `NF_4001` | User unknown or inactive (single add, remove, reverse lookup) |
| `409` | `CONF_5004` | Group name already in use |
| `500` | `INT_7001` | Revoking a grant that is not active; `PUT /admin/project-groups/{group_hash}` with no values |
| `500` | `DB_6xxx` | A database read failed, including the member or project counts of a list page |

## Related routes

Permission groups attached to a user group are managed under
`/permissions/admin/user-groups/{group_hash}/permission-groups`; their contract is in the
[permissions reference](../permissions/reference.md). Project-side views of the same data
(`GET /projects/{project_hash}/groups`, `GET /projects/{project_hash}/members`) are in the
[projects reference](../projects/reference.md).
