# Permissions

The permissions suite covers the `/permissions` API (`src/routes/permission_assignments.py`, 17
routes): giving permission groups to user groups and directly to users, letting any caller inspect
where their own permissions come from, and cataloging permission groups against projects. It also
holds [Permission resolution](resolution.md), the authoritative account of how effective permissions
are computed. Operators use the admin routes; any signed-in client can use the `/me` inspection
routes. Defining roles, permission groups, and permissions, and assigning a user's global role, is
the [roles suite](../roles/README.md).

## Key concepts

- **Three assignment paths.** A permission group reaches a user through their global role, through a
  user group they are a direct member of, or through a direct assignment. This suite writes the last
  two; the role path is written through `/roles`.
- **Only the role counts at auth time.** Route guards use the role-derived set for consumers and a
  fixed list for `root`/`admin`. User-group and direct assignments show up in the inspection
  endpoints and satisfy one guard only: the `manage_roles` fallback of this suite's project catalog
  writes. Details: [Permission resolution](resolution.md).
- **Catalogs are metadata.** A permission-group project catalog entry is a UI suggestion. It grants,
  restricts, and scopes nothing.

## Route families

| Family | Paths | Guard |
| --- | --- | --- |
| User-group assignments | `/permissions/admin/user-groups/{group_hash}/permission-groups[...]` (4 routes) | Group scope |
| Direct user assignments | `/permissions/users/{user_hash}/permission-groups[...]` (3 routes) | Root writes, scoped admin reads |
| Self-inspection | `/permissions/users/me/...` (4 routes) | Any access token |
| Project catalog | `/permissions/projects/{project_hash}/permission-group-catalog[...]` (3 routes), `/permissions/permissions/groups/{pg_hash}/project-catalog` | Admin to write, any access token to read a project's catalog, project scope for the reverse lookup |
| Usage queries | `/permissions/permissions/groups/{pg_hash}/user-groups`, `.../users` | Group scope for groups, scoped admin for users |

"Group scope" is the scope of `/admin/user-groups`: root reaches every user group; an `admin` user
reaches a group only if it administers every project of the group (its administrative project and
the projects behind its grants), and only root may change an `admin_*` group. "Project scope" is
root, or an admin limited to its assigned projects. Consumers get `403` on these routes whatever
permissions they hold, `manage_roles` included. "Admin" (catalog writes only) means: user type
`root` or `admin`, or a consumer holding `manage_roles` from any of the three sources. The full
endpoint list is in [Permissions reference](reference.md).

## Rules and caveats

- **Access tokens only.** Send `Authorization: Bearer <access JWT>` or the `access_token` cookie.
  API keys are not accepted.
- **Form fields.** Writes take `application/x-www-form-urlencoded` or `multipart/form-data`. A JSON
  body is not read, so a required field is reported missing (`400` `VAL_3001`).
- **Doubled prefix.** The `/permissions/permissions/groups/...` paths are real: the router prefix
  `/permissions` is joined to route paths that also start with `/permissions`.
- **Envelope.** Responses from this router carry no `success` field (unlike `/roles`).
- **Account scope.** Root manages direct user assignments. Project admins can inspect their own
  account and non-root users reachable through their current assigned projects. The reverse user
  lookup and its count apply the same rule. Other users can inspect their own assignments under `/me`.
- **Tenant scope for user groups.** An admin never sees another tenant's user groups: the usage
  listing leaves them out, and naming one answers `403` `AUTHZ_2003` (an unknown hash is `404`), as on
  `/admin/user-groups`. The catalog reverse lookup lists only the caller's projects. These responses
  carry hashes and names, not internal ids.
- **Reserved names are root-only.** As on `/roles`, only root may assign or remove a permission group
  that contains a [reserved name](../roles/reference.md#reserved-permission-names) such as
  `manage_roles`; other callers, `admin` users included, get `403` `AUTHZ_2002`.
- **Idempotent writes.** Assigning twice re-activates the same row; removing something that is not
  assigned still returns `200`.

## In this suite

| Document | Purpose |
| --- | --- |
| [README.md](README.md) | Overview, route families, rules |
| [resolution.md](resolution.md) | How effective permissions resolve at auth time and at inspection time (authoritative) |
| [usage.md](usage.md) | One task per section: assign, inspect, audit, catalog |
| [scenarios.md](scenarios.md) | End-to-end workflows: delegation, audits, clean removal, 403 diagnosis |
| [reference.md](reference.md) | Endpoints, fields, response shapes, error codes |
| [request-flow.md](request-flow.md) | What happens to a request, from token to stored procedure |
| [architecture.md](architecture.md) | Tables, procedures, invariants, and design decisions |
| [troubleshooting.md](troubleshooting.md) | Symptom, cause, fix |

## Related

- [Roles](../roles/README.md) — roles, permission groups, permissions, user role assignment, role catalog
- [Groups](../groups/README.md) — user groups and memberships, which this suite assigns to
- [Platform-wide contracts](../README.md#platform-wide-contracts) and [error reference](../errors.md)
