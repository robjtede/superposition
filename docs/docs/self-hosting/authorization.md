---
title: Authorization
description: "How Superposition decides what an authenticated user may do with Casbin: domains, policies, roles and action groups."
---

# Authorization

Authorization (`auth_z`) decides what an authenticated user is allowed to do.
Authentication, which establishes who the user is, is covered on the
[Authentication](./authentication.md) page.

Two providers are available, chosen with `AUTH_Z_PROVIDER`:

| Value      | Behaviour                                                         |
| ---------- | ----------------------------------------------------------------- |
| `DISABLED` | Every authenticated request is allowed.                           |
| `CASBIN`   | Requests are checked against policies stored in the Casbin table. |

The Casbin settings are listed in
[Environment Variables → Authorization](./environment-variables.md#authorization).

## Domains

Every rule belongs to a domain, and every request is checked in one. There are
three levels:

| Level        | Domain                 | Used for                                               |
| ------------ | ---------------------- | ------------------------------------------------------ |
| Admin        | `*`                    | Instance-wide rules. Organisation and admin endpoints. |
| Organisation | `{org_id}_*`           | Rules for every workspace in the organisation.         |
| Workspace    | `{org_id}_{workspace}` | Rules for a single workspace.                          |

A workspace request is checked in its workspace domain, but a rule defined at
the workspace's organisation domain or at `*` also applies to it.

## Building blocks

### Policies

A policy grants a subject an action on a resource:

| Field    | Meaning                                                                                           |
| -------- | ------------------------------------------------------------------------------------------------- |
| `sub`    | A user (email), a group or a role name.                                                           |
| `domain` | The domain the policy is defined in: the domain of the endpoint it was created through.           |
| `obj`    | A resource such as `default_config`, `context`, `experiment`, `dimension` or `workspace`, or `*`. |
| `act`    | An action (for example `get`, `update`), an action group (for example `read`), or `*`.            |
| `attr`   | A key pattern, for resources that check individual keys. Defaults to `*` (all keys).              |

Every user can read workspaces, so that workspace listings work. This rule is
part of the seed data.

### Roles

A role grant assigns a user to a role within a domain. A grant at the
organisation domain applies to every workspace in that organisation. Creating
an organisation grants its `admin_email` the `admin` role at `{org_id}_*`.

The seed data (`casbin.sql`) defines `admin` (everything), `reader` (every
`read` action), and a `<resource>_reader` role for each resource.

### Action groups

An action group bundles resource actions under one name, so that a policy can
grant `act: read` instead of listing every read endpoint.

- **Global action groups** are managed through the admin endpoints and apply
  everywhere. The seed data maps every read endpoint to `read`.
- **Domain action groups** are managed through the organisation and workspace
  endpoints. A group defined at an organisation applies to every workspace in
  that organisation.

### Key patterns

For resources that check individual keys (`default_config`, `context` and
`experiment`), `attr` holds a glob such as `pricing.*`:

| Syntax                     | Matches                                            |
| -------------------------- | -------------------------------------------------- |
| `*`                        | Any sequence of characters, including `.` and `/`. |
| `?`                        | Any single character.                              |
| `[abc]`, `[a-z]`, `[!abc]` | One character from (or not from) the set.          |
| `{a,b}`                    | Either alternative.                                |

To match a special character literally, put it in brackets: `[[]` matches `[`.
Creating a policy with an invalid pattern (for example `hidden[`) is rejected
with `400`. A stored policy with an invalid pattern matches no key.

Requests are checked twice:

1. The middleware checks the request with key `*`. It passes if the user could
   be allowed on any key.
2. The handler then checks each key the request touches.

## How a request is decided

A policy applies to a request when all of these match:

- **Domain:** the policy is defined at the request's domain, its
  organisation, or `*`.
- **Subject:** the policy names the user, or a group or role the user reaches
  through role grants made at the request's domain, its organisation or `*`.
  One chain can mix levels: a user added to a group in a workspace gets the
  roles that group holds at the organisation, in that workspace only.
- **Resource:** the same resource, or `*`.
- **Action:** the same action, `*`, or an action group that contains the
  action.
- **Key:** the policy's key pattern matches the key, or either side is `*`.

A request is allowed when at least one policy applies. Otherwise it gets a
`403`: `You are not authorized to perform this action.`

## Policy API

The same endpoints are available at three scopes. The domain comes from the
scope and the request headers:

| Scope        | Base path                 | Headers                   | Domain                 |
| ------------ | ------------------------- | ------------------------- | ---------------------- |
| Admin        | `/authz/admin/casbin`     | none                      | `*`                    |
| Organisation | `/authz/org/casbin`       | `x-org-id`                | `{org_id}_*`           |
| Workspace    | `/authz/workspace/casbin` | `x-org-id`, `x-workspace` | `{org_id}_{workspace}` |

| Endpoint                | Method            | Body                                       | Response                                                                                                                                                          |
| ----------------------- | ----------------- | ------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/policy`               | GET               |                                            | Policies that apply in this domain, including ones defined at higher levels: `[{ "sub", "domain", "obj", "act", "attr" }]`                                        |
| `/policy`               | POST              | `{ "sub", "obj", "act", "attr"? }`         | `{ "message" }`. 400 if `attr` is not a valid pattern, or if `act` is not an action of `obj` (with `obj` = `*`, `act` must be `*` or an action of some resource). |
| `/policy`               | DELETE            | `{ "sub", "obj", "act", "attr"? }`         | `{ "message" }`.                                                                                                                                                  |
| `/roles`                | GET, POST, DELETE | `{ "user", "role" }`                       | Role grants in this domain. GET returns `[{ "user", "role", "domain" }]`.                                                                                         |
| `/domain-action-groups` | GET, POST, DELETE | `{ "resource", "action", "action_group" }` | Organisation and workspace scopes only. GET returns `[{ "resource", "action", "action_group", "domain" }]`.                                                       |
| `/action-groups`        | GET, POST, DELETE | `{ "resource", "action", "action_group" }` | Admin scope only. GET returns `[{ "resource", "action", "action_group", "domain": null }]`.                                                                       |
| `/resource-action-map`  | GET               |                                            | Resources with their actions and action groups.                                                                                                                   |

Example: let the `analyst` role update pricing default configs in one
workspace:

```bash
curl -X POST "$HOST/authz/workspace/casbin/policy" \
  -H "Authorization: Bearer $TOKEN" \
  -H "x-org-id: acme" -H "x-workspace: app" \
  -H "Content-Type: application/json" \
  -d '{"sub": "analyst", "obj": "default_config", "act": "update", "attr": "pricing.*"}'
```

## Propagation

Each instance reloads policies from the database when it handles a request
more than `CASBIN_POLICY_REFRESH_INTERVAL` seconds after its last reload. A
change made through one instance can take that long to apply on the others.
