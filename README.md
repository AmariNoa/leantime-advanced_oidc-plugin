<!--
SPDX-FileCopyrightText: 2026 AmariNoa
SPDX-License-Identifier: AGPL-3.0-only
-->

# AdvancedOidc (Leantime plugin)

Adds a **self-hosted OIDC login** to Leantime that replaces core OIDC with a
verified, role-gated, subject-based flow.

Leantime core OIDC (`app/Domain/Oidc`) matches users by **email only**, never
stores the IdP **subject (`sub`)**, and **ignores IdP roles** (everyone resolves
to `readonly` unless already set). That makes it fragile to email changes and
unable to restrict who may sign in. This plugin runs its **own authorization-code
flow** instead:

- **verifies the ID token** — RS256 signature against the IdP JWKS, plus
  `issuer` / `audience` / `exp` / `nonce`, and requires `email_verified`;
- **gates login on configurable IdP roles** (fail-closed) — read from the ID
  token, falling back to the **verified access token** (Keycloak puts realm
  roles in the access token, not the ID token, by default);
- **matches by the immutable `sub`**, learning the link from email on first
  sight and (optionally) **auto-provisioning** a new Leantime user;
- exposes **admin-only JSON-RPC methods for a trusted backend** (e.g. an
  orchestrator BFF): a `sub → Leantime userId` reverse lookup, a per-user
  project-permission check, and a per-user read-visibility lookup (the project
  IDs a user can access).

It is a clean-room implementation built on Leantime's own AGPL core primitives
(`Environment`, `Auth::setUserSession`, `Users` repository, the plugin
`EventDispatcher` / `Registration` APIs, and PHP/OpenSSL + phpseclib for JWT
verification). It does **not** use or copy any commercial auth plugin.

> **License:** AGPL-3.0-only. As a Leantime plugin it is a derivative work of
> Leantime (AGPL-3.0); if you serve it over a network you must offer the source
> to those users (AGPL §13). See `LICENSE`.

## How it works

| Route | Purpose |
| --- | --- |
| `GET /advancedOidc/login` | Start the flow: build the IdP authorize URL (with `state` + `nonce` in session) and redirect. |
| `GET /advancedOidc/callback` | IdP redirect target: verify `state`, exchange the code, verify the ID token, gate on roles, resolve/provision the user, set the Leantime session, redirect to the dashboard. |
| `GET /advancedOidc/logout` | OIDC-aware logout: confirmation page asking whether to also sign out of the IdP, then local logout (`?sso=0`) or local + RP-initiated IdP logout (`?sso=1`). |

The login page button is injected via the `beforeRegcontentClose` template
event, which fires **outside** the core `@if($oidcEnabled)` block — so the
button still renders when you disable core OIDC. The `sub → userId` links live
in a plugin-owned table `zp_oidc_links` (created idempotently on install and
lazily on first query). The reverse lookup is the JSON-RPC method
`leantime.rpc.AdvancedOidc.AdvancedOidc.resolveLeantimeUserBySubject` and is
**admin-gated** so the mapping cannot be enumerated by an arbitrary API key.

### Single logout (sign out of the IdP too)

For a session established via this plugin, the topbar **Logout** link is
repointed (by a small script injected only for OIDC sessions) to
`/advancedOidc/logout`, which shows a confirmation page: **sign out of Leantime
only**, or **also sign out of SSO**. The latter destroys the Leantime session
and then redirects to the IdP's **RP-initiated logout** (`end_session_endpoint`)
with `id_token_hint` (the id_token kept server-side at login) and
`post_logout_redirect_uri = <BASE_URL>/`. Non-OIDC sessions, and IdPs that expose
no end-session endpoint, fall back to the normal local logout (no confirmation).
The `end_session_endpoint` is taken from discovery (or `OIDC_AUTH_END_SESSION_URL`).

### Resolution / provisioning order

1. `sub` already linked → that user (email no longer consulted). The account
   must be **active** in Leantime — a deactivated account is rejected
   (fail-closed), so deactivating a user in Leantime always locks out this
   flow too.
2. else email matches a Leantime user → **learn the link** and use that user.
3. else `LEAN_OIDC_CREATE_USER=true` → **auto-provision** (`role` =
   `LEAN_OIDC_DEFAULT_ROLE`, `source=oidc`) and link.
4. else → **reject** (fail-closed).

### Where roles are read

The role gate looks up `OIDC_AUTH_ROLES_CLAIM` (default `realm_access.roles`)
first in the **ID token**, and — when the ID token has no such claim — falls
back to the **access token**, which is verified for **signature / issuer /
expiry** before its roles are trusted (audience and nonce are intentionally not
checked there: an access token's `aud` targets resource servers, and it carries
no nonce). This matters because **Keycloak, by default, includes realm roles in
the access token but not the ID token** — so the plugin works out of the box
without adding an "Add to ID token" role mapper in Keycloak. If you instead map
roles into the ID token, that is used directly and the access token is not
consulted.

## Install

1. Copy this plugin into your Leantime install so the folder is named exactly
   **`AdvancedOidc`** (the folder name must match the PHP namespace
   `Leantime\Plugins\AdvancedOidc`):

   ```
   app/Plugins/AdvancedOidc/
   ```

   e.g. `git clone <this repo> app/Plugins/AdvancedOidc`

2. **Enable it as a *system plugin* via the `LEAN_PLUGINS` config** (comma-separated
   list of plugin folder names):

   ```
   LEAN_PLUGINS = AdvancedOidc
   ```

   This is **required**, not optional. The plugin registers `/advancedOidc/login`
   and `/advancedOidc/callback` as *public* (pre-auth) routes by extending the
   AuthCheck middleware's `publicActions` via a filter in `register.php`. The
   `AuthCheck` middleware reads that list very early in the request — before
   database-enabled plugins are loaded — and the shared installation cache can
   warm without ever loading DB-enabled plugins, which silently bypasses their
   `register.php`. A **system plugin's `register.php` is included early in
   `discoverListeners()` on every request**, so the public-route filter is
   applied reliably. Enabling the plugin only through **Settings → Plugins** (the
   DB plugin manager) is **not** sufficient on its own: the login button will
   intermittently bounce to `/auth/login` because the public-route filter is not
   yet registered when `AuthCheck` runs. (You may still install it via the
   manager for the admin UI listing, but `LEAN_PLUGINS` is what makes it work.)

3. **Disable core OIDC** so only this flow is offered:

   ```
   LEAN_OIDC_ENABLE = false
   ```

   (The plugin's button is shown regardless; turning core OIDC off just removes
   the unverified core button.)

## Configuration

Connection settings **reuse Leantime's core `oidc*` config** — set them once and
both core and this plugin read the same values:

| Env var | Meaning |
| --- | --- |
| `LEAN_OIDC_PROVIDER_URL` | Issuer / discovery base (used for `.well-known/openid-configuration`). |
| `LEAN_OIDC_CLIENT_ID` | OAuth client id (also the expected token `audience`). |
| `LEAN_OIDC_CLIENT_SECRET` | OAuth client secret (confidential client). |
| `LEAN_OIDC_SCOPES` | Scopes (default `openid profile email`; `openid` is forced). |
| `LEAN_OIDC_CREATE_USER` | `true` to auto-provision unknown users (§F). |
| `LEAN_OIDC_DEFAULT_ROLE` | Leantime role for provisioned users (default `20` = editor). |
| `LEAN_OIDC_*_URL_OVERRIDE` | Optional explicit `AUTH`/`TOKEN`/`JWKS`/`USERINFO` endpoints (skip discovery). |
| `LEAN_OIDC_AUTO_DISCOVER` | Optional discovery base if different from the provider URL. |
| `LEAN_OIDC_CERTIFICATE_STRING` / `_FILE` | Optional PEM cert to verify signatures instead of JWKS. |
| `LEAN_OIDC_FIELD_EMAIL` / `_FIRSTNAME` / `_LASTNAME` / `_PHONE` / `_JOBTITLE` / `_JOBLEVEL` / `_DEPARTMENT` | Claim paths for user fields (sensible OIDC defaults: `email`, `given_name`, `family_name`, `phone_number`). |

Plugin-specific settings are **IdP-agnostic** (no vendor name baked in), so the
plugin can target IdPs other than Keycloak:

| Env var | Meaning |
| --- | --- |
| `OIDC_AUTH_ALLOWED_ROLES` | Comma-separated IdP roles permitted to sign in. **Empty/unset = deny everyone** (fail-closed); must be set explicitly. |
| `OIDC_AUTH_ROLES_CLAIM` | Dot-path to the roles array, looked up in the ID token then the verified access token. Default `realm_access.roles` (Keycloak realm roles). For client roles use e.g. `resource_access.<client>.roles`. |
| `OIDC_AUTH_REDIRECT_URI` | Optional explicit redirect URI. Defaults to `<BASE_URL>/advancedOidc/callback` — register this in the IdP client. |
| `OIDC_AUTH_END_SESSION_URL` | Optional explicit IdP end-session endpoint (for single logout). Defaults to the `end_session_endpoint` from discovery; if neither is available, single logout is not offered. |
| `OIDC_PAT_ISSUE_ROLES` | Comma-separated IdP roles that entitle a user to **issue Personal Access Tokens** via the companion `PersonalAccessTokenAuth` plugin. Independent of `OIDC_AUTH_ALLOWED_ROLES` (login). Empty/unset = no one may issue (fail-closed). Read from the same claim as the login gate (`OIDC_AUTH_ROLES_CLAIM`). |

### PAT issuance integration (PersonalAccessTokenAuth plugin)

When the companion [`PersonalAccessTokenAuth`](https://github.com/AmariNoa/leantime-personal_access_token_auth-plugin)
plugin runs in **OIDC-connect mode**, this plugin decides, at login, whether the
user may issue Personal Access Tokens: it checks `OIDC_PAT_ISSUE_ROLES` against
the verified IdP roles and

- writes a boolean session signal (`advancedOidc.patIssueAllowed`) the PAT plugin
  reads when rendering its token UI and creating tokens, and
- when the user is **not** entitled, asks the PAT plugin (if installed) to
  **revoke any tokens that user already holds** — so losing the IdP role purges
  the user's PATs on their next login.

The call into the PAT plugin is guarded by `class_exists`, so AdvancedOidc works
unchanged when the PAT plugin is absent. Already-issued tokens are otherwise not
affected by a role change until the next login (PAT *authentication* does not
re-check IdP roles).

### Identity provider setup (e.g. Keycloak)

On the OIDC client used by Leantime:

1. **Add the redirect URI** `<BASE_URL>/advancedOidc/callback` to the client's
   valid redirect URIs (this flow's callback differs from core OIDC's
   `/oidc/callback`).
2. **Make sure the gate role reaches the token.** Assign the realm role that
   permits login (directly or via a group) to the users who should get in. With
   default Keycloak, realm roles land in the **access token** — which this plugin
   reads — so no extra ID-token mapper is needed.
3. **Set `OIDC_AUTH_ALLOWED_ROLES`** to that role name (e.g. a realm role like
   `app-login`). Until it is set, every login is denied (fail-closed).
4. **For single logout**, add `<BASE_URL>/` to the client's **Valid post logout
   redirect URIs** — otherwise the IdP rejects the RP-initiated logout. (Optional;
   only needed if you want the "also sign out of SSO" choice to work.)

## Migrating from core OIDC

Switching an existing Leantime from built-in OIDC to this plugin is mostly
additive — it **reuses the same `oidc*` connection settings**, so you do not
re-enter the provider, client id or secret.

1. **Deploy and enable the plugin** (folder at `app/Plugins/AdvancedOidc`, set
   `LEAN_PLUGINS=AdvancedOidc`).
2. **Set the role gate** `OIDC_AUTH_ALLOWED_ROLES=<role>`. Core OIDC had no role
   restriction; this plugin requires one (unset = all logins denied).
3. **Register the new callback** `<BASE_URL>/advancedOidc/callback` in the IdP
   client. Core OIDC used `/oidc/callback`; you can keep both registered during
   cutover.
4. **Turn off core OIDC** with `LEAN_OIDC_ENABLE=false` (removes the built-in
   button; the plugin's button remains).

**Existing users migrate automatically.** Core OIDC created accounts with
`username = email` and `source = oidc` but stored no subject. On a user's first
login through the plugin the subject is not yet linked, so the plugin **matches
them by email once and learns the `sub → user` link** (§E) into `zp_oidc_links`.
After that the account is keyed by the immutable `sub` and survives email
changes. No bulk migration, data move or password reset is required — users keep
their existing Leantime accounts and data.

**Caveats:**

- A user whose IdP email changed *before* their first plugin login will not match
  by email. With `LEAN_OIDC_CREATE_USER=true` they would be auto-provisioned as a
  **new** account; with it off they are rejected. Either have them log in once
  while the emails still match, or pre-seed their link row in `zp_oidc_links`
  (`subject` + `leantime_user_id`) manually.
- The plugin **adds role-gated access**: anyone who could previously sign in via
  core OIDC but lacks an allowed role will now be denied. Assign the allowed
  role(s) before cutover.

**Rollback:** set `LEAN_OIDC_ENABLE=true` and remove `AdvancedOidc` from
`LEAN_PLUGINS`. Existing accounts and the `zp_oidc_links` table are left intact,
so you can re-enable the plugin later without re-learning links.

## Security

- The ID token signature, `issuer`, `audience`, `exp`, `nonce`, and
  `email_verified` are **all** verified. Nothing but a verified `sub` is trusted
  for matching; email is consulted **only** at link time.
- When roles are taken from the access token (ID-token fallback), that token's
  **signature / issuer / expiry** are verified before its roles are trusted.
- All JSON-RPC methods for backends (subject reverse lookup, project-permission
  check, read-visibility lookup) are **admin-only**, so the `sub → user` mapping
  and the role/project topology cannot be enumerated through the API.
- **Fail-closed everywhere**: invalid state, token/signature failure,
  `email_verified=false`, missing email/sub, an unconfigured allowlist, and a
  role mismatch all reject the login.
- Provider URLs, client secrets, and redirect URIs are read from env — never
  commit real values.

## Reverse lookup (for a trusted backend)

```
POST /api/jsonrpc
X-API-KEY: <admin API key>

{ "jsonrpc": "2.0", "id": 1,
  "method": "leantime.rpc.AdvancedOidc.AdvancedOidc.resolveLeantimeUserBySubject",
  "params": { "subject": "<oidc sub>" } }
```

Returns the Leantime `userId` (int), or `null` if the subject is not linked. The
calling API-key user must be an **admin**.

## Project permission check (for a trusted backend)

A second admin-only `@api` lets a backend ask whether a specific user may perform
a specific action in a project, so it can authorize a write the way Leantime
itself would — project-aware, membership-checked — instead of a flat global
"role ≥ editor" heuristic.

```
POST /api/jsonrpc
X-API-KEY: <admin API key>

{ "jsonrpc": "2.0", "id": 1,
  "method": "leantime.rpc.AdvancedOidc.ProjectPermissions.userHasPermissionInProject",
  "params": { "userId": 42, "permissionKey": "tickets.create", "projectId": 7 } }
```

Returns `true`/`false`. `permissionKey` is a `domain.action` key; `projectId` may
be omitted/`null` for company-wide checks. The decision:

1. **effective role** — replicates Leantime 3.8.0's `Auth::getRoleToCheck()` for
   that user: manager/admin/owner keep their global role on every project; below
   manager an explicit project role wins, else the global role is inherited;
2. **capability** — the effective role must rank at least as high as the
   permission's minimum role;
3. **data access** — for project-scoped keys against a concrete project,
   non-admin/owner users must be assigned to that project (admin/owner access all
   projects).

Because Leantime 3.8.0 has **no per-permission grant map** (the native permission
engine — `PermissionService` / `zp_role_permissions` — is unreleased master code,
absent from 3.8.0), authorization is **role-threshold** against a small built-in
map derived from 3.8.0's own gates. Keys not in the map are denied (fail-closed):

| `permissionKey` | minimum role |
| --- | --- |
| `tickets.view` | readonly |
| `tickets.comment` | commenter |
| `tickets.create` / `tickets.edit` / `tickets.delete` / `tickets.upload` | editor |

This is a faithful approximation of 3.8.0 behaviour, not the granular grant map;
when Leantime ships the permission engine the check can be swapped for a
grant-map-backed one. Admin-only, like the reverse lookup, so the role topology
cannot be enumerated through the API.

### Read visibility — accessible projects

A companion admin-only `@api` returns, in one call, the project IDs a user can
read — so a backend can compute a user's effective read scope without probing
`tickets.view` per candidate project.

```
POST /api/jsonrpc
X-API-KEY: <admin API key>

{ "jsonrpc": "2.0", "id": 1,
  "method": "leantime.rpc.AdvancedOidc.ProjectPermissions.getProjectsUserHasAccessTo",
  "params": { "userId": 42 } }
```

Returns an integer array of accessible project IDs (e.g. `[6, 7, 13]`), or `[]`
when there is no access. The visibility is whatever Leantime's own
`Projects::getProjectsUserHasAccessTo()` grants (project assignment +
client-manager + global admin/owner "all projects" + publicly-visible
projects), across all statuses (closed projects included). Admin-only.

The wrapper hardens the contract beyond the core method: `userId <= 0` and
user IDs that do not exist both return `[]` — they are never reinterpreted as
"the calling session user" (core's behaviour for `0`), and a non-existent user
does not inherit the publicly-visible (`psettings='all'`) project list.
