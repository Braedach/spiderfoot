# Accounts and sign-in

## Users and roles

Administrators add and change users under **Settings > Users**. Every user has one role; each role can do everything the one
before it can, and more.

| Role | Can |
|---|---|
| **viewer** | read scans, results, reports, schedules and engine status; see system health, notifications and watched domains |
| **analyst** | also start, change and stop scans; make reports; export data; create, change and run schedules; add and check watched domains; read the configuration and rate limits |
| **operator** | also delete scans and schedules; manage scan engines; change [notifications](notifications.md) |
| **admin** | also change the configuration and module keys, change rate limits, manage users, and the system pages |

**Where roles are enforced:** on every REST route, by one rule on the server (default deny): a route nobody has assigned a
permission needs the **admin** role, so a new route can never be open to a viewer by accident. A request the role does not
allow answers `403` and names the permission, for example `Permission denied: requires 'scan:delete'`, with the same
permission in an `X-Required-Permission` header. Two things are open to every signed-in user: your own profile, password,
sessions and tokens, and **reading the audit log** (a log can be read, not changed). Administrators are not affected.
The permission each route needs is shown in the API documentation (`/api/docs`) and listed in the
[REST API guide](api.md#roles).

**Emergency switch.** If the rule ever locks the wrong people out, set `SF_RBAC_ENFORCE=false` on the API and restart it.
**What that exposes:** every signed-in user, a viewer included, can then do what an administrator can (create users, change
settings, delete scans) until you set it back to `true` (the default). Sign-in is still required. Use it only to get back in,
then fix the cause and remove it.

The first account is `admin`, with the password the setup script printed. Change it after the first sign-in.

## Two-factor sign-in

Each user can turn on two-factor sign-in on the **Account** page. After the password, sign-in then asks for a six-digit
code from an authenticator app (Aegis, Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden and others).

1. Press **Turn on two-factor authentication**, scan the QR code with the app (or type the key shown under it), and
   enter the code the app shows.
2. Ten **recovery codes** are shown once. Each one signs you in once if you lose your phone. Save them in a password
   manager or print them.
3. Turning two-factor off, or making new recovery codes, needs your password and a current code.

Good to know:

- A code works once; a code from up to 30 seconds either side is accepted, for a phone clock that is slightly off.
- The code must be entered within five minutes of the password. Five wrong codes end the attempt and lock the account
  (30 minutes by default, `SF_LOCKOUT_DURATION_MINUTES`).
- An administrator can turn two-factor off for a user who has lost both phone and recovery codes (Settings > Users).
- It applies to local accounts. Single sign-on and LDAP users get their second factor from their provider, and access
  tokens for the REST API are not affected.
- The secret is stored encrypted with `SF_JWT_SECRET_KEY`. If that secret changes, everyone with two-factor turned on
  needs an administrator to reset it.

## Sessions

Each sign-in opens a session. It lasts 30 days (`SF_JWT_REFRESH_EXPIRY_DAYS`), and the page renews its access token by
itself in that time. A session ends, and its tokens stop working at once, when:

- you sign out (`POST /api/v1/auth/logout`; add `?everywhere=true` to end your other sessions too);
- your password changes: every session ends except the one you changed it in;
- an administrator disables or deletes the account, or sets a new password for it.

A change of role applies to open sessions at once. Five wrong passwords lock an account for 30 minutes
(`SF_MAX_FAILED_LOGINS`, `SF_LOCKOUT_DURATION_MINUTES`); sessions that are already open carry on, and the lock runs out by
itself. Setting the account's status to active unlocks it sooner.

## Single sign-on

**Settings > Single Sign-On** (administrators only) connects an OpenID Connect, SAML or LDAP provider. SAML is under development
and has its own page with setup steps for Microsoft Entra, Google Workspace, Authentik and Keycloak: [SAML sign-in](saml.md). Users who sign in that way are created on
first sign-in. Their role comes from the provider (an attribute or group mapped there); without one they are viewers.
An existing account is joined to a first OpenID Connect sign-in with the same email address only when it was made in
SpiderFoot and belongs to no other provider.
OpenID Connect and LDAP have not been tested against a live provider in this project yet.

## Access tokens

**Settings > Access Tokens** (administrators only) makes tokens for scripts that use the REST API and lists everyone's. Only an administrator
can make one, on the page or through the API. Every user sees their own tokens on the **Account** page and can revoke or delete them there.
A token belongs to the administrator who made it; `POST /api/v1/auth/api-keys/for-user/<user id>` makes one that belongs to
another user. Tokens made before this rule keep working. A token acts with its owner's role or a lower one chosen for it. It is shown
once when it is made: store it like a password, and delete it when it is no longer needed. A token can be limited
further, and the server enforces each limit on every request: **allowed endpoints** (URL patterns such as
`/api/v1/scans/*`; any other address answers `403`), **rate limit** (requests a minute for this token; over it answers `429`
with `Retry-After`; counted per API process) and **allowed modules** (a scan the token starts may use only those modules;
`POST /scans` with a module outside the list answers `403`, and the routes that start a scan from a stored list, such as
rerun, clone and schedules, are refused for it). A token never acts above its owner's role (demote the owner and the token
drops too), and a token cannot make or change tokens: that takes a signed-in administrator. How to use a token: [The REST API](api.md).
