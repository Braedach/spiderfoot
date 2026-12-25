# Security policy

## Supported versions

The newest release (6.2.1, tag `v6.2.1-bd.2`) is supported. Fixes are made in release candidates of the next version, now
6.3.0 (`v6.3.0-bd.1-rc.N`), and released once tested. A release candidate is a test build: report problems in the newest one
too, but do not rely on it as a supported version.

## Reporting a vulnerability

Do not report security problems in public issues, discussions or pull requests. Report them privately through GitHub:
<https://github.com/Braedach/spiderfoot/security/advisories/new>.

Include what you can of:

- the kind of problem (for example authentication bypass, injection, SSRF, secret disclosure, code execution);
- the component (module, API route, service) and the build (shown in the interface) or commit;
- the steps to reproduce it, and its impact.

You will get an answer within a week. Fixes go into the next release candidate and are described in the
[CHANGELOG](CHANGELOG.md); you are credited unless you prefer not to be.

## Scope

SpiderFoot sends requests to the targets you give it: that is what it is for. In scope are problems in SpiderFoot
itself, for example:

- getting past sign-in, two-factor or a role check;
- SQL, command or template injection;
- making the server reach hosts the user could not otherwise reach (other than through a scan they are allowed to run),
  or an active module leaving the target's scope;
- the application disclosing secrets: API keys, passwords, tokens, the `SF_JWT_SECRET_KEY`;
- code execution in the application or its images.

Problems in a third-party service that a module queries belong to that service.

## Running it safely

- Keep port 5001 off the internet; put a reverse proxy with HTTPS in front of it for remote use.
- Turn on two-factor sign-in for every account ([Accounts and sign-in](docs/guide/accounts.md)).
- Treat the settings file and every database backup as secrets: the database holds the module API keys.
- Only scan targets you own or are authorised to investigate.  Get it in writing.
