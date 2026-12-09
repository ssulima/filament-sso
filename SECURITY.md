# Security Policy

## Supported versions

The package follows semantic versioning. Security fixes are released for the latest 0.x minor line until a 1.0 release is published.

| Version | Supported |
| --- | --- |
| 0.x (latest) | Yes |
| Older tags | No |

## Reporting a vulnerability

Do **not** open a public issue for security problems.

Email **git@sebastiansulima.pl** with the subject `filament-sso security` and include:

- the affected version or commit,
- a description of the issue and its impact,
- reproduction steps or a proof of concept,
- any suggested fix,
- whether you want credit in the advisory.

You should receive an acknowledgement within a few business days. Please allow time for a fix and coordinated disclosure before publishing details. Do not include real identity-provider secrets, tokens, or personal data in the report; redact them.

## Security model and operator responsibilities

This package is an authentication boundary. Keep these points in mind:

- **Email is not an identity.** Provisioning (`link_by_email`, `create_users`) trusts an email claim only when `require_verified_email` is on and the provider asserts `email_verified` in the accepted form. Weakening that requirement can allow account takeover; restrict it with `allowed_providers`, `allowed_email_domains`, or a per-provider policy.
- **The identity provider is trusted infrastructure.** A compromised or misconfigured provider can assert arbitrary claims. Use HTTPS issuers, keep client secrets in a secret manager, and restrict `allowed_endpoint_origins` to origins you control.
- **Local authorization still applies.** `canAccessPanel()` and the application's policies remain the final gate. Role assignment writes roles; it does not grant panel access by itself.
- **Protect the session.** Use a session driver with server-side storage, a strong `APP_KEY`, HTTPS, secure cookies, and trusted proxy configuration for IP-based rate limits.
- **Operate commands carefully.** `sso:link`, `sso:unlink`, and `sso:link --force` are privileged operator actions. They require explicit confirmation; non-interactive use requires `--yes`.
- **Logs are redacted.** Raw `sub`, names, nonces, group values, emails, password hashes, and unknown claims are not logged. Review `sso.health_check` and the application log channel retention.

## Scope

In scope: OIDC token validation, state/nonce/PKCE handling, SSRF and endpoint validation, session and MFA handling, account provisioning and linking, role assignment isolation (guards/teams), command safety, and logging of sensitive data.

Out of scope: vulnerabilities in Laravel, Filament, the identity provider, or the host application's own authorization rules; social engineering; denial of service through extremely large configuration values.
