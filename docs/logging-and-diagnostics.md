# Logging and diagnostics

## Logging

The package writes the sign-in flow to the application's default log channel:

| Level | Event |
| --- | --- |
| `debug` | Sign-in started, callback transaction accepted, verified identity, mapped role, account resolution start, resolved local account, session login, MFA challenge start |
| `info` | `DatabaseUserResolver` resolved a linked identity, auto-linked by verified email, or provisioned a new user; role assignment (`component=role_assigner`); resolved user denied panel access |
| `debug` | Sign-in rejected with `stage` (`callback`, `role_mapping`, `account_resolution`, `authorization`, `multi_factor`, ...) and `reason` (for example `identity_not_linked`, `no_role_mapping`, `local_panel_access_denied`) |
| `warning` | `DatabaseUserResolver` could not resolve a user (with `component=database_user_resolver` and a machine-readable `reason`), role assignment failures (`component=role_assigner`), unexpected callback failures, OIDC failures |

Account resolution is logged on both sides: the controller logs the resolved `identity_hash`, resolver class, panel ID, and guard before calling the resolver, and `DatabaseUserResolver` logs its own `reason` when it rejects. Every accepted callback also logs `identity_hash`, so a single identity can be followed from token validation to login or rejection.

At `debug` level the callback also logs the ID token claims with sensitive values redacted (`SSO ID token claims received (sensitive claims redacted).`). `iss`, `aud`, `azp`, `exp`, `iat`, `nbf`, and `email_verified` keep their original value and type; `sub`, names, nonce, groups/roles, and unknown claims are reduced to a type/count, and the email is reduced to its domain. This is the first line to inspect when provisioning rejects with `provisioning.email_not_verified`: compare `email_verified` with `verified_email_values`, and `claim_names` with `email_verified_claim`.

The raw `sub` claim is never logged; the one-way `identity_hash` is used instead. It is a deterministic pseudonym (brute-forceable for low-entropy subjects), so protect log access accordingly. `iss` is logged only at `debug` level. Set `LOG_LEVEL=debug` (or a channel with a debug level) while diagnosing, then restore the default. The failed sign-in shown to the user intentionally stays generic.

## `sso:diagnose`

Run the configuration check without starting a sign-in:

```bash
php artisan sso:diagnose
```

It verifies, and reports an error or warning per item:

- the bound `UserResolver` (missing binding, constructor failure) and whether it is `DatabaseUserResolver`;
- the `user_identities` table and its columns on the default connection;
- each provider: key format, `issuer` (HTTPS, no credentials/query/fragment), `client_id`, `client_secret`, and the type of `bypass_mfa`, `allowed_endpoint_origins`, `group_map`, and `roles_claim`;
- the effective provisioning policy per provider, including a warning when `require_verified_email` is not `true`;
- every Filament panel that registers the SSO plugin: guard resolution, Eloquent provider, the user model's `Authenticatable`/`FilamentUser` interfaces, the table matching `sso.database.users_table`, and the model connection matching the default connection (the same checks `DatabaseUserResolver` applies at sign-in);
- role assignment tables, columns, guards, teams, and Spatie availability.

Add `--probe` to also fetch each provider's discovery document and validate the discovered endpoints against the issuer and `allowed_endpoint_origins` (network requests). The command exits non-zero when any error is found, so it can gate a deployment.

The same engine can log errors at boot. It is off by default and never throws or blocks a request (it runs after the response is sent on web requests):

```php
// config/sso.php
'health_check' => [
    'enabled' => true,
],
```

Errors appear as a `warning` entry from the `startup_health_check` component. A common pattern is to enable it in staging and leave it off in production, where `sso:diagnose` runs in CI before deploy.

## Why an SSO identity is not resolved

With provisioning enabled, a first SSO sign-in links or creates an account automatically when the provider asserts a verified email. `identity_not_linked` therefore usually means one of:

- provisioning is disabled for the provider, or `require_verified_email` is on and the token has no `email_verified === true`;
- the email is missing, invalid, ambiguous, or outside `allowed_email_domains`;
- the account already has a different identity for this provider, or the identity belongs to another account;
- no account matches and `create_users` is disabled.

The rejection is logged with a machine-readable reason and the one-way `identity_hash`, never the email. Use `sso:identity` to confirm what is missing (read-only):

```bash
# from the identity_hash in the SSO log
php artisan sso:identity unicorn --hash=4586a1ae… --panel=dashboard

# or recompute from the claims and check near misses
php artisan sso:identity unicorn \
    --issuer=https://auth.example.test/application/o/app/ \
    --subject=the-sub-claim \
    --panel=dashboard
```

It reports one of: `identity.not_linked` (no row), `identity.linked_to_other_provider` (row exists under a different provider key), `identity.linked_with_legacy_hash` (row written with the pre-`OidcIdentityHasher` format), `identity.linked_with_issuer_variant` (issuer spelling differs, for example a trailing slash), `identity.linked_user_missing` (row points to a deleted user), or `identity.panel_access_denied` (`canAccessPanel()` returns false).

## `sso:link` and `sso:unlink`

When provisioning is disabled (or a link must be created outside the policy), create it as an operator after verifying out of band that the person owns both the local account and the external identity:

```bash
php artisan sso:link unicorn existing@example.test \
    --issuer=https://auth.example.test/application/o/app/ \
    --subject=the-sub-claim \
    --panel=dashboard
```

`sso:link` resolves the local user by ID or email through the panel guard, computes `identity_hash` with `OidcIdentityHasher::hash()`, and refuses to:

- move an identity that is already linked to another local user;
- replace a user's existing link for the same provider unless `--force` is passed;
- proceed when `--hash` does not equal the computed hash;
- proceed without confirmation. Non-interactive use requires `--yes`; the default answer is No.

Remove a link with:

```bash
php artisan sso:unlink unicorn --hash=4586a1ae… --yes
# or, with an ownership cross-check:
php artisan sso:unlink unicorn existing@example.test \
    --issuer=https://auth.example.test/application/o/app/ \
    --subject=the-sub-claim --panel=dashboard --yes
```

`sso:unlink` requires confirmation (or `--yes`), verifies the user when one is supplied, logs the removal, and supports `--force` to unlink rows for a provider key that has been removed from configuration.

The `--issuer` value must be byte-for-byte the `iss` claim from the ID token (including a trailing slash); `sso:identity` prints the exact hash, and the commands accept `--hash` to guard against typos.
