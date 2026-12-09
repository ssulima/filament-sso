# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.1] - 2026-12-09

### Added

- `role_assignment.before_authorization` to write roles before `canAccessPanel()` when panel access depends on the mapped roles. Disabled by default; can be overridden per provider. A user denied by the panel policy may still receive role rows, but the sign-in remains rejected.

## [1.1.0] - 2026-12-09

### Added

- Multi-role mapping and assignment: every matching group is assigned, not only the highest-priority one. `MultiRoleMapper` and `MultiRoleAssigner` are backward-compatible extensions; the built-in mapper and assigner implement both.
- Multi-role persistence for the `column` (array), `pivot`, and `roles_table` drivers, including Spatie `syncRoles()` and per-team sync.

## [1.0.1] - 2026-12-09

### Added

- Multiple-role array columns for the `column` role driver (`users.roles` JSON/array), with append/sync behaviour and automatic Eloquent cast detection.

## [1.0.0] - 2026-12-09

### Added

- `sso:diagnose` command and an optional boot health check for providers, resolver, database tables, provisioning, and role assignment.
- `sso:identity` read-only diagnosis of a single identity link, including legacy hash and issuer-variant detection.
- `sso:link` operator command for creating identity links, and `sso:unlink` for removing them; both require confirmation and support `--yes` for non-interactive use.
- English and Polish translations for all user-facing messages, following the application/panel locale; `sso.locale` can force one locale.
- Structured logging of the sign-in flow, account resolution, and role assignment, with redaction of sensitive ID-token claims and database values.
- First sign-in provisioning: linking or creating accounts by a verified email claim, with per-provider policy overrides, domain/provider allowlists, custom claim/column names, and a configurable password strategy. Provisioning is **opt-in** (`link_by_email` and `create_users` default to `false`).
- Role assignment drivers for a user column, a per-user pivot table, and a `roles` + model/role pivot schema compatible with `spatie/laravel-permission` and Filament Shield, including guard-aware roles and Spatie teams.

### Changed

- `OidcClient::identityHash()` now delegates to `OidcIdentityHasher`, so identity hashes are stable across both APIs.
- Supported ranges are Laravel 12/13, Filament 5.12.1+ (the lowest version without known Filament security advisories), and PHP 8.3+.

### Fixed

- `DatabaseUserResolver::resolve()` no longer fatal-errors due to an interface mismatch.
- New SSO accounts can be created against a `NOT NULL` password column by writing an unusable random hash.

### Security

- Auto-linking and account creation require `email_verified` by default; verification claim names and accepted values are configurable for providers that use a different representation.
- `sso:link` no longer auto-confirms in non-interactive mode; `--yes` is required. `sso:unlink` supports `--force` for providers removed from configuration.
- Per-panel `providers()` restrictions are enforced server-side, not only in the rendered buttons.
- `canAccessPanel()` is checked before role writes; role assignment can fail closed per provider, and the Spatie team context is restored after assignment.
- Boolean configuration values are normalized, so `env()` strings such as `"true"`/`"1"` cannot silently disable verification or leave a provider enabled.
- Database error logs redact quoted values and the whole bound-values list.
- Database creation errors are logged with the email, name, and password hash redacted.

## [0.1.0] - 2026-12-01

Initial release: OIDC authorization-code sign-in with `state`, `nonce`, PKCE, ID-token validation, Filament login buttons, MFA challenge support, and an opt-in database user resolver.
