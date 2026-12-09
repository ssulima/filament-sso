# Filament SSO

[![Latest Version](https://img.shields.io/packagist/v/ssulima/filament-sso.svg)](https://packagist.org/packages/ssulima/filament-sso)
[![Tests](https://github.com/ssulima/filament-sso/actions/workflows/tests.yml/badge.svg)](https://github.com/ssulima/filament-sso/actions/workflows/tests.yml)
[![License](https://img.shields.io/packagist/l/ssulima/filament-sso.svg)](https://github.com/ssulima/filament-sso/blob/main/LICENSE)

<p align="center">
  <img src="https://raw.githubusercontent.com/ssulima/filament-sso/main/art/cover.svg" alt="Filament SSO — multi-provider OIDC sign-in for Filament" width="100%">
</p>

Multi-provider OpenID Connect sign-in for Filament panels on Laravel 12 and 13. Adds provider buttons to the login page and handles the authorization-code flow with `state`, `nonce`, PKCE, and ID-token validation.

**Highlights:** hardened OIDC validation · first sign-in provisioning by verified email · role assignment for Spatie Shield, pivot tables, or a user column · Filament MFA support · English/Polish messages · diagnostics and redacted logging.

## Requirements

| Dependency | Supported |
| --- | --- |
| PHP | 8.3, 8.4, 8.5 (`ext-json`, `ext-mbstring`, `ext-openssl`) |
| Laravel | 12.x, 13.x |
| Filament | 5.12.1 – 5.x (5.12.1 is the lowest version without known Filament security advisories) |
| Database | SQLite, MySQL, MariaDB, PostgreSQL (only for the bundled user resolver) |

## Installation

```bash
composer require ssulima/filament-sso
php artisan vendor:publish --tag=sso-config
```

If you use the bundled `DatabaseUserResolver`, also publish and run the migrations:

```bash
php artisan vendor:publish --tag=sso-migrations
php artisan migrate
```

Register the plugin in your panel provider:

```php
use Ssulima\FilamentSso\Filament\SsoPlugin;

$panel->plugin(SsoPlugin::make());
```

## Basic integration

1. In your identity provider, register `https://your-app.test/auth/sso/workforce/callback` as the OIDC redirect URI.
2. Add the provider to `config/sso.php`:

```php
'providers' => [
    'workforce' => [
        'name' => 'Workforce',
        'label' => 'Continue with Workforce',
        'icon' => 'heroicon-o-building-office-2',
        'color' => 'primary',
        'issuer' => env('SSO_WORKFORCE_ISSUER'),
        'client_id' => env('SSO_WORKFORCE_CLIENT_ID'),
        'client_secret' => env('SSO_WORKFORCE_CLIENT_SECRET'),
        'scopes' => 'openid profile email',
        'groups_claim' => 'groups',
        'group_map' => [
            'filament-admins' => 'admin',
        ],
        'default_role' => null, // unmatched users are denied
    ],
],
```

3. Put the credentials in `.env`:

```dotenv
SSO_WORKFORCE_ISSUER=https://id.example.com
SSO_WORKFORCE_CLIENT_ID=your-client-id
SSO_WORKFORCE_CLIENT_SECRET=your-client-secret
```

The `issuer` must match the `iss` claim exactly, including any trailing slash. Discovered token and JWKS endpoints must share the issuer origin unless listed in `allowed_endpoint_origins`.

4. Verify the setup:

```bash
php artisan sso:diagnose
```

The login page now shows a **Continue with Workforce** button. Provider `label`, `icon`, `icon_url`, `color`, and `css_class` control its appearance; the restriction also applies server-side when you pass `providers([...])` to the plugin.

## Screenshot

![Provider buttons on the Filament login page](https://raw.githubusercontent.com/ssulima/filament-sso/main/art/login-buttons.png)

## Documentation

| Guide | Contents |
| --- | --- |
| [Configuration](https://github.com/ssulima/filament-sso/blob/main/docs/configuration.md) | Full provider reference, endpoint validation, rate limits, MFA, role mapping, per-panel restrictions |
| [User resolution](https://github.com/ssulima/filament-sso/blob/main/docs/user-resolution.md) | Binding `UserResolver`, `DatabaseUserResolver`, first sign-in provisioning, role assignment, Spatie Shield/teams |
| [Logging and diagnostics](https://github.com/ssulima/filament-sso/blob/main/docs/logging-and-diagnostics.md) | Log events, redacted claim logging, `sso:diagnose`, `sso:identity`, `sso:link`, `sso:unlink`, troubleshooting |
| [Localization](https://github.com/ssulima/filament-sso/blob/main/docs/localization.md) | Panel locale, forcing a locale, publishing translations |
| [Testing](https://github.com/ssulima/filament-sso/blob/main/docs/testing.md) | Local suite, Docker parity, CI matrix |
| [Security](https://github.com/ssulima/filament-sso/blob/main/SECURITY.md) | Threat model, trusted-provider rules, private disclosure |

## Support

Use [GitHub Issues](https://github.com/ssulima/filament-sso/issues) for questions and bug reports. Report vulnerabilities privately to **git@sebastiansulima.pl** as described in [SECURITY.md](https://github.com/ssulima/filament-sso/blob/main/SECURITY.md).

See [CONTRIBUTING.md](https://github.com/ssulima/filament-sso/blob/main/CONTRIBUTING.md) for development setup and the release process; the changelog is in [CHANGELOG.md](https://github.com/ssulima/filament-sso/blob/main/CHANGELOG.md).

## License

MIT. Copyright (c) 2026 Sebastian Sulima <git@sebastiansulima.pl>. See the [LICENSE](https://github.com/ssulima/filament-sso/blob/main/LICENSE) file.
