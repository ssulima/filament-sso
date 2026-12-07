# Filament SSO

Multi-provider OpenID Connect sign-in plugin for Laravel 13 and Filament 5.12.5 or later in the 5.x series. It adds provider buttons to the Filament login page and provides authorization-code login with `state`, `nonce`, PKCE, and ID-token validation.

## Installation

After the package is published:

```bash
composer require ssulima/filament-sso
php artisan vendor:publish --tag=sso-config
```

If you use the package's opt-in database user resolver, also publish and run its migrations:

```bash
php artisan vendor:publish --tag=sso-migrations
php artisan migrate
```

Register the plugin in a Filament panel provider:

```php
use Ssulima\FilamentSso\Filament\SsoPlugin;

$panel->plugin(SsoPlugin::make());
```

## Configuration

Configure each identity provider under `providers` in the consuming application's `config/sso.php`. Provider keys may contain only lowercase letters, digits, hyphens, and underscores. Each enabled provider needs an HTTPS `issuer`, `client_id`, and `client_secret`; the callback URL is `/auth/sso/{provider}/callback`.

For example, register `https://app.example.com/auth/sso/workforce/callback` as the callback URL for the `workforce` client in your identity provider, then add:

```php
// config/sso.php
return [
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
            'roles_claim' => 'roles',
            'group_map' => [
                'filament-admins' => 'admin',
                'filament-readers' => 'viewer',
            ],
            'default_role' => null,
            'bypass_mfa' => false,
        ],
        // Add other providers here, each with its own key and credentials.
    ],

    // Optional mapping for names returned in the provider's `roles` claim.
    'role_map' => [
        'tenant-admin' => 'admin',
        'tenant-reader' => 'viewer',
    ],

    // When multiple roles match, the last matching role in this list wins.
    'role_priority' => ['viewer', 'admin'],

    // Leave null to reject sign-ins with no matching role.
    'default_role' => null,

    'login_methods_label' => env('SSO_LOGIN_METHODS_LABEL', 'Other sign-in methods'),
];
```

Set provider credentials in the consuming application's `.env` or secret manager, never in source control:

```dotenv
SSO_WORKFORCE_ISSUER=https://id.example.com
SSO_WORKFORCE_CLIENT_ID=your-client-id
SSO_WORKFORCE_CLIENT_SECRET=your-client-secret
SSO_LOGIN_METHODS_LABEL="Other sign-in methods"
```

The provider key (`workforce` above) must match the key in the callback URL registered with the identity provider. `login_methods_label` is a regular config value; the package does not read `SSO_LOGIN_METHODS_LABEL` automatically. Add the `env()` expression to your application's `config/sso.php` if you want to configure the label through the environment. The provider section can also define `name`, button `label`, `icon` or `icon_url`, `color`, and `css_class` for login-page presentation.

Discovered authorization, token, and JWKS endpoints must use HTTPS and default to the issuer's origin. Some providers use separate origins; allow only the exact additional HTTPS origins required by that provider. For example, Google's token and signing-key endpoints use origins different from `accounts.google.com`:

```php
return [
    'providers' => [
        'google' => [
            'issuer' => 'https://accounts.google.com',
            'client_id' => env('SSO_GOOGLE_CLIENT_ID'),
            'client_secret' => env('SSO_GOOGLE_CLIENT_SECRET'),
            'allowed_endpoint_origins' => [
                'https://oauth2.googleapis.com',
                'https://www.googleapis.com',
            ],
        ],
    ],
];
```

`allowed_endpoint_origins` matches origins, not paths; it does not permit HTTP, credentials in URLs, or fragments. Authorization and token endpoint query parameters from discovery are retained. The token endpoint uses `client_secret_basic` by default; set `client_auth_method` to `client_secret_post` only if the provider registration requires it. Other client authentication methods are not supported. ID tokens are currently verified with `RS256`; `ES256`, `PS256`, and other signing algorithms are not supported. The client uses claims from the ID token and does not fetch the UserInfo endpoint. Additional `aud` values are rejected unless listed in `trusted_audiences`; when multiple audiences are present, `azp` must still equal this provider's `client_id`.

The redirect and callback endpoints use separate per-IP limits, configured with `rate_limits.redirect_per_minute` and `rate_limits.callback_per_minute` (defaults: 60 and 120). A shared NAT address shares each limit, so raise them as needed for your deployment. The package retains up to five pending OIDC transactions per session by default, configurable with `pending_transaction_limit` (capped at 10); each callback consumes only the matching state transaction. A callback with a missing or unrelated state does not erase another pending login. Deployments using session stores without request locking can still experience write races between truly simultaneous requests; use a session/cache driver with locking if parallel callbacks must be serialized. Pending logins created before upgrading to this transaction format must be restarted.

Each provider can set `bypass_mfa` to `true` to skip the local Filament MFA challenge for that provider. It defaults to `false`: if the resolved user has local Filament MFA enabled, the user must complete Filament's MFA challenge before being logged in. Only the boolean value `true` enables the bypass; strings such as `'true'` do not. Use the bypass only when your organization explicitly trusts that the identity provider enforces an equivalent MFA policy; this package does not verify the identity provider's MFA level or claims.

The challenge expires after five minutes, and the user remains unauthenticated until it succeeds. When the user has no enabled local MFA method, there is no challenge; configure Filament's mandatory MFA policy if users must enroll. That policy still applies after sign-in, even when `bypass_mfa` is enabled.

`group_map` maps group names or IDs from the configured groups claim to application role names. `roles_claim` is optional and reads role names from that claim, with `role_map` translating those names into application roles. A provider's `default_role` overrides the global default; explicitly setting it to `null` disables the global fallback for that provider. If the provider key is omitted, the global default applies. With no matching or default role, sign-in is denied; keep the default `null` when users must belong to an explicitly mapped group or role.

If your application has no role system and access is determined by whether a local user is active, explicitly set the default to `ConfigRoleMapper::DEFAULT_ROLE` (the sentinel value `user`). For example, in the consuming application's `config/sso.php`:

```php
use Ssulima\FilamentSso\Services\ConfigRoleMapper;

return [
    'providers' => [
        'workforce' => [
            // Other provider settings...
            'default_role' => ConfigRoleMapper::DEFAULT_ROLE,
        ],
    ],
    'default_role' => ConfigRoleMapper::DEFAULT_ROLE,
];
```

The provider-specific value overrides the global one; explicitly setting the provider value to `null` disables that fallback. This sentinel does not create users, assign roles, or grant panel access; your `UserResolver` must still find an existing account, and the user model should enforce active status in `canAccessPanel()`:

```php
public function canAccessPanel(Panel $panel): bool
{
    return (bool) $this->is_active;
}
```

To show only selected configured providers on a panel, pass their keys to the plugin:

```php
$panel->plugin(SsoPlugin::make()->providers(['workforce']));
```

Omit `providers()` to show every configured provider, or pass multiple keys to show a subset.

## User resolution

The host application must bind `Ssulima\FilamentSso\Contracts\UserResolver` to an implementation that resolves verified claims and the mapped role to an existing user allowed to access the selected Filament panel. The package does not create users, link accounts, or synchronize application roles.

An opt-in `DatabaseUserResolver` is included for applications using the supplied `user_identities` migration. It resolves only a previously linked identity by provider and a SHA-256 hash of the verified issuer and subject; it never matches by email. Bind it explicitly:

```php
use Ssulima\FilamentSso\Contracts\UserResolver;
use Ssulima\FilamentSso\Services\DatabaseUserResolver;
use Illuminate\Support\ServiceProvider;

final class AppServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->bind(UserResolver::class, DatabaseUserResolver::class);
    }
}
```

The included migrations assume a numeric `users.id` primary key and a `users` table. If your user model uses another table or key type, publish the migrations first, adapt their foreign key and `user_id` column to your schema before migrating, and set `sso.database.users_table` to the model's table. The resolver rejects a panel guard whose Eloquent model table does not match that configured table and requires the identity table and user model to use the same default database connection; custom connections, guards, or non-Eloquent user providers need a custom `UserResolver`.

Create identity rows only as part of an application-owned process that has verified ownership of the local account and external identity. For example, after that verification, calculate `identity_hash` with `Ssulima\FilamentSso\Services\OidcIdentityHasher::hash($issuer, $subject)` and store it with the local `user_id`, provider key, and `linked_at`. Never link accounts from an email match alone. The `sso_link_requests` migration provides a schema for applications that implement their own secure confirmation workflow; this package does not create, consume, or validate those requests.

The `$role` argument is the normalized result of role mapping; the database resolver does not assign or synchronize application roles. The package checks `canAccessPanel()` before completing sign-in, so the user model should enforce any active-account requirement there.

For a different identity schema or authentication provider, implement the `UserResolver` contract and bind that implementation instead.

`RoleMapper` can be replaced; the package binds `ConfigRoleMapper` by default, which reads `group_map`, `role_map`, and `default_role` from `config/sso.php`.

## Testing

Run the PHPUnit suite in the included PHP 8.3 Docker environment:

```bash
docker compose run --build --rm test composer install --prefer-dist --no-interaction
docker compose run --rm test composer test
```

Validate the package metadata in the same container with:

```bash
docker compose run --rm test composer validate --strict --no-check-publish
```

The test suite uses Orchestra Testbench and Laravel's HTTP fakes; it does not contact a real identity provider. Before a production release, test the full flow against each intended identity provider, including token exchange, signing keys, account claims, and its client authentication method. Prefer an initial `0.x` or prerelease version until that interoperability check is complete. GitHub Actions runs dependency installation, Composer validation, and tests for pushes to `main` and pull requests targeting `main`.

## Publishing

The Composer package name is `ssulima/filament-sso`. To make it available through Packagist:

1. Push the package to a public Git repository and confirm its default branch contains a valid `composer.json` and the `LICENSE` file.
2. Sign in to [Packagist](https://packagist.org/), choose **Submit**, and submit the public repository URL.
3. Configure the Packagist GitHub integration or repository webhook so new tags are synchronized automatically.
4. Create and push a semantic-version tag for each release, for example `v0.1.0` for an initial pre-stable release; Packagist will use the tag to publish that version.

The repository still needs to be submitted to Packagist and connected to its source repository before the installation command above will work.

## License and attribution

MIT. Copyright (c) 2026 Sebastian Sulima <git@sebastiansulima.pl>. See the repository `LICENSE` file.