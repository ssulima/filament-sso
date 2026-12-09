# Configuration

All settings live in the application's `config/sso.php` (published with `--tag=sso-config`). Keep credentials in `.env` or a secret manager, never in source control.

## Provider reference

Provider keys may contain only lowercase letters, digits, hyphens, and underscores. The key is part of the callback URL: `/auth/sso/{provider}/callback`.

| Key | Required | Description |
| --- | --- | --- |
| `issuer` | yes | Exact OIDC HTTPS issuer from the discovery document. It must match the `iss` claim byte-for-byte, including a trailing slash. |
| `client_id` | yes | OIDC client identifier. |
| `client_secret` | yes | OIDC client secret. |
| `enabled` | no | Set to `false` to disable the provider entirely. Default: enabled. |
| `name` | no | Display name used in messages and as the default button name. |
| `label` | no | Provider button text. Defaults to the translated "Sign in with {name}". |
| `icon` | no | Blade icon name, for example `heroicon-o-key`. |
| `icon_url` | no | Icon image URL. `https://` URLs and root-relative paths are accepted; protocol-relative URLs, backslashes, and control characters are rejected. |
| `color` | no | Filament button color. Default: `gray`. |
| `css_class` | no | Extra CSS classes for the button. |
| `scopes` | no | OIDC scopes; must include `openid`. Default: `openid profile email`. |
| `groups_claim` | no | Claim containing group names/IDs. Default: `groups`. |
| `roles_claim` | no | Optional claim containing role names, translated through `role_map`. |
| `group_map` | no | Group name/ID → application role. Values may be strings, backed enums, or `Class::CONSTANT`. |
| `default_role` | no | Role used when nothing matches. `null` disables the global default for this provider. |
| `bypass_mfa` | no | Skip Filament's local MFA challenge only when the boolean `true`. Default: `false`. |
| `client_auth_method` | no | `client_secret_basic` (default) or `client_secret_post`. |
| `allowed_endpoint_origins` | no | Extra HTTPS origins for discovered token/JWKS endpoints. |
| `trusted_audiences` | no | Additional accepted `aud` values when this client appears in `azp`. |
| `redirect_uri` | no | Fixed callback URL. Defaults to the named `sso.callback` route. |
| `provisioning` | no | Per-provider overrides for first sign-in provisioning. |
| `role_assignment` | no | Per-provider overrides for role assignment. |

## Basic provider example

Register `https://app.example.com/auth/sso/workforce/callback` as the callback URL in the identity provider, then:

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
            'group_map' => [
                'filament-admins' => 'admin',
                'filament-readers' => 'viewer',
            ],
            'default_role' => null,
            'bypass_mfa' => false,
        ],
    ],
];
```

```dotenv
SSO_WORKFORCE_ISSUER=https://id.example.com
SSO_WORKFORCE_CLIENT_ID=your-client-id
SSO_WORKFORCE_CLIENT_SECRET=your-client-secret
```

`login_methods_label` is a regular config value; the package does not read an environment variable automatically. Add `env('SSO_LOGIN_METHODS_LABEL', ...)` in your own config if needed. Its default is `null`, which uses the translated "Other sign-in methods".

## Endpoint validation

Discovered authorization, token, and JWKS endpoints must use HTTPS and default to the issuer's origin. Some providers use separate origins; allow only the exact additional HTTPS origins required:

```php
'google' => [
    'issuer' => 'https://accounts.google.com',
    'client_id' => env('SSO_GOOGLE_CLIENT_ID'),
    'client_secret' => env('SSO_GOOGLE_CLIENT_SECRET'),
    'allowed_endpoint_origins' => [
        'https://oauth2.googleapis.com',
        'https://www.googleapis.com',
    ],
],
```

`allowed_endpoint_origins` matches origins, not paths; it does not permit HTTP, credentials in URLs, or fragments. Authorization and token endpoint query parameters from discovery are retained.

- The token endpoint uses `client_secret_basic` by default; use `client_secret_post` only when the provider registration requires it. Other client authentication methods are unsupported.
- ID tokens are verified with `RS256` only; `ES256`, `PS256`, and other algorithms are rejected.
- Claims come from the ID token; the UserInfo endpoint is not called.
- Extra `aud` values are rejected unless listed in `trusted_audiences`. With multiple audiences, `azp` must still equal this client's `client_id`.

## Rate limits and pending transactions

The redirect and callback endpoints use independent per-IP limits:

```php
'rate_limits' => [
    'redirect_per_minute' => 60,
    'callback_per_minute' => 120,
],
```

A shared NAT address shares each limit. The package keeps up to five pending OIDC transactions per session (`pending_transaction_limit`, capped at 10). Each callback consumes only the matching state transaction; a missing or unrelated state does not erase another pending login. Session stores without request locking can still race on truly simultaneous callbacks; use a locking session/cache driver when parallel callbacks must be serialized.

## MFA

Each provider can set `bypass_mfa` to `true` to skip Filament's local MFA challenge. It defaults to `false`: if the resolved user has local Filament MFA enabled, they must complete the challenge before login. Only the boolean `true` enables the bypass; strings such as `'true'` do not.

The challenge expires after five minutes, and the user remains unauthenticated until it succeeds. When the user has no enabled local MFA method there is no challenge; configure Filament's mandatory MFA policy if enrollment is required. That policy still applies after sign-in, even with `bypass_mfa`.

Use the bypass only when your organization explicitly trusts that the identity provider enforces an equivalent MFA policy; the package does not verify the provider's MFA level or claims.

## Role mapping

`group_map` maps group names or IDs from the configured groups claim to application roles. `roles_claim` optionally reads role names, translated through the global `role_map`.

```php
'role_map' => [
    'tenant-admin' => 'admin',
    'tenant-reader' => 'viewer',
],
'role_priority' => ['viewer', 'admin'], // last matching role wins
'default_role' => null,                 // null = deny unmatched sign-ins
```

Every group that matches `group_map` contributes a role; every name in `roles_claim` that exists in `role_map` contributes a role. All matched roles are assigned, while `role_priority` orders them so the highest-priority one becomes the primary role for `UserResolver` and single-value storage. A provider's `default_role` overrides the global value. Setting it to `null` explicitly disables the global fallback for that provider; omitting it inherits the global value. With no matching or default role, sign-in is denied.

For applications without a role system, where access depends on whether the local user is active, set the sentinel `ConfigRoleMapper::DEFAULT_ROLE`:

```php
use Ssulima\FilamentSso\Services\ConfigRoleMapper;

'providers' => [
    'workforce' => [
        'default_role' => ConfigRoleMapper::DEFAULT_ROLE,
    ],
],
'default_role' => ConfigRoleMapper::DEFAULT_ROLE,
```

The sentinel does not create users, assign roles, or grant panel access; the resolver must still find an existing account, and the model should enforce active status:

```php
public function canAccessPanel(Panel $panel): bool
{
    return (bool) $this->is_active;
}
```

## Restricting providers per panel

```php
$panel->plugin(SsoPlugin::make()->providers(['workforce']));
```

Omit `providers()` to allow every configured provider, or pass multiple keys. The restriction is enforced server-side: a provider not listed cannot complete sign-in for that panel, even if requested directly by URL.

## Other settings

| Key | Default | Purpose |
| --- | --- | --- |
| `login_methods_label` | `null` | Label above the provider buttons; `null` uses the translation. |
| `locale` | `null` | `null`/`auto` follows the application (panel) locale; a string forces it. See [Localization](localization.md). |
| `database.users_table` | `users` | Users table expected by `DatabaseUserResolver`. |
| `pending_transaction_limit` | `5` | Pending OIDC transactions per session (capped at 10). |
| `health_check.enabled` | `false` | Log configuration errors at boot. See [Logging and diagnostics](logging-and-diagnostics.md). |
| `provisioning` | disabled | First sign-in linking/creation. See [User resolution](user-resolution.md#first-sign-in-provisioning). |
| `role_assignment` | disabled | Persist the mapped role. See [User resolution](user-resolution.md#role-assignment). |
