<?php

/*
|--------------------------------------------------------------------------
| Default SSO configuration
|--------------------------------------------------------------------------
|
| The application configuration (config/sso.php) is shallow-merged with this
| configuration, so the application's top-level keys replace these values.
|
| providers.<key> = [
|     'name'          => name displayed in the panel,
|     'label'         => button text on the login page,
|     'icon'          => Blade icon name (e.g. heroicon-o-key) or null,
|     'icon_url'       => icon image URL (e.g. /images/idp.svg) or null,
|     'color'         => Filament color (gray, primary, danger, ...),
|     'css_class'     => additional button CSS classes,
|     'issuer'        => OIDC HTTPS issuer (exactly as in the discovery document),
|     'client_id', 'client_secret',
|     'scopes'        => defaults to "openid profile email",
|     'groups_claim'  => groups claim (defaults to groups),
|     'roles_claim'   => optional claim containing role names,
|     'group_map'     => group (name or ID) => role (name, enum, or Class::CONSTANT),
|     'default_role'  => role used when nothing matches (null disables the global default),
|                      use ConfigRoleMapper::DEFAULT_ROLE for apps without roles,
|     'bypass_mfa'    => skip the local Filament MFA challenge only when exactly true,
|     'client_auth_method' => token endpoint authentication (client_secret_basic or client_secret_post),
|     'allowed_endpoint_origins' => additional trusted HTTPS origins for discovered endpoints,
|     'trusted_audiences' => additional ID-token audiences accepted with this client as azp,
| ]
|
*/
return [
    'providers' => [],

    'login_methods_label' => 'Other sign-in methods',

    // Flat mapping: role name (from group mapping or roles claim) => application role.
    'role_map' => [],

    // Role order from lowest to highest; when multiple roles match, the highest one wins.
    'role_priority' => [],

    // Role used when no group or role matches. Use ConfigRoleMapper::DEFAULT_ROLE
    // for apps without roles; null = deny sign-in.
    'default_role' => null,

    // Independent per-IP request limits for the redirect and callback endpoints.
    'rate_limits' => [
        'redirect_per_minute' => 60,
        'callback_per_minute' => 120,
    ],

    // Maximum number of concurrent OIDC login transactions retained in a session.
    'pending_transaction_limit' => 5,

    // User table referenced by the package migrations and database resolver.
    'database' => [
        'users_table' => 'users',
    ],
];
