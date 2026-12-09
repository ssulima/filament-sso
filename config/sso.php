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
|     'enabled'       => set to false to disable the provider (default: enabled),
|     'issuer'        => OIDC HTTPS issuer (exactly as in the discovery document),
|     'redirect_uri'  => optional fixed callback URL (defaults to the named route),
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
|     'provisioning'  => per-provider overrides for the provisioning policy below
|                        (link_by_email, create_users, require_verified_email,
|                        require_local_verified_email, allowed_email_domains, ...),
|     'role_assignment' => per-provider overrides for role assignment (same shape),
| ]
|
*/
return [
    'providers' => [],

    // Label above the SSO buttons. Leave null to use the translated default
    // ("Other sign-in methods").
    'login_methods_label' => null,

    // Flat mapping: role name (from group mapping or roles claim) => application role.
    'role_map' => [],

    // Locale for the package's messages. null or "auto" follows the current
    // application locale (the language a Filament panel renders in); setting a
    // locale such as "pl" forces it for every SSO message.
    'locale' => null,

    // Role order from lowest to highest; when multiple roles match, the highest one wins.
    'role_priority' => [],

    // Role used when no group or role matches. Use ConfigRoleMapper::DEFAULT_ROLE
    // for apps without roles; null = deny sign-in.
    'default_role' => null,

    // Persists the mapped role on the resolved user. Off by default. Drivers can be
    // combined; every option may be overridden per provider under
    // sso.providers.{key}.role_assignment using the same shape.
    'role_assignment' => [
        'enabled' => false,
        // 'column' writes users.<column>; 'pivot' writes one row per user;
        // 'roles_table' resolves/creates a role in a roles table and links it.
        'drivers' => [],
        // Remove roles that are not the mapped one (pivot/roles_table drivers only).
        'sync' => false,
        // Reject sign-in when role assignment throws (default: log and continue).
        'fail_on_error' => false,
        // Assign roles before canAccessPanel(). Enable when panel access depends on
        // the mapped roles. A user denied by canAccessPanel() may still receive the
        // role rows; the sign-in itself is still rejected.
        'before_authorization' => false,

        'column' => [
            'name' => 'role',
            // Store several roles in one column (for example users.roles JSON).
            // With multiple enabled, sync=false appends the mapped role and
            // sync=true replaces the list with the mapped role.
            'multiple' => false,
            // auto | array | json | collection | object | json_string.
            // auto uses the model cast; without a cast it writes a JSON string.
            'cast' => 'auto',
        ],

        'pivot' => [
            'table' => 'user_roles',
            'user_column' => 'user_id',
            'role_column' => 'role',
            'role_value' => 'name', // name | id
            'role_ids' => [],       // role name => id when role_value is "id"
            'model_type_column' => null,
            'model_type' => null,
        ],

        'roles_table' => [
            // auto = use spatie/laravel-permission when installed, otherwise write
            // the pivot directly; force with "spatie" or "database".
            'strategy' => 'auto',
            'roles_table' => 'roles',
            'role_name_column' => 'name',
            'roles_id_column' => 'id',
            'roles_guard_column' => 'guard_name', // null when the table has no guard
            'guard' => null,                      // null = panel guard, then auth default
            // spatie/laravel-permission teams. The team id comes from team_claim
            // or the static team_id; it is also the pivot/roles team column.
            'teams' => false,
            'team_foreign_key' => 'team_id',
            'team_claim' => 'team_id',
            'team_id' => null,
            'pivot_table' => 'model_has_roles',
            'user_column' => 'model_id',
            'role_column' => 'role_id',
            'model_type_column' => 'model_type',  // null for a non-polymorphic pivot
            'model_type' => null,                 // defaults to the user's morph class
            'create_missing_roles' => false,
        ],
    ],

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

    // First sign-in provisioning for DatabaseUserResolver. The identity is always
    // resolved by provider + issuer/subject hash first; email is only used when no
    // link exists. Keep require_verified_email enabled unless the identity provider
    // is fully trusted and guarantees verified addresses.
    'provisioning' => [
        // Opt-in. Link an existing local account whose email matches the verified
        // email claim. Keep false unless the provider is trusted to verify addresses.
        'link_by_email' => false,
        // Opt-in. Create a local account when no account matches the verified email.
        'create_users' => false,
        // Only link/create when the ID token asserts a verified email. The claim is
        // compared strictly against verified_email_values, so a provider that sends
        // the string "true" instead of boolean true needs that value added here
        // (for example [true, 'true']). Set require_verified_email to false only for
        // a fully trusted provider that verifies addresses by other means.
        'require_verified_email' => true,
        'email_verified_claim' => 'email_verified',
        'verified_email_values' => [true],
        // Require the existing local account's own email to be verified before linking.
        'require_local_verified_email' => false,
        // Optional narrowing; an empty list allows every provider/domain.
        'allowed_providers' => [],
        'allowed_email_domains' => [],
        // Claims and columns used for linking and creation.
        // Claim names read from the ID token and the local users-table columns they fill.
        // name_column must be a real column (for example "name"), not a claim name.
        'email_claim' => 'email',
        'email_column' => 'email',
        'name_claim' => 'name',
        'name_column' => 'name',
        // Set email_verified_at on newly created accounts when the column exists.
        'mark_email_verified' => true,
        // Password for created accounts: random sets an unusable random hash so a
        // NOT NULL password column works, null writes NULL (nullable columns only),
        // omit leaves the column untouched. A password supplied in user_attributes wins.
        'password_column' => 'password',
        'password_strategy' => 'random',
        // Extra static attributes for newly created accounts, for example
        // ['is_active' => true]. Columns must allow these values.
        'user_attributes' => [],
    ],

    // Logs configuration errors at boot without blocking requests. Off by default;
    // prefer `php artisan sso:diagnose` (add --probe to validate discovery documents).
    'health_check' => [
        'enabled' => false,
    ],
];
