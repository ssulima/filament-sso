# User resolution

The host application must bind `Ssulima\FilamentSso\Contracts\UserResolver`. The package resolves users and, when configured, can provision accounts and assign the mapped role.

An opt-in `DatabaseUserResolver` is included for applications using the supplied `user_identities` migration. A previously linked identity always wins. When no link exists, it can provision an account according to a policy: link an existing local account by a verified email claim and/or create a new account. Bind it explicitly:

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

## First sign-in provisioning

Provisioning is opt-in and disabled by default. Enable it under `sso.provisioning`, and override the policy per provider under `sso.providers.{key}.provisioning`:

```php
// config/sso.php
'provisioning' => [
    'link_by_email' => true,             // link an existing account with a verified email
    'create_users' => true,              // create an account when the email is unknown
    'require_verified_email' => true,    // only when the ID token has email_verified === true
    'require_local_verified_email' => false,
    'allowed_providers' => [],           // empty = all providers
    'allowed_email_domains' => [],       // empty = all domains
    'email_claim' => 'email',
    'name_claim' => 'name',
    'email_column' => 'email',
    'name_column' => 'name',
    'mark_email_verified' => true,
    'password_column' => 'password',
    'password_strategy' => 'random',     // random | null | omit
    'user_attributes' => [],             // extra static columns for created users
],

'providers' => [
    'workforce' => [
        // ...
        'provisioning' => [
            'create_users' => false,     // this provider may link, but never create
            'allowed_email_domains' => ['example.com'],
        ],
    ],
],
```

Provider-level values override the global ones key by key. Disabling a provider entirely is separate: set `'enabled' => false` in its config.

`email_claim` and `name_claim` are **token claim names**; `email_column` and `name_column` are **local `users` table columns**. For example, `'name_claim' => 'nickname', 'name_column' => 'name'` stores the ID token's `nickname` claim in `users.name`. If the configured name column does not exist, the resolver falls back to `name` when that column exists and logs a warning.

The policy applies only when no identity link exists:

1. `provider + identity_hash` is looked up first; a link is authoritative and email is ignored.
2. If no link exists and an account matches the email (case-insensitively) exactly once, `link_by_email` links it.
3. If no account matches, `create_users` creates one using `email_claim`, `name_claim`, `user_attributes`, and marks `email_verified_at` when the column exists and `mark_email_verified` is true.
4. Otherwise the sign-in is rejected with a machine-readable reason (`provisioning.email_not_verified`, `provisioning.email_domain_not_allowed`, `provisioning.email_ambiguous`, `provisioning.account_not_found`, ...).

**Security:** only enable `link_by_email`/`create_users` when the identity provider is trusted and guarantees verified addresses. With `require_verified_email` disabled, anyone who can set an email claim at the provider can take over the matching local account. Set `allowed_providers` or per-provider `allowed_email_domains` to narrow the trust surface. New accounts are created without a usable password: `password_strategy = random` writes an unusable random hash so a standard `password NOT NULL` column works; use `null` for nullable columns or `omit` when the schema has no password column. A password supplied in `user_attributes` wins. If the insert still fails, the log includes a sanitized `database_error` naming the offending constraint. Provisioning creates accounts but does not deprovision them: pair it with SCIM or a periodic synchronization when offboarding matters.

If sign-in fails with `provisioning.email_not_verified`, the warning log includes `email_verified_claim`, `email_verified_present`, `email_verified_value_type`, `email_verified_value`, and the claim names (never the email itself). Then:

- claim absent: the provider does not emit it — either add it to the provider's scope/property mapping, or set `email_verified_claim` to the actual claim name;
- value is the string `"true"` (some providers do this): add it to `verified_email_values`, for example `[true, 'true']`;
- value is `false`: the account's email is not verified at the provider;
- the provider verifies addresses outside the token: set `require_verified_email` to `false` per provider, keep `allowed_email_domains`, and accept the trust decision.

All of these can be set per provider under `sso.providers.{key}.provisioning`.

## Role assignment

Persisting roles is opt-in and disabled by default. When enabled, it runs after every successfully resolved user (pre-linked, auto-linked, or provisioned). By default it runs **after** `canAccessPanel()` allows access. If the panel policy itself depends on the mapped role (for example `canAccessPanel()` checks `hasRole('admin')`), enable `before_authorization => true` so new accounts receive their roles before the access check; a user denied by the policy may still receive role rows, but the sign-in is rejected. Every group that matches `group_map` (and every role name resolved through `roles_claim` + `role_map`) is assigned; `role_priority` only decides which one is the **primary** role passed to `UserResolver` and used by single-value storage:

```php
// config/sso.php
'role_assignment' => [
    'enabled' => true,
    'drivers' => ['column'],   // any of: column, pivot, roles_table
    'sync' => false,           // remove roles other than the mapped ones
    'fail_on_error' => false,  // true = reject sign-in when the mapped role cannot be applied
    'before_authorization' => false, // true = write roles before canAccessPanel()

    'column' => [
        'name' => 'role',      // users.<column>
        'multiple' => false,   // true = store a list of roles in one column
        'cast' => 'auto',      // auto | array | json | collection | object | json_string
    ],

    'pivot' => [
        'table' => 'user_roles',
        'user_column' => 'user_id',
        'role_column' => 'role',   // or role_id
        'role_value' => 'name',    // name | id
        'role_ids' => [],          // role name => id when role_value = id
        'model_type_column' => null,
        'model_type' => null,
    ],

    'roles_table' => [
        'strategy' => 'auto',                 // auto | spatie | database
        'roles_table' => 'roles',
        'role_name_column' => 'name',         // spatie default
        'roles_id_column' => 'id',
        'roles_guard_column' => 'guard_name', // null if the table has no guard
        'guard' => null,                      // null = panel guard, then auth default
        'teams' => false,                     // spatie/laravel-permission teams
        'team_foreign_key' => 'team_id',
        'team_claim' => 'team_id',            // claim carrying the team id
        'team_id' => null,                    // static fallback when the claim is absent
        'pivot_table' => 'model_has_roles',
        'user_column' => 'model_id',
        'role_column' => 'role_id',
        'model_type_column' => 'model_type',  // null for a non-polymorphic pivot
        'model_type' => null,                 // defaults to the user's morph class
        'create_missing_roles' => false,
    ],
],
```

- `column` writes the normalized role (lowercase) to a users-table column. With `multiple => true`, the column holds a list: `sync => false` appends the mapped roles (deduplicated), `sync => true` replaces the list with the mapped roles. `cast = auto` reads the model's cast (`array`, `json`, `collection`, `object`); without a cast it stores a JSON string. With `multiple => false`, only the highest-priority role is written.
- `pivot` inserts one row per role; with `sync => true`, all existing rows for that user are replaced.
- `roles_table` resolves each role by name (case-insensitively) **for the panel guard**, optionally creates it, and links it through the pivot. With `sync => true`, all existing rows for that user (and team) are replaced. A unique index on the pivot is recommended so repeated sign-ins stay idempotent.

The `roles_table` driver is **Spatie/Shield-compatible**: with `strategy = auto` and `spatie/laravel-permission` installed, it uses the model's `HasRoles` trait (`assignRole()` / `syncRoles()`), so Spatie events and caches stay correct. Without Spatie it writes `roles` + `model_has_roles` directly, using `getMorphClass()` for `model_type` and `guard_name` for the role lookup. Set `strategy = database` to force direct writes or `spatie` to require the package. Guard-specific role names (`administrator` for `web` and for another panel guard) are resolved separately; if `roles_guard_column` is `null`, no guard filter is applied.

Team-aware roles are enabled with `'teams' => true`. The team id is read from `team_claim` (or the static `team_id` fallback) and written to `roles.<team_foreign_key>` / `model_has_roles.<team_foreign_key>`. With the Spatie strategy the resolver sets `setPermissionsTeamId()` before resolving and assigning the role and restores the previous context afterwards; the database fallback prefers a team-specific role and then falls back to a global role with a `NULL` team. `sync` only removes roles for the current team. If teams are enabled and no team id is available, assignment is skipped with a warning (or fails closed with `fail_on_error`) instead of writing an ambiguous role; `sso:diagnose` reports a missing team column or team source.

### Multiple roles from groups (for example `login` and `admin`)

Map every group that should grant a role; all matches are assigned:

```php
'providers' => [
    'unicorn' => [
        // ...
        'groups_claim' => 'groups',
        'group_map' => [
            'login-group' => 'login',
            'admin-group' => 'admin',
        ],
    ],
],

'role_priority' => ['login', 'admin'], // admin is the primary role
```

A user in both groups gets both roles (`admin` first as primary). A user in `login-group` only gets `login`. `RoleMapper::map()` returns the primary role for `UserResolver`; `MultiRoleMapper::mapMany()` returns the full list. Built-in `ConfigRoleMapper` implements both. Custom mappers can implement `MultiRoleMapper` as well; custom assigners can implement `MultiRoleAssigner` to persist several roles.

Storage behaviour: `column.multiple = true`, `pivot`, and `roles_table` store all mapped roles; a single-value `column` stores only the primary role.

### Roles stored as an array in `users.roles`

If the application keeps roles in a single array/JSON column:

```php
// config/sso.php
'role_assignment' => [
    'enabled' => true,
    'drivers' => ['column'],
    'sync' => false, // true = replace with the currently mapped role

    'column' => [
        'name' => 'roles',
        'multiple' => true,
        'cast' => 'auto', // array/json/collection when the model casts the column
    ],
],
```

With a model cast such as `protected $casts = ['roles' => 'array'];` the resolver reads and writes a PHP array. Without a cast, `auto` writes a JSON string (`["administrator"]`). Existing values are preserved when `sync` is false and duplicates are removed. Only one role is mapped per sign-in (`RoleMapper` returns a single role), so the list accumulates across providers/logins unless `sync` is enabled; use the `pivot` or `roles_table` driver when you need full multi-role synchronization from the identity provider.

Every applied role is logged at `info` as `SSO role assigned.` with `component=role_assigner`, `provider`, `user_id`, `role`, `guard`, `driver`, plus `strategy` and (`role_id`, `synced`, `table`) when available. Role/group claim values are never logged; only the mapped role name and group count are.

Drivers can be combined, and any option can be overridden per provider with the same shape under `sso.providers.{key}.role_assignment` (merged recursively). `fail_on_error` is resolved from the provider override first and, when enabled, makes every unassignable condition (missing table/column/team/role) fail the sign-in instead of silently skipping. `sso:diagnose` verifies that the configured tables and columns exist. The assigner never creates tables or schema; it only writes rows and, if enabled, roles.

## Manual linking

Create identity rows manually only when provisioning is disabled. Calculate `identity_hash` with `Ssulima\FilamentSso\Services\OidcIdentityHasher::hash($issuer, $subject)` and store it with the local `user_id`, provider key, and `linked_at`. Do not link accounts from an email match outside this policy. The `sso_link_requests` migration provides a schema for applications that implement their own confirmation workflow; this package does not create, consume, or validate those requests.

`RoleMapper` can be replaced; the package binds `ConfigRoleMapper` by default, which reads `group_map`, `role_map`, and `default_role` from `config/sso.php`.

For a different identity schema or authentication provider, implement the `UserResolver` contract and bind that implementation instead.
