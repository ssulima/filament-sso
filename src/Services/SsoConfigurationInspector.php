<?php

namespace Ssulima\FilamentSso\Services;

use Filament\Facades\Filament;
use Filament\Models\Contracts\FilamentUser;
use Filament\Panel;
use Illuminate\Auth\EloquentUserProvider;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Ssulima\FilamentSso\Contracts\UserResolver;
use Ssulima\FilamentSso\Exceptions\OidcException;
use Ssulima\FilamentSso\Filament\SsoPlugin;
use Throwable;

/**
 * Checks the package's local prerequisites without performing a sign-in.
 *
 * Network access is opt-in (`$probe`): it verifies the provider discovery document
 * and validates the discovered endpoints against the configured origins.
 */
class SsoConfigurationInspector
{
    public const string LEVEL_INFO = 'info';

    public const string LEVEL_WARNING = 'warning';

    public const string LEVEL_ERROR = 'error';

    private const string IDENTITIES_TABLE = 'user_identities';

    /** @var array<string, array{level: string, code: string, subject: string, message: string}> */
    private array $diagnostics = [];

    public function __construct(private readonly OidcClient $oidc) {}

    /**
     * @return list<array{level: string, code: string, subject: string, message: string}>
     */
    public function inspect(bool $probe = false): array
    {
        $this->diagnostics = [];

        $this->inspectUserResolver();
        $this->inspectProviders($probe);
        $this->inspectPanels();

        return array_values($this->diagnostics);
    }

    /**
     * @param  list<array{level: string, code: string, subject: string, message: string}>  $diagnostics
     * @return list<array{level: string, code: string, subject: string, message: string}>
     */
    public function errors(array $diagnostics): array
    {
        return array_values(array_filter($diagnostics, static fn (array $diagnostic): bool => $diagnostic['level'] === self::LEVEL_ERROR));
    }

    /**
     * @param  list<array{level: string, code: string, subject: string, message: string}>  $diagnostics
     */
    public function hasErrors(array $diagnostics): bool
    {
        return $this->errors($diagnostics) !== [];
    }

    private function inspectUserResolver(): void
    {
        $container = app();

        if (! $container->bound(UserResolver::class)) {
            $this->add(self::LEVEL_ERROR, 'resolver.not_bound', 'user_resolver');

            return;
        }

        try {
            $resolver = $container->make(UserResolver::class);
        } catch (Throwable $exception) {
            $this->add(self::LEVEL_ERROR, 'resolver.unresolvable', 'user_resolver', ['exception' => $exception::class]);

            return;
        }

        $this->add(self::LEVEL_INFO, 'resolver.bound', 'user_resolver', ['resolver' => $resolver::class]);

        if (! $resolver instanceof DatabaseUserResolver) {
            return;
        }

        $this->inspectIdentitiesTable();
    }

    private function inspectIdentitiesTable(): void
    {
        try {
            $connection = DB::connection();
            $tableExists = Schema::connection($connection->getName())->hasTable(self::IDENTITIES_TABLE);
        } catch (Throwable $exception) {
            $this->add(self::LEVEL_ERROR, 'database.connection_failed', 'identity_table', ['exception' => $exception::class]);

            return;
        }

        if (! $tableExists) {
            $this->add(self::LEVEL_ERROR, 'database.identities_table_missing', 'identity_table');

            return;
        }

        $expected = ['user_id', 'provider', 'identity_hash', 'linked_at'];
        $missing = array_values(array_filter(
            $expected,
            static fn (string $column): bool => ! Schema::connection($connection->getName())->hasColumn(self::IDENTITIES_TABLE, $column),
        ));

        if ($missing !== []) {
            $this->add(self::LEVEL_ERROR, 'database.identities_columns_missing', 'identity_table', ['columns' => implode(', ', $missing)]);

            return;
        }

        $this->add(self::LEVEL_INFO, 'database.identities_table_ready', 'identity_table');
    }

    private function inspectProviders(bool $probe): void
    {
        $providers = config('sso.providers');

        if (! is_array($providers) || $providers === []) {
            $this->add(self::LEVEL_WARNING, 'providers.none_configured', 'providers');

            return;
        }

        foreach ($providers as $key => $config) {
            $subject = 'providers.'.(is_string($key) ? $key : (string) $key);

            if (! is_string($key) || preg_match('/\A[a-z0-9_-]+\z/', $key) !== 1) {
                $this->add(self::LEVEL_ERROR, 'provider.invalid_key', $subject);

                continue;
            }

            if (! is_array($config)) {
                $this->add(self::LEVEL_ERROR, 'provider.invalid_configuration', $subject);

                continue;
            }

            if (($config['enabled'] ?? true) === false) {
                $this->add(self::LEVEL_INFO, 'provider.disabled', $subject);

                continue;
            }

            $this->inspectProviderConfiguration($key, $config, $subject);
            $this->inspectProvisioningPolicy($key, $subject);
            $this->inspectRoleAssignment($key, $subject);

            if ($probe) {
                $this->probeProvider($key, $subject);
            }
        }
    }

    /**
     * @param  array<string, mixed>  $config
     */
    private function inspectProviderConfiguration(string $key, array $config, string $subject): void
    {
        $issuer = $config['issuer'] ?? null;
        $issuerOk = is_string($issuer) && $issuer !== '' && $this->oidc->configuredIssuer($key) !== null;

        if (! $issuerOk) {
            $this->add(self::LEVEL_ERROR, 'provider.invalid_issuer', $subject);
        }

        foreach (['client_id', 'client_secret'] as $field) {
            $value = $config[$field] ?? null;

            if (! is_string($value) || $value === '') {
                $this->add(self::LEVEL_ERROR, 'provider.missing_'.$field, $subject);
            }
        }

        if (array_key_exists('bypass_mfa', $config) && ! is_bool($config['bypass_mfa'])) {
            $this->add(self::LEVEL_WARNING, 'provider.bypass_mfa_not_boolean', $subject);
        }

        if (array_key_exists('allowed_endpoint_origins', $config) && ! is_array($config['allowed_endpoint_origins'])) {
            $this->add(self::LEVEL_WARNING, 'provider.allowed_origins_not_array', $subject);
        }

        if (array_key_exists('group_map', $config) && ! is_array($config['group_map'])) {
            $this->add(self::LEVEL_WARNING, 'provider.group_map_not_array', $subject);
        }

        if (array_key_exists('roles_claim', $config) && ! is_string($config['roles_claim'])) {
            $this->add(self::LEVEL_WARNING, 'provider.roles_claim_not_string', $subject);
        }
    }

    private function inspectProvisioningPolicy(string $key, string $subject): void
    {
        $setting = function (string $name, mixed $default) use ($key): mixed {
            $providerConfig = config("sso.providers.{$key}.provisioning");

            if (is_array($providerConfig) && array_key_exists($name, $providerConfig)) {
                return $providerConfig[$name];
            }

            $globalConfig = config('sso.provisioning');

            if (is_array($globalConfig) && array_key_exists($name, $globalConfig)) {
                return $globalConfig[$name];
            }

            return $default;
        };

        $link = $setting('link_by_email', true);
        $create = $setting('create_users', true);

        if ($link !== true && $create !== true) {
            return;
        }

        $this->add(self::LEVEL_INFO, 'provisioning.enabled', $subject, [
            'link' => $link === true ? 'true' : 'false',
            'create' => $create === true ? 'true' : 'false',
        ]);

        if ($setting('require_verified_email', true) !== true) {
            $this->add(self::LEVEL_WARNING, 'provisioning.unverified_email_allowed', $subject);
        }

        $domains = $setting('allowed_email_domains', []);

        if (! is_array($domains)) {
            $this->add(self::LEVEL_WARNING, 'provisioning.allowed_domains_not_array', $subject);
        }
    }

    private function inspectRoleAssignment(string $provider, string $subject): void
    {
        $global = config('sso.role_assignment');
        $global = is_array($global) ? $global : [];
        $providerConfig = config("sso.providers.{$provider}.role_assignment");
        $config = is_array($providerConfig) ? array_replace_recursive($global, $providerConfig) : $global;

        if (($config['enabled'] ?? false) !== true) {
            return;
        }

        $drivers = $config['drivers'] ?? [];

        if (! is_array($drivers) || $drivers === []) {
            $this->add(self::LEVEL_WARNING, 'role_assignment.drivers_missing', $subject);

            return;
        }

        foreach ($drivers as $driver) {
            match ($driver) {
                'column' => $this->inspectRoleColumn($config, $subject),
                'pivot' => $this->inspectRolePivot($config, $subject),
                'roles_table' => $this->inspectRoleTable($config, $subject),
                default => $this->add(self::LEVEL_WARNING, 'role_assignment.unknown_driver', $subject, ['driver' => is_scalar($driver) ? (string) $driver : get_debug_type($driver)]),
            };
        }
    }

    /**
     * @param  array<string, mixed>  $config
     */
    private function inspectRoleColumn(array $config, string $subject): void
    {
        $column = data_get($config, 'column.name', 'role');
        $usersTable = config('sso.database.users_table', 'users');

        if (! is_string($column) || $column === '') {
            $this->add(self::LEVEL_WARNING, 'role_assignment.column_invalid', $subject);

            return;
        }

        $this->requireColumn($usersTable, $column, $subject, 'role_assignment.column_missing');
    }

    /**
     * @param  array<string, mixed>  $config
     */
    private function inspectRolePivot(array $config, string $subject): void
    {
        $table = data_get($config, 'pivot.table', 'user_roles');
        $userColumn = data_get($config, 'pivot.user_column', 'user_id');
        $roleColumn = data_get($config, 'pivot.role_column', 'role');
        $modelTypeColumn = data_get($config, 'pivot.model_type_column');

        if (! is_string($table) || ! is_string($userColumn) || ! is_string($roleColumn)) {
            $this->add(self::LEVEL_WARNING, 'role_assignment.pivot_invalid', $subject);

            return;
        }

        if (! $this->roleTableExists($table, $subject)) {
            return;
        }

        $this->requireColumn($table, $userColumn, $subject, 'role_assignment.pivot_column_missing');
        $this->requireColumn($table, $roleColumn, $subject, 'role_assignment.pivot_column_missing');

        if (is_string($modelTypeColumn) && $modelTypeColumn !== '') {
            $this->requireColumn($table, $modelTypeColumn, $subject, 'role_assignment.pivot_column_missing');
        }

        if (data_get($config, 'pivot.role_value', 'name') === 'id' && (data_get($config, 'pivot.role_ids', []) === [])) {
            $this->add(self::LEVEL_WARNING, 'role_assignment.role_ids_missing', $subject);
        }
    }

    /**
     * @param  array<string, mixed>  $config
     */
    private function inspectRoleTable(array $config, string $subject): void
    {
        $rolesTable = data_get($config, 'roles_table.roles_table', 'roles');
        $roleNameColumn = data_get($config, 'roles_table.role_name_column', 'name');
        $rolesIdColumn = data_get($config, 'roles_table.roles_id_column', 'id');
        $rolesGuardColumn = data_get($config, 'roles_table.roles_guard_column', 'guard_name');
        $strategy = data_get($config, 'roles_table.strategy', 'auto');
        $pivotTable = data_get($config, 'roles_table.pivot_table', 'model_has_roles');
        $userColumn = data_get($config, 'roles_table.user_column', 'model_id');
        $roleColumn = data_get($config, 'roles_table.role_column', 'role_id');
        $modelTypeColumn = data_get($config, 'roles_table.model_type_column');

        if ($strategy === 'spatie' && ! class_exists('Spatie\\Permission\\Models\\Role')) {
            $this->add(self::LEVEL_WARNING, 'role_assignment.spatie_missing', $subject);
        }

        if (! is_string($rolesTable) || ! is_string($roleNameColumn) || ! is_string($rolesIdColumn)
            || ! is_string($pivotTable) || ! is_string($userColumn) || ! is_string($roleColumn)) {
            $this->add(self::LEVEL_WARNING, 'role_assignment.roles_table_invalid', $subject);

            return;
        }

        if (! $this->roleTableExists($rolesTable, $subject) || ! $this->roleTableExists($pivotTable, $subject)) {
            return;
        }

        $this->requireColumn($rolesTable, $roleNameColumn, $subject, 'role_assignment.roles_column_missing');
        $this->requireColumn($rolesTable, $rolesIdColumn, $subject, 'role_assignment.roles_column_missing');

        if (is_string($rolesGuardColumn) && $rolesGuardColumn !== ''
            && ! $this->roleColumnExists($rolesTable, $rolesGuardColumn)) {
            $this->add(self::LEVEL_WARNING, 'role_assignment.guard_column_missing', $subject, [
                'table' => $rolesTable,
                'column' => $rolesGuardColumn,
            ]);
        }

        $this->requireColumn($pivotTable, $userColumn, $subject, 'role_assignment.pivot_column_missing');
        $this->requireColumn($pivotTable, $roleColumn, $subject, 'role_assignment.pivot_column_missing');

        if (is_string($modelTypeColumn) && $modelTypeColumn !== '') {
            $this->requireColumn($pivotTable, $modelTypeColumn, $subject, 'role_assignment.pivot_column_missing');
        }

        if (($config['roles_table']['teams'] ?? false) === true) {
            $teamColumn = data_get($config, 'roles_table.team_foreign_key', 'team_id');
            $teamClaim = data_get($config, 'roles_table.team_claim');
            $staticTeam = data_get($config, 'roles_table.team_id');

            if (is_string($teamColumn) && $teamColumn !== '') {
                $this->requireColumn($rolesTable, $teamColumn, $subject, 'role_assignment.team_column_missing');
                $this->requireColumn($pivotTable, $teamColumn, $subject, 'role_assignment.team_column_missing');
            }

            if ((! is_string($teamClaim) || $teamClaim === '')
                && ! is_int($staticTeam) && ! (is_string($staticTeam) && $staticTeam !== '')) {
                $this->add(self::LEVEL_WARNING, 'role_assignment.team_source_missing', $subject);
            }
        }
    }

    private function roleTableExists(string $table, string $subject): bool
    {
        try {
            $exists = Schema::connection(DB::connection()->getName())->hasTable($table);
        } catch (Throwable $exception) {
            $this->add(self::LEVEL_WARNING, 'database.connection_failed', $subject, ['exception' => $exception::class]);

            return false;
        }

        if (! $exists) {
            $this->add(self::LEVEL_WARNING, 'role_assignment.table_missing', $subject, ['table' => $table]);

            return false;
        }

        return true;
    }

    private function requireColumn(string $table, string $column, string $subject, string $code): void
    {
        try {
            $exists = Schema::connection(DB::connection()->getName())->hasColumn($table, $column);
        } catch (Throwable $exception) {
            $this->add(self::LEVEL_WARNING, 'database.connection_failed', $subject, ['exception' => $exception::class]);

            return;
        }

        if (! $exists) {
            $this->add(self::LEVEL_ERROR, $code, $subject, ['table' => $table, 'column' => $column]);
        }
    }

    private function roleColumnExists(string $table, string $column): bool
    {
        try {
            return Schema::connection(DB::connection()->getName())->hasColumn($table, $column);
        } catch (Throwable) {
            return false;
        }
    }

    private function probeProvider(string $key, string $subject): void    {
        try {
            $metadata = $this->oidc->metadata($key);
        } catch (OidcException $exception) {
            $context = $exception->stage.'/'.$exception->reason;

            if ($exception->httpStatus !== null) {
                $context .= ' (HTTP '.$exception->httpStatus.')';
            }

            $this->add(self::LEVEL_ERROR, 'provider.discovery_failed', $subject, ['detail' => $context]);

            return;
        } catch (Throwable $exception) {
            $this->add(self::LEVEL_ERROR, 'provider.discovery_failed', $subject, ['detail' => $exception::class]);

            return;
        }

        $this->add(self::LEVEL_INFO, 'provider.discovery_ok', $subject, ['endpoint' => $metadata['authorization_endpoint']]);
    }

    private function inspectPanels(): void
    {
        try {
            $panels = Filament::getPanels();
        } catch (Throwable $exception) {
            $this->add(self::LEVEL_WARNING, 'panels.unavailable', 'panels', ['exception' => $exception::class]);

            return;
        }

        $ssoPanels = array_filter(
            $panels,
            static fn (Panel $panel): bool => $panel->hasPlugin(SsoPlugin::ID),
        );

        if ($ssoPanels === []) {
            $this->add(self::LEVEL_WARNING, 'panels.none_with_plugin', 'panels');

            return;
        }

        $usersTableChecked = false;

        foreach ($ssoPanels as $panel) {
            $subject = 'panel.'.$panel->getId();
            $usersTable = config('sso.database.users_table', 'users');

            try {
                $panel->auth();
            } catch (Throwable $exception) {
                $this->add(self::LEVEL_ERROR, 'panel.guard_unavailable', $subject, [
                    'guard' => $panel->getAuthGuard(),
                    'exception' => $exception::class,
                ]);

                continue;
            }

            $guard = $panel->auth();

            if (! method_exists($guard, 'getProvider')) {
                $this->add(self::LEVEL_ERROR, 'panel.guard_provider_unavailable', $subject, ['guard' => $panel->getAuthGuard()]);

                continue;
            }

            $provider = $guard->getProvider();

            if (! $provider instanceof EloquentUserProvider) {
                $this->add(self::LEVEL_ERROR, 'panel.user_provider_not_eloquent', $subject);

                continue;
            }

            $modelClass = $provider->getModel();

            if (! is_string($modelClass) || ! class_exists($modelClass)) {
                $this->add(self::LEVEL_ERROR, 'panel.user_model_missing', $subject, ['model' => is_string($modelClass) ? $modelClass : get_debug_type($modelClass)]);

                continue;
            }

            try {
                $model = new $modelClass;
            } catch (Throwable $exception) {
                $this->add(self::LEVEL_ERROR, 'panel.user_model_uninstantiable', $subject, ['exception' => $exception::class]);

                continue;
            }

            if (! $model instanceof Model || ! $model instanceof Authenticatable) {
                $this->add(self::LEVEL_ERROR, 'panel.user_model_not_authenticatable', $subject);

                continue;
            }

            if (! $model instanceof FilamentUser) {
                $this->add(self::LEVEL_ERROR, 'panel.user_model_not_filament_user', $subject);
            }

            if ($model->getTable() !== $usersTable) {
                $this->add(self::LEVEL_ERROR, 'panel.users_table_mismatch', $subject, [
                    'model_table' => $model->getTable(),
                    'configured_table' => $usersTable,
                ]);
            }

            if ($model->getConnection()->getName() !== DB::connection()->getName()) {
                $this->add(self::LEVEL_ERROR, 'panel.connection_mismatch', $subject, ['connection' => $model->getConnection()->getName()]);
            }

            if (! $usersTableChecked && $model->getTable() === $usersTable) {
                $usersTableChecked = true;
                $this->inspectUsersTable($model, $usersTable, $subject);
            }
        }
    }

    private function inspectUsersTable(Model $model, string $usersTable, string $subject): void
    {
        try {
            $schema = Schema::connection($model->getConnection()->getName());

            if (! $schema->hasTable($usersTable)) {
                $this->add(self::LEVEL_WARNING, 'database.users_table_missing', $subject, [
                    'table' => $usersTable,
                    'connection' => $model->getConnection()->getName(),
                ]);

                return;
            }

            $this->add(self::LEVEL_INFO, 'database.users_table_ready', $subject, ['table' => $usersTable]);
        } catch (Throwable $exception) {
            $this->add(self::LEVEL_WARNING, 'database.users_table_unchecked', $subject, ['exception' => $exception::class]);
        }
    }

    /**
     * @param  array<string, mixed>  $replace
     */
    private function add(string $level, string $code, string $subjectKey, array $replace = []): void
    {
        $key = $level.'|'.$code.'|'.$subjectKey;

        $this->diagnostics[$key] ??= [
            'level' => $level,
            'code' => $code,
            'subject' => $this->subject($subjectKey),
            'message' => SsoTranslator::diagnostic($code, $replace),
        ];
    }

    /**
     * Translates the leading label and keeps any detail suffix, e.g. "providers.unicorn".
     */
    private function subject(string $subjectKey): string
    {
        $separator = strpos($subjectKey, '.');
        $label = $separator === false ? $subjectKey : substr($subjectKey, 0, $separator);
        $detail = $separator === false ? '' : substr($subjectKey, $separator);

        return SsoTranslator::get('diagnostics.subject.'.$label).$detail;
    }
}
