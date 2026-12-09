<?php

namespace Ssulima\FilamentSso\Services;

use Filament\Models\Contracts\FilamentUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Ssulima\FilamentSso\Contracts\RoleAssigner;
use Ssulima\FilamentSso\Exceptions\RoleAssignmentException;
use Throwable;

/**
 * Applies the mapped application role according to `sso.role_assignment`.
 *
 * Drivers can be combined:
 * - column: write the role name to a users-table column;
 * - pivot: one row per user in a pivot table (role name or role id);
 * - roles_table: a canonical roles table plus a model/role pivot. When
 *   spatie/laravel-permission is installed it uses assignRole()/syncRoles(),
 *   otherwise it writes the pivot directly with a guard-aware role lookup.
 *
 * A provider may override any option under `sso.providers.{provider}.role_assignment`.
 */
class ConfigRoleAssigner implements RoleAssigner
{
    public function assign(Authenticatable&FilamentUser $user, string $role, string $provider, ?string $guard = null, array $claims = []): void
    {
        if (! $user instanceof Model) {
            return;
        }

        $config = $this->configuration($provider);

        if ($this->boolean($config['enabled'] ?? false) !== true) {
            return;
        }

        $drivers = $config['drivers'] ?? [];

        if (! is_array($drivers) || $drivers === []) {
            $this->skip($config, 'SSO role assignment is enabled but no drivers are configured.', [
                'component' => 'role_assigner',
                'provider' => $provider,
                'user_id' => $user->getKey(),
            ]);

            return;
        }

        $guard = $this->resolveGuard($config, $guard);
        $teamId = $this->resolveTeamId($config, $claims);

        if ($this->boolean($config['roles_table']['teams'] ?? false) === true && $teamId === null) {
            $this->skip($config, 'SSO role assignment has no team id.', [
                'component' => 'role_assigner',
                'provider' => $provider,
                'user_id' => $user->getKey(),
            ]);

            return;
        }

        try {
            $user->getConnection()->transaction(function () use ($config, $drivers, $user, $role, $provider, $guard, $claims, $teamId): void {
                foreach ($drivers as $driver) {
                    match ($driver) {
                        'column' => $this->assignColumn($config, $user, $role, $provider, $guard),
                        'pivot' => $this->assignPivot($config, $user, $role, $provider, $guard),
                        'roles_table' => $this->assignRolesTable($config, $user, $role, $provider, $guard, $claims, $teamId),
                        default => $this->skip($config, 'SSO role assignment driver is unknown.', [
                            'component' => 'role_assigner',
                            'provider' => $provider,
                            'driver' => is_scalar($driver) ? (string) $driver : get_debug_type($driver),
                        ]),
                    };
                }
            });
        } catch (RoleAssignmentException $exception) {
            throw $exception;
        } catch (Throwable $exception) {
            Log::warning('SSO role assignment failed.', [
                'component' => 'role_assigner',
                'provider' => $provider,
                'user_id' => $user->getKey(),
                'role' => $role,
                'guard' => $guard,
                'team_id' => $teamId,
                'exception_type' => $exception::class,
            ]);

            throw $exception;
        }
    }

    /**
     * @param  array<string, mixed>  $config
     */
    private function assignColumn(array $config, Model $user, string $role, string $provider, string $guard): void
    {
        $column = $this->option($config, 'column.name', 'role');

        if (! is_string($column) || $column === '' || ! $this->hasColumn($user, $column)) {
            $this->skip($config, 'SSO role assignment column is missing.', [
                'component' => 'role_assigner',
                'provider' => $provider,
                'column' => is_string($column) ? $column : get_debug_type($column),
            ]);

            return;
        }

        $multiple = $this->boolean($this->option($config, 'column.multiple', false));
        $sync = $this->boolean($config['sync'] ?? false);

        if (! $multiple) {
            $user->forceFill([$column => $role])->saveQuietly();

            $this->logAssigned($provider, $user, $role, $guard, 'column', [
                'strategy' => 'database',
                'column' => $column,
                'multiple' => false,
            ]);

            return;
        }

        $roles = $this->readRoleList($user, $column);

        if ($sync) {
            $roles = [];
        }

        if (! in_array($role, $roles, true)) {
            $roles[] = $role;
        }

        $roles = array_values(array_unique($roles));
        $this->writeRoleList($user, $column, $roles, $this->option($config, 'column.cast', 'auto'));

        $this->logAssigned($provider, $user, $role, $guard, 'column', [
            'strategy' => 'database',
            'column' => $column,
            'multiple' => true,
            'roles' => $roles,
            'synced' => $sync,
        ]);
    }

    /**
     * @param  array<string, mixed>  $config
     */
    private function assignPivot(array $config, Model $user, string $role, string $provider, string $guard): void
    {
        $table = $this->option($config, 'pivot.table', 'user_roles');
        $userColumn = $this->option($config, 'pivot.user_column', 'user_id');
        $roleColumn = $this->option($config, 'pivot.role_column', 'role');
        $roleValueType = $this->option($config, 'pivot.role_value', 'name');
        $modelTypeColumn = $this->option($config, 'pivot.model_type_column', null);
        $modelType = $this->option($config, 'pivot.model_type', null);

        if (! $this->tableExists($user, $table) || ! is_string($userColumn) || ! is_string($roleColumn)) {
            $this->skip($config, 'SSO role assignment pivot table is missing.', [
                'component' => 'role_assigner',
                'provider' => $provider,
                'table' => is_string($table) ? $table : get_debug_type($table),
            ]);

            return;
        }

        $value = $role;

        if ($roleValueType === 'id') {
            $map = $this->option($config, 'pivot.role_ids', []);
            $value = is_array($map) ? ($map[$role] ?? null) : null;

            if ($value === null) {
                $this->skip($config, 'SSO role assignment has no role id mapping.', [
                    'component' => 'role_assigner',
                    'provider' => $provider,
                    'role' => $role,
                ]);

                return;
            }
        }

        $connection = $user->getConnection();
        $row = [$userColumn => $user->getKey(), $roleColumn => $value];

        if (is_string($modelTypeColumn) && $modelTypeColumn !== '') {
            $row[$modelTypeColumn] = is_string($modelType) && $modelType !== '' ? $modelType : $user->getMorphClass();
        }

        $sync = $this->boolean($config['sync'] ?? false) === true;

        if ($sync) {
            $query = $connection->table($table)
                ->where($userColumn, $user->getKey())
                ->where($roleColumn, '!=', $value);

            if (is_string($modelTypeColumn) && $modelTypeColumn !== '') {
                $query->where($modelTypeColumn, $row[$modelTypeColumn]);
            }

            $query->delete();
        }

        $connection->table($table)->insertOrIgnore([$row]);

        $this->logAssigned($provider, $user, $role, $guard, 'pivot', [
            'strategy' => 'database',
            'table' => $table,
            'role_value' => $value,
            'role_value_type' => $roleValueType,
            'synced' => $sync,
        ]);
    }

    /**
     * @param  array<string, mixed>  $config
     * @param  array<string, mixed>  $claims
     */
    private function assignRolesTable(array $config, Model $user, string $role, string $provider, string $guard, array $claims, mixed $teamId): void
    {
        $strategy = $this->option($config, 'roles_table.strategy', 'auto');
        $spatieRoleClass = $this->spatieRoleClass();

        if (($strategy === 'spatie' || ($strategy === 'auto' && $spatieRoleClass !== null))
            && method_exists($user, 'assignRole')) {
            $this->assignWithSpatie($config, $user, $role, $provider, $guard, $teamId, $spatieRoleClass);

            return;
        }

        $rolesTable = $this->option($config, 'roles_table.roles_table', 'roles');
        $roleNameColumn = $this->option($config, 'roles_table.role_name_column', 'name');
        $rolesIdColumn = $this->option($config, 'roles_table.roles_id_column', 'id');
        $rolesGuardColumn = $this->option($config, 'roles_table.roles_guard_column', 'guard_name');
        $pivotTable = $this->option($config, 'roles_table.pivot_table', 'model_has_roles');
        $userColumn = $this->option($config, 'roles_table.user_column', 'model_id');
        $roleColumn = $this->option($config, 'roles_table.role_column', 'role_id');
        $modelTypeColumn = $this->option($config, 'roles_table.model_type_column', null);
        $modelType = $this->option($config, 'roles_table.model_type', null);
        $createMissing = $this->boolean($this->option($config, 'roles_table.create_missing_roles', false)) === true;
        $teams = $this->boolean($config['roles_table']['teams'] ?? false) === true;
        $teamColumn = $this->option($config, 'roles_table.team_foreign_key', 'team_id');

        if (! is_string($rolesTable) || ! is_string($roleNameColumn) || ! is_string($rolesIdColumn)
            || ! is_string($pivotTable) || ! is_string($userColumn) || ! is_string($roleColumn)
            || ! $this->tableExists($user, $rolesTable) || ! $this->tableExists($user, $pivotTable)) {
            $this->skip($config, 'SSO role assignment roles table is missing.', [
                'component' => 'role_assigner',
                'provider' => $provider,
                'roles_table' => is_string($rolesTable) ? $rolesTable : get_debug_type($rolesTable),
                'pivot_table' => is_string($pivotTable) ? $pivotTable : get_debug_type($pivotTable),
            ]);

            return;
        }

        if ($teams) {
            $teamColumn = is_string($teamColumn) && $teamColumn !== '' ? $teamColumn : 'team_id';

            if (! $this->hasColumnOnTable($user, $rolesTable, $teamColumn)
                || ! $this->hasColumnOnTable($user, $pivotTable, $teamColumn)) {
                $this->skip($config, 'SSO role assignment team column is missing.', [
                    'component' => 'role_assigner',
                    'provider' => $provider,
                    'team_column' => $teamColumn,
                    'roles_table' => $rolesTable,
                    'pivot_table' => $pivotTable,
                ]);

                return;
            }
        } else {
            $teamColumn = null;
        }

        $connection = $user->getConnection();
        $wrapped = $connection->getQueryGrammar()->wrap($roleNameColumn);
        $guardColumn = is_string($rolesGuardColumn) && $this->hasColumnOnTable($user, $rolesTable, $rolesGuardColumn)
            ? $rolesGuardColumn
            : null;

        $roleQuery = $connection->table($rolesTable)
            ->whereRaw('LOWER('.$wrapped.') = ?', [mb_strtolower($role)]);

        if ($guardColumn !== null) {
            $roleQuery->where($guardColumn, $guard);
        }

        $roleId = null;

        if ($teamColumn !== null) {
            $roleId = (clone $roleQuery)->where($teamColumn, $teamId)->value($rolesIdColumn);

            if ($roleId === null) {
                // Spatie allows global roles with a NULL team alongside team roles.
                $roleId = (clone $roleQuery)->whereNull($teamColumn)->value($rolesIdColumn);
            }
        } else {
            $roleId = $roleQuery->value($rolesIdColumn);
        }

        if ($roleId === null) {
            if (! $createMissing) {
                $this->skip($config, 'SSO role assignment could not find the role.', [
                    'component' => 'role_assigner',
                    'provider' => $provider,
                    'role' => $role,
                    'guard' => $guard,
                    'team_id' => $teamId,
                    'roles_table' => $rolesTable,
                ]);

                return;
            }

            $attributes = [$roleNameColumn => $role];

            if ($guardColumn !== null) {
                $attributes[$guardColumn] = $guard;
            }

            if ($teamColumn !== null) {
                $attributes[$teamColumn] = $teamId;
            }

            $roleId = $connection->table($rolesTable)->insertGetId($attributes);
        }

        $modelType = is_string($modelType) && $modelType !== '' ? $modelType : $user->getMorphClass();
        $row = [$userColumn => $user->getKey(), $roleColumn => $roleId];

        if (is_string($modelTypeColumn) && $modelTypeColumn !== '') {
            $row[$modelTypeColumn] = $modelType;
        }

        if ($teamColumn !== null) {
            $row[$teamColumn] = $teamId;
        }

        $sync = $this->boolean($config['sync'] ?? false) === true;

        if ($sync) {
            $query = $connection->table($pivotTable)
                ->where($userColumn, $user->getKey())
                ->where($roleColumn, '!=', $roleId);

            if (is_string($modelTypeColumn) && $modelTypeColumn !== '') {
                $query->where($modelTypeColumn, $modelType);
            }

            if ($teamColumn !== null) {
                $query->where($teamColumn, $teamId);
            }

            $query->delete();
        }

        $connection->table($pivotTable)->insertOrIgnore([$row]);

        $this->logAssigned($provider, $user, $role, $guard, 'roles_table', [
            'strategy' => 'database',
            'roles_table' => $rolesTable,
            'pivot_table' => $pivotTable,
            'role_id' => $roleId,
            'model_type' => $modelType,
            'guard_column' => $guardColumn,
            'team_column' => $teamColumn,
            'team_id' => $teamId,
            'synced' => $sync,
        ]);
    }

    /**
     * @param  array<string, mixed>  $config
     */
    private function assignWithSpatie(array $config, Model $user, string $role, string $provider, string $guard, mixed $teamId, ?string $roleClass): void
    {
        $createMissing = $this->boolean($this->option($config, 'roles_table.create_missing_roles', false)) === true;
        $sync = $this->boolean($config['sync'] ?? false) === true;

        $previousTeamId = $teamId !== null && function_exists('getPermissionsTeamId')
            ? getPermissionsTeamId()
            : null;

        try {
            if ($teamId !== null) {
                // Set the team context before resolving/assigning the role.
                if (function_exists('setPermissionsTeamId')) {
                    \setPermissionsTeamId($teamId);
                } elseif (class_exists('Spatie\\Permission\\PermissionRegistrar')) {
                    \Spatie\Permission\PermissionRegistrar::getInstance()->setPermissionsTeamId($teamId);
                }

                if (method_exists($user, 'unsetRelation')) {
                    $user->unsetRelation('roles');
                }
            }

            $roleObject = null;

            if ($roleClass !== null) {
                $roleObject = $createMissing
                    ? $roleClass::findOrCreate($role, $guard)
                    : $roleClass::findByName($role, $guard);
            }

            $argument = $roleObject ?? $role;

            if ($sync && method_exists($user, 'syncRoles')) {
                $user->syncRoles([$argument]);
                $result = 'synced';
            } else {
                $user->assignRole($argument);
                $result = 'assigned';
            }

            $this->logAssigned($provider, $user, $role, $guard, 'roles_table', [
                'strategy' => 'spatie',
                'result' => $result,
                'role_id' => is_object($roleObject) && method_exists($roleObject, 'getKey') ? $roleObject->getKey() : null,
                'team_id' => $teamId,
                'synced' => $sync,
            ]);
        } finally {
            // Do not leak the team context into the rest of the request.
            if ($teamId !== null && function_exists('setPermissionsTeamId')) {
                \setPermissionsTeamId($previousTeamId);
            }
        }
    }

    /**
     * @param  array<string, mixed>  $config
     * @param  array<string, mixed>  $claims
     */
    private function resolveTeamId(array $config, array $claims): int|string|null
    {
        if ($this->boolean($config['roles_table']['teams'] ?? false) !== true) {
            return null;
        }

        $claim = data_get($config, 'roles_table.team_claim', 'team_id');

        if (is_string($claim) && $claim !== '') {
            $value = $claims[$claim] ?? null;

            if (is_int($value) || (is_string($value) && $value !== '')) {
                return $value;
            }

            if (is_float($value)) {
                return (int) $value;
            }
        }

        $static = data_get($config, 'roles_table.team_id');

        if (is_int($static) || (is_string($static) && $static !== '')) {
            return $static;
        }

        return null;
    }

    /**
     * Logs an unassignable condition and optionally fails closed.
     *
     * @param  array<string, mixed>  $config
     * @param  array<string, mixed>  $context
     */
    private function skip(array $config, string $message, array $context): void
    {
        Log::warning($message, $context);

        if ($this->boolean($config['fail_on_error'] ?? false) === true) {
            throw new RoleAssignmentException($message);
        }
    }

    private function boolean(mixed $value, bool $default = false): bool
    {
        if (is_bool($value)) {
            return $value;
        }

        return filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE) ?? $default;
    }

    /**
     * @return list<string>
     */
    private function readRoleList(Model $user, string $column): array
    {
        $value = $user->getAttribute($column);

        if ($value instanceof Collection) {
            $value = $value->all();
        } elseif (is_object($value)) {
            $value = (array) $value;
        } elseif (is_string($value)) {
            $decoded = json_decode($value, true);
            $value = is_array($decoded)
                ? $decoded
                : ($value === '' ? [] : [$value]);
        }

        if (! is_array($value)) {
            return [];
        }

        $roles = [];

        foreach ($value as $item) {
            if (is_string($item) && $item !== '') {
                $roles[] = $item;
            } elseif (is_scalar($item)) {
                $roles[] = (string) $item;
            }
        }

        return array_values(array_unique($roles));
    }

    /**
     * @param  list<string>  $roles
     */
    private function writeRoleList(Model $user, string $column, array $roles, mixed $cast): void
    {
        $cast = is_string($cast) ? strtolower($cast) : 'auto';

        if ($cast === 'auto') {
            $declared = $user->getCasts()[$column] ?? null;
            $cast = is_string($declared) ? strtolower(explode(':', $declared)[0]) : 'json_string';
        }

        $value = match ($cast) {
            'array', 'json', 'collection' => $roles,
            'object' => (object) $roles,
            default => json_encode(array_values($roles), JSON_THROW_ON_ERROR),
        };

        $user->forceFill([$column => $value])->saveQuietly();
    }

    private function logAssigned(string $provider, Model $user, string $role, string $guard, string $driver, array $extra = []): void
    {
        Log::info('SSO role assigned.', array_merge([
            'component' => 'role_assigner',
            'provider' => $provider,
            'user_id' => $user->getKey(),
            'role' => $role,
            'guard' => $guard,
            'driver' => $driver,
        ], $extra));
    }

    /**
     * @param  array<string, mixed>  $config
     */
    private function resolveGuard(array $config, ?string $guard): string
    {
        $configured = data_get($config, 'roles_table.guard');

        if (is_string($configured) && $configured !== '') {
            return $configured;
        }

        if (is_string($guard) && $guard !== '') {
            return $guard;
        }

        $default = config('auth.defaults.guard');

        return is_string($default) && $default !== '' ? $default : 'web';
    }

    private function spatieRoleClass(): ?string
    {
        $configured = config('permission.models.role');

        if (is_string($configured) && class_exists($configured)) {
            return $configured;
        }

        $default = 'Spatie\\Permission\\Models\\Role';

        return class_exists($default) ? $default : null;
    }

    /**
     * Global configuration with per-provider overrides merged in.
     *
     * @return array<string, mixed>
     */
    private function configuration(string $provider): array
    {
        $global = config('sso.role_assignment');
        $global = is_array($global) ? $global : [];

        $providerConfig = config("sso.providers.{$provider}.role_assignment");

        if (! is_array($providerConfig)) {
            return $global;
        }

        return array_replace_recursive($global, $providerConfig);
    }

    /**
     * @param  array<string, mixed>  $config
     */
    private function option(array $config, string $path, mixed $default): mixed
    {
        $value = data_get($config, $path, $default);

        return $value === null ? $default : $value;
    }

    private function hasColumn(Model $model, string $column): bool
    {
        return $this->hasColumnOnTable($model, $model->getTable(), $column);
    }

    private function hasColumnOnTable(Model $model, string $table, string $column): bool
    {
        try {
            return Schema::connection($model->getConnectionName())->hasColumn($table, $column);
        } catch (Throwable) {
            return false;
        }
    }

    private function tableExists(Model $model, mixed $table): bool
    {
        if (! is_string($table) || $table === '') {
            return false;
        }

        try {
            return Schema::connection($model->getConnectionName())->hasTable($table);
        } catch (Throwable) {
            return false;
        }
    }
}
