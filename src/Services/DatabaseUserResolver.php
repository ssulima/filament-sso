<?php

namespace Ssulima\FilamentSso\Services;

use Filament\Models\Contracts\FilamentUser;
use Filament\Panel;
use Illuminate\Auth\EloquentUserProvider;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Ssulima\FilamentSso\Contracts\UserResolver;
use Throwable;

/**
 * Resolves a verified OIDC identity to a local account.
 *
 * A previously linked identity always wins. When no link exists, the resolver can,
 * according to policy, link to an existing account by a verified email claim or create
 * one. The policy is configured globally under `sso.provisioning` and may be overridden
 * per provider under `sso.providers.{provider}.provisioning`.
 */
class DatabaseUserResolver implements UserResolver
{
    private const string IDENTITIES_TABLE = 'user_identities';

    private const array BOOLEAN_SETTINGS = [
        'link_by_email',
        'create_users',
        'require_verified_email',
        'require_local_verified_email',
        'mark_email_verified',
    ];

    public function resolve(string $provider, array $claims, Panel $panel, string $role): (Authenticatable&FilamentUser)|null
    {
        $issuer = $claims['iss'] ?? null;
        $subject = $claims['sub'] ?? null;

        if (! is_string($issuer) || $issuer === '' || ! is_string($subject) || $subject === '') {
            return $this->reject($provider, null, 'claims_missing_issuer_or_subject');
        }

        $identityHash = OidcIdentityHasher::hash($issuer, $subject);

        $guard = $panel->auth();

        if (! method_exists($guard, 'getProvider')) {
            return $this->reject($provider, $identityHash, 'guard_provider_unavailable');
        }

        $userProvider = $guard->getProvider();

        if (! $userProvider instanceof EloquentUserProvider) {
            return $this->reject($provider, $identityHash, 'user_provider_not_eloquent');
        }

        $modelClass = $userProvider->getModel();

        if (! is_string($modelClass) || ! class_exists($modelClass)) {
            return $this->reject($provider, $identityHash, 'user_model_incompatible');
        }

        $model = new $modelClass;
        $usersTable = config('sso.database.users_table', 'users');

        if (! $model instanceof Model
            || ! $model instanceof Authenticatable
            || ! $model instanceof FilamentUser
            || $model->getTable() !== $usersTable
            || $model->getConnection()->getName() !== DB::connection()->getName()) {
            return $this->reject($provider, $identityHash, 'user_model_incompatible');
        }

        try {
            $userId = DB::table(self::IDENTITIES_TABLE)
                ->where('provider', $provider)
                ->where('identity_hash', $identityHash)
                ->value('user_id');
        } catch (Throwable $exception) {
            return $this->reject($provider, $identityHash, 'identity_lookup_failed', exception: $exception);
        }

        if ($userId !== null) {
            return $this->resolveLinkedUser($provider, $identityHash, $userId, $userProvider);
        }

        if (! $this->provisioningAvailable($provider)) {
            return $this->reject($provider, $identityHash, 'identity_not_linked');
        }

        $providerRestriction = $this->provisioningSetting($provider, 'allowed_providers', []);

        if (is_array($providerRestriction)
            && $providerRestriction !== []
            && ! in_array($provider, array_map('strval', $providerRestriction), true)) {
            return $this->reject($provider, $identityHash, 'provisioning.provider_not_allowed');
        }

        $email = $this->verifiedEmail($provider, $claims, $identityHash);

        if ($email === null) {
            return null;
        }

        return $this->provision($provider, $identityHash, $email, $claims, $userProvider, $model);
    }

    private function resolveLinkedUser(string $provider, string $identityHash, mixed $userId, EloquentUserProvider $userProvider): (Authenticatable&FilamentUser)|null
    {
        try {
            $user = $userProvider->retrieveById($userId);
        } catch (Throwable $exception) {
            return $this->reject($provider, $identityHash, 'user_retrieval_failed', $userId, $exception);
        }

        if (! $user instanceof Authenticatable) {
            return $this->reject($provider, $identityHash, 'linked_user_not_found', $userId);
        }

        if (! $user instanceof FilamentUser) {
            return $this->reject($provider, $identityHash, 'user_not_filament_user', $userId);
        }

        Log::info('SSO user resolved from the identity link.', [
            'component' => 'database_user_resolver',
            'provider' => $provider,
            'identity_hash' => $identityHash,
            'user_id' => $user->getAuthIdentifier(),
        ]);

        return $user;
    }

    /**
     * @param  array<string, mixed>  $claims
     * @return (Authenticatable&FilamentUser)|null
     */
    private function provision(string $provider, string $identityHash, string $email, array $claims, EloquentUserProvider $userProvider, Model $model): (Authenticatable&FilamentUser)|null
    {
        $emailColumn = $this->provisioningSetting($provider, 'email_column', 'email');
        $nameColumn = $this->provisioningSetting($provider, 'name_column', 'name');

        if (! is_string($emailColumn) || $emailColumn === '' || ! $this->hasColumn($model, $emailColumn)) {
            return $this->reject($provider, $identityHash, 'provisioning.email_column_missing');
        }

        try {
            return DB::transaction(function () use ($provider, $identityHash, $email, $claims, $userProvider, $model, $emailColumn, $nameColumn): (Authenticatable&FilamentUser)|null {
                // Another request may have created the link between the lookup and this transaction.
                $userId = DB::table(self::IDENTITIES_TABLE)
                    ->where('provider', $provider)
                    ->where('identity_hash', $identityHash)
                    ->value('user_id');

                if ($userId !== null) {
                    return $this->resolveLinkedUser($provider, $identityHash, $userId, $userProvider);
                }

                $user = $this->findUserByEmail($userProvider, $model, $emailColumn, $email);

                if ($user === false) {
                    return $this->reject($provider, $identityHash, 'provisioning.email_ambiguous');
                }

                if ($user === null) {
                    if ($this->provisioningSetting($provider, 'create_users', false) !== true) {
                        return $this->reject($provider, $identityHash, 'provisioning.account_not_found');
                    }

                    $result = $this->createUser($provider, $claims, $userProvider, $model, $email, $emailColumn, $nameColumn);
                    $user = $result['user'];
                    $created = $result['created'];

                    if ($user === null) {
                        return $this->reject($provider, $identityHash, 'provisioning.user_creation_failed');
                    }
                } else {
                    if ($this->provisioningSetting($provider, 'link_by_email', false) !== true) {
                        return $this->reject($provider, $identityHash, 'provisioning.link_disabled');
                    }

                    if ($this->provisioningSetting($provider, 'require_local_verified_email', false) === true
                        && ! $this->localEmailVerified($user)) {
                        return $this->reject($provider, $identityHash, 'provisioning.local_email_not_verified', $user->getAuthIdentifier());
                    }

                    $created = false;
                }

                $userId = $user->getAuthIdentifier();

                $existingHash = DB::table(self::IDENTITIES_TABLE)
                    ->where('user_id', $userId)
                    ->where('provider', $provider)
                    ->value('identity_hash');

                if ($existingHash !== null && ! hash_equals($existingHash, $identityHash)) {
                    return $this->reject($provider, $identityHash, 'provisioning.user_already_linked', $userId);
                }

                if ($existingHash === null) {
                    try {
                        DB::table(self::IDENTITIES_TABLE)->insertOrIgnore([[
                            'user_id' => $userId,
                            'provider' => $provider,
                            'identity_hash' => $identityHash,
                            'linked_at' => now(),
                        ]]);
                    } catch (QueryException $exception) {
                        return $this->reject($provider, $identityHash, 'provisioning.link_failed', $userId, $exception);
                    }

                    $owner = DB::table(self::IDENTITIES_TABLE)
                        ->where('provider', $provider)
                        ->where('identity_hash', $identityHash)
                        ->value('user_id');

                    if ($owner !== null && (string) $owner !== (string) $userId) {
                        if ($created) {
                            DB::table($model->getTable())->where($model->getKeyName(), $userId)->delete();
                        }

                        return $this->reject($provider, $identityHash, 'provisioning.identity_taken', $userId);
                    }

                    // The (user_id, provider) unique index may have won over this insert.
                    $currentHash = DB::table(self::IDENTITIES_TABLE)
                        ->where('user_id', $userId)
                        ->where('provider', $provider)
                        ->value('identity_hash');

                    if ($currentHash !== null && ! hash_equals($currentHash, $identityHash)) {
                        if ($created) {
                            DB::table($model->getTable())->where($model->getKeyName(), $userId)->delete();
                        }

                        return $this->reject($provider, $identityHash, 'provisioning.user_already_linked', $userId);
                    }
                }

                Log::info($created
                    ? 'SSO user provisioned from a verified email.'
                    : 'SSO identity auto-linked by a verified email.', [
                        'component' => 'database_user_resolver',
                        'provider' => $provider,
                        'identity_hash' => $identityHash,
                        'user_id' => $userId,
                    ]);

                if (! $user instanceof Authenticatable || ! $user instanceof FilamentUser) {
                    return $this->reject($provider, $identityHash, 'user_not_filament_user', $userId);
                }

                return $user;
            });
        } catch (QueryException $exception) {
            return $this->reject($provider, $identityHash, 'provisioning.failed', exception: $exception);
        } catch (Throwable $exception) {
            return $this->reject($provider, $identityHash, 'provisioning.failed', exception: $exception);
        }
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function verifiedEmail(string $provider, array $claims, string $identityHash): ?string
    {
        $claim = $this->provisioningSetting($provider, 'email_claim', 'email');

        if (! is_string($claim) || $claim === '') {
            return $this->reject($provider, $identityHash, 'provisioning.email_claim_invalid');
        }

        $email = $claims[$claim] ?? null;

        if (! is_string($email) || trim($email) === '') {
            return $this->reject($provider, $identityHash, 'provisioning.email_missing');
        }

        $email = mb_strtolower(trim($email));

        if (filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            return $this->reject($provider, $identityHash, 'provisioning.email_invalid');
        }

        $verifiedClaim = $this->provisioningSetting($provider, 'email_verified_claim', 'email_verified');
        $verifiedClaim = is_string($verifiedClaim) && $verifiedClaim !== '' ? $verifiedClaim : 'email_verified';
        $verifiedValue = $claims[$verifiedClaim] ?? null;
        $acceptedValues = $this->provisioningSetting($provider, 'verified_email_values', [true]);
        $acceptedValues = is_array($acceptedValues) ? $acceptedValues : [true];

        if ($this->provisioningSetting($provider, 'require_verified_email', true) === true
            && ! in_array($verifiedValue, $acceptedValues, true)) {
            return $this->reject($provider, $identityHash, 'provisioning.email_not_verified', extra: [
                'email_verified_claim' => $verifiedClaim,
                'email_verified_present' => array_key_exists($verifiedClaim, $claims),
                'email_verified_value_type' => get_debug_type($verifiedValue),
                'email_verified_value' => is_bool($verifiedValue) ? $verifiedValue : null,
                'claim_names' => array_keys($claims),
            ]);
        }

        $domains = $this->provisioningSetting($provider, 'allowed_email_domains', []);

        if (is_array($domains) && $domains !== []) {
            $domain = substr((string) strrchr($email, '@'), 1);
            $allowed = array_map(static fn (mixed $value): string => strtolower(trim((string) $value)), $domains);

            if (! in_array($domain, $allowed, true)) {
                return $this->reject($provider, $identityHash, 'provisioning.email_domain_not_allowed');
            }
        }

        return $email;
    }

    private function provisioningAvailable(string $provider): bool
    {
        return $this->provisioningSetting($provider, 'link_by_email', false) === true
            || $this->provisioningSetting($provider, 'create_users', false) === true;
    }

    /**
     * @return (Authenticatable&FilamentUser)|null|false false when more than one account shares the email
     */
    private function findUserByEmail(EloquentUserProvider $userProvider, Model $model, string $emailColumn, string $email): (Authenticatable&FilamentUser)|null|false
    {
        $wrapped = $model->getConnection()->getQueryGrammar()->wrap($model->qualifyColumn($emailColumn));

        $users = $model->newQuery()
            ->whereRaw('LOWER('.$wrapped.') = ?', [$email])
            ->limit(2)
            ->get();

        if ($users->count() > 1) {
            return false;
        }

        $user = $users->first();

        return $user instanceof Authenticatable && $user instanceof FilamentUser ? $user : null;
    }

    /**
     * @param  array<string, mixed>  $claims
     * @return array{user: (Authenticatable&FilamentUser)|null, created: bool}
     */
    private function createUser(string $provider, array $claims, EloquentUserProvider $userProvider, Model $model, string $email, string $emailColumn, mixed $nameColumn): array
    {
        $user = $userProvider->createModel();

        $attributes = $this->provisioningSetting($provider, 'user_attributes', []);
        $attributes = is_array($attributes) ? $attributes : [];
        $attributes[$emailColumn] = $email;

        $nameClaim = $this->provisioningSetting($provider, 'name_claim', 'name');
        $name = is_string($nameClaim) && $nameClaim !== '' ? ($claims[$nameClaim] ?? null) : null;

        if (! is_string($name) || trim($name) === '') {
            $name = strstr($email, '@', true) ?: $email;
        }

        $name = trim($name);

        $nameColumn = is_string($nameColumn) && $nameColumn !== '' ? $nameColumn : 'name';

        if (! $this->hasColumn($model, $nameColumn)) {
            if ($nameColumn !== 'name' && $this->hasColumn($model, 'name')) {
                Log::warning('SSO provisioning name_column does not exist; falling back to "name".', [
                    'component' => 'database_user_resolver',
                    'provider' => $provider,
                    'configured_name_column' => $nameColumn,
                ]);

                $nameColumn = 'name';
            } else {
                $nameColumn = null;
            }
        }

        if ($nameColumn !== null) {
            $attributes[$nameColumn] = $name;
        }

        // SSO-provisioned accounts get an unusable random password so schemas with a
        // NOT NULL password column work out of the box. Configurable per provider.
        $passwordColumn = $this->provisioningSetting($provider, 'password_column', 'password');
        $passwordStrategy = $this->provisioningSetting($provider, 'password_strategy', 'random');
        $passwordValue = null;

        if (is_string($passwordColumn)
            && $passwordColumn !== ''
            && ! array_key_exists($passwordColumn, $attributes)
            && $this->hasColumn($model, $passwordColumn)) {
            if ($passwordStrategy === 'random') {
                $passwordValue = Hash::make(Str::random(64));
                $attributes[$passwordColumn] = $passwordValue;
            } elseif ($passwordStrategy === 'null') {
                $attributes[$passwordColumn] = null;
            }
        }

        if ($this->provisioningSetting($provider, 'mark_email_verified', true) === true
            && $this->hasColumn($model, 'email_verified_at')) {
            $attributes['email_verified_at'] = now();
        }

        $user->forceFill($attributes);

        try {
            $user->save();
        } catch (QueryException $exception) {
            // A concurrent sign-in may have created the account first.
            $existing = $this->findUserByEmail($userProvider, $model, $emailColumn, $email);

            if ($existing instanceof Authenticatable) {
                return ['user' => $existing, 'created' => false];
            }

            Log::warning('SSO user creation failed.', [
                'component' => 'database_user_resolver',
                'provider' => $provider,
                'reason' => 'provisioning.user_creation_failed',
                'model' => $model::class,
                'table' => $model->getTable(),
                'sql_state' => (string) $exception->getCode(),
                'database_error' => $this->redactDatabaseError($exception, $email, $name, $passwordValue),
            ]);

            return ['user' => null, 'created' => false];
        }

        return [
            'user' => $user instanceof Authenticatable && $user instanceof FilamentUser ? $user : null,
            'created' => true,
        ];
    }

    private function redactDatabaseError(Throwable $exception, string $email, string $name, ?string $password = null): string
    {
        // QueryException messages embed the bound values (for example the email or a password hash).
        $values = [$email => '[email]'];

        if ($name !== '') {
            $values[$name] = '[name]';
        }

        if (is_string($password) && $password !== '') {
            $values[$password] = '[password]';
        }

        uksort($values, static fn (string $a, string $b): int => strlen($b) <=> strlen($a));

        $message = $exception->getMessage();

        // Remove quoted values, then the whole INSERT/UPDATE values list, before the
        // targeted replacements, so escaped PII cannot survive the redaction.
        $message = preg_replace("/'[^']*'/", "'[value]'", $message) ?? $message;
        $message = preg_replace('/values\s*\(.*\)/is', 'values ([redacted])', $message) ?? $message;
        $message = str_replace(array_keys($values), array_values($values), $message);

        return mb_substr($message, 0, 500);
    }

    private function localEmailVerified(Authenticatable $user): bool
    {
        return $user instanceof Model && $user->getAttribute('email_verified_at') !== null;
    }

    private function hasColumn(Model $model, string $column): bool
    {
        try {
            return Schema::connection($model->getConnectionName())->hasColumn($model->getTable(), $column);
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * Provider-level provisioning values override the global sso.provisioning defaults.
     */
    private function provisioningSetting(string $provider, string $key, mixed $default): mixed
    {
        $providerConfig = config("sso.providers.{$provider}.provisioning");
        $globalConfig = config('sso.provisioning');

        if (is_array($providerConfig) && array_key_exists($key, $providerConfig)) {
            return $this->normalizeSetting($key, $providerConfig[$key], $default);
        }

        if (is_array($globalConfig) && array_key_exists($key, $globalConfig)) {
            return $this->normalizeSetting($key, $globalConfig[$key], $default);
        }

        return $this->normalizeSetting($key, $default, $default);
    }

    private function normalizeSetting(string $key, mixed $value, mixed $default): mixed
    {
        if (! in_array($key, self::BOOLEAN_SETTINGS, true)) {
            return $value;
        }

        if (is_bool($value)) {
            return $value;
        }

        return filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE) ?? (bool) $default;
    }

    private function reject(string $provider, ?string $identityHash, string $reason, mixed $userId = null, ?Throwable $exception = null, array $extra = []): null
    {
        $context = [
            'component' => 'database_user_resolver',
            'provider' => $provider,
            'reason' => $reason,
        ];

        if ($identityHash !== null) {
            // The identity hash is a deterministic pseudonym (one-way but brute-forceable for low-entropy subjects); treat logs as sensitive.
            $context['identity_hash'] = $identityHash;
        }

        if ($userId !== null) {
            $context['user_id'] = $userId;
        }

        if ($exception !== null) {
            $context['exception_type'] = $exception::class;
        }

        $context += $extra;

        Log::warning('SSO user resolution failed.', $context);

        return null;
    }
}
