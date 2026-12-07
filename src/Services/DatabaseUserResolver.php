<?php

namespace Ssulima\FilamentSso\Services;

use Filament\Models\Contracts\FilamentUser;
use Filament\Panel;
use Illuminate\Auth\EloquentUserProvider;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\DB;
use Ssulima\FilamentSso\Contracts\UserResolver;

class DatabaseUserResolver implements UserResolver
{
    public function resolve(string $provider, array $claims, Panel $panel, string $role): (Authenticatable&FilamentUser)|null
    {
        $issuer = $claims['iss'] ?? null;
        $subject = $claims['sub'] ?? null;

        if (! is_string($issuer) || $issuer === '' || ! is_string($subject) || $subject === '') {
            return null;
        }

        $guard = $panel->auth();

        if (! method_exists($guard, 'getProvider')) {
            return null;
        }

        $userProvider = $guard->getProvider();

        if (! $userProvider instanceof EloquentUserProvider) {
            return null;
        }

        $modelClass = $userProvider->getModel();
        $model = new $modelClass;
        $usersTable = config('sso.database.users_table', 'users');

        if (! $model instanceof Model
            || ! $model instanceof Authenticatable
            || ! $model instanceof FilamentUser
            || $model->getTable() !== $usersTable
            || $model->getConnection()->getName() !== DB::connection()->getName()) {
            return null;
        }

        $userId = DB::table('user_identities')
            ->where('provider', $provider)
            ->where('identity_hash', OidcIdentityHasher::hash($issuer, $subject))
            ->value('user_id');

        if ($userId === null) {
            return null;
        }

        $user = $userProvider->retrieveById($userId);

        return $user instanceof Authenticatable && $user instanceof FilamentUser ? $user : null;
    }
}