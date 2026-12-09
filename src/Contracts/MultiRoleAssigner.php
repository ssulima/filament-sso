<?php

namespace Ssulima\FilamentSso\Contracts;

use Filament\Models\Contracts\FilamentUser;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * Optional extension of RoleAssigner for persisting several mapped roles at once.
 */
interface MultiRoleAssigner
{
    /**
     * @param  list<string>  $roles  Roles ordered with the highest-priority role first.
     * @param  array<string, mixed>  $claims
     */
    public function assignMany(Authenticatable&FilamentUser $user, array $roles, string $provider, ?string $guard = null, array $claims = []): void;
}
