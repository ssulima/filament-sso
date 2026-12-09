<?php

namespace Ssulima\FilamentSso\Contracts;

use Filament\Models\Contracts\FilamentUser;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * Persists the mapped application role on the resolved local user.
 */
interface RoleAssigner
{
    /**
     * @param  string  $role  Normalized role from the role mapper.
     * @param  string|null  $guard  Panel auth guard, used for guard-aware role lookups.
     * @param  array<string, mixed>  $claims  Verified ID token claims, used for team-aware roles.
     */
    public function assign(Authenticatable&FilamentUser $user, string $role, string $provider, ?string $guard = null, array $claims = []): void;
}
