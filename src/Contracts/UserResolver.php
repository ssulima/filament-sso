<?php

namespace Ssulima\FilamentSso\Contracts;

use Filament\Models\Contracts\FilamentUser;
use Filament\Panel;
use Illuminate\Contracts\Auth\Authenticatable;
use Ssulima\FilamentSso\Exceptions\SsoLinkPending;

interface UserResolver
{
    /**
     * Resolve a user for the panel's guard from verified ID token claims after the role mapping.
     *
     * Implementations may link an existing local account or create one, according to an
     * application policy; they must never trust an unverified email as proof of ownership.
     *
     * @param  array<string, mixed>  $claims
     * @param  string  $role  Application role from the mapping, normalized to lowercase.
     *
     * @throws SsoLinkPending when the local account is awaiting link confirmation
     */
    public function resolve(string $provider, array $claims, Panel $panel, string $role): (Authenticatable&FilamentUser)|null;
}
