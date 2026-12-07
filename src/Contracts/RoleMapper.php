<?php

namespace Ssulima\FilamentSso\Contracts;

interface RoleMapper
{
    /**
     * Returns the application role (lowercase) for the provider's verified claims, or null to reject sign-in.
     *
     * @param  array<string, mixed>  $claims
     * @param  list<string>  $groups  IdP groups (names or IDs) from the groups claim
     */
    public function map(string $provider, array $claims, array $groups): ?string;
}
