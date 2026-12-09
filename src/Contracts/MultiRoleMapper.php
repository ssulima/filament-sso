<?php

namespace Ssulima\FilamentSso\Contracts;

/**
 * Optional extension of RoleMapper for applications where one identity maps to
 * several application roles (for example a "login" and an "admin" group).
 */
interface MultiRoleMapper
{
    /**
     * All application roles matched for the verified claims, ordered with the
     * highest-priority role first. An empty list means no role and no default.
     *
     * @param  array<string, mixed>  $claims
     * @param  list<string>  $groups
     * @return list<string>
     */
    public function mapMany(string $provider, array $claims, array $groups): array;
}
