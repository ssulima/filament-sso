<?php

namespace Ssulima\FilamentSso\Services;

use BackedEnum;
use Ssulima\FilamentSso\Contracts\MultiRoleMapper;
use Ssulima\FilamentSso\Contracts\RoleMapper;

class ConfigRoleMapper implements RoleMapper, MultiRoleMapper
{
    public const string DEFAULT_ROLE = 'user';

    public function map(string $provider, array $claims, array $groups): ?string
    {
        return $this->mapMany($provider, $claims, $groups)[0] ?? null;
    }

    /**
     * @return list<string>
     */
    public function mapMany(string $provider, array $claims, array $groups): array
    {
        $config = config("sso.providers.$provider");
        $config = is_array($config) ? $config : [];
        $roleMap = $this->roleMap();
        $candidates = [];

        $groupMap = is_array($config['group_map'] ?? null) ? $config['group_map'] : [];
        foreach ($groupMap as $group => $target) {
            if (in_array((string) $group, $groups, true)) {
                $role = $this->normalize($target);
                if ($role !== null) {
                    $candidates[] = $role;
                }
            }
        }

        $rolesClaim = $config['roles_claim'] ?? null;
        $claimed = is_string($rolesClaim) && is_array($claims[$rolesClaim] ?? null) ? $claims[$rolesClaim] : [];
        foreach ($claimed as $name) {
            if (is_string($name) && isset($roleMap[strtolower($name)])) {
                $candidates[] = $roleMap[strtolower($name)];
            }
        }

        $candidates = array_values(array_unique(array_map(fn (string $role): string => $roleMap[$role] ?? $role, $candidates)));

        if ($candidates === []) {
            $default = array_key_exists('default_role', $config)
                ? $this->normalize($config['default_role'])
                : $this->normalize(config('sso.default_role'));

            return $default === null ? [] : [$default];
        }

        return $this->byPriority($candidates);
    }

    /**
     * @return array<string, string>
     */
    private function roleMap(): array
    {
        $map = [];
        foreach ((array) config('sso.role_map', []) as $from => $to) {
            $target = $this->normalize($to);
            if ($target !== null) {
                $map[strtolower((string) $from)] = $target;
            }
        }

        return $map;
    }

    /**
     * Highest-priority role first.
     *
     * @param  non-empty-list<string>  $roles
     * @return non-empty-list<string>
     */
    private function byPriority(array $roles): array
    {
        $priority = array_map(fn (mixed $role): string => strtolower((string) $this->normalize($role)), (array) config('sso.role_priority', []));

        if ($priority === []) {
            return array_values($roles);
        }

        usort($roles, fn (string $a, string $b): int => (array_search($b, $priority, true) === false ? -1 : array_search($b, $priority, true))
            <=> (array_search($a, $priority, true) === false ? -1 : array_search($a, $priority, true)));

        return array_values($roles);
    }

    /**
     * Role name, enum value, or class constant (Class::CONSTANT or Enum::Case) => normalized role name.
     */
    private function normalize(mixed $target): ?string
    {
        if ($target instanceof BackedEnum) {
            return strtolower((string) $target->value);
        }
        if (! is_string($target) || trim($target) === '') {
            return null;
        }
        if (str_contains($target, '::')) {
            if (! defined($target)) {
                return null;
            }
            $constant = constant($target);

            return $constant instanceof BackedEnum ? strtolower((string) $constant->value) : (is_string($constant) && $constant !== '' ? strtolower($constant) : null);
        }

        return strtolower(trim($target));
    }
}
