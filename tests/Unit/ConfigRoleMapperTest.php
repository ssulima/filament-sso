<?php

namespace Tests\Unit;

use Ssulima\FilamentSso\Services\ConfigRoleMapper;
use Tests\TestCase;

class ConfigRoleMapperTest extends TestCase
{
    public function test_it_maps_groups_and_selects_the_highest_priority_role(): void
    {
        config([
            'sso.providers.workforce.group_map' => [
                'readers' => 'Viewer',
                'admins' => 'admin',
            ],
            'sso.role_priority' => ['viewer', 'admin'],
        ]);

        $role = (new ConfigRoleMapper)->map('workforce', [], ['readers', 'admins']);

        $this->assertSame('admin', $role);
    }

    public function test_it_returns_every_mapped_role_with_the_highest_priority_first(): void
    {
        config([
            'sso.providers.workforce.group_map' => [
                'login-group' => 'login',
                'admin-group' => 'admin',
            ],
            'sso.role_priority' => ['login', 'admin'],
        ]);

        $mapper = new ConfigRoleMapper;

        $this->assertSame('admin', $mapper->map('workforce', [], ['login-group', 'admin-group']));
        $this->assertSame(['admin', 'login'], $mapper->mapMany('workforce', [], ['login-group', 'admin-group']));
        $this->assertSame(['login'], $mapper->mapMany('workforce', [], ['login-group']));
    }

    public function test_map_many_returns_the_default_or_an_empty_list(): void
    {
        config([
            'sso.providers.workforce.default_role' => 'provider-user',
            'sso.default_role' => 'global-user',
        ]);

        $mapper = new ConfigRoleMapper;

        $this->assertSame(['provider-user'], $mapper->mapMany('workforce', [], []));

        config(['sso.providers.workforce.default_role' => null]);

        $this->assertSame([], $mapper->mapMany('workforce', [], []));
    }

    public function test_it_maps_claimed_roles_and_uses_provider_default_before_global_default(): void
    {
        config([
            'sso.providers.workforce.roles_claim' => 'roles',
            'sso.providers.workforce.default_role' => 'provider-user',
            'sso.role_map' => ['tenant-admin' => 'Administrator'],
            'sso.default_role' => 'global-user',
        ]);

        $mapper = new ConfigRoleMapper;

        $this->assertSame('administrator', $mapper->map('workforce', ['roles' => ['TENANT-ADMIN']], []));
        $this->assertSame('provider-user', $mapper->map('workforce', [], []));
    }

    public function test_it_returns_null_when_no_role_matches_and_no_default_is_configured(): void
    {
        config([
            'sso.providers.workforce.group_map' => ['admins' => 'admin'],
            'sso.providers.workforce.default_role' => null,
            'sso.default_role' => null,
        ]);

        $this->assertNull((new ConfigRoleMapper)->map('workforce', [], ['visitors']));
    }

    public function test_it_uses_the_roleless_default_constant_globally_and_per_provider(): void
    {
        $mapper = new ConfigRoleMapper;

        config([
            'sso.providers.workforce' => [],
            'sso.default_role' => ConfigRoleMapper::DEFAULT_ROLE,
        ]);

        $this->assertSame(ConfigRoleMapper::DEFAULT_ROLE, $mapper->map('workforce', [], []));

        config([
            'sso.providers.workforce.default_role' => ConfigRoleMapper::DEFAULT_ROLE,
            'sso.default_role' => null,
            'sso.providers.workforce.group_map' => ['admins' => 'admin'],
        ]);

        $this->assertSame(ConfigRoleMapper::DEFAULT_ROLE, $mapper->map('workforce', [], []));
        $this->assertSame('admin', $mapper->map('workforce', [], ['admins']));
    }

    public function test_explicit_provider_null_disables_the_global_default(): void
    {
        config([
            'sso.providers.workforce.default_role' => null,
            'sso.default_role' => 'global-user',
        ]);

        $this->assertNull((new ConfigRoleMapper)->map('workforce', [], []));
    }
}