<?php

namespace Tests\Feature;

use Filament\FilamentServiceProvider;
use Filament\Models\Contracts\FilamentUser;
use Filament\Panel;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Auth\User as AuthenticatableUser;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Livewire\LivewireServiceProvider;
use Spatie\Permission\Exceptions\RoleDoesNotExist;
use Spatie\Permission\Models\Role;
use Spatie\Permission\PermissionRegistrar;
use Spatie\Permission\PermissionServiceProvider;
use Spatie\Permission\Traits\HasRoles;
use Ssulima\FilamentSso\Services\ConfigRoleAssigner;
use Tests\TestCase;

/**
 * Integration with the real spatie/laravel-permission package (dev dependency only).
 */
class SpatieRoleAssignmentTest extends TestCase
{
    protected function getPackageProviders($app): array
    {
        return [
            ...parent::getPackageProviders($app),
            LivewireServiceProvider::class,
            FilamentServiceProvider::class,
            PermissionServiceProvider::class,
        ];
    }

    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('users', function (Blueprint $table): void {
            $table->id();
            $table->string('name');
            $table->string('email')->unique();
        });

        config(['sso.role_assignment.enabled' => true]);
    }

    public function test_auto_strategy_assigns_a_role_through_spatie(): void
    {
        $this->migratePermissionTables();
        Role::create(['name' => 'administrator', 'guard_name' => 'web']);
        $user = SpatieRoleTestUser::query()->create(['name' => 'Spatie User', 'email' => 'spatie@example.test']);

        $this->assigner()->assign($user, 'administrator', 'unicorn', 'web');

        $this->assertTrue($user->fresh()->hasRole('administrator'));
        $this->assertDatabaseHas('model_has_roles', [
            'model_type' => SpatieRoleTestUser::class,
            'model_id' => $user->getKey(),
        ]);
    }

    public function test_multi_role_assignment_through_spatie(): void
    {
        $this->migratePermissionTables();
        Role::create(['name' => 'administrator', 'guard_name' => 'web']);
        Role::create(['name' => 'viewer', 'guard_name' => 'web']);
        $user = SpatieRoleTestUser::query()->create(['name' => 'Spatie User', 'email' => 'spatie@example.test']);
        config(['sso.role_assignment.drivers' => ['roles_table']]);

        $assigner = app(ConfigRoleAssigner::class);
        $assigner->assignMany($user, ['administrator', 'viewer'], 'unicorn', 'web');

        $this->assertTrue($user->fresh()->hasAllRoles(['administrator', 'viewer']));

        config(['sso.role_assignment.sync' => true]);
        $assigner->assignMany($user, ['administrator'], 'unicorn', 'web');

        $this->assertTrue($user->fresh()->hasRole('administrator'));
        $this->assertFalse($user->fresh()->hasRole('viewer'));
    }

    public function test_auto_strategy_creates_a_missing_role_through_spatie(): void
    {
        $this->migratePermissionTables();
        $user = SpatieRoleTestUser::query()->create(['name' => 'Spatie User', 'email' => 'spatie@example.test']);
        config([
            'sso.role_assignment.drivers' => ['roles_table'],
            'sso.role_assignment.roles_table.create_missing_roles' => true,
        ]);

        $this->assigner()->assign($user, 'administrator', 'unicorn', 'web');

        $this->assertDatabaseHas('roles', ['name' => 'administrator', 'guard_name' => 'web']);
        $this->assertTrue($user->fresh()->hasRole('administrator'));
    }

    public function test_guard_specific_roles_are_not_mixed(): void
    {
        $this->migratePermissionTables();
        Role::create(['name' => 'administrator', 'guard_name' => 'admin']);
        $user = SpatieRoleTestUser::query()->create(['name' => 'Spatie User', 'email' => 'spatie@example.test']);

        $this->expectException(RoleDoesNotExist::class);

        $this->assigner()->assign($user, 'administrator', 'unicorn', 'web');
    }

    private function assigner(): ConfigRoleAssigner
    {
        config(['sso.role_assignment.drivers' => ['roles_table']]);

        return app(ConfigRoleAssigner::class);
    }

    private function migratePermissionTables(): void
    {
        config([
            'permission.teams' => false,
            'permission.column_names.team_foreign_key' => 'team_id',
        ]);

        $migration = require __DIR__.'/../../vendor/spatie/laravel-permission/database/migrations/create_permission_tables.php.stub';
        $migration->up();

        app(PermissionRegistrar::class)->initializeCache();
        app(PermissionRegistrar::class)->forgetCachedPermissions();
    }
}

class SpatieRoleTestUser extends AuthenticatableUser implements FilamentUser
{
    use HasRoles;

    protected $table = 'users';

    protected $guarded = [];

    public $timestamps = false;

    protected string $guard_name = 'web';

    public function canAccessPanel(Panel $panel): bool
    {
        return true;
    }
}
