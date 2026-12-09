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
use Spatie\Permission\PermissionRegistrar;
use Spatie\Permission\PermissionServiceProvider;
use Spatie\Permission\Traits\HasRoles;
use Ssulima\FilamentSso\Services\ConfigRoleAssigner;
use Tests\TestCase;

/**
 * Real Spatie integration with teams enabled from application boot.
 */
class SpatieTeamsRoleAssignmentTest extends TestCase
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

    protected function defineEnvironment($app): void
    {
        // Must be set before the permission registrar is constructed.
        $app['config']->set('permission.teams', true);
        $app['config']->set('permission.column_names.team_foreign_key', 'team_id');
    }

    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('users', function (Blueprint $table): void {
            $table->id();
            $table->string('name');
            $table->string('email')->unique();
        });

        $migration = require __DIR__.'/../../vendor/spatie/laravel-permission/database/migrations/create_permission_tables.php.stub';
        $migration->up();

        config(['sso.role_assignment.enabled' => true]);
    }

    public function test_it_assigns_the_role_in_the_current_team_through_spatie(): void
    {
        $this->assertTrue(app(PermissionRegistrar::class)->teams);

        DB::table('roles')->insert(['name' => 'administrator', 'guard_name' => 'web', 'team_id' => 1]);
        DB::table('roles')->insert(['name' => 'administrator', 'guard_name' => 'web', 'team_id' => 2]);

        $user = SpatieTeamsTestUser::query()->create(['name' => 'Spatie User', 'email' => 'spatie@example.test']);

        config([
            'sso.role_assignment.drivers' => ['roles_table'],
            'sso.role_assignment.roles_table.teams' => true,
            'sso.role_assignment.roles_table.team_claim' => 'team_id',
        ]);

        app(ConfigRoleAssigner::class)->assign($user, 'administrator', 'unicorn', 'web', ['team_id' => 2]);

        $this->assertDatabaseHas('model_has_roles', [
            'model_id' => $user->getKey(),
            'team_id' => 2,
        ]);

        $roleId = DB::table('model_has_roles')->where('model_id', $user->getKey())->value('role_id');

        $this->assertSame(2, (int) DB::table('roles')->where('id', $roleId)->value('team_id'));
        $this->assertDatabaseMissing('model_has_roles', ['model_id' => $user->getKey(), 'team_id' => 1]);
    }
}

class SpatieTeamsTestUser extends AuthenticatableUser implements FilamentUser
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
