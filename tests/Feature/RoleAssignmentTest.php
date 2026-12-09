<?php

namespace Tests\Feature;

use Filament\FilamentServiceProvider;
use Filament\Models\Contracts\FilamentUser;
use Filament\Panel;
use Filament\PanelRegistry;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Auth\User as AuthenticatableUser;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Livewire\LivewireServiceProvider;
use Ssulima\FilamentSso\Contracts\RoleAssigner;
use Ssulima\FilamentSso\Contracts\UserResolver;
use Ssulima\FilamentSso\Filament\SsoPlugin;
use Ssulima\FilamentSso\Exceptions\RoleAssignmentException;
use Ssulima\FilamentSso\Services\ConfigRoleAssigner;
use Ssulima\FilamentSso\Services\OidcClient;
use Tests\TestCase;

class RoleAssignmentTest extends TestCase
{
    protected function getPackageProviders($app): array
    {
        return [
            ...parent::getPackageProviders($app),
            LivewireServiceProvider::class,
            FilamentServiceProvider::class,
        ];
    }

    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('users', function (Blueprint $table): void {
            $table->id();
            $table->string('name');
            $table->string('role')->nullable();
            $table->text('roles')->nullable();
        });

        Schema::create('user_roles', function (Blueprint $table): void {
            $table->id();
            $table->unsignedBigInteger('user_id');
            $table->string('role')->nullable();
            $table->unsignedBigInteger('role_id')->nullable();
            $table->string('model_type')->nullable();
        });

        Schema::create('roles', function (Blueprint $table): void {
            $table->id();
            $table->string('name');
            $table->string('guard_name')->default('web');
            $table->unsignedBigInteger('team_id')->nullable();
            $table->unique(['name', 'guard_name', 'team_id']);
        });

        Schema::create('model_has_roles', function (Blueprint $table): void {
            $table->id();
            $table->string('model_type');
            $table->unsignedBigInteger('model_id');
            $table->unsignedBigInteger('role_id');
            $table->unsignedBigInteger('team_id')->nullable();
        });

        config(['sso.role_assignment.enabled' => true]);
    }

    public function test_column_driver_writes_the_role_to_the_user(): void
    {
        $user = $this->createUser();
        config([
            'sso.role_assignment.drivers' => ['column'],
            'sso.role_assignment.column.name' => 'role',
        ]);

        app(ConfigRoleAssigner::class)->assign($user, 'administrator', 'unicorn');

        $this->assertSame('administrator', DB::table('users')->where('id', $user->getKey())->value('role'));
    }

    public function test_roles_can_be_written_before_can_access_panel_when_enabled(): void
    {
        [$response, $panel, $user] = $this->completeRoleGateCallback(beforeAuthorization: true);

        $response->assertRedirect($panel->getUrl());
        $this->assertSame('admin', DB::table('users')->where('id', $user->getKey())->value('role'));
    }

    public function test_roles_are_not_written_before_a_denied_access_check_by_default(): void
    {
        [$response, $panel, $user] = $this->completeRoleGateCallback(beforeAuthorization: false);

        $response->assertRedirect($panel->getLoginUrl());
        $response->assertSessionHas('sso_error');
        $this->assertNull(DB::table('users')->where('id', $user->getKey())->value('role'));
    }

    private function completeRoleGateCallback(bool $beforeAuthorization): array
    {
        $id = DB::table('users')->insertGetId(['name' => 'Gate User']);
        $user = RoleGateUser::query()->findOrFail($id);

        $panel = Panel::make()->id('dashboard')->path('dashboard')->login()->plugin(SsoPlugin::make());
        app(PanelRegistry::class)->register($panel);
        Route::get('/dashboard/login', static fn () => 'login')->name('filament.dashboard.auth.login');

        config([
            'sso.providers.unicorn' => [
                'name' => 'Unicorn',
                'issuer' => 'https://idp.test',
                'client_id' => 'client',
                'client_secret' => 'secret',
                'bypass_mfa' => true,
                'groups_claim' => 'groups',
                'group_map' => ['admin-group' => 'admin'],
            ],
            'sso.role_priority' => ['admin'],
            'sso.default_role' => null,
            'sso.role_assignment.enabled' => true,
            'sso.role_assignment.drivers' => ['column'],
            'sso.role_assignment.column.name' => 'role',
            'sso.role_assignment.sync' => true,
            'sso.role_assignment.before_authorization' => $beforeAuthorization,
        ]);

        $claims = [
            'iss' => 'https://idp.test',
            'sub' => 'subject-1',
            'groups' => ['admin-group'],
        ];
        $oidc = \Mockery::mock(OidcClient::class);
        $oidc->shouldReceive('isConfigured')->once()->andReturn(true);
        $oidc->shouldReceive('authenticate')->once()->andReturn($claims);
        $oidc->shouldReceive('claimList')->once()->andReturn(['admin-group']);
        app()->instance(OidcClient::class, $oidc);

        app()->instance(UserResolver::class, new class($user) implements UserResolver
        {
            public function __construct(private RoleGateUser $user) {}

            public function resolve(string $provider, array $claims, Panel $panel, string $role): (Authenticatable&FilamentUser)|null
            {
                return $this->user;
            }
        });

        $response = $this->withSession(['sso.oidc' => [hash('sha256', 'expected-state') => [
            'provider' => 'unicorn',
            'state' => 'expected-state',
            'nonce' => 'nonce',
            'code_verifier' => 'verifier',
            'expires_at' => now()->addMinutes(5)->timestamp,
            'created_at' => now()->timestamp,
            'panel_id' => 'dashboard',
        ]]])->get('/auth/sso/unicorn/callback?state=expected-state&code=authorization-code');

        return [$response, $panel, $user];
    }

    public function test_callback_maps_and_assigns_every_group_role(): void
    {
        $user = $this->createUser();

        $panel = Panel::make()->id('dashboard')->path('dashboard')->login()->plugin(SsoPlugin::make());
        app(PanelRegistry::class)->register($panel);

        config([
            'sso.providers.unicorn' => [
                'name' => 'Unicorn',
                'issuer' => 'https://idp.test',
                'client_id' => 'client',
                'client_secret' => 'secret',
                'bypass_mfa' => true,
                'groups_claim' => 'groups',
                'group_map' => [
                    'login-group' => 'login',
                    'admin-group' => 'admin',
                ],
            ],
            'sso.role_priority' => ['login', 'admin'],
            'sso.default_role' => null,
            'sso.role_assignment.enabled' => true,
            'sso.role_assignment.drivers' => ['column'],
            'sso.role_assignment.column.name' => 'roles',
            'sso.role_assignment.column.multiple' => true,
            'sso.role_assignment.column.cast' => 'json_string',
            'sso.role_assignment.sync' => true,
        ]);

        $claims = [
            'iss' => 'https://idp.test',
            'sub' => 'subject-1',
            'groups' => ['login-group', 'admin-group'],
        ];
        $oidc = \Mockery::mock(OidcClient::class);
        $oidc->shouldReceive('isConfigured')->once()->andReturn(true);
        $oidc->shouldReceive('authenticate')->once()->andReturn($claims);
        $oidc->shouldReceive('claimList')->once()->andReturn(['login-group', 'admin-group']);
        app()->instance(OidcClient::class, $oidc);

        app()->instance(UserResolver::class, new class($user) implements UserResolver
        {
            public function __construct(private RoleAssignmentUser $user) {}

            public function resolve(string $provider, array $claims, Panel $panel, string $role): (\Illuminate\Contracts\Auth\Authenticatable&\Filament\Models\Contracts\FilamentUser)|null
            {
                return $this->user;
            }
        });

        $this->withSession(['sso.oidc' => [hash('sha256', 'expected-state') => [
            'provider' => 'unicorn',
            'state' => 'expected-state',
            'nonce' => 'nonce',
            'code_verifier' => 'verifier',
            'expires_at' => now()->addMinutes(5)->timestamp,
            'created_at' => now()->timestamp,
            'panel_id' => 'dashboard',
        ]]])->get('/auth/sso/unicorn/callback?state=expected-state&code=authorization-code')
            ->assertRedirect($panel->getUrl());

        $this->assertSame(
            ['admin', 'login'],
            json_decode((string) DB::table('users')->where('id', $user->getKey())->value('roles'), true),
        );
    }

    public function test_assign_many_writes_every_role_to_the_array_column(): void
    {
        $user = $this->createUser();
        config([
            'sso.role_assignment.drivers' => ['column'],
            'sso.role_assignment.column.name' => 'roles',
            'sso.role_assignment.column.multiple' => true,
            'sso.role_assignment.column.cast' => 'json_string',
            'sso.role_assignment.sync' => true,
        ]);

        app(ConfigRoleAssigner::class)->assignMany($user, ['admin', 'login'], 'unicorn');

        $this->assertSame(
            ['admin', 'login'],
            json_decode((string) DB::table('users')->where('id', $user->getKey())->value('roles'), true),
        );
    }

    public function test_assign_many_writes_every_role_to_the_pivot_and_syncs(): void
    {
        $user = $this->createUser();
        DB::table('user_roles')->insert(['user_id' => $user->getKey(), 'role' => 'stale']);
        config([
            'sso.role_assignment.drivers' => ['pivot'],
            'sso.role_assignment.sync' => true,
        ]);

        app(ConfigRoleAssigner::class)->assignMany($user, ['admin', 'login'], 'unicorn');

        $this->assertEqualsCanonicalizing(
            ['admin', 'login'],
            DB::table('user_roles')->where('user_id', $user->getKey())->pluck('role')->all(),
        );
    }

    public function test_assign_many_writes_every_role_to_the_roles_table_and_syncs(): void
    {
        $user = $this->createUser();
        $adminId = DB::table('roles')->insertGetId(['name' => 'admin', 'guard_name' => 'web']);
        $loginId = DB::table('roles')->insertGetId(['name' => 'login', 'guard_name' => 'web']);
        DB::table('model_has_roles')->insert([
            'model_type' => RoleAssignmentUser::class,
            'model_id' => $user->getKey(),
            'role_id' => $adminId,
        ]);
        config([
            'sso.role_assignment.drivers' => ['roles_table'],
            'sso.role_assignment.sync' => true,
        ]);

        app(ConfigRoleAssigner::class)->assignMany($user, ['login', 'admin'], 'unicorn');

        $this->assertEqualsCanonicalizing(
            [$loginId, $adminId],
            DB::table('model_has_roles')->where('model_id', $user->getKey())->pluck('role_id')->all(),
        );
    }

    public function test_column_driver_can_append_roles_as_a_json_array(): void
    {
        $user = $this->createUser();
        config([
            'sso.role_assignment.drivers' => ['column'],
            'sso.role_assignment.column.name' => 'roles',
            'sso.role_assignment.column.multiple' => true,
            'sso.role_assignment.column.cast' => 'json_string',
            'sso.role_assignment.sync' => false,
        ]);

        $assigner = app(ConfigRoleAssigner::class);
        $assigner->assign($user, 'administrator', 'unicorn');
        $assigner->assign($user, 'viewer', 'unicorn');
        $assigner->assign($user, 'viewer', 'unicorn');

        $this->assertSame(
            ['administrator', 'viewer'],
            json_decode((string) DB::table('users')->where('id', $user->getKey())->value('roles'), true),
        );
    }

    public function test_column_driver_can_sync_and_use_an_eloquent_array_cast(): void
    {
        $id = DB::table('users')->insertGetId(['name' => 'List User', 'roles' => json_encode(['stale'])]);
        $user = RoleListAssignmentUser::query()->findOrFail($id);
        config([
            'sso.role_assignment.drivers' => ['column'],
            'sso.role_assignment.column.name' => 'roles',
            'sso.role_assignment.column.multiple' => true,
            'sso.role_assignment.sync' => true,
        ]);

        app(ConfigRoleAssigner::class)->assign($user, 'administrator', 'unicorn');

        $this->assertSame(['administrator'], $user->fresh()->roles);
    }

    public function test_assignment_does_nothing_when_disabled(): void
    {
        $user = $this->createUser();
        config([
            'sso.role_assignment.enabled' => false,
            'sso.role_assignment.drivers' => ['column'],
        ]);

        app(ConfigRoleAssigner::class)->assign($user, 'administrator', 'unicorn');

        $this->assertNull(DB::table('users')->where('id', $user->getKey())->value('role'));
    }

    public function test_pivot_driver_can_sync_role_names_per_user(): void
    {
        $user = $this->createUser();
        DB::table('user_roles')->insert(['user_id' => $user->getKey(), 'role' => 'viewer']);
        config([
            'sso.role_assignment.drivers' => ['pivot'],
            'sso.role_assignment.sync' => true,
        ]);

        app(ConfigRoleAssigner::class)->assign($user, 'administrator', 'unicorn');

        $roles = DB::table('user_roles')->where('user_id', $user->getKey())->pluck('role')->all();
        $this->assertSame(['administrator'], $roles);
    }

    public function test_pivot_driver_can_write_role_ids_from_a_map(): void
    {
        $user = $this->createUser();
        config([
            'sso.role_assignment.drivers' => ['pivot'],
            'sso.role_assignment.pivot.role_column' => 'role_id',
            'sso.role_assignment.pivot.role_value' => 'id',
            'sso.role_assignment.pivot.role_ids' => ['administrator' => 7],
        ]);

        app(ConfigRoleAssigner::class)->assign($user, 'administrator', 'unicorn');

        $this->assertDatabaseHas('user_roles', ['user_id' => $user->getKey(), 'role_id' => 7]);
    }

    public function test_roles_table_driver_links_an_existing_role_and_syncs(): void
    {
        $user = $this->createUser();
        $adminId = DB::table('roles')->insertGetId(['name' => 'administrator']);
        $viewerId = DB::table('roles')->insertGetId(['name' => 'viewer']);
        DB::table('model_has_roles')->insert([
            'model_type' => RoleAssignmentUser::class,
            'model_id' => $user->getKey(),
            'role_id' => $viewerId,
        ]);
        config([
            'sso.role_assignment.drivers' => ['roles_table'],
            'sso.role_assignment.sync' => true,
        ]);

        app(ConfigRoleAssigner::class)->assign($user, 'administrator', 'unicorn');

        $roles = DB::table('model_has_roles')->where('model_id', $user->getKey())->pluck('role_id')->all();
        $this->assertSame([$adminId], $roles);
        $this->assertDatabaseHas('model_has_roles', [
            'model_type' => RoleAssignmentUser::class,
            'model_id' => $user->getKey(),
            'role_id' => $adminId,
        ]);
    }

    public function test_roles_table_driver_creates_a_missing_role_when_enabled(): void
    {
        $user = $this->createUser();
        config([
            'sso.role_assignment.drivers' => ['roles_table'],
            'sso.role_assignment.roles_table.create_missing_roles' => true,
        ]);

        app(ConfigRoleAssigner::class)->assign($user, 'administrator', 'unicorn');

        $roleId = DB::table('roles')->where('name', 'administrator')->value('id');
        $this->assertNotNull($roleId);
        $this->assertDatabaseHas('model_has_roles', ['model_id' => $user->getKey(), 'role_id' => $roleId]);
    }

    public function test_roles_table_driver_resolves_the_role_for_the_panel_guard(): void
    {
        $user = $this->createUser();
        $webId = DB::table('roles')->insertGetId(['name' => 'administrator', 'guard_name' => 'web']);
        $adminId = DB::table('roles')->insertGetId(['name' => 'administrator', 'guard_name' => 'admin']);
        config([
            'sso.role_assignment.drivers' => ['roles_table'],
            'sso.role_assignment.roles_table.guard' => 'admin',
        ]);

        app(ConfigRoleAssigner::class)->assign($user, 'administrator', 'unicorn', 'web');

        $this->assertDatabaseHas('model_has_roles', ['model_id' => $user->getKey(), 'role_id' => $adminId]);
        $this->assertDatabaseMissing('model_has_roles', ['model_id' => $user->getKey(), 'role_id' => $webId]);
    }

    public function test_it_logs_the_role_assignment_without_personal_data(): void
    {
        $user = $this->createUser();
        config(['sso.role_assignment.drivers' => ['column']]);

        Log::spy();

        app(ConfigRoleAssigner::class)->assign($user, 'administrator', 'unicorn', 'web');

        Log::shouldHaveReceived('info')->withArgs(
            static fn (string $message, array $context): bool => $message === 'SSO role assigned.'
                && ($context['component'] ?? null) === 'role_assigner'
                && ($context['provider'] ?? null) === 'unicorn'
                && ($context['role'] ?? null) === 'administrator'
                && ($context['guard'] ?? null) === 'web'
                && ($context['driver'] ?? null) === 'column'
                && ($context['user_id'] ?? null) === $user->getKey(),
        );
    }

    public function test_teams_resolve_the_role_and_pivot_per_team(): void
    {
        $user = $this->createUser();
        $teamOneRole = DB::table('roles')->insertGetId(['name' => 'administrator', 'guard_name' => 'web', 'team_id' => 1]);
        $teamTwoRole = DB::table('roles')->insertGetId(['name' => 'administrator', 'guard_name' => 'web', 'team_id' => 2]);
        config([
            'sso.role_assignment.drivers' => ['roles_table'],
            'sso.role_assignment.roles_table.teams' => true,
            'sso.role_assignment.roles_table.team_claim' => 'team_id',
        ]);

        app(ConfigRoleAssigner::class)->assign($user, 'administrator', 'unicorn', 'web', ['team_id' => 2]);

        $this->assertDatabaseHas('model_has_roles', [
            'model_id' => $user->getKey(),
            'role_id' => $teamTwoRole,
            'team_id' => 2,
        ]);
        $this->assertDatabaseMissing('model_has_roles', [
            'model_id' => $user->getKey(),
            'role_id' => $teamOneRole,
        ]);
    }

    public function test_teams_sync_only_touches_the_current_team(): void
    {
        $user = $this->createUser();
        $teamOneRole = DB::table('roles')->insertGetId(['name' => 'viewer', 'guard_name' => 'web', 'team_id' => 1]);
        $teamTwoRole = DB::table('roles')->insertGetId(['name' => 'administrator', 'guard_name' => 'web', 'team_id' => 2]);
        DB::table('model_has_roles')->insert([
            ['model_type' => RoleAssignmentUser::class, 'model_id' => $user->getKey(), 'role_id' => $teamOneRole, 'team_id' => 1],
            ['model_type' => RoleAssignmentUser::class, 'model_id' => $user->getKey(), 'role_id' => $teamOneRole, 'team_id' => 2],
        ]);
        config([
            'sso.role_assignment.drivers' => ['roles_table'],
            'sso.role_assignment.sync' => true,
            'sso.role_assignment.roles_table.teams' => true,
            'sso.role_assignment.roles_table.team_claim' => 'team_id',
        ]);

        app(ConfigRoleAssigner::class)->assign($user, 'administrator', 'unicorn', 'web', ['team_id' => 2]);

        $this->assertDatabaseHas('model_has_roles', ['role_id' => $teamOneRole, 'team_id' => 1]);
        $this->assertDatabaseHas('model_has_roles', ['role_id' => $teamTwoRole, 'team_id' => 2]);
        $this->assertDatabaseMissing('model_has_roles', ['role_id' => $teamOneRole, 'team_id' => 2]);
    }

    public function test_teams_skip_assignment_when_no_team_id_is_available(): void
    {
        $user = $this->createUser();
        config([
            'sso.role_assignment.drivers' => ['roles_table'],
            'sso.role_assignment.roles_table.teams' => true,
            'sso.role_assignment.roles_table.team_claim' => 'missing_team_claim',
        ]);

        Log::spy();

        app(ConfigRoleAssigner::class)->assign($user, 'administrator', 'unicorn', 'web', []);

        $this->assertDatabaseCount('model_has_roles', 0);
        Log::shouldHaveReceived('warning')->withArgs(
            static fn (string $message, array $context): bool => $message === 'SSO role assignment has no team id.'
                && ($context['provider'] ?? null) === 'unicorn',
        );
    }

    public function test_fail_on_error_throws_when_the_role_cannot_be_applied(): void
    {
        $user = $this->createUser();
        config([
            'sso.role_assignment.drivers' => ['column'],
            'sso.role_assignment.column.name' => 'missing_column',
            'sso.role_assignment.fail_on_error' => true,
        ]);

        $this->expectException(RoleAssignmentException::class);

        app(ConfigRoleAssigner::class)->assign($user, 'administrator', 'unicorn');
    }

    public function test_a_provider_can_override_the_global_role_assignment(): void
    {
        $user = $this->createUser();
        config([
            'sso.role_assignment.enabled' => false,
            'sso.providers.unicorn.role_assignment' => [
                'enabled' => true,
                'drivers' => ['column'],
            ],
        ]);

        app(ConfigRoleAssigner::class)->assign($user, 'administrator', 'unicorn');

        $this->assertSame('administrator', DB::table('users')->where('id', $user->getKey())->value('role'));
    }

    public function test_the_callback_invokes_role_assignment_with_the_mapped_role(): void
    {
        $user = $this->createUser();

        $panel = Panel::make()->id('dashboard')->path('dashboard')->login()->plugin(SsoPlugin::make());
        app(PanelRegistry::class)->register($panel);

        config(['sso.providers.unicorn' => [
            'name' => 'Unicorn',
            'issuer' => 'https://idp.test',
            'client_id' => 'client',
            'client_secret' => 'secret',
            'bypass_mfa' => true,
        ], 'sso.default_role' => 'administrator']);

        $claims = ['iss' => 'https://idp.test', 'sub' => 'subject-1'];
        $oidc = \Mockery::mock(OidcClient::class);
        $oidc->shouldReceive('isConfigured')->once()->andReturn(true);
        $oidc->shouldReceive('authenticate')->once()->andReturn($claims);
        $oidc->shouldReceive('claimList')->once()->andReturn([]);
        app()->instance(OidcClient::class, $oidc);

        app()->instance(UserResolver::class, new class($user) implements UserResolver
        {
            public function __construct(private RoleAssignmentUser $user) {}

            public function resolve(string $provider, array $claims, Panel $panel, string $role): (Authenticatable&FilamentUser)|null
            {
                return $this->user;
            }
        });

        $assigner = \Mockery::mock(RoleAssigner::class);
        $assigner->shouldReceive('assign')
            ->once()
            ->withArgs(static fn (RoleAssignmentUser $assigned, string $role, string $provider, string $guard, array $claims): bool => $assigned->is($user)
                && $role === 'administrator'
                && $provider === 'unicorn'
                && $guard === 'web'
                && ($claims['sub'] ?? null) === 'subject-1');
        app()->instance(RoleAssigner::class, $assigner);

        $this->withSession(['sso.oidc' => [hash('sha256', 'expected-state') => [
            'provider' => 'unicorn',
            'state' => 'expected-state',
            'nonce' => 'nonce',
            'code_verifier' => 'verifier',
            'expires_at' => now()->addMinutes(5)->timestamp,
            'created_at' => now()->timestamp,
            'panel_id' => 'dashboard',
        ]]])->get('/auth/sso/unicorn/callback?state=expected-state&code=authorization-code')
            ->assertRedirect($panel->getUrl());
    }

    private function createUser(): RoleAssignmentUser
    {
        $id = DB::table('users')->insertGetId(['name' => 'Role User']);

        return RoleAssignmentUser::query()->findOrFail($id);
    }
}

class RoleAssignmentUser extends AuthenticatableUser implements FilamentUser
{
    protected $table = 'users';

    protected $guarded = [];

    public $timestamps = false;

    public function canAccessPanel(Panel $panel): bool
    {
        return true;
    }
}



class RoleListAssignmentUser extends RoleAssignmentUser
{
    protected $casts = ['roles' => 'array'];
}


class RoleGateUser extends RoleAssignmentUser
{
    public function canAccessPanel(Panel $panel): bool
    {
        return $this->role === 'admin';
    }
}
