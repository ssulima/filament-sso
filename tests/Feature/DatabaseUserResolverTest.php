<?php

namespace Tests\Feature;

use Filament\FilamentServiceProvider;
use Filament\Models\Contracts\FilamentUser;
use Filament\Panel;
use Filament\PanelRegistry;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Auth\User as AuthenticatableUser;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Livewire\LivewireServiceProvider;
use Ssulima\FilamentSso\Contracts\UserResolver;
use Ssulima\FilamentSso\Filament\SsoPlugin;
use Ssulima\FilamentSso\Services\ConfigRoleMapper;
use Ssulima\FilamentSso\Services\DatabaseUserResolver;
use Ssulima\FilamentSso\Services\OidcClient;
use Ssulima\FilamentSso\Services\OidcIdentityHasher;
use Tests\TestCase;

class DatabaseUserResolverTest extends TestCase
{
    protected function getPackageProviders($app): array
    {
        return [
            ...parent::getPackageProviders($app),
            LivewireServiceProvider::class,
            FilamentServiceProvider::class,
        ];
    }

    public function test_migrations_create_expected_tables_and_cascade_user_deletions(): void
    {
        $this->createUsersTable();
        [$identitiesMigration, $linkRequestsMigration] = $this->runPackageMigrations();

        $this->assertTrue(Schema::hasColumns('user_identities', [
            'id', 'user_id', 'provider', 'identity_hash', 'linked_at',
        ]));
        $this->assertTrue(Schema::hasColumns('sso_link_requests', [
            'id', 'user_id', 'provider', 'identity_hash', 'token_hash', 'expires_at',
            'consumed_at', 'send_attempts', 'last_sent_at', 'created_at', 'updated_at',
        ]));

        $userId = DB::table('users')->insertGetId(['name' => 'Existing user', 'active' => true]);
        DB::table('user_identities')->insert([
            'user_id' => $userId,
            'provider' => 'workforce',
            'identity_hash' => str_repeat('a', 64),
            'linked_at' => now(),
        ]);
        DB::table('sso_link_requests')->insert([
            'user_id' => $userId,
            'provider' => 'workforce',
            'identity_hash' => str_repeat('b', 64),
            'token_hash' => str_repeat('c', 64),
            'expires_at' => now()->addHour(),
            'consumed_at' => null,
            'send_attempts' => 0,
            'last_sent_at' => null,
            'created_at' => now(),
            'updated_at' => now(),
        ]);

        DB::table('users')->where('id', $userId)->delete();

        $this->assertDatabaseMissing('user_identities', ['user_id' => $userId]);
        $this->assertDatabaseMissing('sso_link_requests', ['user_id' => $userId]);

        $linkRequestsMigration->down();
        $identitiesMigration->down();

        $this->assertFalse(Schema::hasTable('sso_link_requests'));
        $this->assertFalse(Schema::hasTable('user_identities'));
    }

    public function test_identity_migration_enforces_one_identity_per_user_and_provider(): void
    {
        $this->createMigratedSchema();
        $userId = DB::table('users')->insertGetId(['name' => 'Existing user', 'active' => true]);

        DB::table('user_identities')->insert([
            'user_id' => $userId,
            'provider' => 'workforce',
            'identity_hash' => str_repeat('a', 64),
            'linked_at' => now(),
        ]);

        $this->expectException(QueryException::class);
        DB::table('user_identities')->insert([
            'user_id' => $userId,
            'provider' => 'workforce',
            'identity_hash' => str_repeat('b', 64),
            'linked_at' => now(),
        ]);
    }

    public function test_identity_migration_enforces_unique_provider_identity(): void
    {
        $this->createMigratedSchema();
        $firstUserId = DB::table('users')->insertGetId(['name' => 'First user', 'active' => true]);
        $secondUserId = DB::table('users')->insertGetId(['name' => 'Second user', 'active' => true]);
        $identityHash = str_repeat('a', 64);

        DB::table('user_identities')->insert([
            'user_id' => $firstUserId,
            'provider' => 'workforce',
            'identity_hash' => $identityHash,
            'linked_at' => now(),
        ]);

        $this->expectException(QueryException::class);
        DB::table('user_identities')->insert([
            'user_id' => $secondUserId,
            'provider' => 'workforce',
            'identity_hash' => $identityHash,
            'linked_at' => now(),
        ]);
    }

    public function test_link_request_migration_enforces_unique_tokens(): void
    {
        $this->createMigratedSchema();
        $firstUserId = DB::table('users')->insertGetId(['name' => 'First user', 'active' => true]);
        $secondUserId = DB::table('users')->insertGetId(['name' => 'Second user', 'active' => true]);
        $this->insertLinkRequest($firstUserId, str_repeat('a', 64), str_repeat('b', 64));

        $this->expectException(QueryException::class);
        $this->insertLinkRequest($secondUserId, str_repeat('c', 64), str_repeat('b', 64));
    }

    public function test_link_request_migration_enforces_one_pending_request_for_an_identity(): void
    {
        $this->createMigratedSchema();
        $userId = DB::table('users')->insertGetId(['name' => 'Existing user', 'active' => true]);
        $identityHash = str_repeat('a', 64);
        $this->insertLinkRequest($userId, $identityHash, str_repeat('b', 64));

        $this->expectException(QueryException::class);
        $this->insertLinkRequest($userId, $identityHash, str_repeat('c', 64));
    }

    public function test_identity_hash_is_deterministic_and_distinguishes_issuer_and_subject(): void
    {
        $hash = OidcIdentityHasher::hash('https://issuer.example.test', 'subject-123');

        $this->assertSame($hash, OidcIdentityHasher::hash('https://issuer.example.test', 'subject-123'));
        $this->assertNotSame($hash, OidcIdentityHasher::hash('https://other.example.test', 'subject-123'));
        $this->assertNotSame($hash, OidcIdentityHasher::hash('https://issuer.example.test', 'subject-456'));
        $this->assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $hash);
    }

    public function test_resolver_returns_only_a_previously_linked_identity_from_the_selected_panel_guard(): void
    {
        $this->createMigratedSchema();
        $this->configureAuthProviders();
        $userId = DB::table('users')->insertGetId(['name' => 'Panel user', 'active' => true]);
        DB::table('user_identities')->insert([
            'user_id' => $userId,
            'provider' => 'workforce',
            'identity_hash' => OidcIdentityHasher::hash('https://issuer.example.test', 'subject-123'),
            'linked_at' => now(),
        ]);
        $panel = Panel::make()->id('admin')->authGuard('sso-panel');
        $resolver = new DatabaseUserResolver;

        $user = $resolver->resolve('workforce', [
            'iss' => 'https://issuer.example.test',
            'sub' => 'subject-123',
        ], $panel, ConfigRoleMapper::DEFAULT_ROLE);

        $this->assertInstanceOf(DatabaseResolverPanelUser::class, $user);
        $this->assertSame($userId, $user->getKey());
        $this->assertNull($resolver->resolve('another-provider', [
            'iss' => 'https://issuer.example.test',
            'sub' => 'subject-123',
        ], $panel, ConfigRoleMapper::DEFAULT_ROLE));
        $this->assertNull($resolver->resolve('workforce', [
            'iss' => 'https://other.example.test',
            'sub' => 'subject-123',
        ], $panel, ConfigRoleMapper::DEFAULT_ROLE));
        $this->assertNull($resolver->resolve('workforce', [
            'iss' => 'https://issuer.example.test',
            'sub' => 'unknown-subject',
        ], $panel, ConfigRoleMapper::DEFAULT_ROLE));
        $this->assertNull($resolver->resolve('workforce', [
            'iss' => ['invalid'],
            'sub' => 'subject-123',
        ], $panel, ConfigRoleMapper::DEFAULT_ROLE));
    }

    public function test_resolver_rejects_a_panel_guard_using_a_different_user_table(): void
    {
        $this->createMigratedSchema();
        $this->configureAuthProviders(DatabaseResolverOtherTableUser::class);
        $panel = Panel::make()->id('admin')->authGuard('sso-panel');

        $this->assertNull((new DatabaseUserResolver)->resolve('workforce', [
            'iss' => 'https://issuer.example.test',
            'sub' => 'subject-123',
        ], $panel, ConfigRoleMapper::DEFAULT_ROLE));
    }

    public function test_resolver_rejects_a_panel_guard_using_a_different_database_connection(): void
    {
        $this->createMigratedSchema();
        config(['database.connections.sso-other' => config('database.connections.sqlite')]);
        $this->configureAuthProviders(DatabaseResolverOtherConnectionUser::class);
        $panel = Panel::make()->id('admin')->authGuard('sso-panel');

        $this->assertNull((new DatabaseUserResolver)->resolve('workforce', [
            'iss' => 'https://issuer.example.test',
            'sub' => 'subject-123',
        ], $panel, ConfigRoleMapper::DEFAULT_ROLE));
    }

    public function test_resolver_logs_a_successful_link_without_the_raw_subject_or_issuer(): void
    {
        $this->createMigratedSchema();
        $this->configureAuthProviders();
        $userId = DB::table('users')->insertGetId(['name' => 'Logged user', 'active' => true]);
        DB::table('user_identities')->insert([
            'user_id' => $userId,
            'provider' => 'workforce',
            'identity_hash' => OidcIdentityHasher::hash('https://issuer.example.test', 'subject-123'),
            'linked_at' => now(),
        ]);
        $panel = Panel::make()->id('admin')->authGuard('sso-panel');

        Log::spy();

        $user = (new DatabaseUserResolver)->resolve('workforce', [
            'iss' => 'https://issuer.example.test',
            'sub' => 'subject-123',
        ], $panel, ConfigRoleMapper::DEFAULT_ROLE);

        $this->assertNotNull($user);
        Log::shouldHaveReceived('info')
            ->once()
            ->withArgs(static function (string $message, array $context) use ($userId): bool {
                return $message === 'SSO user resolved from the identity link.'
                    && $context['provider'] === 'workforce'
                    && $context['user_id'] === $userId
                    && preg_match('/^[a-f0-9]{64}$/', $context['identity_hash']) === 1
                    && ! in_array('subject-123', $context, true)
                    && ! in_array('https://issuer.example.test', $context, true);
            });
    }

    public function test_resolver_logs_the_reason_when_the_identity_is_not_linked(): void
    {
        $this->createMigratedSchema();
        $this->configureAuthProviders();
        config([
            'sso.provisioning.link_by_email' => false,
            'sso.provisioning.create_users' => false,
        ]);
        $panel = Panel::make()->id('admin')->authGuard('sso-panel');

        Log::spy();

        $this->assertNull((new DatabaseUserResolver)->resolve('workforce', [
            'iss' => 'https://issuer.example.test',
            'sub' => 'unknown-subject',
        ], $panel, ConfigRoleMapper::DEFAULT_ROLE));

        Log::shouldHaveReceived('warning')
            ->once()
            ->with('SSO user resolution failed.', \Mockery::on(static fn (array $context): bool => $context['reason'] === 'identity_not_linked'
                && $context['component'] === 'database_user_resolver'
                && $context['provider'] === 'workforce'));
    }

    public function test_callback_logs_in_a_prelinked_active_user_using_the_database_resolver(): void
    {
        [$response, $panel] = $this->completeDatabaseCallback(true);

        $response->assertRedirect($panel->getUrl());
        $this->assertAuthenticatedAs(
            DatabaseResolverPanelUser::query()->first(),
            'sso-panel',
        );
    }

    public function test_callback_denies_a_prelinked_inactive_user_using_the_database_resolver(): void
    {
        [$response, $panel] = $this->completeDatabaseCallback(false);

        $response->assertRedirect($panel->getLoginUrl());
        $response->assertSessionHas('sso_error');
        $this->assertGuest('sso-panel');
    }

    private function completeDatabaseCallback(bool $active): array
    {
        $this->createMigratedSchema();
        $this->configureAuthProviders();
        config([
            'sso.providers.workforce' => [
                'name' => 'Workforce',
                'issuer' => 'https://issuer.example.test',
                'client_id' => 'test-client',
                'client_secret' => 'test-secret',
            ],
            'sso.default_role' => ConfigRoleMapper::DEFAULT_ROLE,
        ]);
        $userId = DB::table('users')->insertGetId([
            'name' => 'Callback user',
            'active' => $active,
        ]);
        DB::table('user_identities')->insert([
            'user_id' => $userId,
            'provider' => 'workforce',
            'identity_hash' => OidcIdentityHasher::hash('https://issuer.example.test', 'callback-subject'),
            'linked_at' => now(),
        ]);

        $panel = Panel::make()
            ->id('admin')
            ->path('admin')
            ->authGuard('sso-panel')
            ->login()
            ->plugin(SsoPlugin::make());
        app(PanelRegistry::class)->register($panel);
        Route::get('/admin/login', static fn () => 'login')->name('filament.admin.auth.login');

        $claims = ['iss' => 'https://issuer.example.test', 'sub' => 'callback-subject'];
        $oidc = \Mockery::mock(OidcClient::class);
        $oidc->shouldReceive('isConfigured')->once()->with('workforce')->andReturn(true);
        $oidc->shouldReceive('authenticate')->once()->with(
            'workforce',
            'authorization-code',
            \Mockery::type('string'),
            'verifier',
            'nonce',
        )->andReturn($claims);
        $oidc->shouldReceive('claimList')->once()->with('workforce', $claims, 'groups_claim', 'groups')->andReturn([]);

        app()->instance(OidcClient::class, $oidc);
        app()->instance(UserResolver::class, new DatabaseUserResolver);

        $response = $this->withSession(['sso.oidc' => [hash('sha256', 'expected-state') => [
            'provider' => 'workforce',
            'state' => 'expected-state',
            'nonce' => 'nonce',
            'code_verifier' => 'verifier',
            'expires_at' => now()->addMinutes(5)->timestamp,
            'created_at' => now()->timestamp,
            'panel_id' => 'admin',
        ]]])->get('/auth/sso/workforce/callback?state=expected-state&code=authorization-code');

        return [$response, $panel];
    }

    private function createMigratedSchema(): void
    {
        $this->createUsersTable();
        $this->runPackageMigrations();
    }

    private function createUsersTable(): void
    {
        DB::statement('PRAGMA foreign_keys = ON');

        Schema::create('users', function (Blueprint $table): void {
            $table->id();
            $table->string('name');
            $table->string('email')->nullable()->unique();
            $table->timestamp('email_verified_at')->nullable();
            $table->boolean('active')->default(true);
        });
    }

    private function runPackageMigrations(): array
    {
        $identitiesMigration = require __DIR__.'/../../database/migrations/2026_12_04_100000_create_user_identities_table.php';
        $linkRequestsMigration = require __DIR__.'/../../database/migrations/2026_12_04_110000_create_sso_link_requests_table.php';

        $identitiesMigration->up();
        $linkRequestsMigration->up();

        return [$identitiesMigration, $linkRequestsMigration];
    }

    private function insertLinkRequest(int $userId, string $identityHash, string $tokenHash): void
    {
        DB::table('sso_link_requests')->insert([
            'user_id' => $userId,
            'provider' => 'workforce',
            'identity_hash' => $identityHash,
            'token_hash' => $tokenHash,
            'expires_at' => now()->addHour(),
            'consumed_at' => null,
            'send_attempts' => 0,
            'last_sent_at' => null,
            'created_at' => now(),
            'updated_at' => now(),
        ]);
    }

    private function configureAuthProviders(string $panelModel = DatabaseResolverPanelUser::class): void
    {
        config([
            'auth.defaults.guard' => 'web',
            'auth.guards.web' => ['driver' => 'session', 'provider' => 'default-users'],
            'auth.guards.sso-panel' => ['driver' => 'session', 'provider' => 'panel-users'],
            'auth.providers.default-users' => [
                'driver' => 'eloquent',
                'model' => DatabaseResolverDefaultUser::class,
            ],
            'auth.providers.panel-users' => [
                'driver' => 'eloquent',
                'model' => $panelModel,
            ],
        ]);

        app('auth')->forgetGuards();
    }
}

class DatabaseResolverPanelUser extends AuthenticatableUser implements FilamentUser
{
    protected $table = 'users';

    protected $guarded = [];

    public $timestamps = false;

    public function canAccessPanel(Panel $panel): bool
    {
        return (bool) $this->active;
    }
}

class DatabaseResolverDefaultUser extends AuthenticatableUser
{
    protected $table = 'users';

    protected $guarded = [];

    public $timestamps = false;
}

class DatabaseResolverOtherTableUser extends DatabaseResolverPanelUser
{
    protected $table = 'other_users';
}

class DatabaseResolverOtherConnectionUser extends DatabaseResolverPanelUser
{
    protected $connection = 'sso-other';
}