<?php

namespace Tests\Feature;

use Filament\FilamentServiceProvider;
use Filament\Panel;
use Filament\PanelRegistry;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;
use Livewire\LivewireServiceProvider;
use Ssulima\FilamentSso\Contracts\UserResolver;
use Ssulima\FilamentSso\Filament\SsoPlugin;
use Ssulima\FilamentSso\Services\DatabaseUserResolver;
use Ssulima\FilamentSso\Services\OidcClient;
use Ssulima\FilamentSso\Services\SsoConfigurationInspector;
use Tests\TestCase;

class SsoConfigurationInspectorTest extends TestCase
{
    protected function getPackageProviders($app): array
    {
        return [
            ...parent::getPackageProviders($app),
            LivewireServiceProvider::class,
            FilamentServiceProvider::class,
        ];
    }

    public function test_it_reports_missing_role_assignment_columns(): void
    {
        $this->bindDatabaseResolver();
        $this->createUsersTable();
        $this->createIdentityTable();
        $this->registerPanel();
        config([
            'sso.providers.workforce' => $this->validProvider(),
            'sso.role_assignment.enabled' => true,
            'sso.role_assignment.drivers' => ['column'],
            'sso.role_assignment.column.name' => 'role',
        ]);

        $diagnostics = $this->inspect();

        $this->assertContains('role_assignment.column_missing', $this->codes($diagnostics));
        $this->assertSame('error', $this->diagnostic($diagnostics, 'role_assignment.column_missing')['level']);
    }

    public function test_it_reports_missing_role_assignment_tables(): void
    {
        $this->bindDatabaseResolver();
        $this->createUsersTable();
        $this->createIdentityTable();
        $this->registerPanel();
        config([
            'sso.providers.workforce' => $this->validProvider(),
            'sso.role_assignment.enabled' => true,
            'sso.role_assignment.drivers' => ['pivot'],
        ]);

        $this->assertContains('role_assignment.table_missing', $this->codes($this->inspect()));
    }

    public function test_it_reports_a_missing_user_resolver(): void
    {
        $codes = $this->codes($this->inspect());

        $this->assertContains('resolver.not_bound', $codes);
    }

    public function test_it_reports_a_missing_identity_table_for_the_database_resolver(): void
    {
        $this->bindDatabaseResolver();
        $this->createUsersTable();
        $this->registerPanel();

        $codes = $this->codes($this->inspect());

        $this->assertContains('database.identities_table_missing', $codes);
        $this->assertSame('error', $this->diagnostic($this->inspect(), 'database.identities_table_missing')['level']);
    }

    public function test_it_reports_missing_identity_columns(): void
    {
        $this->bindDatabaseResolver();
        $this->createUsersTable();
        $this->registerPanel();
        Schema::create('user_identities', function (Blueprint $table): void {
            $table->id();
            $table->unsignedBigInteger('user_id');
        });

        $this->assertContains('database.identities_columns_missing', $this->codes($this->inspect()));
    }

    public function test_it_passes_core_checks_when_the_database_resolver_is_fully_wired(): void
    {
        $this->bindDatabaseResolver();
        $this->createUsersTable();
        $this->createIdentityTable();
        $this->registerPanel();
        config(['sso.providers.workforce' => $this->validProvider()]);

        $diagnostics = $this->inspect();
        $codes = $this->codes($diagnostics);

        $this->assertContains('resolver.bound', $codes);
        $this->assertContains('database.identities_table_ready', $codes);
        $this->assertContains('database.users_table_ready', $codes);
        $this->assertSame([], app(SsoConfigurationInspector::class)->errors($diagnostics));
    }

    public function test_it_reports_invalid_provider_configuration(): void
    {
        $this->bindDatabaseResolver();
        $this->createUsersTable();
        $this->createIdentityTable();
        $this->registerPanel();
        config([
            'sso.providers.bad key' => $this->validProvider(),
            'sso.providers.workforce' => ['issuer' => 'http://insecure.test', 'client_id' => '', 'bypass_mfa' => 'true'],
        ]);

        $codes = $this->codes($this->inspect());

        $this->assertContains('provider.invalid_key', $codes);
        $this->assertContains('provider.invalid_issuer', $codes);
        $this->assertContains('provider.missing_client_id', $codes);
        $this->assertContains('provider.bypass_mfa_not_boolean', $codes);
    }

    public function test_an_invalid_provider_key_is_reported_without_further_checks(): void
    {
        $this->bindDatabaseResolver();
        $this->createUsersTable();
        $this->createIdentityTable();
        $this->registerPanel();
        config(['sso.providers.bad key' => ['issuer' => 'http://insecure.test']]);

        $codes = $this->codes($this->inspect());

        $this->assertContains('provider.invalid_key', $codes);
        $this->assertNotContains('provider.invalid_issuer', $codes);
    }

    public function test_it_reports_a_panel_that_does_not_register_the_plugin(): void
    {
        $this->bindDatabaseResolver();
        $this->createUsersTable();
        $this->createIdentityTable();
        app(PanelRegistry::class)->register(Panel::make()->id('admin')->path('admin'));

        $this->assertContains('panels.none_with_plugin', $this->codes($this->inspect()));
    }

    public function test_probe_validates_the_discovery_document(): void
    {
        $this->bindDatabaseResolver();
        $this->createUsersTable();
        $this->createIdentityTable();
        $this->registerPanel();
        config(['sso.providers.workforce' => $this->validProvider()]);
        Http::fake([
            'https://id.example.test/.well-known/openid-configuration' => Http::response([
                'issuer' => 'https://id.example.test',
                'authorization_endpoint' => 'https://id.example.test/authorize',
                'token_endpoint' => 'https://id.example.test/token',
                'jwks_uri' => 'https://id.example.test/keys',
            ]),
        ]);

        $this->assertContains('provider.discovery_ok', $this->codes($this->inspect(probe: true)));
    }

    public function test_probe_reports_discovery_failure_without_a_network(): void
    {
        $this->bindDatabaseResolver();
        $this->createUsersTable();
        $this->createIdentityTable();
        $this->registerPanel();
        config(['sso.providers.workforce' => $this->validProvider()]);
        Http::fake([
            'https://id.example.test/.well-known/openid-configuration' => Http::response('unavailable', 503),
        ]);

        $codes = $this->codes($this->inspect(probe: true));

        $this->assertContains('provider.discovery_failed', $codes);
        $this->assertNotContains('provider.discovery_ok', $codes);
    }

    public function test_probe_is_skipped_by_default(): void
    {
        $this->bindDatabaseResolver();
        $this->createUsersTable();
        $this->createIdentityTable();
        $this->registerPanel();
        config(['sso.providers.workforce' => $this->validProvider()]);
        Http::fake();

        $this->inspect();

        Http::assertNothingSent();
    }

    public function test_diagnose_command_fails_when_there_are_errors(): void
    {
        $this->artisan('sso:diagnose')
            ->expectsOutputToContain('No UserResolver is bound')
            ->assertFailed();
    }

    public function test_diagnose_command_succeeds_with_a_valid_setup(): void
    {
        $this->bindDatabaseResolver();
        $this->createUsersTable();
        $this->createIdentityTable();
        $this->registerPanel();
        config(['sso.providers.workforce' => $this->validProvider()]);

        $this->artisan('sso:diagnose')->assertSuccessful();
    }

    /**
     * @return list<array{level: string, code: string, subject: string, message: string}>
     */
    private function inspect(bool $probe = false): array
    {
        return app(SsoConfigurationInspector::class)->inspect($probe);
    }

    /**
     * @param  list<array{level: string, code: string}>  $diagnostics
     * @return list<string>
     */
    private function codes(array $diagnostics): array
    {
        return array_column($diagnostics, 'code');
    }

    /**
     * @param  list<array{level: string, code: string, subject: string, message: string}>  $diagnostics
     * @return array{level: string, code: string, subject: string, message: string}
     */
    private function diagnostic(array $diagnostics, string $code): array
    {
        foreach ($diagnostics as $diagnostic) {
            if ($diagnostic['code'] === $code) {
                return $diagnostic;
            }
        }

        $this->fail("Diagnostic {$code} not found.");
    }

    private function bindDatabaseResolver(): void
    {
        app()->instance(UserResolver::class, new DatabaseUserResolver);
    }

    private function registerPanel(): void
    {
        app(PanelRegistry::class)->register(
            Panel::make()
                ->id('admin')
                ->path('admin')
                ->authGuard('web')
                ->login()
                ->plugin(SsoPlugin::make()),
        );

        config([
            'auth.providers.users' => [
                'driver' => 'eloquent',
                'model' => InspectorUser::class,
            ],
        ]);

        app('auth')->forgetGuards();
    }

    /**
     * @return array<string, mixed>
     */
    private function validProvider(): array
    {
        return [
            'name' => 'Workforce',
            'issuer' => 'https://id.example.test',
            'client_id' => 'test-client',
            'client_secret' => 'test-secret',
        ];
    }

    private function createUsersTable(): void
    {
        Schema::create('users', function (Blueprint $table): void {
            $table->id();
            $table->string('name');
        });
    }

    private function createIdentityTable(): void
    {
        Schema::create('user_identities', function (Blueprint $table): void {
            $table->id();
            $table->unsignedBigInteger('user_id');
            $table->string('provider', 64);
            $table->char('identity_hash', 64);
            $table->timestamp('linked_at');
        });
    }
}

class InspectorUser extends \Illuminate\Foundation\Auth\User implements \Filament\Models\Contracts\FilamentUser
{
    protected $table = 'users';

    protected $guarded = [];

    public $timestamps = false;

    public function canAccessPanel(Panel $panel): bool
    {
        return true;
    }
}
