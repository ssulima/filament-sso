<?php

namespace Tests\Feature;

use Filament\FilamentServiceProvider;
use Filament\Models\Contracts\FilamentUser;
use Filament\Panel;
use Filament\PanelRegistry;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Foundation\Auth\User as AuthenticatableUser;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Livewire\LivewireServiceProvider;
use Ssulima\FilamentSso\Contracts\UserResolver;
use Ssulima\FilamentSso\Filament\SsoPlugin;
use Ssulima\FilamentSso\Services\ConfigRoleMapper;
use Ssulima\FilamentSso\Services\OidcClient;
use Tests\TestCase;

class SsoRoutesTest extends TestCase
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

        config(['sso.providers.workforce' => [
            'name' => 'Workforce',
            'issuer' => 'https://id.example.test',
            'client_id' => 'test-client',
            'client_secret' => 'test-secret',
        ]]);
    }

    public function test_login_route_redirects_to_the_provider_and_stores_a_one_time_transaction(): void
    {
        app(PanelRegistry::class)->register(
            Panel::make()
                ->id('admin')
                ->path('admin')
                ->login()
                ->plugin(SsoPlugin::make()),
        );

        Http::fake([
            'https://id.example.test/.well-known/openid-configuration' => Http::response([
                'issuer' => 'https://id.example.test',
                'authorization_endpoint' => 'https://id.example.test/authorize',
                'token_endpoint' => 'https://id.example.test/token',
                'jwks_uri' => 'https://id.example.test/keys',
            ]),
        ]);

        $response = $this->get('/auth/sso/workforce?panel_id=admin');
        $transactions = session('sso.oidc');
        $transaction = array_values($transactions)[0];

        $this->assertSame(302, $response->status());
        $this->assertStringStartsWith('https://id.example.test/authorize?', $response->getTargetUrl());
        $this->assertSame(hash('sha256', $transaction['state']), array_key_first($transactions));
        $this->assertSame('workforce', $transaction['provider']);
        $this->assertSame('admin', $transaction['panel_id']);
        $this->assertArrayHasKey('state', $transaction);
        $this->assertArrayHasKey('nonce', $transaction);
        $this->assertArrayHasKey('code_verifier', $transaction);
        $this->assertArrayHasKey('expires_at', $transaction);
        $this->assertArrayHasKey('created_at', $transaction);
    }

    public function test_redirect_rejects_a_provider_that_the_panel_does_not_allow(): void
    {
        app(PanelRegistry::class)->register(
            Panel::make()->id('admin')->path('admin')->login()->plugin(SsoPlugin::make()->providers(['other'])),
        );
        Route::get('/admin/login', static fn () => 'login')->name('filament.admin.auth.login');

        $this->get('/auth/sso/workforce?panel_id=admin')
            ->assertRedirect(route('filament.admin.auth.login'))
            ->assertSessionHas('sso_error');
    }

    public function test_redirect_rejects_an_unknown_or_external_panel_id(): void
    {
        app(PanelRegistry::class)->register(
            Panel::make()->id('admin')->path('admin')->login()->plugin(SsoPlugin::make()),
        );

        $this->get('/auth/sso/workforce?panel_id='.urlencode('https://evil.example.test'))
            ->assertRedirect('/')
            ->assertSessionHas('sso_error');

        $this->get('/auth/sso/workforce?panel_id[]=admin')
            ->assertRedirect('/')
            ->assertSessionHas('sso_error');
    }

    public function test_callback_rejects_a_state_mismatch_without_consuming_the_transaction(): void
    {
        $state = 'expected-state';
        $stateKey = hash('sha256', $state);
        $transaction = [
            'provider' => 'workforce',
            'state' => $state,
            'nonce' => 'nonce',
            'code_verifier' => 'verifier',
            'expires_at' => now()->addMinutes(5)->timestamp,
            'created_at' => now()->timestamp,
            'panel_id' => 'admin',
        ];
        $this->withSession(['sso.oidc' => [$stateKey => $transaction]]);

        $response = $this->get('/auth/sso/workforce/callback?state=wrong-state&code=authorization-code');

        $response->assertRedirect('/');
        $this->assertSame(
            'Sign-in with Workforce failed. Please try again.',
            \Ssulima\FilamentSso\Services\SsoTranslator::fromDeferred(session('sso_error')),
        );
        $this->assertSame([$stateKey => $transaction], session('sso.oidc'));
    }

    public function test_parallel_logins_keep_independent_transactions_and_callbacks_consume_only_the_match(): void
    {
        config(['sso.pending_transaction_limit' => 2]);
        $panel = Panel::make()
            ->id('admin')
            ->path('admin')
            ->login()
            ->plugin(SsoPlugin::make());
        app(PanelRegistry::class)->register($panel);
        Route::get('/admin/login', static fn () => 'login')->name('filament.admin.auth.login');
        Http::fake([
            'https://id.example.test/.well-known/openid-configuration' => Http::response([
                'issuer' => 'https://id.example.test',
                'authorization_endpoint' => 'https://id.example.test/authorize',
                'token_endpoint' => 'https://id.example.test/token',
                'jwks_uri' => 'https://id.example.test/keys',
            ]),
        ]);

        $this->get('/auth/sso/workforce?panel_id=admin')->assertRedirect();
        $this->get('/auth/sso/workforce?panel_id=admin')->assertRedirect();
        $this->get('/auth/sso/workforce?panel_id=admin')->assertRedirect();
        $transactions = session('sso.oidc');
        $this->assertCount(2, $transactions);
        $states = array_map(static fn (array $transaction): string => $transaction['state'], array_values($transactions));

        $this->get('/auth/sso/workforce/callback?state=unrelated-state')->assertRedirect('/');
        $this->assertCount(2, session('sso.oidc'));

        $this->get('/auth/sso/workforce/callback?state='.$states[0])->assertRedirect();
        $remaining = session('sso.oidc');
        $this->assertCount(1, $remaining);
        $this->assertArrayHasKey(hash('sha256', $states[1]), $remaining);
    }

    public function test_sso_routes_have_independent_configurable_rate_limits(): void
    {
        config([
            'sso.rate_limits.redirect_per_minute' => 1,
            'sso.rate_limits.callback_per_minute' => 1,
        ]);
        app(PanelRegistry::class)->register(
            Panel::make()
                ->id('admin')
                ->path('admin')
                ->login()
                ->plugin(SsoPlugin::make()),
        );
        Http::fake([
            'https://id.example.test/.well-known/openid-configuration' => Http::response([
                'issuer' => 'https://id.example.test',
                'authorization_endpoint' => 'https://id.example.test/authorize',
                'token_endpoint' => 'https://id.example.test/token',
                'jwks_uri' => 'https://id.example.test/keys',
            ]),
        ]);

        $this->get('/auth/sso/workforce?panel_id=admin')->assertRedirect();
        $this->get('/auth/sso/workforce?panel_id=admin')->assertTooManyRequests();
        $this->get('/auth/sso/workforce/callback?state=unknown')->assertRedirect('/');
        $this->get('/auth/sso/workforce/callback?state=unknown')->assertTooManyRequests();
    }

    public function test_callback_without_a_transaction_is_rejected(): void
    {
        $response = $this->get('/auth/sso/workforce/callback?state=state&code=authorization-code');

        $response->assertRedirect('/');
        $response->assertSessionMissing('sso.oidc');
        $response->assertSessionHas('sso_error');
    }

    public function test_callback_resolves_an_active_user_with_the_roleless_default(): void
    {
        [$response, $resolver, $panel] = $this->completeRolelessCallback(true);

        $response->assertRedirect($panel->getUrl());
        $response->assertSessionMissing('sso.oidc');
        $this->assertAuthenticated();
        $this->assertSame(ConfigRoleMapper::DEFAULT_ROLE, $resolver->resolvedRole);
    }

    public function test_callback_rejects_an_inactive_user_even_with_the_roleless_default(): void
    {
        [$response, $resolver, $panel] = $this->completeRolelessCallback(false);

        $response->assertRedirect($panel->getLoginUrl());
        $response->assertSessionHas('sso_error');
        $this->assertSame(ConfigRoleMapper::DEFAULT_ROLE, $resolver->resolvedRole);
    }

    private function completeRolelessCallback(bool $active): array
    {
        $panel = Panel::make()
            ->id('admin')
            ->path('admin')
            ->login()
            ->plugin(SsoPlugin::make());

        app(PanelRegistry::class)->register($panel);
        Route::get('/admin/login', static fn () => 'login')->name('filament.admin.auth.login');

        config([
            'sso.default_role' => ConfigRoleMapper::DEFAULT_ROLE,
        ]);

        $user = new class extends AuthenticatableUser implements FilamentUser
        {
            public bool $active = true;

            public function canAccessPanel(Panel $panel): bool
            {
                return $this->active;
            }
        };
        $user->active = $active;
        $user->setAttribute('id', 1);

        $resolver = new class($user) implements UserResolver
        {
            public ?string $resolvedRole = null;

            public function __construct(private Authenticatable&FilamentUser $user) {}

            public function resolve(string $provider, array $claims, Panel $panel, string $role): (Authenticatable&FilamentUser)|null
            {
                $this->resolvedRole = $role;

                return $this->user;
            }
        };

        $claims = ['iss' => 'https://id.example.test', 'sub' => 'existing-account'];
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
        app()->instance(UserResolver::class, $resolver);

        $state = 'expected-state';
        $response = $this->withSession(['sso.oidc' => [hash('sha256', $state) => [
            'provider' => 'workforce',
            'state' => $state,
            'nonce' => 'nonce',
            'code_verifier' => 'verifier',
            'expires_at' => now()->addMinutes(5)->timestamp,
            'created_at' => now()->timestamp,
            'panel_id' => 'admin',
        ]]])->get('/auth/sso/workforce/callback?state=expected-state&code=authorization-code');

        return [$response, $resolver, $panel];
    }
}