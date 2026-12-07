<?php

namespace Tests\Feature;

use Filament\Auth\MultiFactor\App\AppAuthentication;
use Filament\Auth\MultiFactor\App\Contracts\HasAppAuthentication;
use Filament\Auth\MultiFactor\Email\EmailAuthentication;
use Filament\Auth\MultiFactor\Email\Contracts\HasEmailAuthentication;
use Filament\Auth\MultiFactor\Email\Notifications\VerifyEmailAuthentication;
use Filament\Facades\Filament;
use Filament\FilamentServiceProvider;
use Filament\Models\Contracts\FilamentUser;
use Filament\Panel;
use Filament\PanelRegistry;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Auth\User as AuthenticatableUser;
use Illuminate\Notifications\Notifiable;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Livewire\Livewire;
use Livewire\LivewireServiceProvider;
use Monolog\Handler\NullHandler;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use Ssulima\FilamentSso\Contracts\UserResolver;
use Ssulima\FilamentSso\Filament\SsoMfaChallenge;
use Ssulima\FilamentSso\Filament\SsoPlugin;
use Ssulima\FilamentSso\Services\ConfigRoleMapper;
use Ssulima\FilamentSso\Services\OidcClient;
use Tests\TestCase;

class SsoMfaChallengeTest extends TestCase
{
    private Panel $panel;

    private AppAuthentication $appAuthentication;

    private SsoMfaTestUser $user;

    protected function getPackageProviders($app): array
    {
        return [
            ...parent::getPackageProviders($app),
            LivewireServiceProvider::class,
            \BladeUI\Icons\BladeIconsServiceProvider::class,
            \BladeUI\Heroicons\BladeHeroiconsServiceProvider::class,
            \Filament\Support\SupportServiceProvider::class,
            \Filament\Actions\ActionsServiceProvider::class,
            \Filament\Forms\FormsServiceProvider::class,
            \Filament\Schemas\SchemasServiceProvider::class,
            \Filament\Notifications\NotificationsServiceProvider::class,
            FilamentServiceProvider::class,
        ];
    }

    protected function setUp(): void
    {
        parent::setUp();

        config([
            'cache.default' => 'array',
            'logging.default' => 'sso-test',
            'logging.channels.sso-test' => ['driver' => 'monolog', 'handler' => NullHandler::class],
            'auth.guards.sso-panel' => ['driver' => 'session', 'provider' => 'sso-mfa-users'],
            'auth.providers.sso-mfa-users' => ['driver' => 'eloquent', 'model' => SsoMfaTestUser::class],
            'sso.default_role' => ConfigRoleMapper::DEFAULT_ROLE,
            'sso.providers.workforce' => ['name' => 'Workforce'],
        ]);
        app('auth')->forgetGuards();

        Schema::create('sso_mfa_test_users', function (Blueprint $table): void {
            $table->id();
            $table->string('name');
            $table->string('password');
            $table->boolean('active');
            $table->string('app_secret')->nullable();
            $table->string('email');
            $table->boolean('email_enabled');
        });

        $this->appAuthentication = AppAuthentication::make()->codeWindow(0);
        $this->user = SsoMfaTestUser::query()->create([
            'name' => 'MFA user',
            'password' => 'password-hash',
            'active' => true,
            'app_secret' => $this->appAuthentication->generateSecret(),
            'email' => 'mfa@example.test',
            'email_enabled' => false,
        ]);
        $this->panel = Panel::make()
            ->id('admin')
            ->path('admin')
            ->authGuard('sso-panel')
            ->login()
            ->multiFactorAuthentication([$this->appAuthentication])
            ->plugin(SsoPlugin::make());
        app(PanelRegistry::class)->register($this->panel);
        Filament::setCurrentPanel($this->panel);
        Livewire::setUpdateRoute(fn ($handle) => Route::post('/livewire/update', $handle)->middleware('web'));
        Route::get('/admin/login', static fn () => 'login')->name('filament.admin.auth.login');
        Route::get('/admin/sso/mfa', static fn () => 'challenge')->name('filament.admin.sso.mfa');
    }

    #[DataProvider('bypassValuesRequiringMfa')]
    public function test_callback_requires_mfa_unless_bypass_is_strictly_true(mixed $bypass): void
    {
        if ($bypass !== null) {
            config(['sso.providers.workforce.bypass_mfa' => $bypass]);
        }

        $this->completeCallback()->assertRedirect($this->panel->route('sso.mfa'))
            ->assertSessionHas('sso.mfa')
            ->assertSessionMissing('sso.oidc');
        $this->assertGuest('sso-panel');
        $this->assertSame($this->user->getKey(), session('sso.mfa.identifier'));
    }

    public static function bypassValuesRequiringMfa(): array
    {
        return [
            'default' => [null],
            'false' => [false],
            'string true' => ['true'],
        ];
    }

    #[RunInSeparateProcess]
    public function test_plugin_registers_the_real_challenge_route(): void
    {
        Route::middleware(['web', 'panel:admin'])->prefix('admin')->name('filament.admin.')->group(function (): void {
            foreach ($this->panel->getRoutes() as $routes) {
                $routes($this->panel);
            }
        });

        Route::getRoutes()->refreshNameLookups();
        $route = Route::getRoutes()->getByName('filament.admin.sso.mfa');
        $this->assertSame(SsoMfaChallenge::class, $route->getActionName());
        $this->assertSame('admin/sso/mfa', $route->uri());

        $this->completeCallback();
        $this->get($this->panel->route('sso.mfa'))->assertOk()->assertSeeLivewire(SsoMfaChallenge::class);
        $this->assertGuest('sso-panel');
    }

    #[RunInSeparateProcess]
    public function test_real_http_livewire_request_completes_the_challenge(): void
    {
        Route::middleware(['web', 'panel:admin'])->prefix('admin')->name('filament.admin.')->group(function (): void {
            foreach ($this->panel->getRoutes() as $routes) {
                $routes($this->panel);
            }
        });
        Route::getRoutes()->refreshNameLookups();

        $this->completeCallback();
        $response = $this->get($this->panel->route('sso.mfa'))->assertOk();
        $this->assertSame(1, preg_match('/wire:snapshot="([^"]+)"/', $response->getContent(), $matches));
        $snapshot = html_entity_decode($matches[1], ENT_QUOTES | ENT_HTML5);
        Filament::setCurrentPanel(null);

        $this->postJson('/livewire/update', [
            'components' => [[
                'snapshot' => $snapshot,
                'updates' => ['data.multiFactor.app.code' => $this->appAuthentication->getCurrentCode($this->user)],
                'calls' => [['path' => '', 'method' => 'authenticate', 'params' => []]],
            ]],
        ], ['X-Livewire' => 'true'])->assertOk()
            ->assertJsonPath('components.0.effects.redirect', $this->panel->getUrl());

        $this->assertAuthenticatedAs($this->user, 'sso-panel');
        $this->assertNull(session('sso.mfa'));
    }

    public function test_true_bypass_authenticates_without_a_challenge(): void
    {
        config(['sso.providers.workforce.bypass_mfa' => true]);

        $this->completeCallback()->assertRedirect($this->panel->getUrl())->assertSessionMissing('sso.mfa');
        $this->assertAuthenticatedAs($this->user, 'sso-panel');
    }

    public function test_user_without_mfa_authenticates_without_a_challenge(): void
    {
        $this->user->update(['app_secret' => null]);

        $this->completeCallback()->assertRedirect($this->panel->getUrl())->assertSessionMissing('sso.mfa');
        $this->assertAuthenticatedAs($this->user, 'sso-panel');
    }

    #[RunInSeparateProcess]
    public function test_email_code_is_issued_for_the_regenerated_session_and_can_complete_mfa(): void
    {
        Notification::fake();
        $emailAuthentication = EmailAuthentication::make()->generateCodeUsing(static fn (): string => '123456');
        $this->panel->multiFactorAuthentication([$emailAuthentication, $this->appAuthentication]);
        $this->user->update(['email_enabled' => true]);
        $session = session();
        $sessionHandler = $session->getHandler();
        $sessionId = session()->getId();
        $session->put('pre_mfa_session_marker', 'must be destroyed');
        $session->save();
        $this->assertNotSame('', $sessionHandler->read($sessionId));

        $this->completeCallback()->assertRedirect($this->panel->route('sso.mfa'));

        $this->assertNotSame($sessionId, session()->getId());
        $this->assertSame('', $sessionHandler->read($sessionId));
        Notification::assertSentTo($this->user, VerifyEmailAuthentication::class, static fn (VerifyEmailAuthentication $notification): bool => $notification->code === '123456');

        Livewire::test(SsoMfaChallenge::class)
            ->set('data.multiFactor.email_code.code', '123456')
            ->call('authenticate')
            ->assertHasNoErrors()
            ->assertRedirect($this->panel->getUrl());

        $this->assertAuthenticatedAs($this->user, 'sso-panel');
        $this->assertNull(session('sso.mfa'));
    }

    #[RunInSeparateProcess]
    public function test_valid_code_authenticates_and_consumes_the_challenge(): void
    {
        $this->completeCallback()->assertRedirect($this->panel->route('sso.mfa'));
        $this->assertGuest('sso-panel');

        Livewire::test(SsoMfaChallenge::class)
            ->set('data.multiFactor.app.code', $this->appAuthentication->getCurrentCode($this->user))
            ->call('authenticate')
            ->assertHasNoErrors()
            ->assertRedirect($this->panel->getUrl());

        $this->assertAuthenticatedAs($this->user, 'sso-panel');
        $this->assertNull(session('sso.mfa'));
    }

    #[RunInSeparateProcess]
    public function test_invalid_code_does_not_authenticate_or_consume_the_challenge(): void
    {
        $this->completeCallback();

        Livewire::test(SsoMfaChallenge::class)
            ->set('data.multiFactor.app.code', $this->invalidCode())
            ->call('authenticate')
            ->assertHasErrors(['data.multiFactor.app.code']);

        $this->assertGuest('sso-panel');
        $this->assertNotNull(session('sso.mfa'));
    }

    #[RunInSeparateProcess]
    public function test_missing_challenge_redirects_to_login(): void
    {
        Livewire::test(SsoMfaChallenge::class)->assertRedirect($this->panel->getLoginUrl());
        $this->assertGuest('sso-panel');
        $this->assertNull(session('sso.mfa'));
    }

    #[RunInSeparateProcess]
    public function test_expired_challenge_redirects_to_login_and_is_forgotten(): void
    {
        $this->completeCallback();
        session()->put('sso.mfa.expires_at', now()->timestamp);

        Livewire::test(SsoMfaChallenge::class)->assertRedirect($this->panel->getLoginUrl());
        $this->assertGuest('sso-panel');
        $this->assertNull(session('sso.mfa'));
    }

    #[RunInSeparateProcess]
    public function test_access_revoked_after_mount_prevents_authentication(): void
    {
        $this->completeCallback();
        $challenge = Livewire::test(SsoMfaChallenge::class)
            ->set('data.multiFactor.app.code', $this->appAuthentication->getCurrentCode($this->user));
        $this->user->update(['active' => false]);

        $challenge->call('authenticate')
            ->assertRedirect($this->panel->getLoginUrl());

        $this->assertGuest('sso-panel');
        $this->assertNull(session('sso.mfa'));
    }

    #[RunInSeparateProcess]
    public function test_password_change_invalidates_the_challenge(): void
    {
        $this->completeCallback();
        $challenge = Livewire::test(SsoMfaChallenge::class)
            ->set('data.multiFactor.app.code', $this->appAuthentication->getCurrentCode($this->user));
        $this->user->update(['password' => 'new-password-hash']);

        $challenge->call('authenticate')->assertRedirect($this->panel->getLoginUrl());
        $this->assertGuest('sso-panel');
        $this->assertNull(session('sso.mfa'));
    }

    #[RunInSeparateProcess]
    public function test_stale_component_cannot_use_a_new_challenge(): void
    {
        $this->completeCallback();
        $challenge = Livewire::test(SsoMfaChallenge::class)
            ->set('data.multiFactor.app.code', $this->appAuthentication->getCurrentCode($this->user));
        session()->put('sso.mfa.challenge_id', str_repeat('x', 64));

        $challenge->call('authenticate')->assertRedirect($this->panel->getLoginUrl());
        $this->assertGuest('sso-panel');
        $this->assertSame(str_repeat('x', 64), session('sso.mfa.challenge_id'));
    }

    #[RunInSeparateProcess]
    public function test_attempt_limit_rejects_even_a_valid_code_and_forgets_the_challenge(): void
    {
        $this->completeCallback();
        $challenge = Livewire::test(SsoMfaChallenge::class);

        for ($attempt = 0; $attempt < 4; $attempt++) {
            $challenge->set('data.multiFactor.app.code', $this->invalidCode())
                ->call('authenticate')
                ->assertHasErrors(['data.multiFactor.app.code']);
        }

        $challenge->set('data.multiFactor.app.code', $this->appAuthentication->getCurrentCode($this->user))
            ->call('authenticate')
            ->assertHasErrors(['data.multiFactor']);

        $this->assertGuest('sso-panel');
        $this->assertNull(session('sso.mfa'));
    }

    private function invalidCode(): string
    {
        $valid = $this->appAuthentication->getCurrentCode($this->user);

        return $valid === '000000' ? '111111' : '000000';
    }

    private function completeCallback(): \Illuminate\Testing\TestResponse
    {
        $claims = ['iss' => 'https://issuer.example.test', 'sub' => 'subject'];
        $oidc = \Mockery::mock(OidcClient::class);
        $oidc->shouldReceive('isConfigured')->once()->with('workforce')->andReturn(true);
        $oidc->shouldReceive('authenticate')->once()->with('workforce', 'authorization-code', \Mockery::type('string'), 'verifier', 'nonce')->andReturn($claims);
        $oidc->shouldReceive('claimList')->once()->with('workforce', $claims, 'groups_claim', 'groups')->andReturn([]);
        app()->instance(OidcClient::class, $oidc);
        app()->instance(UserResolver::class, new class($this->user->getKey()) implements UserResolver
        {
            public function __construct(private int $id) {}

            public function resolve(string $provider, array $claims, Panel $panel, string $role): (Authenticatable&FilamentUser)|null
            {
                return SsoMfaTestUser::query()->find($this->id);
            }
        });

        $this->withSession(['sso.oidc' => [hash('sha256', 'expected-state') => [
            'provider' => 'workforce',
            'state' => 'expected-state',
            'nonce' => 'nonce',
            'code_verifier' => 'verifier',
            'expires_at' => now()->addMinutes(5)->timestamp,
            'created_at' => now()->timestamp,
            'panel_id' => 'admin',
        ]]]);

        return $this->withCookie(session()->getName(), session()->getId())
            ->get('/auth/sso/workforce/callback?state=expected-state&code=authorization-code');
    }
}

class SsoMfaTestUser extends AuthenticatableUser implements FilamentUser, HasAppAuthentication, HasEmailAuthentication
{
    use Notifiable;
    protected $table = 'sso_mfa_test_users';

    protected $guarded = [];

    public $timestamps = false;

    public function canAccessPanel(Panel $panel): bool
    {
        return (bool) $this->active;
    }

    public function getAppAuthenticationSecret(): ?string
    {
        return $this->app_secret;
    }

    public function saveAppAuthenticationSecret(?string $secret): void
    {
        $this->update(['app_secret' => $secret]);
    }

    public function getAppAuthenticationHolderName(): string
    {
        return $this->name;
    }

    public function hasEmailAuthentication(): bool
    {
        return (bool) $this->email_enabled;
    }

    public function toggleEmailAuthentication(bool $condition): void
    {
        $this->update(['email_enabled' => $condition]);
    }
}