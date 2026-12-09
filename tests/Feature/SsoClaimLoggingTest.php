<?php

namespace Tests\Feature;

use Filament\FilamentServiceProvider;
use Filament\Panel;
use Filament\PanelRegistry;
use Illuminate\Support\Facades\Log;
use Livewire\LivewireServiceProvider;
use Ssulima\FilamentSso\Filament\SsoPlugin;
use Ssulima\FilamentSso\Services\OidcClient;
use Tests\TestCase;

class SsoClaimLoggingTest extends TestCase
{
    protected function getPackageProviders($app): array
    {
        return [
            ...parent::getPackageProviders($app),
            LivewireServiceProvider::class,
            FilamentServiceProvider::class,
        ];
    }

    public function test_the_callback_logs_redacted_id_token_claims(): void
    {
        app(PanelRegistry::class)->register(
            Panel::make()->id('dashboard')->path('dashboard')->login()->plugin(SsoPlugin::make()),
        );

        $claims = [
            'iss' => 'https://idp.test',
            'sub' => 'subject-123',
            'email' => 'User@Example.COM',
            'email_verified' => 'true',
            'name' => 'Jane Doe',
            'nonce' => 'secret-nonce',
            'groups' => ['admins', 'viewers'],
        ];

        $oidc = \Mockery::mock(OidcClient::class);
        $oidc->shouldReceive('isConfigured')->once()->with('unicorn')->andReturn(true);
        $oidc->shouldReceive('authenticate')->once()->andReturn($claims);
        $oidc->shouldReceive('claimList')->once()->andReturn([]);
        app()->instance(OidcClient::class, $oidc);

        Log::spy();

        $this->withSession(['sso.oidc' => [hash('sha256', 'expected-state') => [
            'provider' => 'unicorn',
            'state' => 'expected-state',
            'nonce' => 'nonce',
            'code_verifier' => 'verifier',
            'expires_at' => now()->addMinutes(5)->timestamp,
            'created_at' => now()->timestamp,
            'panel_id' => 'dashboard',
        ]]])->get('/auth/sso/unicorn/callback?state=expected-state&code=authorization-code');

        Log::shouldHaveReceived('debug')->withArgs(
            static function (string $message, array $context): bool {
                if ($message !== 'SSO ID token claims received (sensitive claims redacted).') {
                    return false;
                }

                $serialized = strtolower((string) json_encode($context['claims']));

                return ($context['claims']['iss'] ?? null) === 'https://idp.test'
                    && ($context['claims']['email_verified'] ?? null) === 'true'
                    && ($context['claims']['email'] ?? null) === ['redacted' => true, 'type' => 'string', 'domain' => 'example.com']
                    && ($context['claims']['sub'] ?? null) === ['redacted' => true, 'type' => 'string']
                    && ($context['claims']['groups'] ?? null) === ['redacted' => true, 'type' => 'list', 'count' => 2]
                    && ! str_contains($serialized, 'jane doe')
                    && ! str_contains($serialized, 'secret-nonce')
                    && ! str_contains($serialized, 'subject-123')
                    && ! str_contains($serialized, 'user@example.com');
            },
        );
    }
}
