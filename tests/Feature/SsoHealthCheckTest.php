<?php

namespace Tests\Feature;

use Filament\FilamentServiceProvider;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Livewire\LivewireServiceProvider;
use Tests\TestCase;

class SsoHealthCheckTest extends TestCase
{
    protected function getPackageProviders($app): array
    {
        return [
            ...parent::getPackageProviders($app),
            LivewireServiceProvider::class,
            FilamentServiceProvider::class,
        ];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('sso.health_check.enabled', true);
    }

    public function test_it_logs_configuration_errors_after_a_request_without_blocking_it(): void
    {
        Route::get('/health-check-probe', static fn (): string => 'ok');

        Log::spy();

        $this->get('/health-check-probe')->assertOk();

        Log::shouldHaveReceived('warning')
            ->withArgs(static function (string $message, array $context): bool {
                $codes = array_column($context['errors'] ?? [], 'code');

                return $message === 'SSO startup health check found configuration errors.'
                    && $context['component'] === 'startup_health_check'
                    && in_array('resolver.not_bound', $codes, true);
            });
    }

    public function test_it_does_not_log_when_there_are_no_errors(): void
    {
        config(['sso.providers.empty' => ['issuer' => 'https://id.example.test', 'client_id' => 'id', 'client_secret' => 'secret']]);
        $this->bindCompatibleResolver();

        Route::get('/health-check-clean', static fn (): string => 'ok');

        Log::spy();

        $this->get('/health-check-clean')->assertOk();

        Log::shouldNotHaveReceived('warning', ['SSO startup health check found configuration errors.']);
    }

    private function bindCompatibleResolver(): void
    {
        app()->instance(\Ssulima\FilamentSso\Contracts\UserResolver::class, new class implements \Ssulima\FilamentSso\Contracts\UserResolver
        {
            public function resolve(string $provider, array $claims, \Filament\Panel $panel, string $role): (\Illuminate\Contracts\Auth\Authenticatable&\Filament\Models\Contracts\FilamentUser)|null
            {
                return null;
            }
        });
    }
}
