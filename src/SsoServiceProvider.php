<?php

namespace Ssulima\FilamentSso;

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Foundation\Http\Events\RequestHandled;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;
use Ssulima\FilamentSso\Console\Commands\SsoDiagnoseCommand;
use Ssulima\FilamentSso\Console\Commands\SsoIdentityCommand;
use Ssulima\FilamentSso\Console\Commands\SsoLinkCommand;
use Ssulima\FilamentSso\Console\Commands\SsoUnlinkCommand;
use Ssulima\FilamentSso\Contracts\RoleAssigner;
use Ssulima\FilamentSso\Contracts\RoleMapper;
use Ssulima\FilamentSso\Services\ConfigRoleAssigner;
use Ssulima\FilamentSso\Services\ConfigRoleMapper;
use Ssulima\FilamentSso\Services\SsoConfigurationInspector;
use Throwable;

class SsoServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/sso.php', 'sso');
        $this->app->bindIf(RoleMapper::class, ConfigRoleMapper::class);
        $this->app->bindIf(RoleAssigner::class, ConfigRoleAssigner::class);

        $this->registerStartupHealthCheck();
    }

    public function boot(): void
    {
        RateLimiter::for('sso.redirect', static fn (Request $request): Limit => Limit::perMinute(max(1, (int) config('sso.rate_limits.redirect_per_minute', 60)))
            ->by('sso-redirect|'.($request->ip() ?? 'unknown')));
        RateLimiter::for('sso.callback', static fn (Request $request): Limit => Limit::perMinute(max(1, (int) config('sso.rate_limits.callback_per_minute', 120)))
            ->by('sso-callback|'.($request->ip() ?? 'unknown')));

        $this->loadViewsFrom(__DIR__.'/../resources/views', 'filament-sso');
        $this->loadTranslationsFrom(__DIR__.'/../resources/lang', 'filament-sso');
        $this->loadRoutesFrom(__DIR__.'/../routes/web.php');
        $this->publishes([__DIR__.'/../config/sso.php' => config_path('sso.php')], 'sso-config');
        $this->publishes([__DIR__.'/../database/migrations' => database_path('migrations')], 'sso-migrations');
        $this->publishes([__DIR__.'/../resources/lang' => lang_path('vendor/filament-sso')], 'sso-translations');

        if ($this->app->runningInConsole()) {
            $this->commands([SsoDiagnoseCommand::class, SsoIdentityCommand::class, SsoLinkCommand::class, SsoUnlinkCommand::class]);
        }
    }

    /**
     * Logs a warning at boot when the local SSO prerequisites are misconfigured.
     *
     * Disabled by default and never throws; it runs after the response is sent on web
     * requests so it cannot block a page or the callback. Enable with `sso.health_check.enabled`.
     */
    private function registerStartupHealthCheck(): void
    {
        $application = $this->app;

        $application->booted(static function () use ($application): void {
            if (config('sso.health_check.enabled') !== true) {
                return;
            }

            $check = static function () use ($application): void {
                try {
                    $inspector = $application->make(SsoConfigurationInspector::class);
                    $diagnostics = $inspector->inspect();
                    $errors = $inspector->errors($diagnostics);

                    if ($errors === []) {
                        return;
                    }

                    Log::warning('SSO startup health check found configuration errors.', [
                        'component' => 'startup_health_check',
                        'errors' => array_map(static fn (array $diagnostic): array => [
                            'code' => $diagnostic['code'],
                            'subject' => $diagnostic['subject'],
                            'message' => $diagnostic['message'],
                        ], $errors),
                    ]);
                } catch (Throwable) {
                    // A health check must never break the application.
                }
            };

            $application->make('events')->listen(RequestHandled::class, static function () use ($check): void {
                $check();
            });

            if ($application->runningInConsole()) {
                $check();
            }
        });
    }
}
