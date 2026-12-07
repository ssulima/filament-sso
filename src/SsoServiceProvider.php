<?php

namespace Ssulima\FilamentSso;

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;
use Ssulima\FilamentSso\Contracts\RoleMapper;
use Ssulima\FilamentSso\Services\ConfigRoleMapper;

class SsoServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/sso.php', 'sso');
        $this->app->bindIf(RoleMapper::class, ConfigRoleMapper::class);
    }

    public function boot(): void
    {
        RateLimiter::for('sso.redirect', static fn (Request $request): Limit => Limit::perMinute(max(1, (int) config('sso.rate_limits.redirect_per_minute', 60)))
            ->by('sso-redirect|'.($request->ip() ?? 'unknown')));
        RateLimiter::for('sso.callback', static fn (Request $request): Limit => Limit::perMinute(max(1, (int) config('sso.rate_limits.callback_per_minute', 120)))
            ->by('sso-callback|'.($request->ip() ?? 'unknown')));

        $this->loadViewsFrom(__DIR__.'/../resources/views', 'filament-sso');
        $this->loadRoutesFrom(__DIR__.'/../routes/web.php');
        $this->publishes([__DIR__.'/../config/sso.php' => config_path('sso.php')], 'sso-config');
        $this->publishes([__DIR__.'/../database/migrations' => database_path('migrations')], 'sso-migrations');
    }
}
