<?php

use Illuminate\Support\Facades\Route;
use Ssulima\FilamentSso\Http\Controllers\SsoLoginController;

Route::middleware('web')
    ->prefix('auth/sso')
    ->name('sso.')
    ->group(function (): void {
        Route::get('{provider}', [SsoLoginController::class, 'redirect'])
            ->middleware('throttle:sso.redirect')
            ->where('provider', '[a-z0-9_-]+')
            ->name('redirect');
        Route::get('{provider}/callback', [SsoLoginController::class, 'callback'])
            ->middleware('throttle:sso.callback')
            ->where('provider', '[a-z0-9_-]+')
            ->name('callback');
    });
