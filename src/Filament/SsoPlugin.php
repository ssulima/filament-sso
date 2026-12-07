<?php

namespace Ssulima\FilamentSso\Filament;

use Filament\Contracts\Plugin;
use Filament\Panel;
use Filament\View\PanelsRenderHook;
use Illuminate\Contracts\View\View;
use Illuminate\Support\Facades\Route;
use Ssulima\FilamentSso\Services\OidcClient;

class SsoPlugin implements Plugin
{
    public const string ID = 'sso';

    /** @var list<string>|null */
    private ?array $only = null;

    public static function make(): static
    {
        return new static;
    }

    /**
     * Restricts the sign-in buttons in this panel to the specified providers.
     *
     * @param  list<string>  $providers
     */
    public function providers(array $providers): static
    {
        $this->only = array_values($providers);

        return $this;
    }

    public function getId(): string
    {
        return self::ID;
    }

    public function register(Panel $panel): void
    {
        $panel->routes(static function (): void {
            Route::get('sso/mfa', SsoMfaChallenge::class)->name('sso.mfa');
        });

        $panel->renderHook(PanelsRenderHook::AUTH_LOGIN_FORM_AFTER, fn (): View => view('filament-sso::auth.providers', [
            'providers' => $this->buttons($panel),
        ]));
    }

    public function boot(Panel $panel): void {}

    /**
     * @return list<array{key: string, name: string, label: string, icon: ?string, icon_url: ?string, color: string, css_class: string, url: string}>
     */
    private function buttons(Panel $panel): array
    {
        $buttons = [];

        foreach (app(OidcClient::class)->configuredProviders($this->only) as $key => $config) {
            $name = is_string($config['name'] ?? null) && $config['name'] !== '' ? $config['name'] : $key;
            $label = is_string($config['label'] ?? null) && $config['label'] !== '' ? $config['label'] : "Sign in with {$name}";
            $iconUrl = $config['icon_url'] ?? null;

            $buttons[] = [
                'key' => $key,
                'name' => $name,
                'label' => $label,
                'icon' => is_string($config['icon'] ?? null) && $config['icon'] !== '' ? $config['icon'] : null,
                'icon_url' => is_string($iconUrl) && (str_starts_with($iconUrl, '/') || str_starts_with($iconUrl, 'https://')) && ! str_starts_with($iconUrl, '//') ? $iconUrl : null,
                'color' => is_string($config['color'] ?? null) && $config['color'] !== '' ? $config['color'] : 'gray',
                'css_class' => is_string($config['css_class'] ?? null) ? $config['css_class'] : '',
                'url' => route('sso.redirect', ['provider' => $key, 'panel_id' => $panel->getId()]),
            ];
        }

        return $buttons;
    }
}
