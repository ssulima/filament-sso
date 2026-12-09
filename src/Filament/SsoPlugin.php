<?php

namespace Ssulima\FilamentSso\Filament;

use Filament\Contracts\Plugin;
use Filament\Panel;
use Filament\View\PanelsRenderHook;
use Illuminate\Contracts\View\View;
use Illuminate\Support\Facades\Route;
use Ssulima\FilamentSso\Services\OidcClient;
use Ssulima\FilamentSso\Services\SsoTranslator;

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

    /**
     * Whether this panel allows the provider key. `providers()` restricts both the
     * rendered buttons and the server-side sign-in flow.
     */
    public function allowsProvider(string $provider): bool
    {
        return $this->only === null || in_array($provider, $this->only, true);
    }

    public function register(Panel $panel): void
    {
        $panel->routes(static function (): void {
            Route::get('sso/mfa', SsoMfaChallenge::class)->name('sso.mfa');
        });

        $panel->renderHook(PanelsRenderHook::AUTH_LOGIN_FORM_AFTER, fn (): View => view('filament-sso::auth.providers', [
            'providers' => $this->buttons($panel),
            'loginMethodsLabel' => $this->loginMethodsLabel(),
        ]));
    }

    public function boot(Panel $panel): void {}

    private function loginMethodsLabel(): string
    {
        $label = config('sso.login_methods_label');

        return is_string($label) && $label !== ''
            ? $label
            : SsoTranslator::get('login.methods_label');
    }

    /**
     * @return list<array{key: string, name: string, label: string, icon: ?string, icon_url: ?string, color: string, css_class: string, url: string}>
     */
    private function buttons(Panel $panel): array
    {
        $buttons = [];

        foreach (app(OidcClient::class)->configuredProviders($this->only) as $key => $config) {
            $name = is_string($config['name'] ?? null) && $config['name'] !== '' ? $config['name'] : $key;
            $label = is_string($config['label'] ?? null) && $config['label'] !== ''
                ? $config['label']
                : SsoTranslator::get('login.sign_in_with', ['name' => $name]);
            $iconUrl = $config['icon_url'] ?? null;

            $buttons[] = [
                'key' => $key,
                'name' => $name,
                'label' => $label,
                'icon' => is_string($config['icon'] ?? null) && $config['icon'] !== '' ? $config['icon'] : null,
                'icon_url' => is_string($iconUrl)
                    && ! str_contains($iconUrl, '\\')
                    && preg_match('/[\x00-\x1F\x7F]/', $iconUrl) !== 1
                    && (str_starts_with($iconUrl, 'https://') || (str_starts_with($iconUrl, '/') && ! str_starts_with($iconUrl, '//')))
                        ? $iconUrl
                        : null,
                'color' => is_string($config['color'] ?? null) && $config['color'] !== '' ? $config['color'] : 'gray',
                'css_class' => is_string($config['css_class'] ?? null) ? $config['css_class'] : '',
                'url' => route('sso.redirect', ['provider' => $key, 'panel_id' => $panel->getId()]),
            ];
        }

        return $buttons;
    }
}
