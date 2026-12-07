<?php

namespace Ssulima\FilamentSso\Http\Controllers;

use Filament\Auth\MultiFactor\MultiFactorChallenge;
use Filament\Exceptions\NoDefaultPanelSetException;
use Filament\Facades\Filament;
use Filament\Models\Contracts\FilamentUser;
use Filament\Panel;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Container\Container;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Ssulima\FilamentSso\Contracts\RoleMapper;
use Ssulima\FilamentSso\Contracts\UserResolver;
use Ssulima\FilamentSso\Exceptions\OidcException;
use Ssulima\FilamentSso\Exceptions\SsoLinkPending;
use Ssulima\FilamentSso\Filament\SsoPlugin;
use Ssulima\FilamentSso\Services\OidcClient;
use Throwable;

class SsoLoginController
{
    public function redirect(Request $request, OidcClient $oidc, string $provider): RedirectResponse
    {
        $requestedPanelId = $request->query('panel_id');

        if ($requestedPanelId !== null && ! is_string($requestedPanelId)) {
            return $this->rejectLogin($provider, 'panel', 'invalid_panel_id');
        }

        $panel = $this->resolvePanel($requestedPanelId);

        if ($panel === null) {
            return $this->rejectLogin($provider, 'panel', 'sso_plugin_not_registered');
        }

        if (! $oidc->isConfigured($provider)) {
            return $this->rejectLogin($provider, 'configuration', 'missing_or_invalid_configuration', $panel);
        }

        try {
            $authorizationRequest = $oidc->createAuthorizationRequest($provider, route('sso.callback', ['provider' => $provider]));

            $this->storeTransaction($request, [
                'provider' => $provider,
                'state' => $authorizationRequest['state'],
                'nonce' => $authorizationRequest['nonce'],
                'code_verifier' => $authorizationRequest['code_verifier'],
                'expires_at' => now()->addMinutes(10)->timestamp,
                'panel_id' => $panel->getId(),
            ]);

            Log::debug('SSO sign-in started.', ['provider' => $provider, 'stage' => 'authorization_request']);

            return redirect()->away($authorizationRequest['url']);
        } catch (OidcException $exception) {
            $this->logOidcFailure($provider, $exception);

            return $this->failedLogin($provider, $panel);
        } catch (Throwable $exception) {
            Log::warning('SSO sign-in could not be started.', [
                'provider' => $provider,
                'stage' => 'authorization_request',
                'reason' => 'unexpected_failure',
                'exception_type' => $exception::class,
            ]);

            return $this->failedLogin($provider, $panel);
        }
    }

    public function callback(Request $request, OidcClient $oidc, RoleMapper $roles, Container $container, string $provider): RedirectResponse
    {
        $state = $request->query('state');
        $code = $request->query('code');

        if (! $oidc->isConfigured($provider)) {
            return $this->rejectLogin($provider, 'configuration', 'missing_or_invalid_configuration');
        }

        if (! is_string($state) || $state === '') {
            return $this->rejectLogin($provider, 'callback', 'state_missing');
        }

        $stateKey = hash('sha256', $state);
        $transactions = $request->session()->get('sso.oidc', []);
        $transaction = is_array($transactions) ? ($transactions[$stateKey] ?? null) : null;

        if (! is_array($transaction)) {
            return $this->rejectLogin($provider, 'callback', 'transaction_missing');
        }

        if (! is_string($transaction['provider'] ?? null)
            || ! is_string($transaction['state'] ?? null)
            || ! is_string($transaction['nonce'] ?? null)
            || ! is_string($transaction['code_verifier'] ?? null)
            || ! is_int($transaction['expires_at'] ?? null)
            || ! is_int($transaction['created_at'] ?? null)
            || ! is_string($transaction['panel_id'] ?? null)) {
            return $this->rejectLogin($provider, 'callback', 'transaction_invalid');
        }

        if (! hash_equals($transaction['state'], $state)) {
            return $this->rejectLogin($provider, 'callback', 'state_mismatch');
        }

        if (! hash_equals($transaction['provider'], $provider)) {
            return $this->rejectLogin($provider, 'callback', 'provider_mismatch');
        }

        $this->consumeTransaction($request, $stateKey, $transactions);

        if ($transaction['expires_at'] <= now()->timestamp) {
            return $this->rejectLogin($provider, 'callback', 'transaction_expired');
        }

        $panel = $this->resolvePanel($transaction['panel_id']);

        if ($panel === null) {
            return $this->rejectLogin($provider, 'panel', 'sso_plugin_not_registered');
        }

        if (! is_string($code) || $code === '') {
            return $this->rejectLogin($provider, 'callback', 'authorization_code_missing', $panel);
        }

        if (mb_strlen($code) > 4096) {
            return $this->rejectLogin($provider, 'callback', 'authorization_code_invalid', $panel);
        }

        $stage = 'oidc_authentication';

        try {
            $claims = $oidc->authenticate(
                $provider,
                $code,
                route('sso.callback', ['provider' => $provider]),
                $transaction['code_verifier'],
                $transaction['nonce'],
            );

            $stage = 'role_mapping';
            $groups = $oidc->claimList($provider, $claims, 'groups_claim', 'groups');

            if ($groups === null) {
                return $this->rejectLogin($provider, 'authorization', 'groups_claim_invalid', $panel);
            }

            $role = $roles->map($provider, $claims, $groups);

            if ($role === null) {
                return $this->rejectLogin($provider, 'authorization', 'no_role_mapping', $panel);
            }

            $stage = 'account_resolution';
            if (! $container->bound(UserResolver::class)) {
                return $this->rejectLogin($provider, 'account_resolution', 'user_resolver_unavailable', $panel);
            }

            try {
                $user = $container->make(UserResolver::class)->resolve($provider, $claims, $panel, $role);
            } catch (SsoLinkPending $pending) {
                Log::debug('SSO sign-in awaiting account link.', ['provider' => $provider, 'stage' => 'account_resolution']);

                return redirect()->to($panel->getLoginUrl() ?? url('/'))->with('sso_notice', $pending->getMessage());
            }

            if ($user === null) {
                return $this->failedLogin($provider, $panel);
            }

            $stage = 'authorization';
            if (! $user->canAccessPanel($panel)) {
                return $this->rejectLogin($provider, 'authorization', 'local_panel_access_denied', $panel);
            }

            $panelUrl = $panel->getUrl();

            if ($panelUrl === null) {
                return $this->rejectLogin($provider, 'panel', 'panel_url_unavailable', $panel);
            }

            $currentPanel = Filament::getCurrentPanel();
            Filament::setCurrentPanel($panel);

            try {
                $request->session()->forget('sso.mfa');

                if (config("sso.providers.{$provider}.bypass_mfa") !== true
                    && MultiFactorChallenge::make()->hasEnabledProviders($user)) {
                    return $this->startMultiFactorChallenge($request, $panel, $provider, $user);
                }

                $stage = 'session_login';
                $panel->auth()->login($user);
                $request->session()->regenerate();

                Log::debug('SSO sign-in succeeded.', ['provider' => $provider, 'stage' => 'callback', 'result' => 'authenticated']);

                return redirect()->to($panelUrl);
            } finally {
                Filament::setCurrentPanel($currentPanel);
            }

        } catch (OidcException $exception) {
            $this->logOidcFailure($provider, $exception);

            return $this->failedLogin($provider, $panel);
        } catch (Throwable $exception) {
            Log::warning('SSO sign-in failed.', [
                'provider' => $provider,
                'stage' => $stage,
                'reason' => 'unexpected_failure',
                'exception_type' => $exception::class,
            ]);

            return $this->failedLogin($provider, $panel);
        }
    }

    private function resolvePanel(?string $panelId): ?Panel
    {
        $panel = $panelId === null ? $this->defaultPanel() : Filament::getPanel($panelId);

        return $panel?->hasPlugin(SsoPlugin::ID) ? $panel : null;
    }

    /**
     * @param  array{provider: string, state: string, nonce: string, code_verifier: string, expires_at: int, panel_id: string}  $transaction
     */
    private function storeTransaction(Request $request, array $transaction): void
    {
        $now = now()->timestamp;
        $transactions = $request->session()->get('sso.oidc', []);
        $transactions = is_array($transactions) ? $transactions : [];
        $transactions = array_filter($transactions, static fn (mixed $pending): bool => is_array($pending)
            && is_int($pending['expires_at'] ?? null)
            && $pending['expires_at'] > $now
            && is_int($pending['created_at'] ?? null));

        $limit = min(10, max(1, (int) config('sso.pending_transaction_limit', 5)));

        while (count($transactions) >= $limit) {
            array_shift($transactions);
        }

        $transaction['created_at'] = $now;
        $transactions[hash('sha256', $transaction['state'])] = $transaction;
        $request->session()->put('sso.oidc', $transactions);
    }

    /**
     * @param  array<string, mixed>  $transactions
     */
    private function consumeTransaction(Request $request, string $stateKey, array $transactions): void
    {
        unset($transactions[$stateKey]);

        if ($transactions === []) {
            $request->session()->forget('sso.oidc');

            return;
        }

        $request->session()->put('sso.oidc', $transactions);
    }

    private function defaultPanel(): ?Panel
    {
        try {
            return Filament::getDefaultPanel();
        } catch (NoDefaultPanelSetException) {
            return null;
        }
    }

    private function startMultiFactorChallenge(Request $request, Panel $panel, string $provider, Authenticatable&FilamentUser $user): RedirectResponse
    {
        $challenge = MultiFactorChallenge::make();

        if ($challenge->isRateLimited($user)) {
            return $this->rejectLogin($provider, 'multi_factor', 'challenge_rate_limited', $panel);
        }

        $multiFactorProvider = $challenge->getFirstEnabledProvider($user);

        if ($multiFactorProvider === null) {
            return $this->rejectLogin($provider, 'multi_factor', 'challenge_unavailable', $panel);
        }

        $challenge->hitRateLimiter($user);
        $panel->auth()->logout();
        $request->session()->regenerate(true);
        $challenge->beforeChallenge($user, $multiFactorProvider);

        $request->session()->put('sso.mfa', [
            'identifier' => $user->getAuthIdentifier(),
            'user_key' => Filament::getUserScopedAuthIdentifier($user),
            'password_key' => hash('sha256', (string) $user->getAuthPassword()),
            'provider' => $provider,
            'panel_id' => $panel->getId(),
            'expires_at' => now()->addMinutes(5)->timestamp,
            'challenge_id' => Str::random(64),
        ]);

        return redirect()->to($panel->route('sso.mfa'));
    }

    private function rejectLogin(string $provider, string $stage, string $reason, ?Panel $panel = null): RedirectResponse
    {
        Log::debug('SSO sign-in rejected.', [
            'provider' => $provider,
            'stage' => $stage,
            'reason' => $reason,
        ]);

        return $this->failedLogin($provider, $panel);
    }

    private function logOidcFailure(string $provider, OidcException $exception): void
    {
        $context = [
            'provider' => $provider,
            'stage' => $exception->stage,
            'reason' => $exception->reason,
        ];

        if ($exception->httpStatus !== null) {
            $context['http_status'] = $exception->httpStatus;
        }

        if ($exception->oauthError !== null) {
            $context['oauth_error'] = $exception->oauthError;
        }

        Log::warning('SSO OIDC operation failed.', $context);
    }

    private function failedLogin(string $provider, ?Panel $panel = null): RedirectResponse
    {
        $loginUrl = $panel?->getLoginUrl() ?? $this->defaultPanel()?->getLoginUrl() ?? url('/');
        $name = config("sso.providers.$provider.name");
        $name = is_string($name) && $name !== '' ? $name : 'SSO';

        return redirect()
            ->to($loginUrl)
            ->with('sso_error', "Sign-in with {$name} failed. Please try again.");
    }
}
