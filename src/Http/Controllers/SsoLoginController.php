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
use Ssulima\FilamentSso\Contracts\MultiRoleAssigner;
use Ssulima\FilamentSso\Contracts\MultiRoleMapper;
use Ssulima\FilamentSso\Contracts\RoleAssigner;
use Ssulima\FilamentSso\Contracts\RoleMapper;
use Ssulima\FilamentSso\Contracts\UserResolver;
use Ssulima\FilamentSso\Exceptions\OidcException;
use Ssulima\FilamentSso\Exceptions\SsoLinkPending;
use Ssulima\FilamentSso\Filament\SsoPlugin;
use Ssulima\FilamentSso\Services\OidcClient;
use Ssulima\FilamentSso\Services\OidcIdentityHasher;
use Ssulima\FilamentSso\Services\SsoClaimRedactor;
use Ssulima\FilamentSso\Services\SsoTranslator;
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

        if (! $this->panelAllowsProvider($panel, $provider)) {
            return $this->rejectLogin($provider, 'panel', 'provider_not_allowed_for_panel', $panel);
        }

        if (! $oidc->isConfigured($provider)) {
            return $this->rejectLogin($provider, 'configuration', 'missing_or_invalid_configuration', $panel);
        }

        try {
            $authorizationRequest = $oidc->createAuthorizationRequest($provider, $this->redirectUri($provider));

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

        Log::debug('SSO callback transaction accepted.', [
            'provider' => $provider,
            'stage' => 'callback',
            'panel_id' => $transaction['panel_id'],
        ]);

        if ($transaction['expires_at'] <= now()->timestamp) {
            return $this->rejectLogin($provider, 'callback', 'transaction_expired');
        }

        $panel = $this->resolvePanel($transaction['panel_id']);

        if ($panel === null) {
            return $this->rejectLogin($provider, 'panel', 'sso_plugin_not_registered');
        }

        if (! $this->panelAllowsProvider($panel, $provider)) {
            return $this->rejectLogin($provider, 'panel', 'provider_not_allowed_for_panel', $panel);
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
                $this->redirectUri($provider),
                $transaction['code_verifier'],
                $transaction['nonce'],
            );

            $claimIssuer = is_string($claims['iss'] ?? null) ? $claims['iss'] : null;
            $claimSubject = is_string($claims['sub'] ?? null) ? $claims['sub'] : null;
            $identityHash = $claimIssuer !== null && $claimSubject !== null
                ? OidcIdentityHasher::hash($claimIssuer, $claimSubject)
                : null;

            Log::debug('SSO identity verified from the ID token.', [
                'provider' => $provider,
                'stage' => 'oidc_authentication',
                'identity_hash' => $identityHash,
                'identity_issuer' => $claimIssuer,
            ]);

            Log::debug('SSO ID token claims received (sensitive claims redacted).', [
                'provider' => $provider,
                'stage' => 'oidc_authentication',
                'identity_hash' => $identityHash,
                'claims' => SsoClaimRedactor::redact($claims),
            ]);

            $stage = 'role_mapping';
            $groups = $oidc->claimList($provider, $claims, 'groups_claim', 'groups');

            if ($groups === null) {
                return $this->rejectLogin($provider, 'authorization', 'groups_claim_invalid', $panel, $identityHash);
            }

            $mappedRoles = $roles instanceof MultiRoleMapper
                ? $roles->mapMany($provider, $claims, $groups)
                : (($single = $roles->map($provider, $claims, $groups)) === null ? [] : [$single]);

            $mappedRoles = array_values(array_unique(array_filter(
                $mappedRoles,
                static fn (mixed $mappedRole): bool => is_string($mappedRole) && $mappedRole !== '',
            )));

            if ($mappedRoles === []) {
                Log::debug('SSO role mapping produced no role.', [
                    'provider' => $provider,
                    'stage' => 'role_mapping',
                    'identity_hash' => $identityHash,
                    'group_count' => count($groups),
                ]);

                return $this->rejectLogin($provider, 'authorization', 'no_role_mapping', $panel, $identityHash);
            }

            $role = $mappedRoles[0];

            Log::debug('SSO role mapped.', [
                'provider' => $provider,
                'stage' => 'role_mapping',
                'identity_hash' => $identityHash,
                'role' => $role,
                'roles' => $mappedRoles,
                'group_count' => count($groups),
            ]);

            $stage = 'account_resolution';
            if (! $container->bound(UserResolver::class)) {
                return $this->rejectLogin($provider, 'account_resolution', 'user_resolver_unavailable', $panel, $identityHash);
            }

            $resolver = $container->make(UserResolver::class);

            Log::debug('SSO resolving the local account for the verified identity.', [
                'provider' => $provider,
                'stage' => 'account_resolution',
                'identity_hash' => $identityHash,
                'resolver' => $resolver::class,
                'panel_id' => $panel->getId(),
                'guard' => $panel->getAuthGuard(),
                'role' => $role,
            ]);

            try {
                $user = $resolver->resolve($provider, $claims, $panel, $role);
            } catch (SsoLinkPending $pending) {
                Log::debug('SSO sign-in awaiting account link.', ['provider' => $provider, 'stage' => 'account_resolution']);

                $notice = $pending->isDefaultMessage()
                    ? SsoTranslator::deferred('notices.link_pending')
                    : $pending->getMessage();

                return redirect()->to($panel->getLoginUrl() ?? url('/'))->with('sso_notice', $notice);
            }

            if ($user === null) {
                Log::warning('SSO account resolution returned no user.', [
                    'provider' => $provider,
                    'stage' => 'account_resolution',
                    'identity_hash' => $identityHash,
                    'resolver' => $resolver::class,
                    'panel_id' => $panel->getId(),
                    'role' => $role,
                ]);

                return $this->failedLogin($provider, $panel);
            }

            Log::debug('SSO local account resolved.', [
                'provider' => $provider,
                'stage' => 'account_resolution',
                'identity_hash' => $identityHash,
                'user_id' => $user->getAuthIdentifier(),
                'user_class' => $user::class,
            ]);

            $stage = 'role_assignment';
            $rolesAssigned = false;

            if ($this->roleAssignmentBeforeAuthorization($provider)) {
                $failure = $this->assignRoles($container, $user, $mappedRoles, $role, $provider, $panel, $claims, $identityHash);

                if ($failure !== null) {
                    return $failure;
                }

                $rolesAssigned = true;
            }

            $stage = 'authorization';
            if (! $user->canAccessPanel($panel)) {
                Log::info('SSO resolved user cannot access the panel.', [
                    'provider' => $provider,
                    'stage' => 'authorization',
                    'identity_hash' => $identityHash,
                    'user_id' => $user->getAuthIdentifier(),
                    'panel_id' => $panel->getId(),
                ]);

                return $this->rejectLogin($provider, 'authorization', 'local_panel_access_denied', $panel, $identityHash);
            }

            if (! $rolesAssigned) {
                $failure = $this->assignRoles($container, $user, $mappedRoles, $role, $provider, $panel, $claims, $identityHash);

                if ($failure !== null) {
                    return $failure;
                }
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

                Log::debug('SSO sign-in succeeded.', [
                    'provider' => $provider,
                    'stage' => 'callback',
                    'result' => 'authenticated',
                    'user_id' => $user->getAuthIdentifier(),
                    'panel_id' => $panel->getId(),
                ]);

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

    private function redirectUri(string $provider): string
    {
        $configured = config("sso.providers.{$provider}.redirect_uri");

        return is_string($configured) && $configured !== ''
            ? $configured
            : route('sso.callback', ['provider' => $provider]);
    }

    private function panelAllowsProvider(Panel $panel, string $provider): bool
    {
        $plugin = $panel->getPlugin(SsoPlugin::ID);

        return $plugin instanceof SsoPlugin && $plugin->allowsProvider($provider);
    }

    /**
     * @param  list<string>  $roles
     * @param  array<string, mixed>  $claims
     */
    private function assignRoles(
        Container $container,
        Authenticatable&FilamentUser $user,
        array $roles,
        string $primaryRole,
        string $provider,
        Panel $panel,
        array $claims,
        ?string $identityHash,
    ): ?RedirectResponse {
        if (! $container->bound(RoleAssigner::class)) {
            return null;
        }

        $guard = $panel->getAuthGuard();

        Log::debug('SSO applying the mapped role to the local account.', [
            'provider' => $provider,
            'stage' => 'role_assignment',
            'identity_hash' => $identityHash,
            'user_id' => $user->getAuthIdentifier(),
            'role' => $primaryRole,
            'roles' => $roles,
            'guard' => $guard,
        ]);

        try {
            $assigner = $container->make(RoleAssigner::class);

            if ($assigner instanceof MultiRoleAssigner) {
                $assigner->assignMany($user, $roles, $provider, $guard, $claims);
            } else {
                $assigner->assign($user, $primaryRole, $provider, $guard, $claims);
            }
        } catch (Throwable) {
            // ConfigRoleAssigner (or a custom implementation) has already logged the failure.
            if ($this->roleAssignmentFailsClosed($provider)) {
                return $this->failedLogin($provider, $panel);
            }
        }

        return null;
    }

    private function roleAssignmentFailsClosed(string $provider): bool
    {
        return $this->boolean($this->roleAssignmentSetting($provider, 'fail_on_error', false));
    }

    private function roleAssignmentBeforeAuthorization(string $provider): bool
    {
        return $this->boolean($this->roleAssignmentSetting($provider, 'before_authorization', false));
    }

    private function roleAssignmentSetting(string $provider, string $key, mixed $default): mixed
    {
        $providerConfig = config("sso.providers.{$provider}.role_assignment");

        if (is_array($providerConfig) && array_key_exists($key, $providerConfig)) {
            return $providerConfig[$key];
        }

        return config("sso.role_assignment.{$key}", $default);
    }

    private function boolean(mixed $value, bool $default = false): bool
    {
        if (is_bool($value)) {
            return $value;
        }

        return filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE) ?? $default;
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

        Log::debug('SSO multi-factor challenge started.', [
            'provider' => $provider,
            'stage' => 'multi_factor',
            'user_id' => $user->getAuthIdentifier(),
            'panel_id' => $panel->getId(),
            'multi_factor_provider' => $multiFactorProvider::class,
        ]);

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

    private function rejectLogin(string $provider, string $stage, string $reason, ?Panel $panel = null, ?string $identityHash = null): RedirectResponse
    {
        $context = [
            'provider' => $provider,
            'stage' => $stage,
            'reason' => $reason,
        ];

        if ($identityHash !== null) {
            $context['identity_hash'] = $identityHash;
        }

        if ($panel !== null) {
            $context['panel_id'] = $panel->getId();
        }

        Log::debug('SSO sign-in rejected.', $context);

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
            ->with('sso_error', SsoTranslator::deferred('errors.sign_in_failed', ['name' => $name]));
    }
}
