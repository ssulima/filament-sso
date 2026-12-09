<?php

namespace Ssulima\FilamentSso\Filament;

use Filament\Actions\Action;
use Filament\Auth\MultiFactor\MultiFactorChallenge;
use Filament\Facades\Filament;
use Filament\Models\Contracts\FilamentUser;
use Filament\Pages\SimplePage;
use Filament\Schemas\Components\Actions;
use Filament\Schemas\Components\EmbeddedSchema;
use Filament\Schemas\Components\Form;
use Filament\Schemas\Concerns\RestrictsFileUploadsToSchemaComponents;
use Filament\Schemas\Schema;
use Filament\Support\Components\Attributes\Exposed;
use Filament\Support\Components\Attributes\Unexposed;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\RedirectResponse;
use Illuminate\Validation\ValidationException;
use Livewire\Attributes\Locked;
use Ssulima\FilamentSso\Services\SsoTranslator;

class SsoMfaChallenge extends SimplePage
{
    use RestrictsFileUploadsToSchemaComponents;

    public array $data = [];

    #[Locked]
    public ?string $challengeId = null;

    public function getTitle(): string
    {
        return SsoTranslator::get('mfa.title');
    }

    public function getHeading(): ?string
    {
        return SsoTranslator::get('mfa.heading');
    }

    public function getSubheading(): ?string
    {
        return SsoTranslator::get('mfa.subheading');
    }

    #[Unexposed]
    public function mount(): void
    {
        $this->challengeId = session('sso.mfa.challenge_id');
        if ($this->getPendingUser() === null) {
            $this->redirect(Filament::getCurrentPanel()?->getLoginUrl() ?? url('/'));

            return;
        }
        $this->multiFactorChallengeForm->fill();
    }

    #[Exposed]
    public function authenticate(): RedirectResponse
    {
        $user = $this->getPendingUser();
        if ($user === null) {
            return $this->redirectToLogin(Filament::getCurrentPanel());
        }

        $challenge = MultiFactorChallenge::make();

        if ($challenge->isRateLimited($user)) {
            $this->forgetChallenge();
            throw ValidationException::withMessages([
                'data.multiFactor' => SsoTranslator::get('mfa.rate_limited'),
            ]);
        }

        $challenge->hitRateLimiter($user);
        $this->multiFactorChallengeForm->validate();

        $user = $this->getPendingUser();
        $panel = Filament::getCurrentPanel();
        if ($user === null) {
            return $this->redirectToLogin($panel);
        }
        $guard = $panel->auth();
        $panelUrl = $panel->getUrl();

        if ($panelUrl === null || ! $user->canAccessPanel($panel)) {
            $this->forgetChallenge();
            return $this->redirectToLogin($panel);
        }

        $guard->login($user);
        $this->forgetChallenge();
        session()->regenerate();

        return redirect()->to($panelUrl);
    }

    #[Unexposed]
    public function content(Schema $schema): Schema
    {
        return $schema->components([
            $this->getMultiFactorChallengeFormContentComponent(),
        ]);
    }

    #[Unexposed]
    public function defaultMultiFactorChallengeForm(Schema $schema): Schema
    {
        return $schema
            ->components(function (): array {
                $user = $this->getPendingUser();

                return $user === null ? [] : MultiFactorChallenge::make()->getFormComponents($user);
            })
            ->statePath('data.multiFactor');
    }

    #[Unexposed]
    public function multiFactorChallengeForm(Schema $schema): Schema
    {
        return $schema;
    }

    protected function getMultiFactorChallengeFormContentComponent(): Form
    {
        return Form::make([EmbeddedSchema::make('multiFactorChallengeForm')])
            ->id('multiFactorChallengeForm')
            ->livewireSubmitHandler('authenticate')
            ->footer([
                Actions::make([
                    Action::make('authenticate')
                        ->label(__('filament-panels::auth/pages/login.multi_factor.form.actions.authenticate.label'))
                        ->submit('authenticate'),
                ])->fullWidth(),
            ]);
    }

    /**
     * @return (Authenticatable&FilamentUser)|null
     */
    private function getPendingUser(): (Authenticatable&FilamentUser)|null
    {
        $context = session()->get('sso.mfa');
        $panel = Filament::getCurrentPanel();

        if (
            ! is_array($context)
            || ! is_string($context['provider'] ?? null)
            || ! is_string($context['panel_id'] ?? null)
            || ! is_string($context['user_key'] ?? null)
            || ! is_string($context['password_key'] ?? null)
            || ! is_string($context['challenge_id'] ?? null)
            || ! is_int($context['expires_at'] ?? null)
            || $context['expires_at'] <= now()->timestamp
            || $panel === null
            || $context['panel_id'] !== $panel->getId()
        ) {
            $this->forgetChallenge();
            return null;
        }

        if (! is_string($this->challengeId) || ! hash_equals($context['challenge_id'], $this->challengeId)) {
            return null;
        }

        $user = null;
        $guard = $panel->auth();

        if (method_exists($guard, 'getProvider')) {
            $user = $guard->getProvider()->retrieveById($context['identifier'] ?? null);
        }

        if (
            ! ($user instanceof Authenticatable && $user instanceof FilamentUser)
            || ! hash_equals($context['user_key'], Filament::getUserScopedAuthIdentifier($user))
            || ! hash_equals($context['password_key'], hash('sha256', (string) $user->getAuthPassword()))
            || ! $user->canAccessPanel($panel)
            || ! MultiFactorChallenge::make()->hasEnabledProviders($user)
        ) {
            $this->forgetChallenge();
            return null;
        }

        return $user;
    }

    private function forgetChallenge(): void
    {
        session()->forget('sso.mfa');
    }

    private function redirectToLogin(?\Filament\Panel $panel): RedirectResponse
    {
        return redirect()->to($panel?->getLoginUrl() ?? url('/'))
            ->with('sso_notice', SsoTranslator::deferred('errors.session_expired'));
    }
}