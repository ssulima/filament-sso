<?php

namespace Ssulima\FilamentSso\Console\Commands;

use Filament\Facades\Filament;
use Filament\Panel;
use Illuminate\Auth\EloquentUserProvider;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Ssulima\FilamentSso\Filament\SsoPlugin;
use Ssulima\FilamentSso\Services\OidcIdentityHasher;
use Ssulima\FilamentSso\Services\SsoTranslator;
use Throwable;

class SsoLinkCommand extends Command
{
    protected $signature = 'sso:link
                            {provider : Provider key from config/sso.php}
                            {user : Local user ID or email address}
                            {--issuer= : Issuer claim (iss) of the external identity}
                            {--subject= : Subject claim (sub) of the external identity}
                            {--hash= : Confirm the computed identity hash (optional)}
                            {--panel= : Panel whose guard and user model to use}
                            {--force : Replace an existing link for this user and provider}
                            {--yes : Skip the confirmation prompt (required for non-interactive use)}';

    protected $description = 'Link an existing local account to an external identity (operator action, verifies ownership out of band)';

    public function handle(): int
    {
        $provider = (string) $this->argument('provider');
        $issuer = $this->stringOption('issuer');
        $subject = $this->stringOption('subject');

        if (preg_match('/\A[a-z0-9_-]+\z/', $provider) !== 1) {
            $this->components->error(SsoTranslator::get('commands.invalid_provider'));

            return self::FAILURE;
        }

        if (! is_array(config("sso.providers.{$provider}"))) {
            $this->components->error(SsoTranslator::get('commands.provider_not_configured', ['provider' => $provider]));

            return self::FAILURE;
        }

        if ($issuer === null || $subject === null) {
            $this->components->error(SsoTranslator::get('commands.link_requires_claims'));

            return self::FAILURE;
        }

        $identityHash = OidcIdentityHasher::hash($issuer, $subject);
        $expectedHash = $this->stringOption('hash');

        if ($expectedHash !== null && $expectedHash !== $identityHash) {
            $this->components->error(SsoTranslator::get('commands.link_hash_mismatch', ['hash' => $identityHash]));

            return self::FAILURE;
        }

        $panel = $this->resolvePanel($this->stringOption('panel'));

        if ($panel === null) {
            $this->components->error(SsoTranslator::get('commands.link_panel_not_found'));

            return self::FAILURE;
        }

        $guard = $panel->auth();

        if (! method_exists($guard, 'getProvider') || ! $guard->getProvider() instanceof EloquentUserProvider) {
            $this->components->error(SsoTranslator::get('commands.link_guard_not_eloquent'));

            return self::FAILURE;
        }

        $user = $this->findUser($guard->getProvider(), (string) $this->argument('user'));

        if ($user === null) {
            $this->components->error(SsoTranslator::get('commands.link_user_not_found', ['user' => (string) $this->argument('user')]));

            return self::FAILURE;
        }

        $existingForIdentity = DB::table('user_identities')
            ->where('provider', $provider)
            ->where('identity_hash', $identityHash)
            ->value('user_id');

        if ($existingForIdentity !== null && (string) $existingForIdentity !== (string) $user->getAuthIdentifier()) {
            $this->components->error(SsoTranslator::get('commands.link_identity_taken', ['user_id' => $existingForIdentity]));

            return self::FAILURE;
        }

        $existingForUser = DB::table('user_identities')
            ->where('user_id', $user->getAuthIdentifier())
            ->where('provider', $provider)
            ->value('identity_hash');

        if ($existingForUser !== null && $existingForUser !== $identityHash && ! $this->option('force')) {
            $this->components->error(SsoTranslator::get('commands.link_user_has_identity'));

            return self::FAILURE;
        }

        $confirmed = $this->option('yes') === true || $this->confirm(SsoTranslator::get('commands.link_confirm', [
            'user_id' => (string) $user->getAuthIdentifier(),
            'email' => (string) ($user->getAttribute('email') ?? $user->getAuthIdentifierName()),
            'provider' => $provider,
            'hash' => $identityHash,
        ]), false);

        if (! $confirmed) {
            $this->components->warn(SsoTranslator::get('commands.link_aborted'));

            return self::FAILURE;
        }

        DB::table('user_identities')->upsert(
            [[
                'user_id' => $user->getAuthIdentifier(),
                'provider' => $provider,
                'identity_hash' => $identityHash,
                'linked_at' => now(),
            ]],
            ['user_id', 'provider'],
            ['identity_hash', 'linked_at'],
        );

        Log::info('SSO identity linked.', [
            'component' => 'sso_link_command',
            'provider' => $provider,
            'identity_hash' => $identityHash,
            'user_id' => $user->getAuthIdentifier(),
        ]);

        $this->components->info(SsoTranslator::get('commands.link_done', [
            'user_id' => (string) $user->getAuthIdentifier(),
            'provider' => $provider,
            'hash' => $identityHash,
        ]));
        $this->line(SsoTranslator::get('commands.link_done_hint'));

        return self::SUCCESS;
    }

    private function resolvePanel(?string $panelId): ?Panel
    {
        try {
            $panels = $panelId !== null ? [Filament::getPanel($panelId)] : Filament::getPanels();
        } catch (Throwable) {
            return null;
        }

        foreach ($panels as $panel) {
            if ($panel instanceof Panel && $panel->hasPlugin(SsoPlugin::ID)) {
                return $panel;
            }
        }

        return null;
    }

    private function findUser(EloquentUserProvider $provider, string $identifier): mixed
    {
        $user = $provider->retrieveById($identifier);

        if ($user !== null) {
            return $user;
        }

        $model = $provider->createModel();

        if (! is_string($identifier) || $identifier === '') {
            return null;
        }

        return $model->newQuery()->where('email', $identifier)->first();
    }

    private function stringOption(string $name): ?string
    {
        $value = $this->option($name);

        return is_string($value) && $value !== '' ? $value : null;
    }
}
