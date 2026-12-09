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

class SsoUnlinkCommand extends Command
{
    protected $signature = 'sso:unlink
                            {provider : Provider key from config/sso.php}
                            {user? : Expected local user ID or email (optional cross-check)}
                            {--issuer= : Issuer claim (iss) of the external identity}
                            {--subject= : Subject claim (sub) of the external identity}
                            {--hash= : identity_hash instead of issuer and subject}
                            {--panel= : Panel whose guard and user model to use when a user is given}
                            {--force : Allow a provider key that is no longer present in config/sso.php}
                            {--yes : Skip the confirmation prompt (required for non-interactive use)}';

    protected $description = 'Remove an identity link from user_identities (operator action, irreversible)';

    public function handle(): int
    {
        $provider = (string) $this->argument('provider');

        if (preg_match('/\A[a-z0-9_-]+\z/', $provider) !== 1) {
            $this->components->error(SsoTranslator::get('commands.invalid_provider'));

            return self::FAILURE;
        }

        if (! is_array(config("sso.providers.{$provider}")) && $this->option('force') !== true) {
            $this->components->error(SsoTranslator::get('commands.provider_not_configured', ['provider' => $provider]));

            return self::FAILURE;
        }

        $identityHash = $this->identityHash();

        if ($identityHash === null) {
            $this->components->error(SsoTranslator::get('commands.unlink_requires_identity'));

            return self::FAILURE;
        }

        $row = DB::table('user_identities')
            ->where('provider', $provider)
            ->where('identity_hash', $identityHash)
            ->first(['user_id']);

        if ($row === null) {
            $this->components->error(SsoTranslator::get('commands.unlink_not_found', ['provider' => $provider]));

            return self::FAILURE;
        }

        $expectedUser = $this->argument('user');

        if (is_string($expectedUser) && $expectedUser !== '') {
            $user = $this->findUser($provider, $expectedUser);

            if ($user === null) {
                $this->components->error(SsoTranslator::get('commands.unlink_user_not_found', ['user' => $expectedUser]));

                return self::FAILURE;
            }

            if ((string) $user->getAuthIdentifier() !== (string) $row->user_id) {
                $this->components->error(SsoTranslator::get('commands.unlink_user_mismatch', ['user_id' => $row->user_id]));

                return self::FAILURE;
            }
        }

        $confirmed = $this->option('yes') === true || $this->confirm(SsoTranslator::get('commands.unlink_confirm', [
            'provider' => $provider,
            'hash' => $identityHash,
            'user_id' => (string) $row->user_id,
        ]), false);

        if (! $confirmed) {
            $this->components->warn(SsoTranslator::get('commands.unlink_aborted'));

            return self::FAILURE;
        }

        DB::table('user_identities')
            ->where('provider', $provider)
            ->where('identity_hash', $identityHash)
            ->delete();

        Log::info('SSO identity unlinked.', [
            'component' => 'sso_unlink_command',
            'provider' => $provider,
            'identity_hash' => $identityHash,
            'user_id' => $row->user_id,
        ]);

        $this->components->info(SsoTranslator::get('commands.unlink_done', [
            'provider' => $provider,
            'hash' => $identityHash,
            'user_id' => (string) $row->user_id,
        ]));

        return self::SUCCESS;
    }

    private function identityHash(): ?string
    {
        $hash = $this->stringOption('hash');

        if ($hash !== null) {
            return preg_match('/\A[a-f0-9]{64}\z/', $hash) === 1 ? $hash : null;
        }

        $issuer = $this->stringOption('issuer');
        $subject = $this->stringOption('subject');

        if ($issuer === null || $subject === null) {
            return null;
        }

        return OidcIdentityHasher::hash($issuer, $subject);
    }

    private function findUser(string $provider, string $identifier): mixed
    {
        $panel = $this->resolvePanel($this->stringOption('panel'));

        if ($panel === null) {
            return null;
        }

        $guard = $panel->auth();

        if (! method_exists($guard, 'getProvider') || ! $guard->getProvider() instanceof EloquentUserProvider) {
            return null;
        }

        $providerInstance = $guard->getProvider();
        $user = $providerInstance->retrieveById($identifier);

        if ($user !== null) {
            return $user;
        }

        return $providerInstance->createModel()->newQuery()->where('email', $identifier)->first();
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

    private function stringOption(string $name): ?string
    {
        $value = $this->option($name);

        return is_string($value) && $value !== '' ? $value : null;
    }
}
