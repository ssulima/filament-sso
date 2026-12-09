<?php

namespace Ssulima\FilamentSso\Console\Commands;

use Illuminate\Console\Command;
use Ssulima\FilamentSso\Services\SsoConfigurationInspector;
use Ssulima\FilamentSso\Services\SsoIdentityLinkInspector;
use Ssulima\FilamentSso\Services\SsoTranslator;

class SsoIdentityCommand extends Command
{
    protected $signature = 'sso:identity
                            {provider : Provider key from config/sso.php}
                            {--hash= : identity_hash from the SSO log (64 hex characters)}
                            {--issuer= : Issuer claim (iss) to recompute the hash from}
                            {--subject= : Subject claim (sub) to recompute the hash from}
                            {--panel= : Panel ID to verify the linked user and its panel access}';

    protected $description = 'Explain why an SSO identity is not resolved to a local user (read-only)';

    public function handle(SsoIdentityLinkInspector $inspector, SsoConfigurationInspector $configuration): int
    {
        $provider = (string) $this->argument('provider');
        $diagnostics = $inspector->inspect(
            $provider,
            $this->stringOption('issuer'),
            $this->stringOption('subject'),
            $this->stringOption('hash'),
            $this->stringOption('panel'),
        );

        if ($diagnostics === []) {
            $this->components->info(SsoTranslator::get('commands.no_diagnostics'));

            return self::SUCCESS;
        }

        foreach ($diagnostics as $diagnostic) {
            $message = $diagnostic['subject'].': '.$diagnostic['message'];

            match ($diagnostic['level']) {
                SsoConfigurationInspector::LEVEL_ERROR => $this->components->error($message),
                SsoConfigurationInspector::LEVEL_WARNING => $this->components->warn($message),
                default => $this->components->info($message),
            };
        }

        $errors = $configuration->errors($diagnostics);

        $this->newLine();
        $this->line(SsoTranslator::get('commands.identity_summary', [
            'errors' => SsoTranslator::choice('commands.errors', count($errors)),
            'checks' => SsoTranslator::choice('commands.checks', count($diagnostics)),
        ]));

        return $errors === [] ? self::SUCCESS : self::FAILURE;
    }

    private function stringOption(string $name): ?string
    {
        $value = $this->option($name);

        return is_string($value) && $value !== '' ? $value : null;
    }
}
