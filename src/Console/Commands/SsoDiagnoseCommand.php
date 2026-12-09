<?php

namespace Ssulima\FilamentSso\Console\Commands;

use Illuminate\Console\Command;
use Ssulima\FilamentSso\Services\SsoConfigurationInspector;
use Ssulima\FilamentSso\Services\SsoTranslator;

class SsoDiagnoseCommand extends Command
{
    protected $signature = 'sso:diagnose
                            {--probe : Fetch each provider discovery document to validate the endpoints (network access)}';

    protected $description = 'Check the Filament SSO configuration: user resolver, identity tables, providers, and panel guards';

    public function handle(SsoConfigurationInspector $inspector): int
    {
        $diagnostics = $inspector->inspect((bool) $this->option('probe'));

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

        $errors = $inspector->errors($diagnostics);
        $warnings = count(array_filter($diagnostics, static fn (array $diagnostic): bool => $diagnostic['level'] === SsoConfigurationInspector::LEVEL_WARNING));

        $this->newLine();
        $this->line(SsoTranslator::get('commands.diagnose_summary', [
            'errors' => SsoTranslator::choice('commands.errors', count($errors)),
            'warnings' => SsoTranslator::choice('commands.warnings', $warnings),
            'checks' => SsoTranslator::choice('commands.checks', count($diagnostics)),
        ]));

        return $errors === [] ? self::SUCCESS : self::FAILURE;
    }
}
