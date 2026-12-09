<?php

namespace Tests\Feature;

use Filament\FilamentServiceProvider;
use Filament\Panel;
use Livewire\LivewireServiceProvider;
use Ssulima\FilamentSso\Filament\SsoMfaChallenge;
use Ssulima\FilamentSso\Filament\SsoPlugin;
use Ssulima\FilamentSso\Services\SsoTranslator;
use Tests\TestCase;

class SsoTranslationsTest extends TestCase
{
    protected function getPackageProviders($app): array
    {
        return [
            ...parent::getPackageProviders($app),
            LivewireServiceProvider::class,
            FilamentServiceProvider::class,
        ];
    }

    public function test_english_is_the_default_language(): void
    {
        app()->setLocale('en');

        $this->assertSame('Other sign-in methods', SsoTranslator::get('login.methods_label'));
        $this->assertSame('Sign in with Unicorn', SsoTranslator::get('login.sign_in_with', ['name' => 'Unicorn']));
        $this->assertSame(
            'Sign-in with Unicorn failed. Please try again.',
            SsoTranslator::get('errors.sign_in_failed', ['name' => 'Unicorn']),
        );
    }

    public function test_polish_follows_the_application_locale(): void
    {
        app()->setLocale('pl');

        $this->assertSame('Inne metody logowania', SsoTranslator::get('login.methods_label'));
        $this->assertSame('Zaloguj się przez Unicorn', SsoTranslator::get('login.sign_in_with', ['name' => 'Unicorn']));
        $this->assertSame(
            'Logowanie przez Unicorn nie powiodło się. Spróbuj ponownie.',
            SsoTranslator::get('errors.sign_in_failed', ['name' => 'Unicorn']),
        );
    }

    public function test_the_configured_locale_overrides_the_application_locale(): void
    {
        app()->setLocale('en');
        config(['sso.locale' => 'pl']);

        $this->assertSame('Inne metody logowania', SsoTranslator::get('login.methods_label'));
    }

    public function test_auto_follows_the_application_locale(): void
    {
        app()->setLocale('pl');
        config(['sso.locale' => SsoTranslator::AUTO]);

        $this->assertSame('Inne metody logowania', SsoTranslator::get('login.methods_label'));
    }

    public function test_the_login_error_flash_is_translated_in_the_locale_of_the_rendering_page(): void
    {
        app()->setLocale('en');
        config(['sso.providers.workforce' => [
            'name' => 'Workforce',
            'issuer' => 'https://id.example.test',
            'client_id' => 'test-client',
            'client_secret' => 'test-secret',
        ]]);

        $this->get('/auth/sso/workforce/callback?state=state&code=code');

        // The flash is stored as a key, so it is rendered in the panel's language.
        app()->setLocale('pl');

        $this->assertSame(
            'Logowanie przez Workforce nie powiodło się. Spróbuj ponownie.',
            SsoTranslator::fromDeferred(session('sso_error')),
        );
    }

    public function test_the_mfa_page_uses_translated_labels(): void
    {
        app()->setLocale('pl');

        $page = new SsoMfaChallenge;

        $this->assertSame('Potwierdź tożsamość', $page->getTitle());
        $this->assertSame('Potwierdź tożsamość', $page->getHeading());
        $this->assertSame('Wpisz kod weryfikacyjny, aby dokończyć logowanie.', $page->getSubheading());
    }

    public function test_the_plugin_button_label_uses_translations(): void
    {
        app()->setLocale('pl');
        config([
            'sso.providers.unicorn' => [
                'name' => 'Unicorn',
                'issuer' => 'https://id.example.test',
                'client_id' => 'client',
                'client_secret' => 'secret',
            ],
        ]);
        $buttons = (new \ReflectionMethod(SsoPlugin::class, 'buttons'))->invoke(
            SsoPlugin::make(),
            Panel::make()->id('dashboard'),
        );

        $this->assertSame('Zaloguj się przez Unicorn', $buttons[0]['label']);
    }

    public function test_command_summaries_use_correct_plural_forms(): void
    {
        app()->setLocale('en');
        $this->assertSame('1 error', SsoTranslator::choice('commands.errors', 1));
        $this->assertSame('2 errors', SsoTranslator::choice('commands.errors', 2));

        app()->setLocale('pl');
        $this->assertSame('1 błąd', SsoTranslator::choice('commands.errors', 1));
        $this->assertSame('2 błędy', SsoTranslator::choice('commands.errors', 2));
        $this->assertSame('5 błędów', SsoTranslator::choice('commands.errors', 5));
        $this->assertSame('22 błędy', SsoTranslator::choice('commands.errors', 22));
    }

    public function test_every_diagnostic_has_an_english_and_polish_translation(): void
    {
        $codes = [
            'resolver.not_bound', 'resolver.unresolvable', 'resolver.bound',
            'database.connection_failed', 'database.identities_table_missing',
            'database.identities_columns_missing', 'database.identities_table_ready',
            'database.users_table_missing', 'database.users_table_ready', 'database.users_table_unchecked',
            'providers.none_configured', 'provider.invalid_key', 'provider.invalid_configuration',
            'provider.disabled', 'provider.invalid_issuer', 'provider.missing_client_id',
            'provider.missing_client_secret', 'provider.bypass_mfa_not_boolean',
            'provider.allowed_origins_not_array', 'provider.group_map_not_array',
            'provider.roles_claim_not_string', 'provider.discovery_failed', 'provider.discovery_ok',
            'panels.unavailable', 'panels.none_with_plugin', 'panel.guard_unavailable',
            'panel.guard_provider_unavailable', 'panel.user_provider_not_eloquent',
            'panel.user_model_missing', 'panel.user_model_uninstantiable',
            'panel.user_model_not_authenticatable', 'panel.user_model_not_filament_user',
            'panel.users_table_mismatch', 'panel.connection_mismatch',
            'identity.invalid_provider', 'identity.invalid_hash', 'identity.input_missing',
            'identity.hash_mismatch', 'identity.lookup_failed', 'identity.lookup_failed_hint',
            'identity.linked_to_other_provider', 'identity.not_linked', 'identity.provider_has_no_rows',
            'identity.provider_row_count', 'identity.linked_with_legacy_hash',
            'identity.linked_with_issuer_variant', 'identity.matched_by_supplied_hash',
            'identity.linked', 'identity.linked_user', 'identity.user_check_skipped',
            'identity.panel_not_found', 'identity.user_provider_not_eloquent',
            'identity.user_retrieval_failed', 'identity.linked_user_missing',
            'identity.linked_user_found', 'identity.user_not_filament_user',
            'identity.panel_access_denied', 'identity.panel_access_ok',
            'provisioning.provider_not_allowed', 'provisioning.email_claim_invalid',
            'provisioning.email_missing', 'provisioning.email_invalid',
            'provisioning.email_not_verified', 'provisioning.email_domain_not_allowed',
            'provisioning.account_not_found', 'provisioning.link_disabled',
            'provisioning.local_email_not_verified', 'provisioning.user_already_linked',
            'provisioning.link_failed', 'provisioning.identity_taken',
            'provisioning.user_creation_failed', 'provisioning.email_ambiguous',
            'provisioning.email_column_missing', 'provisioning.failed',
            'provisioning.enabled', 'provisioning.unverified_email_allowed',
            'provisioning.allowed_domains_not_array',
            'role_assignment.drivers_missing', 'role_assignment.unknown_driver',
            'role_assignment.column_invalid', 'role_assignment.column_missing',
            'role_assignment.pivot_invalid', 'role_assignment.pivot_column_missing',
            'role_assignment.role_ids_missing', 'role_assignment.roles_table_invalid',
            'role_assignment.roles_column_missing', 'role_assignment.table_missing',
        ];

        foreach (['en', 'pl'] as $locale) {
            foreach ($codes as $code) {
                $key = 'filament-sso::sso.'.SsoTranslator::diagnosticKey($code);
                $translation = trans($key, [], $locale);

                $this->assertNotSame($key, $translation, "Missing {$locale} translation for {$code}.");
                $this->assertNotSame('', $translation, "Empty {$locale} translation for {$code}.");
            }
        }
    }
}
