<?php

namespace Tests\Feature;

use Filament\FilamentServiceProvider;
use Filament\Panel;
use Filament\PanelRegistry;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Livewire\LivewireServiceProvider;
use Ssulima\FilamentSso\Filament\SsoPlugin;
use Ssulima\FilamentSso\Services\OidcIdentityHasher;
use Ssulima\FilamentSso\Services\SsoIdentityLinkInspector;
use Tests\TestCase;

class SsoIdentityLinkInspectorTest extends TestCase
{
    protected function getPackageProviders($app): array
    {
        return [
            ...parent::getPackageProviders($app),
            LivewireServiceProvider::class,
            FilamentServiceProvider::class,
        ];
    }

    protected function setUp(): void
    {
        parent::setUp();

        $this->createSchema();
    }

    public function test_it_explains_that_the_identity_is_not_linked(): void
    {
        $this->insertUser(1, active: true);

        $diagnostics = $this->inspect('unicorn', [
            'issuer' => 'https://auth.example.test/application/o/app',
            'subject' => 'first-login-subject',
        ]);

        $this->assertContains('identity.not_linked', $this->codes($diagnostics));
        $this->assertContains('identity.provider_has_no_rows', $this->codes($diagnostics));
        $this->assertDiagnosticLevel($diagnostics, 'identity.not_linked', 'error');
    }

    public function test_it_reports_a_row_linked_under_another_provider(): void
    {
        $userId = $this->insertUser(1, active: true);
        $this->insertIdentity($userId, 'other-provider', OidcIdentityHasher::hash('https://idp.test', 'subject-1'));

        $diagnostics = $this->inspect('unicorn', ['issuer' => 'https://idp.test', 'subject' => 'subject-1']);

        $this->assertContains('identity.linked_to_other_provider', $this->codes($diagnostics));
    }

    public function test_it_detects_the_legacy_hash_written_before_the_format_change(): void
    {
        $userId = $this->insertUser(1, active: true);
        $issuer = 'https://idp.test';
        $subject = 'subject-1';
        $this->insertIdentity($userId, 'unicorn', hash('sha256', $issuer."\0".$subject));

        $diagnostics = $this->inspect('unicorn', ['issuer' => $issuer, 'subject' => $subject]);

        $this->assertContains('identity.linked_with_legacy_hash', $this->codes($diagnostics));
        $this->assertDiagnosticLevel($diagnostics, 'identity.linked_with_legacy_hash', 'error');
    }

    public function test_it_detects_a_trailing_slash_issuer_variant(): void
    {
        $userId = $this->insertUser(1, active: true);
        $issuer = 'https://idp.test/application/o/app';
        $this->insertIdentity($userId, 'unicorn', OidcIdentityHasher::hash($issuer.'/', 'subject-1'));

        $diagnostics = $this->inspect('unicorn', ['issuer' => $issuer, 'subject' => 'subject-1']);

        $this->assertContains('identity.linked_with_issuer_variant', $this->codes($diagnostics));
    }

    public function test_it_confirms_a_correct_link_and_the_linked_user(): void
    {
        $userId = $this->insertUser(1, active: true);
        $this->insertIdentity($userId, 'unicorn', OidcIdentityHasher::hash('https://idp.test', 'subject-1'));
        $this->registerPanel();

        $diagnostics = $this->inspect('unicorn', [
            'issuer' => 'https://idp.test',
            'subject' => 'subject-1',
            'panel' => 'admin',
        ]);

        $this->assertContains('identity.linked', $this->codes($diagnostics));
        $this->assertContains('identity.linked_user_found', $this->codes($diagnostics));
        $this->assertContains('identity.panel_access_ok', $this->codes($diagnostics));
        $this->assertNotContains('identity.not_linked', $this->codes($diagnostics));
    }

    public function test_it_reports_a_link_that_points_to_a_deleted_user(): void
    {
        $userId = $this->insertUser(1, active: true);
        $this->insertIdentity($userId, 'unicorn', OidcIdentityHasher::hash('https://idp.test', 'subject-1'));
        DB::table('users')->where('id', $userId)->delete();
        $this->registerPanel();

        $diagnostics = $this->inspect('unicorn', [
            'issuer' => 'https://idp.test',
            'subject' => 'subject-1',
            'panel' => 'admin',
        ]);

        $this->assertContains('identity.linked_user_missing', $this->codes($diagnostics));
    }

    public function test_it_reports_panel_access_denied(): void
    {
        $userId = $this->insertUser(1, active: false);
        $this->insertIdentity($userId, 'unicorn', OidcIdentityHasher::hash('https://idp.test', 'subject-1'));
        $this->registerPanel();

        $diagnostics = $this->inspect('unicorn', [
            'issuer' => 'https://idp.test',
            'subject' => 'subject-1',
            'panel' => 'admin',
        ]);

        $this->assertContains('identity.panel_access_denied', $this->codes($diagnostics));
    }

    public function test_it_accepts_the_identity_hash_from_the_logs(): void
    {
        $userId = $this->insertUser(1, active: true);
        $hash = OidcIdentityHasher::hash('https://idp.test', 'subject-1');
        $this->insertIdentity($userId, 'unicorn', $hash);

        $diagnostics = $this->inspect('unicorn', ['hash' => $hash]);

        $this->assertContains('identity.linked', $this->codes($diagnostics));
    }

    public function test_it_requires_an_identity_hash_or_issuer_and_subject(): void
    {
        $diagnostics = $this->inspect('unicorn', []);

        $this->assertContains('identity.input_missing', $this->codes($diagnostics));
    }

    public function test_the_command_exits_non_zero_when_the_identity_is_not_linked(): void
    {
        $this->artisan('sso:identity', [
            'provider' => 'unicorn',
            '--issuer' => 'https://idp.test',
            '--subject' => 'subject-1',
        ])->expectsOutputToContain('No user_identities row matches this identity')
            ->assertFailed();
    }

    public function test_the_command_succeeds_for_a_linked_identity(): void
    {
        $userId = $this->insertUser(1, active: true);
        $this->insertIdentity($userId, 'unicorn', OidcIdentityHasher::hash('https://idp.test', 'subject-1'));
        $this->registerPanel();

        $this->artisan('sso:identity', [
            'provider' => 'unicorn',
            '--issuer' => 'https://idp.test',
            '--subject' => 'subject-1',
            '--panel' => 'admin',
        ])->assertSuccessful();
    }

    /**
     * @param  array{issuer?: string, subject?: string, hash?: string, panel?: string}  $input
     * @return list<array{level: string, code: string, subject: string, message: string}>
     */
    private function inspect(string $provider, array $input): array
    {
        return app(SsoIdentityLinkInspector::class)->inspect(
            $provider,
            $input['issuer'] ?? null,
            $input['subject'] ?? null,
            $input['hash'] ?? null,
            $input['panel'] ?? null,
        );
    }

    /**
     * @param  list<array{level: string, code: string}>  $diagnostics
     * @return list<string>
     */
    private function codes(array $diagnostics): array
    {
        return array_column($diagnostics, 'code');
    }

    /**
     * @param  list<array{level: string, code: string}>  $diagnostics
     */
    private function assertDiagnosticLevel(array $diagnostics, string $code, string $level): void
    {
        foreach ($diagnostics as $diagnostic) {
            if ($diagnostic['code'] === $code) {
                $this->assertSame($level, $diagnostic['level']);

                return;
            }
        }

        $this->fail("Diagnostic {$code} not found.");
    }

    private function createSchema(): void
    {
        Schema::create('users', function (Blueprint $table): void {
            $table->id();
            $table->string('name');
            $table->string('email')->unique();
            $table->boolean('active');
        });

        Schema::create('user_identities', function (Blueprint $table): void {
            $table->id();
            $table->unsignedBigInteger('user_id');
            $table->string('provider', 64);
            $table->char('identity_hash', 64);
            $table->timestamp('linked_at');
        });
    }

    private function insertUser(int $id, bool $active): int
    {
        DB::table('users')->insert([
            'id' => $id,
            'name' => 'User '.$id,
            'email' => "user{$id}@example.test",
            'active' => $active,
        ]);

        return $id;
    }

    private function insertIdentity(int $userId, string $provider, string $hash): void
    {
        DB::table('user_identities')->insert([
            'user_id' => $userId,
            'provider' => $provider,
            'identity_hash' => $hash,
            'linked_at' => now(),
        ]);
    }

    private function registerPanel(): void
    {
        app(PanelRegistry::class)->register(
            Panel::make()
                ->id('admin')
                ->path('admin')
                ->authGuard('web')
                ->login()
                ->plugin(SsoPlugin::make()),
        );

        config([
            'auth.providers.users' => [
                'driver' => 'eloquent',
                'model' => LinkInspectorUser::class,
            ],
        ]);

        app('auth')->forgetGuards();
    }
}

class LinkInspectorUser extends \Illuminate\Foundation\Auth\User implements \Filament\Models\Contracts\FilamentUser
{
    protected $table = 'users';

    protected $guarded = [];

    public $timestamps = false;

    public function canAccessPanel(Panel $panel): bool
    {
        return (bool) $this->active;
    }
}
