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
use Tests\TestCase;

class SsoUnlinkCommandTest extends TestCase
{
    private string $identityHash;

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

        Schema::create('users', function (Blueprint $table): void {
            $table->id();
            $table->string('name');
            $table->string('email')->unique();
        });

        Schema::create('user_identities', function (Blueprint $table): void {
            $table->id();
            $table->unsignedBigInteger('user_id');
            $table->string('provider', 64);
            $table->char('identity_hash', 64);
            $table->timestamp('linked_at');
        });

        DB::table('users')->insert([
            ['id' => 1, 'name' => 'First user', 'email' => 'first@example.test'],
            ['id' => 2, 'name' => 'Second user', 'email' => 'second@example.test'],
        ]);

        $this->identityHash = OidcIdentityHasher::hash('https://idp.test', 'subject-1');

        DB::table('user_identities')->insert([
            'user_id' => 1,
            'provider' => 'unicorn',
            'identity_hash' => $this->identityHash,
            'linked_at' => now(),
        ]);

        config(['sso.providers.unicorn' => [
            'name' => 'Unicorn',
            'issuer' => 'https://idp.test',
            'client_id' => 'client',
            'client_secret' => 'secret',
        ]]);

        app(PanelRegistry::class)->register(
            Panel::make()->id('dashboard')->path('dashboard')->authGuard('web')->login()->plugin(SsoPlugin::make()),
        );

        config(['auth.providers.users' => ['driver' => 'eloquent', 'model' => UnlinkCommandUser::class]]);
        app('auth')->forgetGuards();
    }

    public function test_it_unlinks_an_identity_with_issuer_and_subject(): void
    {
        $this->artisan('sso:unlink', [
            'provider' => 'unicorn',
            'user' => 'first@example.test',
            '--issuer' => 'https://idp.test',
            '--subject' => 'subject-1',
            '--panel' => 'dashboard',
            '--yes' => true,
        ])->assertSuccessful();

        $this->assertDatabaseMissing('user_identities', ['identity_hash' => $this->identityHash]);
    }

    public function test_it_unlinks_an_identity_by_hash_without_a_user(): void
    {
        $this->artisan('sso:unlink', [
            'provider' => 'unicorn',
            '--hash' => $this->identityHash,
            '--yes' => true,
        ])->assertSuccessful();

        $this->assertDatabaseCount('user_identities', 0);
    }

    public function test_it_aborts_when_confirmation_is_declined(): void
    {
        $this->artisan('sso:unlink', [
            'provider' => 'unicorn',
            '--hash' => $this->identityHash,
        ])->expectsConfirmation(
            'Unlink provider "unicorn" identity '.$this->identityHash.' from user ID 1?',
            'no',
        )->assertFailed();

        $this->assertDatabaseHas('user_identities', ['identity_hash' => $this->identityHash]);
    }

    public function test_it_refuses_a_user_that_does_not_own_the_identity(): void
    {
        $this->artisan('sso:unlink', [
            'provider' => 'unicorn',
            'user' => 'second@example.test',
            '--hash' => $this->identityHash,
            '--panel' => 'dashboard',
            '--yes' => true,
        ])->expectsOutputToContain('linked to user ID 1')
            ->assertFailed();

        $this->assertDatabaseHas('user_identities', ['identity_hash' => $this->identityHash]);
    }

    public function test_it_reports_an_unknown_identity(): void
    {
        $this->artisan('sso:unlink', [
            'provider' => 'unicorn',
            '--hash' => str_repeat('a', 64),
            '--yes' => true,
        ])->expectsOutputToContain('No user_identities row matches')
            ->assertFailed();
    }

    public function test_it_rejects_an_invalid_hash(): void
    {
        $this->artisan('sso:unlink', [
            'provider' => 'unicorn',
            '--hash' => 'not-a-hash',
            '--yes' => true,
        ])->expectsOutputToContain('Pass --issuer and --subject')
            ->assertFailed();
    }
}

class UnlinkCommandUser extends \Illuminate\Foundation\Auth\User
{
    protected $table = 'users';

    protected $guarded = [];

    public $timestamps = false;
}
