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

class SsoLinkCommandTest extends TestCase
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
            $table->unique(['user_id', 'provider']);
            $table->unique(['provider', 'identity_hash']);
        });

        DB::table('users')->insert([
            ['id' => 1, 'name' => 'Password user', 'email' => 'existing@example.test'],
            ['id' => 2, 'name' => 'Other user', 'email' => 'other@example.test'],
        ]);

        config(['sso.providers.unicorn' => [
            'name' => 'Unicorn',
            'issuer' => 'https://auth.example.test/application/o/app/',
            'client_id' => 'client',
            'client_secret' => 'secret',
        ]]);

        app(PanelRegistry::class)->register(
            Panel::make()->id('dashboard')->path('dashboard')->authGuard('web')->login()->plugin(SsoPlugin::make()),
        );

        config(['auth.providers.users' => ['driver' => 'eloquent', 'model' => LinkCommandUser::class]]);
        app('auth')->forgetGuards();
    }

    public function test_it_links_an_existing_account_by_email(): void
    {
        $hash = OidcIdentityHasher::hash('https://auth.example.test/application/o/app/', 'first-login-subject');

        $this->artisan('sso:link', [
            'provider' => 'unicorn',
            'user' => 'existing@example.test',
            '--issuer' => 'https://auth.example.test/application/o/app/',
            '--subject' => 'first-login-subject',
            '--panel' => 'dashboard',
        ])->expectsConfirmation('Link user ID 1 (existing@example.test) to provider "unicorn" with identity '.$hash.'?', 'yes')
            ->assertSuccessful();

        $this->assertDatabaseHas('user_identities', [
            'user_id' => 1,
            'provider' => 'unicorn',
            'identity_hash' => $hash,
        ]);
    }

    public function test_it_refuses_to_move_an_identity_linked_to_another_user(): void
    {
        $hash = OidcIdentityHasher::hash('https://auth.example.test/application/o/app/', 'subject-1');
        DB::table('user_identities')->insert([
            'user_id' => 2,
            'provider' => 'unicorn',
            'identity_hash' => $hash,
            'linked_at' => now(),
        ]);

        $this->artisan('sso:link', [
            'provider' => 'unicorn',
            'user' => 'existing@example.test',
            '--issuer' => 'https://auth.example.test/application/o/app/',
            '--subject' => 'subject-1',
            '--panel' => 'dashboard',
        ])->expectsOutputToContain('already linked to user ID 2')
            ->assertFailed();

        $this->assertDatabaseHas('user_identities', ['user_id' => 2, 'identity_hash' => $hash]);
        $this->assertDatabaseMissing('user_identities', ['user_id' => 1]);
    }

    public function test_it_refuses_to_replace_a_different_link_without_force(): void
    {
        DB::table('user_identities')->insert([
            'user_id' => 1,
            'provider' => 'unicorn',
            'identity_hash' => str_repeat('a', 64),
            'linked_at' => now(),
        ]);

        $this->artisan('sso:link', [
            'provider' => 'unicorn',
            'user' => 'existing@example.test',
            '--issuer' => 'https://auth.example.test/application/o/app/',
            '--subject' => 'subject-1',
            '--panel' => 'dashboard',
        ])->expectsOutputToContain('already has a different identity linked')
            ->assertFailed();
    }

    public function test_it_replaces_a_link_with_force(): void
    {
        DB::table('user_identities')->insert([
            'user_id' => 1,
            'provider' => 'unicorn',
            'identity_hash' => str_repeat('a', 64),
            'linked_at' => now(),
        ]);
        $hash = OidcIdentityHasher::hash('https://auth.example.test/application/o/app/', 'subject-1');

        $this->artisan('sso:link', [
            'provider' => 'unicorn',
            'user' => '1',
            '--issuer' => 'https://auth.example.test/application/o/app/',
            '--subject' => 'subject-1',
            '--panel' => 'dashboard',
            '--force' => true,
        ])->expectsConfirmation(
            'Link user ID 1 (existing@example.test) to provider "unicorn" with identity '.$hash.'?',
            'yes',
        )->assertSuccessful();

        $this->assertDatabaseHas('user_identities', ['user_id' => 1, 'identity_hash' => $hash]);
        $this->assertDatabaseMissing('user_identities', ['user_id' => 1, 'identity_hash' => str_repeat('a', 64)]);
    }

    public function test_it_aborts_when_confirmation_is_declined(): void
    {
        $hash = OidcIdentityHasher::hash('https://auth.example.test/application/o/app/', 'subject-1');

        $this->artisan('sso:link', [
            'provider' => 'unicorn',
            'user' => 'existing@example.test',
            '--issuer' => 'https://auth.example.test/application/o/app/',
            '--subject' => 'subject-1',
            '--panel' => 'dashboard',
        ])->expectsConfirmation(
            'Link user ID 1 (existing@example.test) to provider "unicorn" with identity '.$hash.'?',
            'no',
        )->assertFailed();

        $this->assertDatabaseCount('user_identities', 0);
    }

    public function test_the_yes_option_skips_the_confirmation_prompt(): void
    {
        $hash = OidcIdentityHasher::hash('https://auth.example.test/application/o/app/', 'subject-1');

        $this->artisan('sso:link', [
            'provider' => 'unicorn',
            'user' => 'existing@example.test',
            '--issuer' => 'https://auth.example.test/application/o/app/',
            '--subject' => 'subject-1',
            '--panel' => 'dashboard',
            '--yes' => true,
        ])->assertSuccessful();

        $this->assertDatabaseHas('user_identities', [
            'user_id' => 1,
            'provider' => 'unicorn',
            'identity_hash' => $hash,
        ]);
    }

    public function test_it_rejects_a_mismatched_hash_option(): void
    {
        $this->artisan('sso:link', [
            'provider' => 'unicorn',
            'user' => 'existing@example.test',
            '--issuer' => 'https://auth.example.test/application/o/app/',
            '--subject' => 'subject-1',
            '--hash' => str_repeat('b', 64),
            '--panel' => 'dashboard',
        ])->expectsOutputToContain('does not match the computed hash')
            ->assertFailed();
    }

    public function test_it_rejects_an_unknown_user(): void
    {
        $this->artisan('sso:link', [
            'provider' => 'unicorn',
            'user' => 'missing@example.test',
            '--issuer' => 'https://auth.example.test/application/o/app/',
            '--subject' => 'subject-1',
            '--panel' => 'dashboard',
        ])->expectsOutputToContain('No local user matches')
            ->assertFailed();
    }
}

class LinkCommandUser extends \Illuminate\Foundation\Auth\User
{
    protected $table = 'users';

    protected $guarded = [];

    public $timestamps = false;
}
