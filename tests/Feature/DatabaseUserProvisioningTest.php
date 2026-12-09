<?php

namespace Tests\Feature;

use Filament\FilamentServiceProvider;
use Filament\Models\Contracts\FilamentUser;
use Filament\Panel;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Auth\User as AuthenticatableUser;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Livewire\LivewireServiceProvider;
use Ssulima\FilamentSso\Services\DatabaseUserResolver;
use Ssulima\FilamentSso\Services\OidcIdentityHasher;
use Tests\TestCase;

class DatabaseUserProvisioningTest extends TestCase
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
            $table->timestamp('email_verified_at')->nullable();
            $table->boolean('active')->default(true);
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

        config([
            'sso.provisioning.link_by_email' => true,
            'sso.provisioning.create_users' => true,
            'auth.guards.sso-panel' => ['driver' => 'session', 'provider' => 'provisioning-users'],
            'auth.providers.provisioning-users' => [
                'driver' => 'eloquent',
                'model' => ProvisioningUser::class,
            ],
        ]);
        app('auth')->forgetGuards();
    }

    public function test_it_links_an_existing_account_by_a_verified_email(): void
    {
        $userId = DB::table('users')->insertGetId([
            'name' => 'Existing',
            'email' => 'Existing@Example.test',
            'email_verified_at' => now(),
        ]);

        $user = $this->resolve([
            'iss' => 'https://idp.test',
            'sub' => 'subject-1',
            'email' => 'existing@example.TEST',
            'email_verified' => true,
        ]);

        $this->assertNotNull($user);
        $this->assertSame($userId, $user->getKey());
        $this->assertDatabaseHas('user_identities', [
            'user_id' => $userId,
            'provider' => 'unicorn',
            'identity_hash' => OidcIdentityHasher::hash('https://idp.test', 'subject-1'),
        ]);
    }

    public function test_it_creates_an_account_when_no_email_matches(): void
    {
        $user = $this->resolve([
            'iss' => 'https://idp.test',
            'sub' => 'subject-new',
            'email' => 'New.User@Example.test',
            'email_verified' => true,
            'name' => 'New User',
        ]);

        $this->assertNotNull($user);
        $this->assertSame('new.user@example.test', $user->getAttribute('email'));
        $this->assertSame('New User', $user->getAttribute('name'));
        $this->assertNotNull($user->getAttribute('email_verified_at'));
        $this->assertDatabaseHas('user_identities', [
            'user_id' => $user->getKey(),
            'provider' => 'unicorn',
            'identity_hash' => OidcIdentityHasher::hash('https://idp.test', 'subject-new'),
        ]);
    }

    public function test_it_refuses_an_email_that_the_provider_has_not_verified(): void
    {
        Log::spy();

        $this->assertNull($this->resolve([
            'iss' => 'https://idp.test',
            'sub' => 'subject-1',
            'email' => 'victim@example.test',
            'email_verified' => false,
        ]));

        $this->assertDatabaseCount('users', 0);
        $this->assertDatabaseCount('user_identities', 0);
        Log::shouldHaveReceived('warning')->withArgs(
            static fn (string $message, array $context): bool => ($context['reason'] ?? null) === 'provisioning.email_not_verified',
        );
    }

    public function test_it_treats_a_missing_email_verified_claim_as_unverified(): void
    {
        $this->assertNull($this->resolve([
            'iss' => 'https://idp.test',
            'sub' => 'subject-1',
            'email' => 'user@example.test',
        ]));

        $this->assertDatabaseCount('users', 0);
    }

    public function test_it_rejects_a_string_true_email_verified_claim_by_default_and_logs_the_claim_shape(): void
    {
        Log::spy();

        $this->assertNull($this->resolve([
            'iss' => 'https://idp.test',
            'sub' => 'subject-1',
            'email' => 'user@example.test',
            'email_verified' => 'true',
        ]));

        Log::shouldHaveReceived('warning')->withArgs(
            static function (string $message, array $context): bool {
                return ($context['reason'] ?? null) === 'provisioning.email_not_verified'
                    && $context['email_verified_claim'] === 'email_verified'
                    && $context['email_verified_present'] === true
                    && $context['email_verified_value_type'] === 'string'
                    && $context['email_verified_value'] === null;
            },
        );
    }

    public function test_it_accepts_a_configured_string_email_verified_value(): void
    {
        config(['sso.provisioning.verified_email_values' => [true, 'true']]);

        $user = $this->resolve([
            'iss' => 'https://idp.test',
            'sub' => 'subject-1',
            'email' => 'user@example.test',
            'email_verified' => 'true',
        ]);

        $this->assertNotNull($user);
        $this->assertDatabaseHas('user_identities', [
            'user_id' => $user->getKey(),
            'provider' => 'unicorn',
        ]);
    }

    public function test_it_supports_a_custom_email_verified_claim_name(): void
    {
        config([
            'sso.provisioning.email_verified_claim' => 'emailVerified',
        ]);

        $user = $this->resolve([
            'iss' => 'https://idp.test',
            'sub' => 'subject-1',
            'email' => 'user@example.test',
            'emailVerified' => true,
        ]);

        $this->assertNotNull($user);
    }

    public function test_it_logs_that_a_missing_email_verified_claim_is_absent(): void
    {
        Log::spy();

        $this->assertNull($this->resolve([
            'iss' => 'https://idp.test',
            'sub' => 'subject-1',
            'email' => 'user@example.test',
        ]));

        Log::shouldHaveReceived('warning')->withArgs(
            static fn (string $message, array $context): bool => ($context['reason'] ?? null) === 'provisioning.email_not_verified'
                && $context['email_verified_present'] === false
                && $context['email_verified_value_type'] === 'null',
        );
    }

    public function test_it_does_not_link_when_link_by_email_is_disabled(): void
    {
        DB::table('users')->insert([
            'name' => 'Existing',
            'email' => 'existing@example.test',
            'email_verified_at' => now(),
        ]);
        config(['sso.provisioning.link_by_email' => false]);

        $this->assertNull($this->resolve([
            'iss' => 'https://idp.test',
            'sub' => 'subject-1',
            'email' => 'existing@example.test',
            'email_verified' => true,
        ]));

        $this->assertDatabaseCount('user_identities', 0);
    }

    public function test_it_does_not_create_when_create_users_is_disabled(): void
    {
        config(['sso.provisioning.create_users' => false]);

        $this->assertNull($this->resolve([
            'iss' => 'https://idp.test',
            'sub' => 'subject-1',
            'email' => 'new@example.test',
            'email_verified' => true,
        ]));

        $this->assertDatabaseCount('users', 0);
    }

    public function test_a_provider_override_can_disable_provisioning(): void
    {
        config(['sso.providers.unicorn.provisioning' => [
            'link_by_email' => false,
            'create_users' => false,
        ]]);

        Log::spy();

        $this->assertNull($this->resolve([
            'iss' => 'https://idp.test',
            'sub' => 'subject-1',
            'email' => 'new@example.test',
            'email_verified' => true,
        ]));

        $this->assertDatabaseCount('users', 0);
        Log::shouldHaveReceived('warning')->withArgs(
            static fn (string $message, array $context): bool => ($context['reason'] ?? null) === 'identity_not_linked',
        );
    }

    public function test_a_provider_override_can_enable_provisioning_when_it_is_globally_disabled(): void
    {
        config([
            'sso.provisioning.link_by_email' => false,
            'sso.provisioning.create_users' => false,
            'sso.providers.unicorn.provisioning' => [
                'link_by_email' => true,
                'create_users' => true,
            ],
        ]);

        $user = $this->resolve([
            'iss' => 'https://idp.test',
            'sub' => 'subject-1',
            'email' => 'new@example.test',
            'email_verified' => true,
        ]);

        $this->assertNotNull($user);
        $this->assertDatabaseHas('user_identities', [
            'user_id' => $user->getKey(),
            'provider' => 'unicorn',
        ]);
    }

    public function test_it_enforces_allowed_email_domains(): void
    {
        config(['sso.provisioning.allowed_email_domains' => ['example.test']]);

        $this->assertNull($this->resolve([
            'iss' => 'https://idp.test',
            'sub' => 'subject-1',
            'email' => 'user@elsewhere.test',
            'email_verified' => true,
        ]));

        $this->assertNotNull($this->resolve([
            'iss' => 'https://idp.test',
            'sub' => 'subject-2',
            'email' => 'user@example.test',
            'email_verified' => true,
        ]));
    }

    public function test_it_enforces_allowed_providers(): void
    {
        config(['sso.provisioning.allowed_providers' => ['authentik']]);

        $this->assertNull($this->resolve([
            'iss' => 'https://idp.test',
            'sub' => 'subject-1',
            'email' => 'user@example.test',
            'email_verified' => true,
        ]));

        $this->assertDatabaseCount('users', 0);
    }

    public function test_an_existing_identity_link_wins_over_the_email(): void
    {
        $linkedId = DB::table('users')->insertGetId([
            'name' => 'Linked',
            'email' => 'linked@example.test',
            'email_verified_at' => now(),
        ]);
        DB::table('users')->insertGetId([
            'name' => 'Same email',
            'email' => 'taken@example.test',
            'email_verified_at' => now(),
        ]);
        DB::table('user_identities')->insert([
            'user_id' => $linkedId,
            'provider' => 'unicorn',
            'identity_hash' => OidcIdentityHasher::hash('https://idp.test', 'subject-1'),
            'linked_at' => now(),
        ]);

        $user = $this->resolve([
            'iss' => 'https://idp.test',
            'sub' => 'subject-1',
            'email' => 'taken@example.test',
            'email_verified' => true,
        ]);

        $this->assertSame($linkedId, $user?->getKey());
        $this->assertDatabaseCount('user_identities', 1);
    }

    public function test_it_refuses_a_second_identity_for_the_same_user_and_provider(): void
    {
        $userId = DB::table('users')->insertGetId([
            'name' => 'Existing',
            'email' => 'existing@example.test',
            'email_verified_at' => now(),
        ]);
        DB::table('user_identities')->insert([
            'user_id' => $userId,
            'provider' => 'unicorn',
            'identity_hash' => OidcIdentityHasher::hash('https://idp.test', 'old-subject'),
            'linked_at' => now(),
        ]);

        $this->assertNull($this->resolve([
            'iss' => 'https://idp.test',
            'sub' => 'new-subject',
            'email' => 'existing@example.test',
            'email_verified' => true,
        ]));

        $this->assertDatabaseCount('user_identities', 1);
    }

    public function test_it_does_not_log_the_email_address(): void
    {
        Log::spy();

        $this->resolve([
            'iss' => 'https://idp.test',
            'sub' => 'subject-new',
            'email' => 'private.address@example.test',
            'email_verified' => true,
            'name' => 'Private',
        ]);

        foreach (['info', 'warning'] as $level) {
            Log::shouldNotHaveReceived($level, static function (string $message, array $context): bool {
                return in_array('private.address@example.test', $context, true);
            });
        }
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function resolve(array $claims): mixed
    {
        return (new DatabaseUserResolver)->resolve(
            'unicorn',
            $claims,
            Panel::make()->id('admin')->authGuard('sso-panel'),
            'administrator',
        );
    }
}

class ProvisioningUser extends AuthenticatableUser implements FilamentUser
{
    protected $table = 'users';

    protected $guarded = [];

    public $timestamps = false;

    public function canAccessPanel(Panel $panel): bool
    {
        return (bool) $this->active;
    }
}
