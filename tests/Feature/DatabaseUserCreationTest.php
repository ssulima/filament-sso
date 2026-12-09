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
use Tests\TestCase;

class DatabaseUserCreationTest extends TestCase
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

        config([
            'sso.provisioning.link_by_email' => true,
            'sso.provisioning.create_users' => true,
            'auth.guards.sso-panel' => ['driver' => 'session', 'provider' => 'creation-users'],
            'auth.providers.creation-users' => [
                'driver' => 'eloquent',
                'model' => CreationTestUser::class,
            ],
        ]);
        app('auth')->forgetGuards();
    }

    public function test_it_creates_the_account_with_a_random_password_for_a_not_null_column(): void
    {
        $this->createSchema(passwordNotNull: true);

        $user = $this->resolve('new.user@example.test');

        $this->assertNotNull($user);
        $this->assertSame('new.user@example.test', $user->getAttribute('email'));
        $this->assertMatchesRegularExpression('/^\$2[aby]\$/', (string) $user->getAttribute('password'));
        $this->assertDatabaseHas('user_identities', [
            'user_id' => $user->getKey(),
            'provider' => 'unicorn',
        ]);
    }

    public function test_it_can_omit_the_password_column_entirely(): void
    {
        $this->createSchema(passwordNotNull: false);
        config(['sso.provisioning.password_strategy' => 'omit']);

        $user = $this->resolve('new.user@example.test');

        $this->assertNotNull($user);
        $this->assertNull($user->getAttribute('password'));
    }

    public function test_it_falls_back_to_the_name_column_when_name_column_is_misconfigured(): void
    {
        $this->createSchema(passwordNotNull: true);
        config(['sso.provisioning.name_column' => 'nickname']);

        $user = $this->resolve('new.user@example.test');

        $this->assertNotNull($user);
        $this->assertSame('New User', $user->getAttribute('name'));
    }

    public function test_it_logs_the_database_error_without_the_email_or_password_hash_when_creation_fails(): void
    {
        $this->createSchema(passwordNotNull: true, requireUsername: true);

        Log::spy();

        $this->assertNull($this->resolve('private.person@example.test'));

        Log::shouldHaveReceived('warning')->withArgs(
            static function (string $message, array $context): bool {
                if ($message !== 'SSO user creation failed.') {
                    return false;
                }

                $error = strtolower((string) ($context['database_error'] ?? ''));

                return ($context['reason'] ?? null) === 'provisioning.user_creation_failed'
                    && ($context['table'] ?? null) === 'users'
                    && str_contains($error, 'username')
                    && ! str_contains($error, 'private.person@example.test')
                    && ! str_contains($error, '$2y$');
            },
        );
    }

    private function createSchema(bool $passwordNotNull, bool $requireUsername = false): void
    {
        Schema::dropIfExists('user_identities');
        Schema::dropIfExists('users');

        Schema::create('users', function (Blueprint $table) use ($passwordNotNull, $requireUsername): void {
            $table->id();
            $table->string('name');
            $table->string('email')->unique();
            $table->string('password')->nullable($passwordNotNull === false);
            $table->boolean('active')->default(true);

            if ($requireUsername) {
                $table->string('username');
            }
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
    }

    private function resolve(string $email): mixed
    {
        return (new DatabaseUserResolver)->resolve(
            'unicorn',
            [
                'iss' => 'https://idp.test',
                'sub' => 'subject-new',
                'email' => $email,
                'email_verified' => true,
                'name' => 'New User',
            ],
            Panel::make()->id('admin')->authGuard('sso-panel'),
            'administrator',
        );
    }
}

class CreationTestUser extends AuthenticatableUser implements FilamentUser
{
    protected $table = 'users';

    protected $guarded = [];

    public $timestamps = false;

    public function canAccessPanel(Panel $panel): bool
    {
        return (bool) $this->active;
    }
}
