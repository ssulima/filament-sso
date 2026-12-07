<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // Adapt the foreign key and user_id column before migration for custom user tables or key types.
        Schema::create('user_identities', function (Blueprint $table): void {
            $table->id();
            $table->foreignId('user_id')->constrained()->cascadeOnDelete();
            $table->string('provider', 64);
            $table->char('identity_hash', 64);
            $table->timestamp('linked_at');
            $table->unique(['user_id', 'provider']);
            $table->unique(['provider', 'identity_hash']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('user_identities');
    }
};
