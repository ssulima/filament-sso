<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // This schema is an extension point; the package does not process link requests.
        Schema::create('sso_link_requests', function (Blueprint $table): void {
            $table->id();
            $table->foreignId('user_id')->constrained()->cascadeOnDelete();
            $table->string('provider', 64);
            $table->char('identity_hash', 64);
            $table->char('token_hash', 64)->unique();
            $table->timestamp('expires_at');
            $table->timestamp('consumed_at')->nullable();
            $table->unsignedSmallInteger('send_attempts')->default(0);
            $table->timestamp('last_sent_at')->nullable();
            $table->timestamps();
            $table->unique(['user_id', 'provider', 'identity_hash'], 'sso_link_request_identity_unique');
            $table->index(['user_id', 'consumed_at', 'expires_at'], 'sso_link_request_pending_index');
            $table->index(['user_id', 'last_sent_at'], 'sso_link_request_rate_limit_index');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('sso_link_requests');
    }
};
