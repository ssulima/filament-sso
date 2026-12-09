<?php

namespace Tests\Unit;

use PHPUnit\Framework\TestCase;
use Ssulima\FilamentSso\Services\SsoClaimRedactor;

class SsoClaimRedactorTest extends TestCase
{
    public function test_it_keeps_protocol_values_and_redacts_sensitive_claims(): void
    {
        $redacted = SsoClaimRedactor::redact([
            'iss' => 'https://idp.test',
            'aud' => ['client-id'],
            'azp' => 'client-id',
            'exp' => 1765000000,
            'iat' => 1764999900,
            'email_verified' => 'true',
            'sub' => 'subject-123',
            'email' => 'John.Doe@Example.COM',
            'name' => 'John Doe',
            'given_name' => 'John',
            'preferred_username' => 'jdoe',
            'nonce' => 'secret-nonce',
            'groups' => ['admins', 'viewers'],
            'custom_object' => ['a' => 'secret'],
        ]);

        $this->assertSame('https://idp.test', $redacted['iss']);
        $this->assertSame(['client-id'], $redacted['aud']);
        $this->assertSame('client-id', $redacted['azp']);
        $this->assertSame(1765000000, $redacted['exp']);
        $this->assertSame('true', $redacted['email_verified']);

        $this->assertSame(['redacted' => true, 'type' => 'string', 'domain' => 'example.com'], $redacted['email']);
        $this->assertSame(['redacted' => true, 'type' => 'string'], $redacted['sub']);
        $this->assertSame(['redacted' => true, 'type' => 'string'], $redacted['nonce']);
        $this->assertSame(['redacted' => true, 'type' => 'list', 'count' => 2], $redacted['groups']);
        $this->assertSame(['redacted' => true, 'type' => 'array', 'count' => 1], $redacted['custom_object']);

        $serialized = strtolower((string) json_encode($redacted));

        foreach (['john doe', 'jdoe', 'subject-123', 'secret-nonce', 'admins', 'viewers', 'john.doe@example.com'] as $secret) {
            $this->assertStringNotContainsString($secret, $serialized);
        }

        $this->assertStringContainsString('example.com', $serialized);
    }

    public function test_it_preserves_boolean_types_for_verification_flags(): void
    {
        $redacted = SsoClaimRedactor::redact(['email_verified' => true]);

        $this->assertTrue($redacted['email_verified']);
    }
}
