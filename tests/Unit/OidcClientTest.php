<?php

namespace Tests\Unit;

use Illuminate\Http\Client\Request as ClientRequest;
use Illuminate\Support\Facades\Http;
use Ssulima\FilamentSso\Exceptions\OidcException;
use Ssulima\FilamentSso\Services\OidcClient;
use Tests\TestCase;

class OidcClientTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config(['sso.providers.workforce' => [
            'issuer' => 'https://id.example.test',
            'client_id' => 'test-client',
            'client_secret' => 'test-secret',
        ]]);
    }

    public function test_it_builds_an_authorization_request_with_state_nonce_and_pkce(): void
    {
        Http::fake([
            'https://id.example.test/.well-known/openid-configuration' => Http::response([
                'issuer' => 'https://id.example.test',
                'authorization_endpoint' => 'https://id.example.test/authorize',
                'token_endpoint' => 'https://id.example.test/token',
                'jwks_uri' => 'https://id.example.test/keys',
            ]),
        ]);

        $request = (new OidcClient)->createAuthorizationRequest('workforce', 'https://app.example.test/auth/sso/workforce/callback');
        parse_str((string) parse_url($request['url'], PHP_URL_QUERY), $query);

        $this->assertSame('https://id.example.test/authorize', strtok($request['url'], '?'));
        $this->assertSame($request['state'], $query['state']);
        $this->assertSame($request['nonce'], $query['nonce']);
        $this->assertSame('S256', $query['code_challenge_method']);
        $this->assertSame(
            rtrim(strtr(base64_encode(hash('sha256', $request['code_verifier'], true)), '+/', '-_'), '='),
            $query['code_challenge'],
        );
        $this->assertSame('openid profile email', $query['scope']);
    }

    public function test_it_rejects_invalid_provider_configuration_and_claim_shapes(): void
    {
        $client = new OidcClient;

        $this->assertNull($client->provider('Workforce'));
        $this->assertFalse($client->isConfigured('missing'));
        $this->assertNull($client->claimList('workforce', ['groups' => 'admins'], 'groups_claim', 'groups'));
        $this->assertSame(['admins', '42'], $client->claimList('workforce', ['groups' => ['admins', 42]], 'groups_claim', 'groups'));
    }

    public function test_it_validates_a_signed_id_token_and_preserves_json_object_claim_types(): void
    {
        $claims = [
            ...$this->validClaims(),
            'groups' => ['admins'],
            'numeric_groups' => (object) ['0' => 'admins'],
        ];
        $validatedClaims = $this->authenticateWithToken($claims);
        $client = new OidcClient;

        $this->assertSame(['admins'], $client->claimList('workforce', $validatedClaims, 'groups_claim', 'groups'));
        config(['sso.providers.workforce.groups_claim' => 'numeric_groups']);
        $this->assertNull($client->claimList('workforce', $validatedClaims, 'groups_claim', 'groups'));
    }

    public function test_it_rejects_tokens_with_invalid_issuer_audience_or_nonce(): void
    {
        $cases = [
            'issuer' => [['iss' => 'https://attacker.example.test'], 'invalid_claims'],
            'audience' => [['aud' => 'another-client'], 'invalid_claims'],
            'nonce' => [['nonce' => 'another-nonce'], 'invalid_claims'],
        ];

        foreach ($cases as $name => [$overrides, $reason]) {
            try {
                $this->authenticateWithToken(array_replace($this->validClaims(), $overrides));
                $this->fail("The token with invalid {$name} was accepted.");
            } catch (OidcException $exception) {
                $this->assertSame($reason, $exception->reason, "Unexpected rejection for {$name}.");
            }
        }
    }

    public function test_it_rejects_an_expired_id_token(): void
    {
        $claims = $this->validClaims();
        $claims['exp'] = 1;

        $this->assertRejectedToken($claims, 'invalid_token_time');
    }

    public function test_it_rejects_an_id_token_issued_in_the_future(): void
    {
        $claims = $this->validClaims();
        $claims['iat'] = now()->addMinutes(2)->timestamp;

        $this->assertRejectedToken($claims, 'invalid_token_time');
    }

    public function test_it_rejects_an_id_token_that_is_not_yet_valid(): void
    {
        $claims = $this->validClaims();
        $claims['nbf'] = now()->addMinutes(2)->timestamp;

        $this->assertRejectedToken($claims, 'invalid_token_time');
    }

    public function test_it_rejects_a_short_rsa_modulus_even_when_padded_with_zero_bytes(): void
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 1024]);
        $this->assertNotFalse($key);
        $details = openssl_pkey_get_details($key);
        $this->assertIsArray($details);
        $jwk = $this->jwkFromDetails($details);
        $jwk['n'] = $this->base64UrlEncode(str_repeat("\0", 128).$details['rsa']['n']);

        try {
            $this->authenticateWithToken($this->validClaims(), $jwk, $key);
            $this->fail('A short RSA modulus padded with zero bytes was accepted.');
        } catch (OidcException $exception) {
            $this->assertSame('invalid_signing_key_size', $exception->reason);
        }
    }

    public function test_it_rejects_an_id_token_signed_by_a_different_key(): void
    {
        $signingKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        $differentKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        $this->assertNotFalse($differentKey);
        $details = openssl_pkey_get_details($differentKey);
        $this->assertIsArray($details);

        try {
            $this->authenticateWithToken($this->validClaims(), $this->jwkFromDetails($details), $signingKey);
            $this->fail('The token signed by a different key was accepted.');
        } catch (OidcException $exception) {
            $this->assertSame('invalid_signature', $exception->reason);
        }
    }

    public function test_it_rejects_untrusted_additional_audiences(): void
    {
        $claims = $this->validClaims();
        $claims['aud'] = ['test-client', 'untrusted-client'];
        $claims['azp'] = 'test-client';

        $this->assertRejectedToken($claims, 'invalid_audience');
    }

    public function test_it_accepts_an_explicitly_trusted_additional_audience(): void
    {
        config(['sso.providers.workforce.trusted_audiences' => ['trusted-client']]);
        $claims = $this->validClaims();
        $claims['aud'] = ['test-client', 'trusted-client'];
        $claims['azp'] = 'test-client';

        $this->assertSame($claims['aud'], $this->authenticateWithToken($claims)['aud']);
    }

    public function test_it_allows_configured_endpoint_origins_and_preserves_authorization_query_parameters(): void
    {
        config(['sso.providers.workforce.allowed_endpoint_origins' => ['https://oauth2.example.test', 'https://keys.example.test']]);
        $metadata = [
            'issuer' => 'https://id.example.test',
            'authorization_endpoint' => 'https://id.example.test/authorize?tenant=example',
            'token_endpoint' => 'https://oauth2.example.test/token',
            'jwks_uri' => 'https://keys.example.test/jwks',
        ];
        Http::fake(['https://id.example.test/.well-known/openid-configuration' => Http::response($metadata)]);

        $request = (new OidcClient)->createAuthorizationRequest('workforce', 'https://app.example.test/callback');
        parse_str((string) parse_url($request['url'], PHP_URL_QUERY), $query);

        $this->assertSame('example', $query['tenant']);
        $this->assertSame($request['state'], $query['state']);
    }

    public function test_it_uses_configured_cross_origin_token_and_jwks_endpoints_with_query_parameters(): void
    {
        config(['sso.providers.workforce.allowed_endpoint_origins' => ['https://oauth2.example.test', 'https://keys.example.test']]);
        $tokenEndpoint = 'https://oauth2.example.test/token?tenant=example';

        $this->assertSame(
            'user-123',
            $this->authenticateWithToken($this->validClaims(), metadataOverrides: [
                'token_endpoint' => $tokenEndpoint,
                'jwks_uri' => 'https://keys.example.test/jwks',
            ])['sub'],
        );

        Http::assertSent(static fn (ClientRequest $request): bool => $request->url() === $tokenEndpoint);
    }

    public function test_it_rejects_endpoint_origins_not_explicitly_trusted(): void
    {
        Http::fake(['https://id.example.test/.well-known/openid-configuration' => Http::response([
            'issuer' => 'https://id.example.test',
            'authorization_endpoint' => 'https://attacker.example.test/authorize',
            'token_endpoint' => 'https://id.example.test/token',
            'jwks_uri' => 'https://id.example.test/keys',
        ])]);

        try {
            (new OidcClient)->createAuthorizationRequest('workforce', 'https://app.example.test/callback');
            $this->fail('An endpoint from an untrusted origin was accepted.');
        } catch (OidcException $exception) {
            $this->assertSame('untrusted_endpoint', $exception->reason);
        }
    }

    public function test_it_form_encodes_client_secret_basic_credentials(): void
    {
        $clientId = 'client:id +%';
        $clientSecret = 'secret:+% value';
        config(['sso.providers.workforce.client_id' => $clientId, 'sso.providers.workforce.client_secret' => $clientSecret]);
        $claims = $this->validClaims();
        $claims['aud'] = $clientId;

        $this->authenticateWithToken($claims);

        $expectedAuthorization = 'Basic '.base64_encode(urlencode($clientId).':'.urlencode($clientSecret));
        Http::assertSent(static fn (ClientRequest $request): bool => $request->url() === 'https://id.example.test/token'
            && $request->hasHeader('Authorization', $expectedAuthorization));
    }

    public function test_it_supports_client_secret_post_when_configured(): void
    {
        config(['sso.providers.workforce.client_auth_method' => 'client_secret_post']);

        $this->authenticateWithToken($this->validClaims());

        Http::assertSent(static fn (ClientRequest $request): bool => $request->url() === 'https://id.example.test/token'
            && ! $request->hasHeader('Authorization')
            && ($request->data()['client_id'] ?? null) === 'test-client'
            && ($request->data()['client_secret'] ?? null) === 'test-secret');
    }

    private function authenticateWithToken(array $claims, ?array $jwk = null, ?\OpenSSLAsymmetricKey $signingKey = null, array $metadataOverrides = []): array
    {
        $key = $signingKey ?? openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        $this->assertNotFalse($key);
        $details = openssl_pkey_get_details($key);
        $this->assertIsArray($details);
        $jwk ??= $this->jwkFromDetails($details);

        $header = $this->base64UrlEncode(json_encode(['alg' => 'RS256', 'kid' => 'test-key'], JSON_THROW_ON_ERROR));
        $payload = $this->base64UrlEncode(json_encode($claims, JSON_THROW_ON_ERROR));
        $this->assertTrue(openssl_sign($header.'.'.$payload, $signature, $key, OPENSSL_ALGO_SHA256));
        $token = $header.'.'.$payload.'.'.$this->base64UrlEncode($signature);

        $metadata = array_replace([
            'issuer' => 'https://id.example.test',
            'authorization_endpoint' => 'https://id.example.test/authorize',
            'token_endpoint' => 'https://id.example.test/token',
            'jwks_uri' => 'https://id.example.test/keys',
        ], $metadataOverrides);
        Http::fake([
            'https://id.example.test/.well-known/openid-configuration' => Http::response($metadata),
            $metadata['token_endpoint'] => Http::response(['id_token' => $token]),
            $metadata['jwks_uri'] => Http::response(['keys' => [$jwk]]),
        ]);

        return (new OidcClient)->authenticate('workforce', 'authorization-code', 'https://app.example.test/callback', 'verifier', 'expected-nonce');
    }

    private function assertRejectedToken(array $claims, string $reason): void
    {
        try {
            $this->authenticateWithToken($claims);
            $this->fail('A token with invalid time claims was accepted.');
        } catch (OidcException $exception) {
            $this->assertSame($reason, $exception->reason);
        }
    }

    private function validClaims(): array
    {
        return [
            'iss' => 'https://id.example.test',
            'sub' => 'user-123',
            'aud' => 'test-client',
            'nonce' => 'expected-nonce',
            'exp' => now()->addMinutes(5)->timestamp,
            'iat' => now()->timestamp,
        ];
    }

    private function jwkFromDetails(array $details): array
    {
        return [
            'kid' => 'test-key',
            'kty' => 'RSA',
            'use' => 'sig',
            'alg' => 'RS256',
            'n' => $this->base64UrlEncode($details['rsa']['n']),
            'e' => $this->base64UrlEncode($details['rsa']['e']),
        ];
    }

    private function base64UrlEncode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}