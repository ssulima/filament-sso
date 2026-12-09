<?php

namespace Ssulima\FilamentSso\Services;

use Illuminate\Http\Client\PendingRequest;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use JsonException;
use Ssulima\FilamentSso\Exceptions\OidcException;
use Throwable;

class OidcClient
{
    /**
     * @return array{url: string, state: string, nonce: string, code_verifier: string}
     */
    public function createAuthorizationRequest(string $provider, string $redirectUri): array
    {
        $metadata = $this->discover($provider);
        $state = Str::random(64);
        $nonce = Str::random(64);
        $codeVerifier = Str::random(96);
        $clientId = (string) $this->setting($provider, 'client_id');
        $scopes = $this->setting($provider, 'scopes');

        $parameters = [
            'response_type' => 'code',
            'client_id' => $clientId,
            'redirect_uri' => $redirectUri,
            'scope' => is_string($scopes) && trim($scopes) !== '' && str_contains(' '.$scopes.' ', ' openid ') ? trim($scopes) : 'openid profile email',
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => $this->base64UrlEncode(hash('sha256', $codeVerifier, true)),
            'code_challenge_method' => 'S256',
        ];

        return [
            'url' => $metadata['authorization_endpoint']
                .(str_contains($metadata['authorization_endpoint'], '?') ? '&' : '?')
                .http_build_query($parameters, '', '&', PHP_QUERY_RFC3986),
            'state' => $state,
            'nonce' => $nonce,
            'code_verifier' => $codeVerifier,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function authenticate(string $provider, string $code, string $redirectUri, string $codeVerifier, string $nonce): array
    {
        $metadata = $this->discover($provider);
        $clientId = (string) $this->setting($provider, 'client_id');
        $clientSecret = (string) $this->setting($provider, 'client_secret');
        $clientAuthMethod = $this->setting($provider, 'client_auth_method') ?? 'client_secret_basic';

        try {
            $parameters = [
                'grant_type' => 'authorization_code',
                'code' => $code,
                'redirect_uri' => $redirectUri,
                'code_verifier' => $codeVerifier,
            ];
            $request = $this->http()->asForm();

            if ($clientAuthMethod === 'client_secret_basic') {
                $request = $request->withToken(base64_encode(urlencode($clientId).':'.urlencode($clientSecret)), 'Basic');
            } elseif ($clientAuthMethod === 'client_secret_post') {
                $parameters['client_id'] = $clientId;
                $parameters['client_secret'] = $clientSecret;
            } else {
                throw new OidcException('token_exchange', 'unsupported_client_auth_method');
            }

            $response = $request->post($metadata['token_endpoint'], $parameters);
        } catch (OidcException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new OidcException('token_exchange', 'request_failed');
        }

        if (! $response->successful()) {
            $tokenError = $response->json('error');

            throw new OidcException(
                'token_exchange',
                'http_error',
                $response->status(),
                $this->recognizedOauthError($tokenError),
            );
        }

        $tokenResponse = $response->json();

        if (! is_array($tokenResponse) || ! is_string($tokenResponse['id_token'] ?? null)) {
            throw new OidcException('token_exchange', 'invalid_response', $response->status());
        }

        return $this->validateIdToken($provider, $tokenResponse['id_token'], $nonce, $metadata['jwks_uri']);
    }

    /**
     * Provider settings from config('sso.providers'), or null if the key is invalid or unknown.
     *
     * @return array<string, mixed>|null
     */
    public function provider(string $provider): ?array
    {
        if (preg_match('/\A[a-z0-9_-]+\z/', $provider) !== 1) {
            return null;
        }

        $config = config("sso.providers.$provider");

        return is_array($config) ? $config : null;
    }

    /**
     * Providers with complete configuration, in configuration order.
     *
     * @param  list<string>|null  $only
     * @return array<string, array<string, mixed>>
     */
    public function configuredProviders(?array $only = null): array
    {
        $providers = [];

        foreach ((array) config('sso.providers', []) as $key => $config) {
            if (is_string($key) && ($only === null || in_array($key, $only, true)) && $this->isConfigured($key)) {
                $providers[$key] = $config;
            }
        }

        return $providers;
    }

    public function configuredIssuer(string $provider): ?string
    {
        $issuer = $this->setting($provider, 'issuer');

        if (! is_string($issuer) || $issuer === '' || ! $this->isHttpsUrl($issuer)) {
            return null;
        }

        return $issuer;
    }

    public function isConfigured(string $provider): bool
    {
        if ($this->provider($provider) === null) {
            return false;
        }

        $enabled = $this->setting($provider, 'enabled');

        if ($enabled !== null
            && filter_var($enabled, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE) === false) {
            return false;
        }

        return $this->configuredIssuer($provider) !== null
            && is_string($this->setting($provider, 'client_id'))
            && $this->setting($provider, 'client_id') !== ''
            && is_string($this->setting($provider, 'client_secret'))
            && $this->setting($provider, 'client_secret') !== '';
    }

    /**
     * Values of a claim containing a list of strings (e.g. groups). A missing claim returns an empty list; an invalid type returns null.
     *
     * @param  array<string, mixed>  $claims
     * @return list<string>|null
     */
    public function claimList(string $provider, array $claims, string $setting, string $default): ?array
    {
        $name = $this->setting($provider, $setting);
        $name = is_string($name) && $name !== '' ? $name : $default;

        if (! array_key_exists($name, $claims)) {
            return [];
        }

        $value = $claims[$name];

        if (! is_array($value) || ! array_is_list($value)) {
            return null;
        }

        $items = [];
        foreach ($value as $item) {
            if (! is_string($item) && ! is_int($item)) {
                return null;
            }
            $items[] = (string) $item;
        }

        return $items;
    }

    private function setting(string $provider, string $key): mixed
    {
        return $this->provider($provider)[$key] ?? null;
    }

    public function identityHash(string $issuer, string $subject): string
    {
        return OidcIdentityHasher::hash($issuer, $subject);
    }

    /**
     * Fetches and validates the provider's discovery document without starting a sign-in.
     *
     * @return array{authorization_endpoint: string, token_endpoint: string, jwks_uri: string}
     *
     * @throws OidcException
     */
    public function metadata(string $provider): array
    {
        return $this->discover($provider);
    }

    /**
     * @return array{authorization_endpoint: string, token_endpoint: string, jwks_uri: string}
     */
    private function discover(string $provider): array
    {
        if (! $this->isConfigured($provider)) {
            throw new OidcException('discovery', 'invalid_configuration');
        }

        $issuer = $this->configuredIssuer($provider);

        if ($issuer === null) {
            throw new OidcException('discovery', 'invalid_configuration');
        }

        $discoveryEndpoint = rtrim($issuer, '/').'/.well-known/openid-configuration';

        try {
            $response = $this->http()->get($discoveryEndpoint);
        } catch (Throwable) {
            throw new OidcException('discovery', 'request_failed');
        }

        if (! $response->successful()) {
            throw new OidcException('discovery', 'http_error', $response->status());
        }

        $document = $response->json();

        if (! is_array($document) || ! is_string($document['issuer'] ?? null) || ! hash_equals($issuer, $document['issuer'])) {
            throw new OidcException('discovery', 'invalid_metadata', $response->status());
        }

        $authorizationEndpoint = $document['authorization_endpoint'] ?? null;
        $tokenEndpoint = $document['token_endpoint'] ?? null;
        $jwksUri = $document['jwks_uri'] ?? null;

        if (! is_string($authorizationEndpoint) || ! is_string($tokenEndpoint) || ! is_string($jwksUri)) {
            throw new OidcException('discovery', 'incomplete_metadata', $response->status());
        }

        return [
            'authorization_endpoint' => $this->validateEndpoint($authorizationEndpoint, $issuer, $provider),
            'token_endpoint' => $this->validateEndpoint($tokenEndpoint, $issuer, $provider),
            'jwks_uri' => $this->validateEndpoint($jwksUri, $issuer, $provider),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function validateIdToken(string $provider, string $idToken, string $nonce, string $jwksUri): array
    {
        $segments = explode('.', $idToken);

        if (count($segments) !== 3) {
            throw new OidcException('id_token', 'invalid_format');
        }

        $header = $this->decodeJson($this->base64UrlDecode($segments[0]));
        $claims = $this->decodeJson($this->base64UrlDecode($segments[1]));
        $signature = $this->base64UrlDecode($segments[2]);

        if (($header['alg'] ?? null) !== 'RS256'
            || ! is_string($header['kid'] ?? null)
            || $header['kid'] === ''
            || isset($header['crit'])) {
            throw new OidcException('id_token', 'unsupported_algorithm');
        }

        try {
            $response = $this->http()->get($jwksUri);
        } catch (Throwable) {
            throw new OidcException('jwks', 'request_failed');
        }

        if (! $response->successful()) {
            throw new OidcException('jwks', 'http_error', $response->status());
        }

        $keySet = $response->json();

        if (! is_array($keySet) || ! is_array($keySet['keys'] ?? null)) {
            throw new OidcException('jwks', 'invalid_key_set', $response->status());
        }

        $jwk = null;

        foreach ($keySet['keys'] as $candidate) {
            if (is_array($candidate) && ($candidate['kid'] ?? null) === $header['kid']) {
                $jwk = $candidate;

                break;
            }
        }

        if (! is_array($jwk)
            || ($jwk['kty'] ?? null) !== 'RSA'
            || (isset($jwk['alg']) && $jwk['alg'] !== 'RS256')
            || (isset($jwk['use']) && $jwk['use'] !== 'sig')
            || (isset($jwk['key_ops']) && (! is_array($jwk['key_ops']) || ! in_array('verify', $jwk['key_ops'], true)))
            || ! is_string($jwk['n'] ?? null)
            || ! is_string($jwk['e'] ?? null)) {
            throw new OidcException('jwks', 'signing_key_not_found');
        }

        $modulus = $this->base64UrlDecode($jwk['n']);
        $exponent = $this->base64UrlDecode($jwk['e']);

        $modulusLength = strlen($modulus);
        $modulusBits = $modulusLength === 0 ? 0 : (($modulusLength - 1) * 8) + strlen(decbin(ord($modulus[0])));

        if ($modulusLength < 256
            || $modulusLength > 512
            || $modulus[0] === "\0"
            || $modulusBits < 2048
            || $modulusBits > 4096
            || strlen($exponent) > 8) {
            throw new OidcException('jwks', 'invalid_signing_key_size');
        }

        $publicKey = openssl_pkey_get_public($this->rsaPublicKeyPem($modulus, $exponent));

        if ($publicKey === false || openssl_verify($segments[0].'.'.$segments[1], $signature, $publicKey, OPENSSL_ALGO_SHA256) !== 1) {
            throw new OidcException('id_token', 'invalid_signature');
        }

        $issuer = (string) $this->configuredIssuer($provider);
        $clientId = (string) $this->setting($provider, 'client_id');
        $audience = $claims['aud'] ?? null;
        $audiences = is_string($audience) ? [$audience] : $audience;

        if (! is_array($audiences)
            || $audiences === []
            || count(array_filter($audiences, 'is_string')) !== count($audiences)
            || ! in_array($clientId, $audiences, true)
            || ! is_string($claims['iss'] ?? null)
            || ! hash_equals($issuer, $claims['iss'])
            || ! is_string($claims['sub'] ?? null)
            || $claims['sub'] === ''
            || mb_strlen($claims['sub']) > 255
            || ! is_string($claims['nonce'] ?? null)
            || ! hash_equals($nonce, $claims['nonce'])) {
            throw new OidcException('id_token', 'invalid_claims');
        }

        $authorizedParty = $claims['azp'] ?? null;
        $hasAuthorizedParty = array_key_exists('azp', $claims);
        $trustedAudiences = $this->setting($provider, 'trusted_audiences');
        $trustedAudiences = is_array($trustedAudiences)
            ? array_values(array_filter($trustedAudiences, 'is_string'))
            : [];
        $hasUntrustedAudience = array_filter(
            $audiences,
            static fn (string $audience): bool => $audience !== $clientId && ! in_array($audience, $trustedAudiences, true),
        ) !== [];

        if ($hasUntrustedAudience
            || (count($audiences) > 1 && (! is_string($authorizedParty) || $authorizedParty !== $clientId))
            || ($hasAuthorizedParty && $authorizedParty !== $clientId)) {
            throw new OidcException('id_token', 'invalid_audience');
        }

        $now = now()->timestamp;

        if (! $this->isNumericDate($claims['exp'] ?? null)
            || $claims['exp'] <= $now
            || ! $this->isNumericDate($claims['iat'] ?? null)
            || $claims['iat'] > $now + 60
            || (array_key_exists('nbf', $claims) && (! $this->isNumericDate($claims['nbf']) || $claims['nbf'] > $now + 60))) {
            throw new OidcException('id_token', 'invalid_token_time');
        }

        return $claims;
    }

    private function isNumericDate(mixed $value): bool
    {
        return is_int($value) || (is_float($value) && is_finite($value));
    }

    /**
     * @return array<string, mixed>
     */
    private function decodeJson(string $value): array
    {
        try {
            $decoded = json_decode($value, false, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new OidcException('id_token', 'invalid_json');
        }

        if (! $decoded instanceof \stdClass) {
            throw new OidcException('id_token', 'invalid_json');
        }

        return get_object_vars($decoded);
    }

    private function validateEndpoint(string $endpoint, string $issuer, string $provider): string
    {
        $endpointParts = parse_url($endpoint);
        $issuerParts = parse_url($issuer);

        if (! is_array($endpointParts)
            || ! is_array($issuerParts)
            || ! $this->isHttpsUrl($endpoint, allowQuery: true)) {
            throw new OidcException('discovery', 'untrusted_endpoint');
        }

        $allowedOrigins = [$this->urlOrigin($issuerParts)];
        $configuredOrigins = $this->setting($provider, 'allowed_endpoint_origins');

        if (is_array($configuredOrigins)) {
            foreach ($configuredOrigins as $origin) {
                if (! is_string($origin)) {
                    continue;
                }

                $originParts = parse_url($origin);

                if (is_array($originParts)
                    && $this->isHttpsUrl($origin)
                    && (! isset($originParts['path']) || $originParts['path'] === '/')) {
                    $allowedOrigins[] = $this->urlOrigin($originParts);
                }
            }
        }

        if (! in_array($this->urlOrigin($endpointParts), $allowedOrigins, true)) {
            throw new OidcException('discovery', 'untrusted_endpoint');
        }

        return $endpoint;
    }

    /**
     * @param  array<string, mixed>  $parts
     */
    private function urlOrigin(array $parts): string
    {
        $origin = strtolower($parts['scheme']).'://'.strtolower($parts['host']);
        $port = $parts['port'] ?? null;

        return $port === null || $port === 443 ? $origin : $origin.':'.$port;
    }

    private function isHttpsUrl(string $url, bool $allowQuery = false): bool
    {
        $parts = parse_url($url);

        return is_array($parts)
            && strtolower($parts['scheme'] ?? '') === 'https'
            && isset($parts['host'])
            && ! isset($parts['user'])
            && ! isset($parts['pass'])
            && ($allowQuery || ! isset($parts['query']))
            && ! isset($parts['fragment']);
    }

    private function rsaPublicKeyPem(string $modulus, string $exponent): string
    {
        $rsaKey = $this->asn1Sequence($this->asn1Integer($modulus).$this->asn1Integer($exponent));
        $algorithm = hex2bin('300d06092a864886f70d0101010500');
        $subjectPublicKeyInfo = $this->asn1Sequence($algorithm.$this->asn1Value(0x03, "\0".$rsaKey));

        return "-----BEGIN PUBLIC KEY-----\n".chunk_split(base64_encode($subjectPublicKeyInfo), 64, "\n")."-----END PUBLIC KEY-----\n";
    }

    private function asn1Integer(string $value): string
    {
        $value = ltrim($value, "\0");

        if ($value === '') {
            throw new OidcException('jwks', 'invalid_signing_key');
        }

        if ((ord($value[0]) & 0x80) !== 0) {
            $value = "\0".$value;
        }

        return $this->asn1Value(0x02, $value);
    }

    private function asn1Sequence(string $value): string
    {
        return $this->asn1Value(0x30, $value);
    }

    private function asn1Value(int $tag, string $value): string
    {
        $length = strlen($value);

        if ($length < 128) {
            $encodedLength = chr($length);
        } else {
            $lengthBytes = ltrim(pack('N', $length), "\0");
            $encodedLength = chr(0x80 | strlen($lengthBytes)).$lengthBytes;
        }

        return chr($tag).$encodedLength.$value;
    }

    private function base64UrlEncode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    private function base64UrlDecode(string $value): string
    {
        if ($value === '' || preg_match('/^[A-Za-z0-9_-]+$/D', $value) !== 1) {
            throw new OidcException('id_token', 'invalid_encoding');
        }

        $decoded = base64_decode(strtr($value, '-_', '+/').str_repeat('=', (4 - strlen($value) % 4) % 4), true);

        if ($decoded === false) {
            throw new OidcException('id_token', 'invalid_encoding');
        }

        return $decoded;
    }

    private function http(): PendingRequest
    {
        return Http::acceptJson()
            ->connectTimeout(5)
            ->timeout(10)
            ->withoutRedirecting();
    }

    private function recognizedOauthError(mixed $error): ?string
    {
        $recognizedErrors = [
            'access_denied',
            'authorization_pending',
            'expired_token',
            'invalid_client',
            'invalid_grant',
            'invalid_request',
            'invalid_scope',
            'server_error',
            'temporarily_unavailable',
            'unauthorized_client',
            'unsupported_grant_type',
        ];

        return is_string($error) && in_array($error, $recognizedErrors, true) ? $error : null;
    }
}
