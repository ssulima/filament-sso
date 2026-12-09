<?php

namespace Ssulima\FilamentSso\Services;

/**
 * Prepares ID token claims for debug logging without exposing secrets or personal data.
 *
 * Protocol values needed to diagnose configuration (issuer, audience, lifetimes and the
 * email verification flag) are kept as-is. Subject identifiers, emails, names, group
 * names, nonces, and unknown claims are reduced to their type/count and, for an email,
 * the domain only.
 */
class SsoClaimRedactor
{
    private const array RAW_CLAIMS = [
        'iss', 'aud', 'azp', 'exp', 'iat', 'nbf', 'auth_time', 'email_verified',
    ];

    private const array LIST_CLAIMS = [
        'groups', 'roles', 'permissions', 'scopes',
    ];

    /**
     * @param  array<string, mixed>  $claims
     * @return array<string, mixed>
     */
    public static function redact(array $claims): array
    {
        $redacted = [];

        foreach ($claims as $name => $value) {
            $redacted[(string) $name] = self::redactValue((string) $name, $value);
        }

        return $redacted;
    }

    private static function redactValue(string $name, mixed $value): mixed
    {
        if (in_array($name, self::RAW_CLAIMS, true)) {
            // Raw flags such as email_verified must keep their type: true, "true", or 1.
            if (is_scalar($value) || $value === null) {
                return $value;
            }

            if ($name === 'aud' && is_array($value) && array_filter($value, 'is_scalar') === $value) {
                return array_values($value);
            }

            return self::redactedShape($name, $value);
        }

        if ($name === 'email' && is_string($value)) {
            $at = strrpos($value, '@');

            return [
                'redacted' => true,
                'type' => 'string',
                'domain' => $at === false ? null : strtolower(substr($value, $at + 1)),
            ];
        }

        return self::redactedShape($name, $value);
    }

    private static function redactedShape(string $name, mixed $value): array
    {
        if (is_array($value)) {
            return [
                'redacted' => true,
                'type' => in_array($name, self::LIST_CLAIMS, true) ? 'list' : 'array',
                'count' => count($value),
            ];
        }

        return [
            'redacted' => true,
            'type' => get_debug_type($value),
        ];
    }
}
