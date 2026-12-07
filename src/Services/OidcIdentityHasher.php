<?php

namespace Ssulima\FilamentSso\Services;

class OidcIdentityHasher
{
    public static function hash(string $issuer, string $subject): string
    {
        return hash('sha256', json_encode([$issuer, $subject], JSON_THROW_ON_ERROR));
    }
}