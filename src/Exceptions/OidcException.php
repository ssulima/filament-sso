<?php

namespace Ssulima\FilamentSso\Exceptions;

use RuntimeException;

class OidcException extends RuntimeException
{
    public function __construct(
        public readonly string $stage,
        public readonly string $reason,
        public readonly ?int $httpStatus = null,
        public readonly ?string $oauthError = null,
    ) {
        parent::__construct('OIDC operation failed.');
    }
}
