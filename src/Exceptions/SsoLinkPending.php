<?php

namespace Ssulima\FilamentSso\Exceptions;

use RuntimeException;

/**
 * The local account exists, but the IdP identity is not linked yet; sign-in requires confirmation from the account owner.
 */
class SsoLinkPending extends RuntimeException
{
    public function __construct(string $message = 'Sign-in requires an additional step. If you have an account in the panel, sign in with your password to check for pending requests.')
    {
        parent::__construct($message);
    }
}
