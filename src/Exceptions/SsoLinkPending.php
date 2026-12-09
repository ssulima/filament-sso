<?php

namespace Ssulima\FilamentSso\Exceptions;

use RuntimeException;
use Ssulima\FilamentSso\Services\SsoTranslator;

/**
 * The local account exists, but the IdP identity is not linked yet; sign-in requires confirmation from the account owner.
 */
class SsoLinkPending extends RuntimeException
{
    private bool $defaultMessage;

    public function __construct(?string $message = null)
    {
        $this->defaultMessage = $message === null;

        parent::__construct($message ?? SsoTranslator::get('notices.link_pending'));
    }

    /**
     * Whether the message is the package default and can be translated at render time.
     */
    public function isDefaultMessage(): bool
    {
        return $this->defaultMessage;
    }
}
