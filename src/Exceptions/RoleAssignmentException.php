<?php

namespace Ssulima\FilamentSso\Exceptions;

use RuntimeException;

/**
 * The mapped role could not be applied and role assignment is configured to fail closed.
 */
class RoleAssignmentException extends RuntimeException {}
