<?php

namespace Tests;

use Orchestra\Testbench\TestCase as OrchestraTestCase;
use Ssulima\FilamentSso\SsoServiceProvider;

abstract class TestCase extends OrchestraTestCase
{
    protected function getPackageProviders($app): array
    {
        return [SsoServiceProvider::class];
    }
}