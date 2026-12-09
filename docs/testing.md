# Testing

```bash
composer install
composer test
```

Validate the metadata and audit dependencies:

```bash
composer validate --strict
composer audit --locked
```

Docker parity is available when the host `vendor/` is not writable:

```bash
docker compose run --build --rm test composer install --prefer-dist --no-interaction
docker compose run --rm test composer test
```

The suite uses Orchestra Testbench, Laravel's HTTP fakes, and `spatie/laravel-permission` as a dev dependency; it does not contact a real identity provider. GitHub Actions runs `composer validate`, `composer audit`, and the suite on PHP 8.3/8.4/8.5 with the highest and lowest dependency sets. The lowest set resolves Laravel 12, Testbench 10, PHPUnit 11, and Filament 5.12.1; the highest set resolves Laravel 13, Testbench 11, PHPUnit 12, and the current Filament 5.x. Before a production release, test the full flow against each intended identity provider, including token exchange, signing keys, account claims, and its client authentication method.
