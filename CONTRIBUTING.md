# Contributing

Thanks for considering a contribution to Filament SSO.

## Development setup

```bash
composer install
composer test
```

The test suite uses Orchestra Testbench with an in-memory SQLite database and does not contact a real identity provider. Docker parity is available:

```bash
docker compose run --build --rm test composer install --prefer-dist --no-interaction
docker compose run --rm test composer test
```

The host test run requires a writable `vendor/orchestra/testbench-core/laravel/bootstrap/cache` directory; the Docker service is the recommended path if `vendor/` is owned by another user.

## Guidelines

- Keep OIDC validation strict. Do not weaken signature, issuer, audience, nonce, or time checks without a documented threat analysis.
- Never trust an email claim unless the configured policy requires `email_verified` (or an explicitly accepted equivalent) and the provider is trusted.
- Do not log tokens, raw `sub` values, emails, names, nonces, group values, or password hashes. Use the existing redaction helpers and extend them when adding claims.
- Role and provisioning changes must respect guard and team boundaries; add a test for cross-guard/team isolation when touching that code.
- Prefer additive configuration over breaking defaults. Document security trade-offs next to the option.
- Match the existing code style (PSR-12, typed properties, early returns) and keep methods focused. There is no formatter or static analyser in the package yet; do not introduce one without discussing it first.
- Add or update tests for behaviour changes and run the full suite. Avoid broad refactors in bug-fix pull requests.

## Pull requests

1. Fork the repository and create a topic branch.
2. Describe the problem, the chosen approach, and any security implications.
3. Keep the diff focused; update `README.md` and `CHANGELOG.md` when behaviour or configuration changes.
4. Confirm `composer validate --strict`, `composer audit --locked`, and `composer test` pass.
5. Do not include secrets, real identity-provider data, or personal information in tests, fixtures, or logs.

## Release process

1. Update `CHANGELOG.md` and the README if needed.
2. Run the full suite and `composer validate --strict`.
3. Tag `vX.Y.Z` and push the tag; Packagist picks it up through the repository hook.
4. If the package is listed in the Filament plugin directory, update the listing's supported versions and release notes.

Report security issues privately as described in [SECURITY.md](SECURITY.md), not through public issues or pull requests.
