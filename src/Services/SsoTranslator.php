<?php

namespace Ssulima\FilamentSso\Services;

use Illuminate\Support\Facades\App;

/**
 * Locale-aware access to the package's messages.
 *
 * `sso.locale` may force one locale for every SSO message. When it is null or
 * "auto" (the default), messages follow the current application locale, which is
 * the locale a Filament panel renders in.
 */
class SsoTranslator
{
    public const string AUTO = 'auto';

    public static function locale(): string
    {
        $locale = config('sso.locale');

        if (is_string($locale) && $locale !== '' && strtolower($locale) !== self::AUTO) {
            return $locale;
        }

        return App::getLocale();
    }

    /**
     * @param  array<string, mixed>  $replace
     */
    public static function get(string $key, array $replace = []): string
    {
        return (string) trans('filament-sso::sso.'.$key, $replace, static::locale());
    }

    /**
     * @param  array<string, mixed>  $replace
     */
    public static function choice(string $key, int|float $number, array $replace = []): string
    {
        return (string) trans_choice('filament-sso::sso.'.$key, $number, $replace, static::locale());
    }

    /**
     * A diagnostic message for a code such as "identity.not_linked".
     *
     * @param  array<string, mixed>  $replace
     */
    public static function diagnostic(string $code, array $replace = []): string
    {
        return static::get(static::diagnosticKey($code), $replace);
    }

    /**
     * @param  array<string, mixed>  $replace
     */
    public static function diagnosticChoice(string $code, int $number, array $replace = []): string
    {
        return static::choice(static::diagnosticKey($code), $number, $replace);
    }

    public static function diagnosticKey(string $code): string
    {
        return 'diagnostics.'.str_replace('.', '_', $code);
    }

    /**
     * A translation deferred to render time, so a flashed message is translated in the
     * locale of the page that displays it (the Filament panel), not the request that flashed it.
     *
     * @param  array<string, mixed>  $replace
     * @return array{key: string, replace: array<string, mixed>}
     */
    public static function deferred(string $key, array $replace = []): array
    {
        return ['key' => $key, 'replace' => $replace];
    }

    public static function fromDeferred(mixed $value): ?string
    {
        if (! is_array($value) || ! is_string($value['key'] ?? null)) {
            return null;
        }

        return static::get($value['key'], is_array($value['replace'] ?? null) ? $value['replace'] : []);
    }
}
