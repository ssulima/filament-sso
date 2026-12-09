# Localization

All messages ship in English (the default) and Polish. The package follows the current application locale, which is the language a Filament panel renders in. To set the panel language, set the locale in the panel's middleware as usual:

```php
use Illuminate\Support\Facades\App;

// A custom panel middleware, for example.
public function handle(Request $request, Closure $next)
{
    App::setLocale($request->user()?->locale ?? config('app.locale'));

    return $next($request);
}
```

To force one locale for every SSO message regardless of the application locale:

```php
// config/sso.php
'locale' => 'pl', // or null / 'auto' to follow the application locale
```

Translated strings cover the login page label and provider buttons, the sign-in error and link-pending notices, the MFA page, and the `sso:diagnose`, `sso:identity`, `sso:link`, and `sso:unlink` command output. Log records stay in English for stable log parsing. Sign-in error and notice messages are stored as translation keys and rendered when the login page is displayed, so they always match the panel's language even though the OIDC callback runs outside the panel's route middleware.

Override or add locales by publishing the files:

```bash
php artisan vendor:publish --tag=sso-translations
```

This copies them to `lang/vendor/filament-sso/{locale}/sso.php`. `login_methods_label` defaults to `null`, which uses the translated "Other sign-in methods"; set it only to override the translation. Provider `label` values are always used verbatim when set.
