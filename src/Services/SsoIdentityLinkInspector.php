<?php

namespace Ssulima\FilamentSso\Services;

use Filament\Facades\Filament;
use Filament\Models\Contracts\FilamentUser;
use Filament\Panel;
use Illuminate\Auth\EloquentUserProvider;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\DB;
use Ssulima\FilamentSso\Filament\SsoPlugin;
use Throwable;

/**
 * Read-only diagnosis of a single identity link, for use after `identity_not_linked`.
 *
 * It explains why DatabaseUserResolver cannot find the account: a different provider
 * key, a different issuer spelling (for example a trailing slash), an identity hash
 * written with the legacy format, or a row whose local user no longer exists.
 */
class SsoIdentityLinkInspector
{
    private const string IDENTITIES_TABLE = 'user_identities';

    /**
     * @return list<array{level: string, code: string, subject: string, message: string}>
     */
    public function inspect(
        string $provider,
        ?string $issuer = null,
        ?string $subject = null,
        ?string $identityHash = null,
        ?string $panelId = null,
    ): array {
        $diagnostics = [];

        if (preg_match('/\A[a-z0-9_-]+\z/', $provider) !== 1) {
            return $this->add($diagnostics, SsoConfigurationInspector::LEVEL_ERROR, 'identity.invalid_provider', $provider);
        }

        $subject = is_string($subject) && $subject !== '' ? $subject : null;

        if ($identityHash !== null && preg_match('/\A[a-f0-9]{64}\z/', $identityHash) !== 1) {
            return $this->add($diagnostics, SsoConfigurationInspector::LEVEL_ERROR, 'identity.invalid_hash', $provider);
        }

        if ($identityHash === null && ($issuer === null || $subject === null)) {
            return $this->add($diagnostics, SsoConfigurationInspector::LEVEL_ERROR, 'identity.input_missing', $provider);
        }

        $expectedHash = $issuer !== null && $subject !== null ? OidcIdentityHasher::hash($issuer, $subject) : null;

        if ($identityHash !== null && $expectedHash !== null && $identityHash !== $expectedHash) {
            $diagnostics = $this->add($diagnostics, SsoConfigurationInspector::LEVEL_WARNING, 'identity.hash_mismatch', $provider, ['hash' => $expectedHash ?? '']);
        }

        $candidates = $issuer !== null && $subject !== null ? $this->hashCandidates($issuer, $subject) : [];

        if ($identityHash !== null) {
            $candidates[] = ['hash' => $identityHash, 'issuer' => null, 'format' => 'supplied'];
        }

        $hashes = array_values(array_unique(array_column($candidates, 'hash')));

        try {
            $rows = DB::table(self::IDENTITIES_TABLE)
                ->where('provider', $provider)
                ->whereIn('identity_hash', $hashes)
                ->get(['user_id', 'provider', 'identity_hash', 'linked_at'])
                ->all();
        } catch (Throwable $exception) {
            return $this->add($diagnostics, SsoConfigurationInspector::LEVEL_ERROR, 'identity.lookup_failed_hint', $provider, ['exception' => $exception::class]);
        }

        if ($rows === []) {
            return $this->explainMissingLink($diagnostics, $provider, $hashes);
        }

        $row = $rows[0];
        $matched = $this->matchCandidate($row->identity_hash, $candidates, $expectedHash);

        if ($matched === null && $identityHash !== null) {
            $matched = ['format' => 'supplied', 'issuer' => null];
        }

        $diagnostics = $this->describeMatch($diagnostics, $provider, $matched, $expectedHash, $row->identity_hash);

        return $this->inspectLinkedUser($diagnostics, $provider, $row->user_id, $panelId);
    }

    /**
     * Why no row matched: another provider, a different hash, or no rows at all for the provider.
     *
     * @param  list<array{level: string, code: string, subject: string, message: string}>  $diagnostics
     * @param  non-empty-list<string>  $hashes
     * @return list<array{level: string, code: string, subject: string, message: string}>
     */
    private function explainMissingLink(array $diagnostics, string $provider, array $hashes): array
    {
        try {
            $otherProviders = DB::table(self::IDENTITIES_TABLE)
                ->whereIn('identity_hash', $hashes)
                ->where('provider', '!=', $provider)
                ->distinct()
                ->pluck('provider')
                ->all();

            $providerRowCount = DB::table(self::IDENTITIES_TABLE)->where('provider', $provider)->count();
        } catch (Throwable $exception) {
            return $this->add($diagnostics, SsoConfigurationInspector::LEVEL_ERROR, 'identity.lookup_failed', $provider, ['exception' => $exception::class]);
        }

        if ($otherProviders !== []) {
            $diagnostics = $this->add(
                $diagnostics,
                SsoConfigurationInspector::LEVEL_ERROR,
                'identity.linked_to_other_provider',
                $provider,
                ['providers' => implode(', ', array_map('strval', $otherProviders))],
            );
        }

        $diagnostics = $this->add($diagnostics, SsoConfigurationInspector::LEVEL_ERROR, 'identity.not_linked', $provider);

        if ($providerRowCount === 0) {
            $diagnostics = $this->add($diagnostics, SsoConfigurationInspector::LEVEL_INFO, 'identity.provider_has_no_rows', $provider);
        } else {
            $diagnostics = $this->add($diagnostics, SsoConfigurationInspector::LEVEL_INFO, 'identity.provider_row_count', $provider, ['count' => $providerRowCount], $providerRowCount);
        }

        return $diagnostics;
    }

    /**
     * @param  list<array{level: string, code: string, subject: string, message: string}>  $diagnostics
     * @param  array{format: string, issuer: ?string}|null  $matched
     * @return list<array{level: string, code: string, subject: string, message: string}>
     */
    private function describeMatch(array $diagnostics, string $provider, ?array $matched, ?string $expectedHash, string $rowHash): array
    {
        $format = $matched['format'] ?? 'supplied';

        if ($format === 'legacy') {
            return $this->add(
                $diagnostics,
                SsoConfigurationInspector::LEVEL_ERROR,
                'identity.linked_with_legacy_hash',
                $provider,
            );
        }

        if ($format === 'json' && $matched['issuer'] !== null && $expectedHash !== null && $rowHash !== $expectedHash) {
            return $this->add(
                $diagnostics,
                SsoConfigurationInspector::LEVEL_ERROR,
                'identity.linked_with_issuer_variant',
                $provider,
                ['issuer' => $matched['issuer'], 'hash' => $expectedHash],
            );
        }

        if ($format === 'supplied' && $expectedHash !== null && $rowHash !== $expectedHash) {
            return $this->add(
                $diagnostics,
                SsoConfigurationInspector::LEVEL_WARNING,
                'identity.matched_by_supplied_hash',
                $provider,
            );
        }

        return $this->add($diagnostics, SsoConfigurationInspector::LEVEL_INFO, 'identity.linked', $provider);
    }

    /**
     * @param  list<array{level: string, code: string, subject: string, message: string}>  $diagnostics
     * @return list<array{level: string, code: string, subject: string, message: string}>
     */
    private function inspectLinkedUser(array $diagnostics, string $provider, mixed $userId, ?string $panelId): array
    {
        if ($panelId === null || $panelId === '') {
            $diagnostics = $this->add($diagnostics, SsoConfigurationInspector::LEVEL_INFO, 'identity.linked_user', $provider, ['user_id' => is_scalar($userId) ? (string) $userId : get_debug_type($userId)]);

            return $this->add($diagnostics, SsoConfigurationInspector::LEVEL_INFO, 'identity.user_check_skipped', $provider);
        }

        $panel = $this->resolvePanel($panelId);

        if ($panel === null) {
            return $this->add($diagnostics, SsoConfigurationInspector::LEVEL_WARNING, 'identity.panel_not_found', $provider, ['panel' => $panelId]);
        }

        $guard = $panel->auth();

        if (! method_exists($guard, 'getProvider') || ! $guard->getProvider() instanceof EloquentUserProvider) {
            return $this->add($diagnostics, SsoConfigurationInspector::LEVEL_ERROR, 'identity.user_provider_not_eloquent', $provider);
        }

        try {
            $user = $guard->getProvider()->retrieveById($userId);
        } catch (Throwable $exception) {
            return $this->add($diagnostics, SsoConfigurationInspector::LEVEL_ERROR, 'identity.user_retrieval_failed', $provider, ['exception' => $exception::class]);
        }

        if (! $user instanceof Authenticatable) {
            return $this->add($diagnostics, SsoConfigurationInspector::LEVEL_ERROR, 'identity.linked_user_missing', $provider, ['user_id' => is_scalar($userId) ? (string) $userId : '?']);
        }

        $diagnostics = $this->add($diagnostics, SsoConfigurationInspector::LEVEL_INFO, 'identity.linked_user_found', $provider, ['user_id' => $user->getAuthIdentifier(), 'class' => $user::class]);

        if (! $user instanceof FilamentUser) {
            return $this->add($diagnostics, SsoConfigurationInspector::LEVEL_ERROR, 'identity.user_not_filament_user', $provider);
        }

        if (! $user->canAccessPanel($panel)) {
            return $this->add($diagnostics, SsoConfigurationInspector::LEVEL_WARNING, 'identity.panel_access_denied', $provider, ['panel' => $panel->getId()]);
        }

        return $this->add($diagnostics, SsoConfigurationInspector::LEVEL_INFO, 'identity.panel_access_ok', $provider, ['panel' => $panel->getId()]);
    }

    /**
     * The current hash plus near-miss variants that explain a failed link.
     *
     * @return list<array{format: string, issuer: string|null, hash: string}>
     */
    private function hashCandidates(string $issuer, string $subject): array
    {
        $trimmed = trim($issuer);
        $withoutTrailingSlash = rtrim($trimmed, '/');
        $issuers = array_values(array_unique(array_filter([
            $issuer,
            $trimmed,
            $withoutTrailingSlash,
            $withoutTrailingSlash.'/',
        ], static fn (string $candidate): bool => $candidate !== '')));

        $candidates = [];

        foreach ($issuers as $candidateIssuer) {
            $candidates[] = [
                'format' => 'json',
                'issuer' => $candidateIssuer,
                'hash' => OidcIdentityHasher::hash($candidateIssuer, $subject),
            ];
            $candidates[] = [
                'format' => 'legacy',
                'issuer' => $candidateIssuer,
                'hash' => hash('sha256', $candidateIssuer."\0".$subject),
            ];
        }

        return $candidates;
    }

    /**
     * @param  list<array{format: string, issuer: ?string, hash: string}>  $candidates
     * @return array{format: string, issuer: ?string}|null
     */
    private function matchCandidate(string $rowHash, array $candidates, ?string $expectedHash): ?array
    {
        foreach ($candidates as $candidate) {
            if ($candidate['hash'] !== $rowHash) {
                continue;
            }

            // Prefer the candidate that equals the canonical hash when several variants match.
            if ($expectedHash !== null && $candidate['format'] === 'json' && $candidate['hash'] === $expectedHash) {
                return ['format' => 'json', 'issuer' => $candidate['issuer']];
            }

            $match = ['format' => $candidate['format'], 'issuer' => $candidate['issuer']];
        }

        return $match ?? null;
    }

    private function resolvePanel(string $panelId): ?Panel
    {
        try {
            $panel = Filament::getPanel($panelId);
        } catch (Throwable) {
            return null;
        }

        return $panel?->hasPlugin(SsoPlugin::ID) ? $panel : null;
    }

    /**
     * @param  list<array{level: string, code: string, subject: string, message: string}>  $diagnostics
     * @return list<array{level: string, code: string, subject: string, message: string}>
     */
    /**
     * @param  array<string, mixed>  $replace
     * @return list<array{level: string, code: string, subject: string, message: string}>
     */
    private function add(array $diagnostics, string $level, string $code, string $subject, array $replace = [], ?int $choice = null): array
    {
        $diagnostics[] = [
            'level' => $level,
            'code' => $code,
            'subject' => SsoTranslator::get('diagnostics.subject.identity').'.'.$subject,
            'message' => $choice === null
                ? SsoTranslator::diagnostic($code, $replace)
                : SsoTranslator::diagnosticChoice($code, $choice, $replace),
        ];

        return $diagnostics;
    }
}
