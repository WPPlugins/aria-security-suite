<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Integrity;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Logging\RemoteLogger;

/**
 * Fetches official WordPress.org core files (verified by official MD5 checksum)
 * to display line-by-line diffs and perform one-click core file repair.
 */
final class CoreRepair
{
    /**
     * @return array{ok: bool, diff?: string, path?: string, error?: string}
     */
    public static function diff(string $relativePath): array
    {
        $clean = self::sanitizeCoreRelativePath($relativePath);
        if ($clean === null) {
            return ['ok' => false, 'error' => 'invalid_path'];
        }
        $localPath = wp_normalize_path(ABSPATH) . $clean;
        if (is_link($localPath) || ! is_file($localPath) || ! is_readable($localPath)) {
            return ['ok' => false, 'error' => 'local_file_missing'];
        }
        $realRoot = realpath(ABSPATH);
        $realLocal = realpath($localPath);
        if ($realRoot === false || $realLocal === false) {
            return ['ok' => false, 'error' => 'root_invalid'];
        }
        $normRoot = trailingslashit(wp_normalize_path($realRoot));
        $normLocal = wp_normalize_path($realLocal);
        $inside = PHP_OS_FAMILY === 'Windows'
            ? stripos($normLocal, $normRoot) === 0
            : strpos($normLocal, $normRoot) === 0;
        if (! $inside) {
            return ['ok' => false, 'error' => 'outside_abspath'];
        }

        $official = self::fetchVerifiedOfficialFile($clean);
        if (! $official['ok']) {
            return ['ok' => false, 'error' => (string) ($official['error'] ?? 'fetch_failed')];
        }

        $localContent = @file_get_contents($localPath);
        if (! is_string($localContent)) {
            return ['ok' => false, 'error' => 'read_failed'];
        }

        $diff = self::unifiedDiff((string) $official['content'], $localContent, 'official/' . $clean, 'local/' . $clean);

        return [
            'ok' => true,
            'path' => $clean,
            'diff' => $diff,
        ];
    }

    /**
     * @return array{ok: bool, path?: string, error?: string}
     */
    public static function repair(string $relativePath): array
    {
        $clean = self::sanitizeCoreRelativePath($relativePath);
        if ($clean === null) {
            return ['ok' => false, 'error' => 'invalid_path'];
        }
        $localPath = wp_normalize_path(ABSPATH) . $clean;
        $realRoot = realpath(ABSPATH);
        if ($realRoot === false) {
            return ['ok' => false, 'error' => 'root_invalid'];
        }
        $normRoot = trailingslashit(wp_normalize_path($realRoot));
        $parentReal = realpath(dirname($localPath));
        if ($parentReal === false) {
            return ['ok' => false, 'error' => 'parent_invalid'];
        }
        $normParent = trailingslashit(wp_normalize_path($parentReal));
        $inside = PHP_OS_FAMILY === 'Windows'
            ? stripos($normParent, $normRoot) === 0
            : strpos($normParent, $normRoot) === 0;
        if (! $inside) {
            return ['ok' => false, 'error' => 'outside_abspath'];
        }
        if (is_link($localPath)) {
            return ['ok' => false, 'error' => 'symlink_refused'];
        }
        if (file_exists($localPath)) {
            $realTarget = realpath($localPath);
            if ($realTarget === false) {
                return ['ok' => false, 'error' => 'outside_abspath'];
            }
            $normTarget = wp_normalize_path($realTarget);
            $targetInside = PHP_OS_FAMILY === 'Windows'
                ? stripos($normTarget, $normRoot) === 0
                : strpos($normTarget, $normRoot) === 0;
            if (! $targetInside) {
                return ['ok' => false, 'error' => 'outside_abspath'];
            }
        }

        $official = self::fetchVerifiedOfficialFile($clean);
        if (! $official['ok'] || ! isset($official['content'])) {
            return ['ok' => false, 'error' => (string) ($official['error'] ?? 'fetch_failed')];
        }

        // Write atomically via sibling temp file to prevent truncated live PHP files.
        $tmpFile = dirname($localPath) . '/.ariasesu-repair-' . bin2hex(random_bytes(6)) . '.tmp';
        if (@file_put_contents($tmpFile, (string) $official['content'], LOCK_EX) === false) {
            @unlink($tmpFile);

            return ['ok' => false, 'error' => 'write_failed'];
        }
        if (! @rename($tmpFile, $localPath)) {
            $ok = @file_put_contents($localPath, (string) $official['content'], LOCK_EX) !== false;
            @unlink($tmpFile);
            if (! $ok) {
                return ['ok' => false, 'error' => 'write_failed'];
            }
        }
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($localPath, true);
        }

        // Remove repaired file from cached checksum mismatches.
        $mismatches = get_option('ariasesu_checksum_mismatches', []);
        if (is_array($mismatches)) {
            $updated = array_values(array_filter($mismatches, static function ($row) use ($clean): bool {
                return ! is_array($row) || (string) ($row['path'] ?? '') !== $clean;
            }));
            update_option('ariasesu_checksum_mismatches', $updated, false);
        }

        RemoteLogger::log('core_repaired', 'notice', 'WordPress core file restored from official checksum-verified source', [
            'path' => $clean,
        ]);

        return ['ok' => true, 'path' => $clean];
    }

    public static function sanitizeCoreRelativePath(string $rel): ?string
    {
        $clean = ltrim(str_replace('\\', '/', trim($rel)), '/');
        if (
            $clean === ''
            || strpos($clean, '..') !== false
            || strpos($clean, "\0") !== false
            || strpos($clean, 'wp-content/') === 0
            || $clean === 'wp-config.php'
        ) {
            return null;
        }
        if (! preg_match('/^[a-zA-Z0-9._\/-]+$/', $clean)) {
            return null;
        }

        return $clean;
    }

    /**
     * @return array{ok: bool, content?: string, error?: string}
     */
    private static function fetchVerifiedOfficialFile(string $cleanRel): array
    {
        $version = function_exists('wp_get_wp_version')
            ? (string) wp_get_wp_version()
            : (isset($GLOBALS['wp_version']) ? (string) $GLOBALS['wp_version'] : (string) get_bloginfo('version'));
        // core.svn.wordpress.org serves canonical en_US core files, so verify against the en_US checksum manifest.
        $checksumUrl = add_query_arg(
            ['version' => $version, 'locale' => 'en_US'],
            'https://api.wordpress.org/core/checksums/1.0/'
        );
        $csRes = wp_safe_remote_get($checksumUrl, ['timeout' => 10, 'redirection' => 2]);
        if (is_wp_error($csRes)) {
            return ['ok' => false, 'error' => 'checksum_api_failed'];
        }
        $csBody = json_decode((string) wp_remote_retrieve_body($csRes), true);
        if (! is_array($csBody) || empty($csBody['checksums'][$cleanRel]) || ! is_string($csBody['checksums'][$cleanRel])) {
            return ['ok' => false, 'error' => 'not_in_official_manifest'];
        }
        $expectedMd5 = $csBody['checksums'][$cleanRel];

        $tag = preg_replace('/[^0-9A-Za-z._-]/', '', $version);
        $svnUrl = 'https://core.svn.wordpress.org/tags/' . rawurlencode($tag) . '/' . implode('/', array_map('rawurlencode', explode('/', $cleanRel)));
        $fileRes = wp_safe_remote_get($svnUrl, ['timeout' => 15, 'redirection' => 2]);
        if (is_wp_error($fileRes) || (int) wp_remote_retrieve_response_code($fileRes) !== 200) {
            return ['ok' => false, 'error' => 'download_failed'];
        }
        $content = (string) wp_remote_retrieve_body($fileRes);
        if (! hash_equals($expectedMd5, md5($content))) {
            return ['ok' => false, 'error' => 'checksum_verification_failed'];
        }

        return ['ok' => true, 'content' => $content];
    }

    private static function unifiedDiff(string $official, string $local, string $aLabel, string $bLabel): string
    {
        $aLines = preg_split('/\r\n|\r|\n/', $official) ?: [];
        $bLines = preg_split('/\r\n|\r|\n/', $local) ?: [];
        $out = ["--- {$aLabel}", "+++ {$bLabel}"];
        $max = max(count($aLines), count($bLines));
        $diffCount = 0;
        for ($i = 0; $i < $max; $i++) {
            $a = $aLines[$i] ?? null;
            $b = $bLines[$i] ?? null;
            if ($a === $b) {
                continue;
            }
            $lineNo = $i + 1;
            $out[] = "@@ line {$lineNo} @@";
            if ($a !== null) {
                $out[] = '-' . $a;
            }
            if ($b !== null) {
                $out[] = '+' . $b;
            }
            $diffCount++;
            if ($diffCount >= 120) {
                $out[] = '... (truncated)';
                break;
            }
        }
        if ($diffCount === 0) {
            $out[] = '(Files are identical)';
        }

        return implode("\n", $out);
    }
}
