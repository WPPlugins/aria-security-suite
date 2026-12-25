<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Integrity;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Settings\Options;

/**
 * Compares core (and wp.org plugin) files against official checksums.
 */
final class ChecksumVerifier
{
    public static function register(): void
    {
        add_action('ariasesu_cron_integrity', [self::class, 'run'], 15);
    }

    /**
     * @return array{ok: bool, mismatches: list<array<string, string>>, checked: int}
     */
    public static function run(bool $force = false): array
    {
        if (! $force && ! Options::checksumEnabled()) {
            return ['ok' => true, 'mismatches' => [], 'checked' => 0];
        }
        $started = microtime(true);
        $mismatches = [];
        $checked = 0;
        $core = self::verifyCore();
        $checked += $core['checked'];
        $mismatches = array_merge($mismatches, $core['mismatches']);

        $plugins = self::verifyWpOrgPlugins(40, $started);
        $checked += $plugins['checked'];
        $mismatches = array_merge($mismatches, $plugins['mismatches']);

        update_option('ariasesu_checksum_mismatches', $mismatches, false);
        update_option('ariasesu_checksum_last_run', time(), false);
        if ($mismatches !== []) {
            RemoteLogger::log('checksum_mismatch', 'warning', 'Official checksum mismatches found', [
                'count' => count($mismatches),
            ]);
        }

        return ['ok' => $mismatches === [], 'mismatches' => $mismatches, 'checked' => $checked];
    }

    /**
     * @return array{mismatches: list<array<string, string>>, checked: int}
     */
    private static function verifyCore(): array
    {
        $version = function_exists('wp_get_wp_version')
            ? (string) wp_get_wp_version()
            : (isset($GLOBALS['wp_version']) ? (string) $GLOBALS['wp_version'] : (string) get_bloginfo('version'));
        global $wp_local_package;
        $locale = is_string($wp_local_package ?? null) && $wp_local_package !== '' ? $wp_local_package : 'en_US';
        $url = add_query_arg(
            [
                'version' => $version,
                'locale' => $locale,
            ],
            'https://api.wordpress.org/core/checksums/1.0/'
        );
        $response = wp_safe_remote_get($url, ['timeout' => 10, 'redirection' => 2]);
        if (is_wp_error($response)) {
            return ['mismatches' => [], 'checked' => 0];
        }
        $body = json_decode((string) wp_remote_retrieve_body($response), true);
        if (! is_array($body) || empty($body['checksums']) || ! is_array($body['checksums'])) {
            return ['mismatches' => [], 'checked' => 0];
        }
        $mismatches = [];
        $checked = 0;
        $root = wp_normalize_path(ABSPATH);
        foreach ($body['checksums'] as $rel => $md5) {
            $rel = ltrim(str_replace('\\', '/', (string) $rel), '/');
            if ($rel === '' || strpos($rel, '..') !== false || strpos($rel, 'wp-content/') === 0) {
                continue;
            }
            $path = $root . $rel;
            if (! is_readable($path) || ! is_file($path)) {
                continue;
            }
            $checked++;
            $actual = md5_file($path);
            if ($actual !== false && ! self::md5Matches($md5, $actual)) {
                $mismatches[] = [
                    'path' => $rel,
                    'component' => 'core',
                ];
            }
        }

        return ['mismatches' => $mismatches, 'checked' => $checked];
    }

    /**
     * @return array{mismatches: list<array<string, string>>, checked: int}
     */
    private static function verifyWpOrgPlugins(int $maxPlugins, float $started): array
    {
        if (! function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $plugins = get_plugins();
        $checked = 0;
        $mismatches = [];
        $count = 0;
        $isCli = defined('WP_CLI') && WP_CLI;
        foreach ($plugins as $file => $data) {
            if ($count >= $maxPlugins) {
                break;
            }
            if (! $isCli && (microtime(true) - $started) > 25.0) {
                break;
            }
            $slug = dirname($file);
            if ($slug === '.' || $slug === '' || strpos($slug, '..') !== false) {
                continue;
            }
            $version = isset($data['Version']) ? (string) $data['Version'] : '';
            if ($version === '') {
                continue;
            }
            $count++;
            $url = sprintf(
                'https://downloads.wordpress.org/plugin-checksums/%s/%s.json',
                rawurlencode($slug),
                rawurlencode($version)
            );
            $response = wp_safe_remote_get($url, ['timeout' => 5, 'redirection' => 2]);
            if (is_wp_error($response) || (int) wp_remote_retrieve_response_code($response) !== 200) {
                continue;
            }
            $body = json_decode((string) wp_remote_retrieve_body($response), true);
            $files = is_array($body) && isset($body['files']) && is_array($body['files']) ? $body['files'] : [];
            $base = wp_normalize_path(trailingslashit(WP_PLUGIN_DIR) . $slug);
            foreach ($files as $rel => $meta) {
                if (! is_array($meta) || empty($meta['md5'])) {
                    continue;
                }
                $relClean = ltrim(str_replace('\\', '/', (string) $rel), '/');
                if ($relClean === '' || strpos($relClean, '..') !== false) {
                    continue;
                }
                $path = $base . '/' . $relClean;
                if (! is_readable($path) || ! is_file($path)) {
                    continue;
                }
                $checked++;
                $actual = md5_file($path);
                if ($actual !== false && ! self::md5Matches($meta['md5'], $actual)) {
                    $mismatches[] = [
                        'path' => $slug . '/' . $relClean,
                        'component' => 'plugin',
                    ];
                }
            }
        }

        return ['mismatches' => $mismatches, 'checked' => $checked];
    }

    /**
     * WordPress.org plugin checksums can provide a single MD5 string or an array of valid MD5 strings.
     *
     * @param mixed $expected
     */
    private static function md5Matches($expected, string $actual): bool
    {
        if (is_string($expected)) {
            return $expected !== '' && hash_equals($expected, $actual);
        }
        if (is_array($expected)) {
            foreach ($expected as $candidate) {
                if (is_string($candidate) && $candidate !== '' && hash_equals($candidate, $actual)) {
                    return true;
                }
            }
        }

        return false;
    }
}
