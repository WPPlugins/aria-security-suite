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
    public static function run(): array
    {
        if (! Options::checksumEnabled()) {
            return ['ok' => true, 'mismatches' => [], 'checked' => 0];
        }
        $mismatches = [];
        $checked = 0;
        $core = self::verifyCore();
        $checked += $core['checked'];
        $mismatches = array_merge($mismatches, $core['mismatches']);

        $plugins = self::verifyWpOrgPlugins(40);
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
        $version = get_bloginfo('version');
        $locale = get_locale();
        $url = add_query_arg(
            [
                'version' => $version,
                'locale' => $locale,
            ],
            'https://api.wordpress.org/core/checksums/1.0/'
        );
        $response = wp_remote_get($url, ['timeout' => 15]);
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
            $rel = str_replace('\\', '/', (string) $rel);
            if (strpos($rel, 'wp-content/') === 0) {
                continue;
            }
            $path = $root . $rel;
            if (! is_readable($path) || ! is_file($path)) {
                continue;
            }
            $checked++;
            $actual = md5_file($path);
            if ($actual !== false && ! hash_equals((string) $md5, $actual)) {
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
    private static function verifyWpOrgPlugins(int $maxPlugins): array
    {
        if (! function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $plugins = get_plugins();
        $checked = 0;
        $mismatches = [];
        $count = 0;
        foreach ($plugins as $file => $data) {
            if ($count >= $maxPlugins) {
                break;
            }
            $slug = dirname($file);
            if ($slug === '.' || $slug === '') {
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
            $response = wp_remote_get($url, ['timeout' => 10]);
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
                $path = $base . '/' . ltrim(str_replace('\\', '/', (string) $rel), '/');
                if (! is_readable($path) || ! is_file($path)) {
                    continue;
                }
                $checked++;
                $actual = md5_file($path);
                if ($actual !== false && ! hash_equals((string) $meta['md5'], $actual)) {
                    $mismatches[] = [
                        'path' => $slug . '/' . $rel,
                        'component' => 'plugin',
                    ];
                }
            }
        }

        return ['mismatches' => $mismatches, 'checked' => $checked];
    }
}
