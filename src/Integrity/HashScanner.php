<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Integrity;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Settings\Options;

final class HashScanner
{
    public static function runScheduledScan(): void
    {
        if (! Options::isConfigured()) {
            return;
        }
        $files = self::collectFiles();
        $chunks = array_chunk($files, 40);
        $client = new Client();
        foreach ($chunks as $chunk) {
            $res = $client->postJson('/v1/integrity/batch', ['files' => $chunk]);
            if ($res['ok'] && is_array($res['body'])) {
                $mm = $res['body']['mismatches'] ?? [];
                if (is_array($mm)) {
                    foreach ($mm as $m) {
                        if (is_array($m) && ! empty($m['path'])) {
                            RemoteLogger::log('integrity_mismatch', 'warning', 'Hash mismatch', $m);
                        }
                    }
                }
            }
        }
    }

    /**
     * @return list<array{path: string, sha256: string, component: string}>
     */
    private static function collectFiles(): array
    {
        $out = [];
        $root = trailingslashit(ABSPATH);
        $coreFiles = [
            'wp-load.php',
            'wp-settings.php',
            'wp-config-sample.php',
            'index.php',
            'xmlrpc.php',
        ];
        foreach ($coreFiles as $rel) {
            $p = $root . $rel;
            if (is_readable($p)) {
                $out[] = [
                    'path' => $rel,
                    'sha256' => hash_file('sha256', $p),
                    'component' => 'core',
                ];
            }
        }
        $plugins = glob(WP_PLUGIN_DIR . '/*/*.php') ?: [];
        foreach (array_slice($plugins, 0, 80) as $p) {
            if (! is_readable($p)) {
                continue;
            }
            $rel = self::relativePath($p);
            $out[] = [
                'path' => $rel,
                'sha256' => hash_file('sha256', $p),
                'component' => 'plugin',
            ];
        }
        $themes = glob(get_theme_root() . '/*/style.css') ?: [];
        foreach ($themes as $p) {
            if (! is_readable($p)) {
                continue;
            }
            $rel = self::relativePath($p);
            $out[] = [
                'path' => $rel,
                'sha256' => hash_file('sha256', $p),
                'component' => 'theme',
            ];
        }

        return $out;
    }

    private static function relativePath(string $absolute): string
    {
        $base = wp_normalize_path(ABSPATH);
        $path = wp_normalize_path($absolute);

        return ltrim(str_replace($base, '', $path), '/');
    }
}
