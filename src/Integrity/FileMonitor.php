<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Integrity;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Database\Tables;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Settings\Options;

final class FileMonitor
{
    private const MAX_UPLOAD_BYTES = 2097152;

    public static function snapshotAndCompare(): void
    {
        global $wpdb;
        $table = Tables::integrity();
        $paths = [
            ABSPATH . 'wp-load.php',
            ABSPATH . 'index.php',
            ABSPATH . 'wp-settings.php',
            ABSPATH . 'wp-blog-header.php',
            ABSPATH . 'xmlrpc.php',
        ];
        if (is_readable(ABSPATH . 'wp-config.php')) {
            $paths[] = ABSPATH . 'wp-config.php';
        }
        foreach ($paths as $path) {
            if (! is_readable($path)) {
                continue;
            }
            $norm = wp_normalize_path($path);
            $hash = hash('sha256', $norm);
            $mtime = (int) filemtime($path);
            $sha = hash_file('sha256', $path);
            if ($sha === false) {
                continue;
            }
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $row = $wpdb->get_row(
                $wpdb->prepare(
                    'SELECT mtime, sha256 FROM %i WHERE path_hash = %s',
                    Tables::integrity(),
                    $hash
                ),
                ARRAY_A
            );
            $hashChanged = $row && (string) $row['sha256'] !== $sha;
            $metaChanged = ! $row || (int) $row['mtime'] !== $mtime || $hashChanged;
            if ($hashChanged) {
                RemoteLogger::log('file_changed', 'warning', 'Monitored file content changed', [
                    'path' => $norm,
                    'old_mtime' => $row['mtime'],
                    'new_mtime' => $mtime,
                ]);
            }
            if ($metaChanged) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
                $wpdb->replace(
                    $table,
                    [
                        'path_hash' => $hash,
                        'path_text' => $norm,
                        'mtime' => $mtime,
                        'sha256' => $sha,
                        'component' => 'core',
                    ],
                    ['%s', '%s', '%d', '%s', '%s']
                );
            }

            if ($hashChanged && Options::sandboxAllowed() && Options::isConfigured() && basename($norm) !== 'wp-config.php') {
                self::maybeSubmitSandbox($norm, $sha, $path);
            }
        }
    }

    private static function maybeSubmitSandbox(string $normPath, string $sha256, string $absolutePath): void
    {
        $rel = ltrim(str_replace(wp_normalize_path(ABSPATH), '', wp_normalize_path($normPath)), '/');
        $client = new Client();
        $res = $client->postJson('/v1/integrity/sandbox', [
            'path' => $rel,
            'sha256' => $sha256,
        ]);
        if (! $res['ok'] || ! is_array($res['body'])) {
            return;
        }
        $uploadUrl = isset($res['body']['upload_url']) ? (string) $res['body']['upload_url'] : '';
        if ($uploadUrl === '' || strtolower((string) wp_parse_url($uploadUrl, PHP_URL_SCHEME)) !== 'https' || ! is_readable($absolutePath)) {
            return;
        }
        $size = filesize($absolutePath);
        if ($size === false || $size > self::MAX_UPLOAD_BYTES) {
            return;
        }
        $body = file_get_contents($absolutePath, false, null, 0, self::MAX_UPLOAD_BYTES);
        if ($body === false) {
            return;
        }
        $put = wp_safe_remote_request($uploadUrl, [
            'method' => 'PUT',
            'timeout' => 15,
            'redirection' => 0,
            'headers' => [
                'Content-Type' => 'application/octet-stream',
            ],
            'body' => $body,
        ]);
        if (is_wp_error($put)) {
            RemoteLogger::log('sandbox_upload', 'notice', 'Sandbox upload failed', ['error' => $put->get_error_message()]);
        }
    }
}
