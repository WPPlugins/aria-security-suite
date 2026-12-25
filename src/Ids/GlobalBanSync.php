<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Ids;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Settings\Options;

final class GlobalBanSync
{
    public static function register(): void
    {
        add_action('ariasesu_cron_sync', [self::class, 'sync'], 8);
    }

    public static function sync(): void
    {
        if (! Options::isConfigured()) {
            return;
        }
        $cursor = (string) get_option('ariasesu_bans_cursor', '');
        $client = new Client();
        $res = $client->get('/v1/bans', $cursor !== '' ? ['cursor' => $cursor, 'limit' => 500] : ['limit' => 500]);
        if (! $res['ok'] || ! is_array($res['body'])) {
            return;
        }
        $bans = $res['body']['bans'] ?? [];
        $next = $res['body']['next_cursor'] ?? '';
        if (is_string($next) && $next !== '') {
            update_option('ariasesu_bans_cursor', $next, false);
        }
        if (! is_array($bans)) {
            return;
        }
        $existing = get_option('ariasesu_global_bans', []);
        if (! is_array($existing)) {
            $existing = [];
        }
        $now = time();
        $indexed = [];
        foreach ($existing as $item) {
            if (! is_array($item)) {
                continue;
            }
            $exp = self::parseExpiry($item['expires_at'] ?? 0);
            if ($exp > 0 && $exp <= $now) {
                continue;
            }
            $key = trim((string) ($item['ip'] ?? '')) . '|' . trim((string) ($item['cidr'] ?? ''));
            if ($key === '|') {
                continue;
            }
            $indexed[$key] = [
                'ip' => trim((string) ($item['ip'] ?? '')),
                'cidr' => trim((string) ($item['cidr'] ?? '')),
                'expires_at' => $exp,
            ];
        }
        foreach ($bans as $b) {
            if (! is_array($b)) {
                continue;
            }
            $exp = self::parseExpiry($b['expires_at'] ?? 0);
            if ($exp > 0 && $exp <= $now) {
                continue;
            }
            $ip = trim((string) ($b['ip'] ?? ''));
            $cidr = trim((string) ($b['cidr'] ?? ''));
            $key = $ip . '|' . $cidr;
            if ($key === '|') {
                continue;
            }
            $indexed[$key] = [
                'ip' => $ip,
                'cidr' => $cidr,
                'expires_at' => $exp,
            ];
        }
        $merged = array_values($indexed);
        if (count($merged) > 5000) {
            $merged = array_slice($merged, -5000);
        }
        update_option('ariasesu_global_bans', $merged, false);
    }

    /**
     * Supports both Unix timestamps and ISO-8601 date strings.
     *
     * @param mixed $raw
     */
    public static function parseExpiry($raw): int
    {
        if (is_int($raw) || is_float($raw)) {
            return (int) $raw;
        }
        if (is_string($raw)) {
            $trim = trim($raw);
            if ($trim === '') {
                return 0;
            }
            if (ctype_digit($trim)) {
                return (int) $trim;
            }
            $ts = strtotime($trim);

            return $ts !== false ? $ts : 0;
        }

        return 0;
    }
}
