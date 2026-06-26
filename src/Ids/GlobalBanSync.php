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
        foreach ($bans as $b) {
            if (! is_array($b)) {
                continue;
            }
            $existing[] = [
                'ip' => (string) ($b['ip'] ?? ''),
                'cidr' => (string) ($b['cidr'] ?? ''),
                'expires_at' => (int) ($b['expires_at'] ?? 0),
            ];
        }
        if (count($existing) > 5000) {
            $existing = array_slice($existing, -5000);
        }
        update_option('ariasesu_global_bans', $existing, false);
    }
}
