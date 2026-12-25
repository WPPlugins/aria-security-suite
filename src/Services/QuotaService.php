<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Services;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Settings\Options;

final class QuotaService
{
    public const CACHE_KEY = 'ariasesu_quota_cache';

    public static function register(): void
    {
        add_action('ariasesu_cron_heartbeat', [self::class, 'refresh'], 20);
    }

    public static function refresh(): void
    {
        if (! Options::isConfigured()) {
            return;
        }
        $client = new Client();
        $res = $client->get('/v1/quota');
        if ($res['ok'] && is_array($res['body'])) {
            set_transient(self::CACHE_KEY, $res['body'], 25 * MINUTE_IN_SECONDS);
        }
    }

    /**
     * @return array{usage?: int, limit?: int, reset_at?: int}|null
     */
    public static function getCached(): ?array
    {
        $d = get_transient(self::CACHE_KEY);
        return is_array($d) ? $d : null;
    }
}
