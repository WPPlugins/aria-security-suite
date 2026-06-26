<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Services;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Settings\Options;

final class HeartbeatService
{
    public static function register(): void
    {
        add_action('ariasesu_cron_heartbeat', [self::class, 'run']);
    }

    public static function run(): void
    {
        if (! Options::isConfigured()) {
            return;
        }
        $client = new Client();
        $res = $client->get('/v1/health');
        if ($res['ok']) {
            update_option('ariasesu_last_heartbeat', time(), false);
            update_option('ariasesu_last_heartbeat_ok', '1', false);
        } else {
            update_option('ariasesu_last_heartbeat_ok', '0', false);
        }
    }
}
