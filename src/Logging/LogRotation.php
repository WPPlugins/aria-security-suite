<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Logging;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Database\EventsRepository;
use AriaSecuritySuite\Ids\RateLimiter;
use AriaSecuritySuite\Settings\Options;

/**
 * Prunes local event rows; remote archive is expected on the API side.
 */
final class LogRotation
{
    public static function register(): void
    {
        add_action('ariasesu_cron_log_rotate', [self::class, 'run']);
    }

    public static function run(): void
    {
        $days = Options::getLogRetentionDays();
        EventsRepository::deleteOlderThanDays($days);
        RateLimiter::pruneOld();
    }
}
