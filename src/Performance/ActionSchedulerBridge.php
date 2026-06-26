<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Performance;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Settings\Options;

/**
 * Uses Action Scheduler when available (e.g. WooCommerce) for more reliable jobs than WP-Cron alone.
 */
final class ActionSchedulerBridge
{
    public static function register(): void
    {
        add_action('init', [self::class, 'ensureScheduled'], 30);
    }

    public static function ensureScheduled(): void
    {
        if (! self::available() || ! Options::useActionScheduler()) {
            return;
        }
        if (! function_exists('as_next_scheduled_action') || ! function_exists('as_schedule_recurring_action')) {
            return;
        }
        $hooks = [
            'ariasesu_cron_heartbeat' => 15 * MINUTE_IN_SECONDS,
            'ariasesu_cron_sync' => 15 * MINUTE_IN_SECONDS,
        ];
        foreach ($hooks as $hook => $interval) {
            if (false === as_next_scheduled_action($hook, [], 'aria-security-suite')) {
                as_schedule_recurring_action(time() + 30, $interval, $hook, [], 'aria-security-suite', true);
            }
        }
    }

    public static function available(): bool
    {
        return function_exists('as_schedule_recurring_action');
    }

    public static function unscheduleAll(): void
    {
        if (! function_exists('as_unschedule_all_actions')) {
            return;
        }
        foreach (['ariasesu_cron_heartbeat', 'ariasesu_cron_sync'] as $hook) {
            if (function_exists('as_unschedule_all_actions')) {
                as_unschedule_all_actions($hook, [], 'aria-security-suite');
            }
        }
    }
}
