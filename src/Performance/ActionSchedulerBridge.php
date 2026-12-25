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
        add_action('admin_init', [self::class, 'ensureScheduled'], 30);
    }

    public static function ensureScheduled(bool $force = false): void
    {
        if (! self::available() || ! Options::useActionScheduler()) {
            // If Action Scheduler was deactivated or disabled, ensure WP-Cron hooks are restored.
            if ($force || ! get_transient('ariasesu_as_checked')) {
                if (! wp_next_scheduled('ariasesu_cron_heartbeat')) {
                    wp_schedule_event(time() + 60, 'ariasesu_15min', 'ariasesu_cron_heartbeat');
                }
                if (! wp_next_scheduled('ariasesu_cron_sync')) {
                    wp_schedule_event(time() + 120, 'ariasesu_15min', 'ariasesu_cron_sync');
                }
                set_transient('ariasesu_as_checked', '1', HOUR_IN_SECONDS);
            }

            return;
        }
        if (! $force && get_transient('ariasesu_as_checked')) {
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
            // Prevent duplicate runs from WP-Cron while Action Scheduler owns these hooks.
            if (wp_next_scheduled($hook)) {
                wp_clear_scheduled_hook($hook);
            }
        }
        set_transient('ariasesu_as_checked', '1', HOUR_IN_SECONDS);
    }

    public static function available(): bool
    {
        return function_exists('as_schedule_recurring_action');
    }

    public static function unscheduleAll(bool $restoreWpCron = false): void
    {
        delete_transient('ariasesu_as_checked');
        if (function_exists('as_unschedule_all_actions')) {
            foreach (['ariasesu_cron_heartbeat', 'ariasesu_cron_sync'] as $hook) {
                as_unschedule_all_actions($hook, [], 'aria-security-suite');
            }
        }
        if ($restoreWpCron) {
            if (! wp_next_scheduled('ariasesu_cron_heartbeat')) {
                wp_schedule_event(time() + 60, 'ariasesu_15min', 'ariasesu_cron_heartbeat');
            }
            if (! wp_next_scheduled('ariasesu_cron_sync')) {
                wp_schedule_event(time() + 120, 'ariasesu_15min', 'ariasesu_cron_sync');
            }
        }
    }
}
