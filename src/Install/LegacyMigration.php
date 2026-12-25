<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Install;

use AriaSecuritySuite\Database\Tables;

if (! defined('ABSPATH')) {
    exit;
}

/**
 * Migrates pre-1.2.5 identifiers (wp_security_*, wpsec_*, WpSecurity) to ariasesu_* / AriaSecuritySuite.
 */
final class LegacyMigration
{
    private const MIGRATED_FLAG = 'ariasesu_legacy_migrated_v125';

    public static function maybeMigrate(): void
    {
        if (get_option(self::MIGRATED_FLAG, false)) {
            return;
        }
        if (get_transient('ariasesu_migration_lock')) {
            return;
        }
        set_transient('ariasesu_migration_lock', '1', 60);

        try {
            self::migrateOptions();
            self::migrateTables();
            self::migrateCronHooks();
            self::migrateTransients();

            update_option(self::MIGRATED_FLAG, '1', false);
        } finally {
            delete_transient('ariasesu_migration_lock');
        }
    }

    private static function migrateOptions(): void
    {
        $map = [
            'wp_security_credentials_enc' => 'ariasesu_credentials_enc',
            'wp_security_vault_key' => 'ariasesu_vault_key',
            'wp_security_fail_mode' => 'ariasesu_fail_mode',
            'wp_security_trusted_proxy_headers' => 'ariasesu_trusted_proxy_headers',
            'wp_security_waf_cache_ttl' => 'ariasesu_waf_cache_ttl',
            'wp_security_webhook_slack' => 'ariasesu_webhook_slack',
            'wp_security_webhook_telegram' => 'ariasesu_webhook_telegram',
            'wp_security_webhook_generic' => 'ariasesu_webhook_generic',
            'wp_security_sandbox_consent' => 'ariasesu_sandbox_consent',
            'wp_security_last_heartbeat' => 'ariasesu_last_heartbeat',
            'wp_security_last_heartbeat_ok' => 'ariasesu_last_heartbeat_ok',
            'wp_security_bans_cursor' => 'ariasesu_bans_cursor',
            'wp_security_global_bans' => 'ariasesu_global_bans',
            'wp_security_log_queue' => 'ariasesu_log_queue',
            'wp_security_honeypot_login' => 'ariasesu_honeypot_login',
            'wp_security_login_secret' => 'ariasesu_login_secret',
            'wp_security_form_honeypot' => 'ariasesu_form_honeypot',
            'wp_security_sql_monitor_extended' => 'ariasesu_sql_monitor_extended',
            'wp_security_csp_header' => 'ariasesu_csp_header',
            'wp_security_x_frame_options' => 'ariasesu_x_frame_options',
            'wp_security_x_content_type_nosniff' => 'ariasesu_x_content_type_nosniff',
            'wp_security_behavioral_analysis' => 'ariasesu_behavioral_analysis',
            'wp_security_rapid_nav_threshold' => 'ariasesu_rapid_nav_threshold',
            'wp_security_log_retention_days' => 'ariasesu_log_retention_days',
            'wp_security_ua_filter_enabled' => 'ariasesu_ua_filter_enabled',
            'wp_security_login_intel_fail' => 'ariasesu_login_intel_fail',
            'wp_security_xmlrpc_disabled' => 'ariasesu_xmlrpc_disabled',
            'wp_security_device_fingerprint' => 'ariasesu_device_fingerprint',
            'wp_security_use_action_scheduler' => 'ariasesu_use_action_scheduler',
            'wp_security_vuln_scanner_enabled' => 'ariasesu_vuln_scanner_enabled',
            'wp_security_vulnerable_plugins' => 'ariasesu_vulnerable_plugins',
            'wp_security_bulk_plugin_report' => 'ariasesu_bulk_plugin_report',
            'wp_security_bulk_plugin_report_ts' => 'ariasesu_bulk_plugin_report_ts',
            'wp_security_block_php_uploads' => 'ariasesu_block_php_uploads',
            'wp_security_geo_blocking_enabled' => 'ariasesu_geo_blocking_enabled',
            'wp_security_geo_blocked_countries' => 'ariasesu_geo_blocked_countries',
            'wp_security_cf_integration_enabled' => 'ariasesu_cf_integration_enabled',
            'wp_security_cf_zone_id' => 'ariasesu_cf_zone_id',
            'wp_security_cf_api_token' => 'ariasesu_cf_api_token',
            'wp_security_hide_login_enabled' => 'ariasesu_hide_login_enabled',
            'wp_security_hide_login_slug' => 'ariasesu_hide_login_slug',
            'wp_security_magic_link_enabled' => 'ariasesu_magic_link_enabled',
            'wp_security_scanner_enabled' => 'ariasesu_scanner_enabled',
            'wp_security_infected_files' => 'ariasesu_infected_files',
            'wp_security_live_traffic_enabled' => 'ariasesu_live_traffic_enabled',
            'wp_security_onboarding_done' => 'ariasesu_onboarding_done',
        ];

        foreach ($map as $old => $new) {
            $value = get_option($old, null);
            if ($value === null) {
                continue;
            }
            $existingNew = get_option($new, null);
            if ($existingNew === null) {
                if (! update_option($new, $value, false) && get_option($new, null) === null) {
                    continue;
                }
            }
            delete_option($old);
        }
    }

    private static function migrateTables(): void
    {
        global $wpdb;

        foreach (Tables::legacyMigrationPairs() as $oldSuffix => $newSuffix) {
            $oldTable = Tables::prefixed($oldSuffix);
            $newTable = Tables::prefixed($newSuffix);
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $oldExists = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($oldTable)));
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $newExists = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($newTable)));
            if ($oldExists === $oldTable && $newExists !== $newTable) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange
                $wpdb->query(
                    $wpdb->prepare(
                        'RENAME TABLE %i TO %i',
                        $oldTable,
                        $newTable
                    )
                );
            }
        }
    }

    private static function migrateCronHooks(): void
    {
        $legacyHooks = [
            'wp_security_cron_heartbeat',
            'wp_security_cron_sync',
            'wp_security_cron_integrity',
            'wp_security_cron_log_rotate',
            'wp_security_cron_vuln_scan',
            'wp_security_cron_malware_scan',
        ];

        foreach ($legacyHooks as $hook) {
            wp_clear_scheduled_hook($hook);
        }

        if (! wp_next_scheduled('ariasesu_cron_heartbeat')) {
            wp_schedule_event(time() + 60, 'ariasesu_15min', 'ariasesu_cron_heartbeat');
        }
        if (! wp_next_scheduled('ariasesu_cron_sync')) {
            wp_schedule_event(time() + 120, 'ariasesu_15min', 'ariasesu_cron_sync');
        }
        if (! wp_next_scheduled('ariasesu_cron_integrity')) {
            wp_schedule_event(time() + 300, 'daily', 'ariasesu_cron_integrity');
        }
        if (! wp_next_scheduled('ariasesu_cron_log_rotate')) {
            wp_schedule_event(time() + 900, 'daily', 'ariasesu_cron_log_rotate');
        }
    }

    private static function migrateTransients(): void
    {
        $map = [
            'wp_security_quota_cache' => 'ariasesu_quota_cache',
            'wpsec_ua_bad_rules' => 'ariasesu_ua_bad_rules',
        ];

        foreach ($map as $old => $new) {
            $value = get_transient($old);
            if ($value !== false && get_transient($new) === false) {
                set_transient($new, $value, DAY_IN_SECONDS);
            }
            delete_transient($old);
        }
    }
}
