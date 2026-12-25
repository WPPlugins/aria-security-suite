<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Logging;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Settings\Options;

/**
 * Records privileged WordPress actions locally.
 */
final class AuditLog
{
    public static function register(): void
    {
        if (! Options::auditLogEnabled()) {
            return;
        }
        add_action('activated_plugin', [self::class, 'onPluginActivated']);
        add_action('deactivated_plugin', [self::class, 'onPluginDeactivated']);
        add_action('deleted_plugin', [self::class, 'onPluginDeleted'], 10, 2);
        add_action('switch_theme', [self::class, 'onThemeSwitch'], 10, 1);
        add_action('set_user_role', [self::class, 'onRole'], 10, 3);
        add_action('deleted_user', [self::class, 'onUserDeleted'], 10, 1);
        add_action('wp_login', [self::class, 'onLogin'], 5, 2);
        add_action('wp_logout', [self::class, 'onLogout']);
        add_action('added_option', [self::class, 'onOptionAdded'], 10, 2);
        add_action('updated_option', [self::class, 'onOption'], 10, 3);
    }

    public static function onPluginActivated(string $plugin): void
    {
        self::record('plugin_activated', 'Plugin activated', ['plugin' => $plugin]);
    }

    public static function onPluginDeactivated(string $plugin): void
    {
        self::record('plugin_deactivated', 'Plugin deactivated', ['plugin' => $plugin]);
    }

    public static function onPluginDeleted(string $plugin, bool $deleted): void
    {
        self::record('plugin_deleted', 'Plugin deleted', ['plugin' => $plugin, 'ok' => $deleted]);
    }

    public static function onThemeSwitch(string $newName): void
    {
        self::record('theme_switched', 'Theme switched', ['theme' => $newName]);
    }

    /**
     * @param list<string> $oldRoles
     */
    public static function onRole(int $userId, string $role, array $oldRoles): void
    {
        self::record('user_role', 'User role changed', [
            'user_id' => $userId,
            'role' => $role,
            'old' => $oldRoles,
        ]);
    }

    public static function onUserDeleted(int $userId): void
    {
        self::record('user_deleted', 'User deleted', ['user_id' => $userId]);
    }

    public static function onLogin(string $login, \WP_User $user): void
    {
        self::record('user_login', 'User signed in', [
            'user' => $login,
            'user_id' => $user->ID,
        ]);
    }

    public static function onLogout(int $userId = 0): void
    {
        self::record('user_logout', 'User signed out', ['user_id' => $userId]);
    }

    /**
     * @param mixed $value
     */
    public static function onOptionAdded(string $option, $value): void
    {
        self::onOption($option, null, $value);
    }

    /**
     * @param mixed $old
     * @param mixed $new
     */
    public static function onOption(string $option, $old, $new): void
    {
        unset($old, $new);
        if (strpos($option, 'ariasesu_') !== 0) {
            return;
        }
        $ignored = [
            'ariasesu_log_queue',
            'ariasesu_last_heartbeat',
            'ariasesu_last_heartbeat_ok',
            'ariasesu_bulk_plugin_report',
            'ariasesu_bulk_plugin_report_ts',
            'ariasesu_last_digest',
            'ariasesu_infected_files',
            'ariasesu_db_infections',
            'ariasesu_last_malware_scan',
            'ariasesu_malware_scan_meta',
            'ariasesu_quarantine',
            'ariasesu_checksum_mismatches',
            'ariasesu_checksum_last_run',
            'ariasesu_bans_cursor',
            'ariasesu_global_bans',
            'ariasesu_vulnerable_plugins',
            'ariasesu_virtual_patches',
            'ariasesu_schema_version',
            'ariasesu_legacy_migrated_v125',
            'ariasesu_temp_bans',
            'ariasesu_csp_violations',
            'ariasesu_persistence_baseline',
            'ariasesu_persistence_report',
            'ariasesu_cf_ip_ranges',
            'ariasesu_cf_ip_ranges_ts',
            'ariasesu_lockdown_since',
            'ariasesu_plugin_health_report',
        ];
        if (in_array($option, $ignored, true)) {
            return;
        }
        self::record('settings_changed', 'Aria setting updated', ['option' => $option]);
    }

    /**
     * @param array<string, mixed> $context
     */
    private static function record(string $type, string $message, array $context): void
    {
        $context['actor_id'] = get_current_user_id();
        $context['ip'] = ClientIp::get();
        RemoteLogger::log('audit_' . $type, 'info', $message, $context);
    }
}
