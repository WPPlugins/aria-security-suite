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
     * @param mixed $old
     * @param mixed $new
     */
    public static function onOption(string $option, $old, $new): void
    {
        unset($old, $new);
        if (strpos($option, 'ariasesu_') !== 0) {
            return;
        }
        if (in_array($option, ['ariasesu_log_queue', 'ariasesu_last_heartbeat', 'ariasesu_last_heartbeat_ok'], true)) {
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
